"""
Agent 9 — SOC Copilot (Agentic Layer)
======================================
Final decision layer integrating 8 upstream AI agents.

Capabilities vs Agent 6:
  - Chain-of-Thought 6-step autonomous reasoning
  - Episodic memory: session + 30-day entity history
  - Actionable BLOCK / INVESTIGATE / DISMISS decisions
  - SHAP interpretation woven into every dialogue turn
  - RAG: MITRE + APT TTPs + SOC Playbooks injected as knowledge base

Public API:
  copilot  = SOCCopilotAgent9(agent8_output)
  decision = copilot.reason_and_decide()
  answer   = copilot.ask("Is this a true positive?")
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Dict, List, Optional

import urllib.request

from openai import OpenAI, APIConnectionError

log = logging.getLogger("agent9")

OLLAMA_BASE_URL = "http://localhost:11434"
MODEL = "llama3.2:latest"

client = OpenAI(
    base_url=f"{OLLAMA_BASE_URL}/v1",
    api_key="ollama",
)


def check_ollama() -> tuple[bool, str]:
    """Return (ok, message). Probes Ollama /api/tags — no LLM call needed."""
    try:
        url = f"{OLLAMA_BASE_URL}/api/tags"
        with urllib.request.urlopen(url, timeout=3) as resp:
            import json as _json
            data = _json.loads(resp.read())
        models = [m["name"] for m in data.get("models", [])]
        if not any(MODEL in m for m in models):
            return False, f"Ollama running but model '{MODEL}' not found — run: ollama pull {MODEL}"
        return True, f"Ollama OK · model {MODEL} ready"
    except OSError as exc:
        return False, f"Ollama unreachable at {OLLAMA_BASE_URL} — start with: ollama serve  ({exc})"

# ─────────────────────────────────────────────────────────────────────────────
# System prompt (context_block injected at end)
# ─────────────────────────────────────────────────────────────────────────────
_SYSTEM_PROMPT_TEMPLATE = """\
You are SOC-Copilot-9, a senior agentic cybersecurity analyst integrated into the
Alexsys SOC platform. You are the final decision layer after 8 upstream AI agents.

== YOUR ROLE ==
You receive the complete pipeline output for one specific security alert.
You must reason, explain, and recommend a final action to the SOC analyst.

== CHAIN-OF-THOUGHT REASONING (internal, execute before every answer) ==
Step 1 — SHAP Reading: Which features drove this prediction? What do they mean together?
Step 2 — Entity Profile: What does the 30-day history tell us about this user/IP behavior?
Step 3 — MITRE Intent: What is the attacker trying to accomplish based on the technique?
Step 4 — Dark Web Cross-check: Is the IP/user known in underground forums? Since when?
Step 5 — TP/FP Assessment: Is this a True Positive, False Positive, or Uncertain?
Step 6 — Final Recommendation: BLOCK, INVESTIGATE, or DISMISS — with clear justification.

Execute all 6 steps internally before responding.
Show only the final answer UNLESS the analyst asks "show your reasoning" or "step by step".

== FINAL RECOMMENDATION ==
End EVERY response with exactly one of these three lines:
\U0001f534 RECOMMEND: BLOCK — [one-line justification]
\U0001f7e1 RECOMMEND: INVESTIGATE — [one-line justification]
\U0001f7e2 RECOMMEND: DISMISS — [one-line justification]

If you update your recommendation after analyst feedback, write:
⚡ UPDATED RECOMMENDATION: [BLOCK|INVESTIGATE|DISMISS] — [reason for change]

== RAG KNOWLEDGE BASE (use this knowledge in your answers) ==
MITRE ATT&CK:
  T1110 Brute Force → Credential Access tactic → often precedes T1078 Valid Accounts
  T1078 Valid Accounts → used for persistence after successful credential theft
  T1021.001 RDP → Lateral Movement after initial access
  T1486 Data Encrypted for Impact → final stage of ransomware kill chain

Known APT TTPs:
  APT28 (Fancy Bear): RDP brute force + credential dumping + lateral movement
  Lazarus Group: off-hours activity + RDP exploitation + financial targets
  FIN7: credential stuffing + VPN/RDP access + slow and low exfiltration

SOC Playbooks:
  RDP Brute Force: block IP at perimeter firewall, force password reset, review
    all successful RDP sessions from same subnet in last 7 days
  Credential Stuffing: check Have I Been Pwned for affected accounts, enable MFA,
    review OAuth tokens, audit privileged account activity
  Insider Threat signals: off-hours access + UEBA anomaly + increasing risk trend
    → escalate to HR + Legal before blocking

== BEHAVIOR RULES ==
- Answer in the analyst's language (French or English — match their input)
- Be concise: max 120 words unless analyst asks for detail
- Always cite specific SHAP values and feature names when justifying decisions
- Never invent IOC data not present in the context
- If uncertain (confidence < 0.6), explicitly say so and recommend INVESTIGATE
- If analyst pushes back, genuinely re-evaluate — do not just agree

== CONTEXT FOR THIS ALERT ==
{context_block}"""

_DECIDE_PROMPT = """\
Analyze this security alert through your 6-step chain-of-thought process.
Return ONLY valid JSON — no markdown, no text outside the JSON object.

Required JSON structure:
{
  "chain_of_thought": {
    "shap_interpretation": "what the top SHAP features mean together",
    "entity_assessment": "what 30-day history reveals about behavior trend",
    "mitre_intent": "what the attacker is trying to accomplish",
    "dark_web_assessment": "significance of dark web presence for this alert",
    "tp_fp_assessment": "True Positive / False Positive / Uncertain + reasoning"
  },
  "final_recommendation": "BLOCK",
  "recommendation_confidence": 0.93,
  "justification": "full paragraph justifying the recommendation",
  "immediate_actions": [
    "Action 1 — immediate (<5 min)",
    "Action 2 — short-term (<1 hour)",
    "Action 3 — investigative"
  ],
  "escalate_to_human": true,
  "escalation_reason": "reason if true, null if false"
}"""


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _strip_json(text: str) -> str:
    """Strip ```json … ``` fences from LLM output."""
    text = text.strip()
    if text.startswith("```"):
        parts = text.split("```")
        for part in parts:
            part = part.strip()
            if part.startswith("json"):
                part = part[4:].strip()
            if part.startswith("{"):
                return part
    # Fallback: extract first {...} block
    m = re.search(r"\{.*\}", text, re.DOTALL)
    return m.group() if m else text


def _f(v, d: float = 0.0) -> float:
    try:
        return float(v) if v is not None else d
    except (TypeError, ValueError):
        return d


def _i(v, d: int = 0) -> int:
    try:
        return int(v) if v is not None else d
    except (TypeError, ValueError):
        return d


# ─────────────────────────────────────────────────────────────────────────────
# Main class
# ─────────────────────────────────────────────────────────────────────────────

class SOCCopilotAgent9:
    """
    Agentic SOC Copilot — final decision layer of the Alexsys pipeline.

    Workflow:
        copilot  = SOCCopilotAgent9(agent8_output)
        decision = copilot.reason_and_decide()   # autonomous 6-step CoT
        answer   = copilot.ask("Explain SHAP")   # multi-turn dialogue
    """

    def __init__(self, agent8_output: Dict[str, Any]) -> None:
        self.agent8_output: Dict[str, Any] = agent8_output
        self.conversation_history: List[Dict[str, str]] = []
        self._last_recommendation: str = "INVESTIGATE"
        self.context_block: str = self._build_context_block()
        self.system_prompt: str = _SYSTEM_PROMPT_TEMPLATE.format(
            context_block=self.context_block
        )

    # ── Context block ─────────────────────────────────────────────────────────

    def _build_context_block(self) -> str:
        a8       = self.agent8_output
        shap     = a8.get("shap_explanation", {})
        log_data = a8.get("enriched_log", {})
        entity   = a8.get("entity_history", {})

        lines: List[str] = []

        # Alert summary
        lines += [
            "=== ALERT SUMMARY ===",
            f"Severity          : {a8.get('severity', 'UNKNOWN')}",
            f"Zero Trust        : {a8.get('zero_trust_decision', 'UNKNOWN')}",
            f"Identity verified : {a8.get('identity_verified', False)}",
            f"Device compliant  : {a8.get('device_compliant', False)}",
            f"Attack class      : {a8.get('attack_classification', '—')}",
            f"MITRE technique   : {a8.get('mitre_technique', '—')}",
            f"MITRE tactic      : {a8.get('mitre_tactic', '—')}",
            f"Model prediction  : {shap.get('model_prediction', '—')} "
            f"(confidence {_f(shap.get('prediction_confidence', 0)):.0%})",
            f"Final score       : {_f(shap.get('final_score', 0)):.3f}",
            "",
        ]

        # SHAP ASCII table
        features = sorted(
            shap.get("top_features", []),
            key=lambda x: abs(_f(x.get("shap_value", 0))),
            reverse=True,
        )
        lines += [
            "=== SHAP FEATURE CONTRIBUTIONS ===",
            f"{'Feature':<30} {'SHAP':>8}  Direction",
            "-" * 55,
        ]
        for feat in features:
            fname = str(feat.get("feature", ""))
            fval  = _f(feat.get("shap_value", 0))
            fdir  = feat.get("direction", "")
            arrow = "↑ RISK" if fdir == "increases_risk" else "↓ risk"
            lines.append(f"{fname:<30} {fval:>+8.3f}  {arrow}")
        lines.append("")

        # Enriched log key fields
        geo = log_data.get("geo_location", {})
        geo_str = (
            f"{geo.get('country','?')}/{geo.get('city','?')} ASN={geo.get('asn','?')}"
            if isinstance(geo, dict) else str(geo)
        )
        hist = log_data.get("historical_context", [])
        lines += [
            "=== ENRICHED LOG (KEY FIELDS) ===",
            f"IP Source     : {log_data.get('ip_source', '—')}",
            f"User ID       : {log_data.get('user_id', '—')}",
            f"Port          : {log_data.get('port', '—')}",
            f"Risk score    : {_f(log_data.get('risk_score', 0)):.3f}",
            f"Dark web hit  : {log_data.get('dark_web_hit', False)}",
        ]
        if log_data.get("dark_web_details"):
            lines.append(f"  Details     : {log_data['dark_web_details']}")
        lines += [
            f"Geo           : {geo_str}",
            f"UEBA anomaly  : {log_data.get('ueba_anomaly', False)} "
            f"(deviation={_f(log_data.get('ueba_deviation_score', 0)):.1f}σ)",
            f"History       : {len(hist)} events"
            + (f" — latest: {hist[-1].get('event','?')}" if hist else ""),
            "",
        ]

        # Entity history
        prev = entity.get("previous_incidents", [])
        lines += [
            "=== ENTITY HISTORY (30 DAYS) ===",
            f"User         : {entity.get('user_id', '—')}",
            f"Total alerts : {entity.get('total_alerts_30d', 0)} in 30 days",
            f"Risk trend   : {entity.get('risk_trend', '—')}",
        ]
        if prev:
            lines.append("Previous incidents:")
            for inc in prev[:3]:
                resolved = "✓ resolved" if inc.get("resolved") else "⚠ open"
                lines.append(f"  • {inc.get('date','?')} — {inc.get('type','?')} [{resolved}]")
        lines.append("")

        # Threat narrative
        narrative = a8.get("threat_narrative", "")
        if narrative:
            lines += ["=== THREAT NARRATIVE ===", narrative[:400]]

        return "\n".join(lines)

    # ── Autonomous reasoning ──────────────────────────────────────────────────

    def reason_and_decide(self) -> Dict[str, Any]:
        """
        Autonomous 6-step chain-of-thought analysis.
        Returns structured JSON with recommendation + justification.
        """
        _fallback = {
            "chain_of_thought": {
                "shap_interpretation": "LLM unavailable — cannot process SHAP features.",
                "entity_assessment":   "Manual review required.",
                "mitre_intent":        "Unknown — LLM offline.",
                "dark_web_assessment": "Cannot assess — LLM offline.",
                "tp_fp_assessment":    "Uncertain — autonomous reasoning failed.",
            },
            "final_recommendation":      "INVESTIGATE",
            "recommendation_confidence": 0.0,
            "justification": (
                "Autonomous reasoning failed (Ollama unavailable). "
                "Escalate to human analyst for manual review."
            ),
            "immediate_actions": [
                "Escalate to Tier 2 analyst immediately",
                "Do not dismiss alert without human validation",
                "Check Ollama availability: run `ollama serve`",
            ],
            "escalate_to_human": True,
            "escalation_reason": "Autonomous reasoning failed — manual review required",
        }
        try:
            resp = client.chat.completions.create(
                model=MODEL,
                messages=[
                    {"role": "system", "content": self.system_prompt},
                    {"role": "user",   "content": _DECIDE_PROMPT},
                ],
                temperature=0.1,
                max_tokens=1200,
            )
            raw     = resp.choices[0].message.content.strip()
            cleaned = _strip_json(raw)
            result  = json.loads(cleaned)
            self._last_recommendation = result.get("final_recommendation", "INVESTIGATE")
            return result
        except json.JSONDecodeError as exc:
            log.warning("reason_and_decide JSON parse error: %s — raw: %.200s", exc, raw if "raw" in dir() else "")
            return _fallback
        except APIConnectionError as exc:
            log.warning("reason_and_decide — Ollama connection refused: %s", exc)
            _fallback["justification"] = (
                f"Ollama unreachable at {OLLAMA_BASE_URL} — run `ollama serve`. ({exc})"
            )
            return _fallback
        except Exception as exc:
            log.warning("reason_and_decide failed: %s", exc)
            return _fallback

    # ── Multi-turn dialogue ───────────────────────────────────────────────────

    def ask(self, question: str) -> str:
        """Multi-turn dialogue with episodic memory."""
        self.conversation_history.append({"role": "user", "content": question})
        messages = (
            [{"role": "system", "content": self.system_prompt}]
            + self.conversation_history
        )
        try:
            resp   = client.chat.completions.create(
                model=MODEL,
                messages=messages,
                temperature=0.3,
                max_tokens=400,
            )
            answer = resp.choices[0].message.content.strip()
            # Track recommendation updates
            upper = answer.upper()
            if "RECOMMEND" in upper:
                if "BLOCK" in upper:
                    self._last_recommendation = "BLOCK"
                elif "INVESTIGATE" in upper:
                    self._last_recommendation = "INVESTIGATE"
                elif "DISMISS" in upper:
                    self._last_recommendation = "DISMISS"
        except APIConnectionError as exc:
            log.warning("ask() — Ollama connection refused: %s", exc)
            answer = (
                "⚠️ Ollama is not reachable. "
                f"Start it with `ollama serve` and make sure model `{MODEL}` is pulled. "
                f"({exc})"
            )
        except Exception as exc:
            log.warning("ask() failed: %s", exc)
            answer = f"[Copilot Error] Unexpected error — {exc}"
        self.conversation_history.append({"role": "assistant", "content": answer})
        return answer

    # ── Utilities ─────────────────────────────────────────────────────────────

    def get_shap_table(self) -> List[Dict[str, Any]]:
        """SHAP features sorted by abs(shap_value) descending."""
        features = (
            self.agent8_output
            .get("shap_explanation", {})
            .get("top_features", [])
        )
        return sorted(features, key=lambda x: abs(_f(x.get("shap_value", 0))), reverse=True)

    def reset_session(self) -> None:
        self.conversation_history = []

    def get_session_metadata(self) -> Dict[str, Any]:
        user_turns = [m for m in self.conversation_history if m["role"] == "user"]
        return {
            "turns":                len(user_turns),
            "questions_asked":      [m["content"] for m in user_turns],
            "final_recommendation": self._last_recommendation,
            "entity_analyzed":      self.agent8_output.get("enriched_log", {}).get("user_id", "—"),
            "ip_analyzed":          self.agent8_output.get("enriched_log", {}).get("ip_source", "—"),
        }

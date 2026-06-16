"""
Agent 10 — Automated Incident Response Playbook Generator
Contribution C6 — Alexsys SOC Platform
"""

import json
import logging
import os
import re
import sys
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from openai import OpenAI

# Allow running from any directory
sys.path.insert(0, str(Path(__file__).parent))
from playbook_templates import get_template, PLAYBOOK_TEMPLATES

# ---------------------------------------------------------------------------
# Ollama client (local, no cloud)
# ---------------------------------------------------------------------------
client = OpenAI(
    base_url="http://localhost:11434/v1",
    api_key="ollama",
)
MODEL = "llama3"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [Agent10] %(levelname)s — %(message)s",
)
logger = logging.getLogger(__name__)

OUTPUT_DIR = r"c:\SOC_PROJECT\output\playbooks"

# ---------------------------------------------------------------------------
# System prompt
# ---------------------------------------------------------------------------
PLAYBOOK_SYSTEM_PROMPT = """You are IncidentCommander-AI, an expert incident response
specialist for Alexsys SOC platform. You generate precise, executable incident response
playbooks for SOC analysts.

You receive:
1. A structured security alert from Agent 6 (LLM analysis)
2. Pre-built command templates for the detected MITRE technique
3. Real context values (IP, user, hostname, timestamps)

YOUR JOB:
Generate a complete incident response playbook by:
- Filling command templates with REAL values from the alert context
- Writing clear step descriptions explaining WHY each action is needed
- Generating a professional CISO notification email
- Providing a ServiceNow/Jira ticket summary
- Estimating realistic time for each step

RULES:
- Use EXACT values from the alert: real IP, real username, real hostname
- Commands must be copy-paste executable — no placeholders left unfilled
- Steps ordered by urgency: CONTAIN first, then INVESTIGATE, then REMEDIATE
- CISO email must be professional, concise (max 5 sentences), non-technical
- If severity is CRITICAL: add P1 escalation note and on-call notification
- Ticket summary must be under 50 words, include severity and affected system
- Output ONLY valid JSON matching the exact schema provided
- Never invent commands not present in the templates
"""


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------
@dataclass
class PlaybookStep:
    step_id: str
    step_number: int
    phase: str                  # CONTAIN / INVESTIGATE / REMEDIATE / NOTIFY
    title: str
    description: str            # LLM-generated contextual explanation
    tool: str
    command: str                # filled template with real values
    expected_output: str        # what success looks like
    urgency: str                # IMMEDIATE / SHORT_TERM / INVESTIGATIVE
    estimated_minutes: int
    mitre_reference: Optional[str]


@dataclass
class IncidentPlaybook:
    playbook_id: str            # PLAYBOOK-YYYYMMDD-XXXX
    generated_at: str
    estimated_total_minutes: int

    # Alert context
    log_id: str
    severity: str
    attack_classification: str
    mitre_technique_id: str
    mitre_technique_name: str
    mitre_tactic: str
    ip_source: str
    user_id: str
    hostname: str
    risk_score: float
    dark_web_hit: bool

    # Playbook content
    executive_summary: str      # 2-3 sentence summary for CISO
    steps: list
    total_steps: int

    # Communication
    ciso_email_template: str    # ready-to-send email
    ticket_summary: str         # for ITSM (ServiceNow/Jira)

    # Metadata
    analyst_assigned: str
    llm_confidence: float
    template_used: str
    contribution: str = "C6 — Automated Incident Response Playbook"


# ---------------------------------------------------------------------------
# Generator
# ---------------------------------------------------------------------------
class PlaybookGenerator:

    def __init__(self):
        self.playbook_counter = 0

    # ------------------------------------------------------------------
    # Template filling
    # ------------------------------------------------------------------
    def _fill_template(self, template_str: str, context: dict) -> str:
        """Replace {placeholder} tokens with real context values."""
        result = template_str
        for key, value in context.items():
            result = result.replace(f"{{{key}}}", str(value))
        # Mark any remaining unfilled placeholders
        unfilled = re.findall(r"\{(\w+)\}", result)
        for key in set(unfilled):
            result = result.replace(f"{{{key}}}", f"# FILL: {key}")
        return result

    def _build_context(self, agent6_report: dict) -> dict:
        """Extract all values needed for template filling from an Agent 6 report."""
        log = agent6_report.get("enriched_log", {})
        geo = log.get("geo_location", {})
        if isinstance(geo, str):
            geo_country = geo
        else:
            geo_country = geo.get("country", "Unknown")

        return {
            "ip_source":   log.get("ip_source", "UNKNOWN_IP"),
            "user_id":     log.get("user_id", "UNKNOWN_USER"),
            "hostname":    log.get("hostname", "UNKNOWN_HOST"),
            "port":        str(log.get("port", "?")),
            "geo_country": geo_country,
            "risk_score":  str(log.get("risk_score", "?")),
            "timestamp":   datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S"),
            "random":      str(uuid.uuid4())[:8].upper(),
            "severity":    agent6_report.get("severity", "HIGH"),
            "technique":   agent6_report.get("mitre_mapping", {}).get("technique_id", ""),
        }

    # ------------------------------------------------------------------
    # Fill all commands in a template copy
    # ------------------------------------------------------------------
    def _fill_template_commands(self, template: dict, context: dict) -> dict:
        """Return a deep copy of the template with all command strings filled."""
        import copy
        filled = copy.deepcopy(template)
        for phase in filled.get("phases", []):
            for step in phase.get("steps", []):
                for key in ("command_template", "powershell_template",
                            "query_template", "kql_template"):
                    if key in step:
                        step[key] = self._fill_template(step[key], context)
        return filled

    # ------------------------------------------------------------------
    # Build fallback steps from template (no LLM)
    # ------------------------------------------------------------------
    def _build_fallback_steps(self, template: dict, context: dict) -> list:
        """Build PlaybookStep list directly from template, without LLM."""
        steps = []
        step_number = 1
        phase_order = ["CONTAIN", "INVESTIGATE", "REMEDIATE", "NOTIFY"]

        # Sort phases
        phase_map = {p["phase"]: p for p in template.get("phases", [])}
        ordered_phases = [phase_map[p] for p in phase_order if p in phase_map]
        # Append any phase not in our order list
        for p in template.get("phases", []):
            if p["phase"] not in phase_order:
                ordered_phases.append(p)

        for phase_data in ordered_phases:
            phase_name = phase_data["phase"]
            for raw in phase_data.get("steps", []):
                # Pick the best command source
                command = (
                    raw.get("powershell_template")
                    or raw.get("command_template")
                    or raw.get("query_template")
                    or raw.get("kql_template")
                    or "# No command template available"
                )
                command = self._fill_template(command, context)

                urgency = raw.get("urgency", "SHORT_TERM")
                est_min = {"IMMEDIATE": 5, "SHORT_TERM": 15, "INVESTIGATIVE": 30}.get(urgency, 10)

                step = PlaybookStep(
                    step_id=raw.get("id", f"STEP-{step_number:02d}"),
                    step_number=step_number,
                    phase=phase_name,
                    title=raw.get("title", "Execute response step"),
                    description=f"Execute this {phase_name.lower()} step for "
                                f"{context.get('ip_source', 'unknown source')} targeting "
                                f"{context.get('hostname', 'unknown host')}.",
                    tool=raw.get("tool", "SOC Tools"),
                    command=command,
                    expected_output="Step completed successfully — verify in relevant console.",
                    urgency=urgency,
                    estimated_minutes=est_min,
                    mitre_reference=context.get("technique", None),
                )
                steps.append(step)
                step_number += 1
        return steps

    # ------------------------------------------------------------------
    # LLM call
    # ------------------------------------------------------------------
    def _call_ollama(self, agent6_report: dict, template: dict, context: dict) -> dict | None:
        """Call Ollama and parse the JSON response. Returns None on failure."""
        user_message = f"""Generate an incident response playbook for this security alert.

=== ALERT FROM AGENT 6 ===
{json.dumps(agent6_report, indent=2)}

=== COMMAND TEMPLATES (fill with real values above) ===
{json.dumps(template, indent=2)}

=== CONTEXT VALUES FOR TEMPLATE FILLING ===
{json.dumps(context, indent=2)}

Return ONLY this JSON structure, nothing else:
{{
  "executive_summary": "2-3 sentence non-technical summary for CISO",
  "steps": [
    {{
      "step_id": "T1110-C1",
      "step_number": 1,
      "phase": "CONTAIN",
      "title": "Block source IP at perimeter firewall",
      "description": "Contextual explanation of why this step is critical for THIS specific alert",
      "tool": "Windows Firewall / pfSense",
      "command": "EXACT filled command with ip placeholders replaced by real IP",
      "expected_output": "What success looks like",
      "urgency": "IMMEDIATE",
      "estimated_minutes": 5,
      "mitre_reference": "T1110 — Brute Force"
    }}
  ],
  "ciso_email_template": "Subject: [P1 SECURITY ALERT] ...\\n\\nDear CISO,\\n\\n[body]\\n\\nBest regards,\\nSOC Team — Alexsys Solutions",
  "ticket_summary": "P1 CRITICAL: Brute Force from {{ip}} targeting {{user}} on {{host}}. Immediate containment required.",
  "llm_confidence": 0.92
}}
"""
        try:
            response = client.chat.completions.create(
                model=MODEL,
                messages=[
                    {"role": "system", "content": PLAYBOOK_SYSTEM_PROMPT},
                    {"role": "user",   "content": user_message},
                ],
                temperature=0.1,
                max_tokens=2000,
            )
            raw = response.choices[0].message.content.strip()

            # Strip ```json fences
            raw = re.sub(r"^```(?:json)?\s*", "", raw)
            raw = re.sub(r"\s*```$", "", raw)

            return json.loads(raw)

        except json.JSONDecodeError as e:
            logger.warning("LLM JSON parse error: %s — using fallback", e)
            return None
        except Exception as e:
            logger.warning("LLM call failed: %s — using fallback", e)
            return None

    # ------------------------------------------------------------------
    # P1 escalation step (auto-injected for CRITICAL)
    # ------------------------------------------------------------------
    def _make_p1_step(self, context: dict, total: int) -> PlaybookStep:
        ip_src    = context.get("ip_source", "UNKNOWN_IP")
        hostname  = context.get("hostname", "UNKNOWN_HOST")
        user_id   = context.get("user_id", "UNKNOWN_USER")
        technique = context.get("technique")
        return PlaybookStep(
            step_id="P1-NOTIFY",
            step_number=total + 1,
            phase="NOTIFY",
            title="P1 Escalation — Notify on-call CISO & IR team",
            description=(
                f"CRITICAL severity incident from {ip_src} targeting "
                f"{user_id} on {hostname}. Immediate escalation "
                "required per P1 IR policy."
            ),
            tool="PagerDuty / Phone / Slack #soc-critical",
            command=(
                "# PagerDuty trigger\n"
                "curl -X POST https://events.pagerduty.com/v2/enqueue \\\n"
                "  -H 'Content-Type: application/json' \\\n"
                "  -d '{\n"
                "    \"routing_key\": \"<PAGERDUTY_KEY>\",\n"
                "    \"event_action\": \"trigger\",\n"
                "    \"payload\": {\n"
                f'      "summary": "P1 CRITICAL: {ip_src} -> {hostname}",\n'
                '      "severity": "critical",\n'
                f'      "source": "{hostname}"\n'
                "    }\n"
                "  }'"
            ),
            expected_output="On-call team acknowledged — incident bridge opened.",
            urgency="IMMEDIATE",
            estimated_minutes=2,
            mitre_reference=technique,
        )

    # ------------------------------------------------------------------
    # Main generate
    # ------------------------------------------------------------------
    def generate(self, agent6_report: dict) -> IncidentPlaybook:
        """Full generation pipeline: template + LLM enrichment → IncidentPlaybook."""
        self.playbook_counter += 1
        today = datetime.now(timezone.utc).strftime("%Y%m%d")
        playbook_id = f"PLAYBOOK-{today}-{self.playbook_counter:04d}"

        context = self._build_context(agent6_report)
        mitre   = agent6_report.get("mitre_mapping", {})
        technique_id = mitre.get("technique_id", "")

        template      = get_template(technique_id)
        filled_tpl    = self._fill_template_commands(template, context)
        template_name = template.get("name", "DEFAULT")

        # Resolve attack classification (handle both dict and str)
        atk = agent6_report.get("attack_classification", {})
        if isinstance(atk, dict):
            attack_str = atk.get("primary", "Unknown Attack")
        else:
            attack_str = str(atk)

        severity = agent6_report.get("severity", "HIGH")
        logger.info("Generating %s — %s | MITRE: %s | Severity: %s",
                    playbook_id, attack_str, technique_id, severity)

        # Try LLM enrichment
        llm_result = self._call_ollama(agent6_report, filled_tpl, context)

        if llm_result and "steps" in llm_result and len(llm_result["steps"]) > 0:
            # Build steps from LLM output
            steps = []
            phase_order = {"CONTAIN": 0, "INVESTIGATE": 1, "REMEDIATE": 2, "NOTIFY": 3}
            raw_steps = sorted(
                llm_result["steps"],
                key=lambda s: (phase_order.get(s.get("phase", "NOTIFY"), 99), s.get("step_number", 99))
            )
            for i, s in enumerate(raw_steps, start=1):
                step = PlaybookStep(
                    step_id        = s.get("step_id", f"STEP-{i:02d}"),
                    step_number    = i,
                    phase          = s.get("phase", "INVESTIGATE"),
                    title          = s.get("title", "Execute step"),
                    description    = s.get("description", ""),
                    tool           = s.get("tool", "SOC Tools"),
                    command        = self._fill_template(s.get("command", ""), context),
                    expected_output= s.get("expected_output", "Verify in console."),
                    urgency        = s.get("urgency", "SHORT_TERM"),
                    estimated_minutes= int(s.get("estimated_minutes", 10)),
                    mitre_reference= s.get("mitre_reference"),
                )
                steps.append(step)

            executive_summary = llm_result.get("executive_summary", "Security incident detected.")
            ciso_email        = llm_result.get("ciso_email_template", self._default_email(context, severity, attack_str))
            ticket_summary    = llm_result.get("ticket_summary", self._default_ticket(context, severity, attack_str))
            llm_confidence    = float(llm_result.get("llm_confidence", 0.80))

        else:
            # Fallback: build steps from template directly
            logger.info("LLM unavailable — using template fallback for %s", playbook_id)
            steps             = self._build_fallback_steps(filled_tpl, context)
            executive_summary = (
                f"A {severity} security incident ({attack_str}) was detected from "
                f"{context['ip_source']} targeting {context['user_id']} on "
                f"{context['hostname']}. Immediate containment is required."
            )
            ciso_email        = self._default_email(context, severity, attack_str)
            ticket_summary    = self._default_ticket(context, severity, attack_str)
            llm_confidence    = 0.60

        # Auto-inject P1 on-call step for CRITICAL
        if severity == "CRITICAL":
            steps.append(self._make_p1_step(context, len(steps)))

        total_minutes = sum(s.estimated_minutes for s in steps)

        # Renumber steps sequentially after sorting
        for i, s in enumerate(steps, start=1):
            s.step_number = i

        playbook = IncidentPlaybook(
            playbook_id            = playbook_id,
            generated_at           = datetime.now(timezone.utc).isoformat(),
            estimated_total_minutes= total_minutes,
            log_id                 = agent6_report.get("log_id", "UNKNOWN"),
            severity               = severity,
            attack_classification  = attack_str,
            mitre_technique_id     = technique_id,
            mitre_technique_name   = mitre.get("technique_name", ""),
            mitre_tactic           = mitre.get("tactic", ""),
            ip_source              = context["ip_source"],
            user_id                = context["user_id"],
            hostname               = context["hostname"],
            risk_score             = float(agent6_report.get("enriched_log", {}).get("risk_score", 0.0)),
            dark_web_hit           = bool(agent6_report.get("enriched_log", {}).get("dark_web_hit", False)),
            executive_summary      = executive_summary,
            steps                  = steps,
            total_steps            = len(steps),
            ciso_email_template    = ciso_email,
            ticket_summary         = ticket_summary,
            analyst_assigned       = "SOC-L2-ANALYST",
            llm_confidence         = llm_confidence,
            template_used          = template_name,
        )

        logger.info("%s generated | Attack: %s | MITRE: %s | Steps: %d",
                    playbook_id, attack_str, technique_id, len(steps))
        return playbook

    # ------------------------------------------------------------------
    # Batch generation from JSONL
    # ------------------------------------------------------------------
    def generate_from_jsonl(self, jsonl_path: str,
                             severities: list | None = None) -> list:
        """Read Agent 6 JSONL and generate playbooks for CRITICAL/HIGH reports."""
        if severities is None:
            severities = ["CRITICAL", "HIGH"]

        path = Path(jsonl_path)
        if not path.exists():
            logger.error("JSONL file not found: %s", jsonl_path)
            return []

        # Load matching records first
        records = []
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    report = json.loads(line)
                    if report.get("severity", "").upper() in [s.upper() for s in severities]:
                        records.append(report)
                except json.JSONDecodeError:
                    continue

        total = len(records)
        logger.info("Found %d reports matching severities %s", total, severities)

        playbooks = []
        for i, report in enumerate(records, start=1):
            atk = report.get("attack_classification", {})
            atk_str = atk.get("primary", "Unknown") if isinstance(atk, dict) else str(atk)
            logger.info("Generating playbook %d/%d — %s", i, total, atk_str)
            pb = self.generate(report)
            playbooks.append(pb)

        return playbooks

    # ------------------------------------------------------------------
    # Save playbooks to disk
    # ------------------------------------------------------------------
    def save_playbooks(self, playbooks: list, output_dir: str = OUTPUT_DIR):
        """Save each playbook as JSON + Markdown."""
        os.makedirs(output_dir, exist_ok=True)
        for pb in playbooks:
            base = Path(output_dir) / pb.playbook_id
            # JSON
            json_path = base.with_suffix(".json")
            with open(json_path, "w", encoding="utf-8") as f:
                json.dump(asdict(pb), f, indent=2, default=str)
            # Markdown
            md_path = base.with_suffix(".md")
            with open(md_path, "w", encoding="utf-8") as f:
                f.write(self._to_markdown(pb))
            logger.info("Saved %s (.json + .md)", pb.playbook_id)

    # ------------------------------------------------------------------
    # Markdown export
    # ------------------------------------------------------------------
    def _to_markdown(self, pb: IncidentPlaybook) -> str:
        phase_icons = {
            "CONTAIN":     "🔴",
            "INVESTIGATE": "🟡",
            "REMEDIATE":   "🔵",
            "NOTIFY":      "🟣",
        }
        urgency_labels = {
            "IMMEDIATE":     "🔴 IMMEDIATE",
            "SHORT_TERM":    "🟡 SHORT_TERM",
            "INVESTIGATIVE": "🔵 INVESTIGATIVE",
        }

        lines = [
            f"# 🚨 {pb.playbook_id} — {pb.attack_classification}",
            f"**Generated:** {pb.generated_at}  |  **Severity:** {pb.severity}  |  "
            f"**Est. Time:** {pb.estimated_total_minutes} min",
            "",
            "## Executive Summary",
            pb.executive_summary,
            "",
            "## Alert Details",
            "| Field | Value |",
            "|-------|-------|",
            f"| IP Source | `{pb.ip_source}` |",
            f"| User | `{pb.user_id}` |",
            f"| Hostname | `{pb.hostname}` |",
            f"| MITRE | {pb.mitre_technique_id} — {pb.mitre_technique_name} |",
            f"| Tactic | {pb.mitre_tactic} |",
            f"| Risk Score | {pb.risk_score} |",
            f"| Dark Web | {pb.dark_web_hit} |",
            "",
            "## Response Steps",
            "",
        ]

        # Group steps by phase in order
        phase_order = ["CONTAIN", "INVESTIGATE", "REMEDIATE", "NOTIFY"]
        from collections import defaultdict
        by_phase = defaultdict(list)
        extra_phases = []
        for s in pb.steps:
            by_phase[s.phase].append(s)
            if s.phase not in phase_order and s.phase not in extra_phases:
                extra_phases.append(s.phase)

        for phase in phase_order + extra_phases:
            if phase not in by_phase:
                continue
            icon = phase_icons.get(phase, "⚪")
            lines.append(f"### {icon} PHASE: {phase}")
            lines.append("")
            for step in by_phase[phase]:
                urg_label = urgency_labels.get(step.urgency, step.urgency)
                lines.append(f"#### Step {step.step_number} — {step.title}")
                lines.append(
                    f"**Tool:** {step.tool}  |  **Urgency:** {urg_label}  |  "
                    f"**Est.:** {step.estimated_minutes} min"
                )
                if step.mitre_reference:
                    lines.append(f"**MITRE:** {step.mitre_reference}")
                lines.append("")
                lines.append(f"**Why:** {step.description}")
                lines.append("")
                lines.append("**Command:**")
                lines.append("```powershell")
                lines.append(step.command)
                lines.append("```")
                lines.append("")
                lines.append(f"**Expected:** `{step.expected_output}`")
                lines.append("")

        lines += [
            "---",
            "",
            "## 📧 CISO Notification Email",
            "",
            "```",
            pb.ciso_email_template,
            "```",
            "",
            "## 🎫 ITSM Ticket Summary",
            "",
            pb.ticket_summary,
            "",
            "---",
            "",
            f"*{pb.contribution} | Analyst: {pb.analyst_assigned} | "
            f"LLM Confidence: {pb.llm_confidence:.0%} | Template: {pb.template_used}*",
        ]
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Default communication templates (fallback)
    # ------------------------------------------------------------------
    def _default_email(self, context: dict, severity: str, attack: str) -> str:
        priority = "P1" if severity == "CRITICAL" else "P2"
        return (
            f"Subject: [{priority} SECURITY ALERT] {attack} — {context['user_id']}\n\n"
            f"Dear CISO,\n\n"
            f"Our SOC platform has detected a {severity} security incident: {attack} "
            f"originating from {context['ip_source']} ({context['geo_country']}) targeting "
            f"user {context['user_id']} on host {context['hostname']}. "
            f"Risk score: {context['risk_score']}. "
            f"Immediate containment actions have been initiated per IR playbook.\n\n"
            f"Best regards,\nSOC Team — Alexsys Solutions"
        )

    def _default_ticket(self, context: dict, severity: str, attack: str) -> str:
        priority = "P1" if severity == "CRITICAL" else "P2"
        return (
            f"{priority} {severity}: {attack} from {context['ip_source']} targeting "
            f"{context['user_id']} on {context['hostname']}. "
            f"Risk: {context['risk_score']}. Immediate containment required."
        )


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Agent 10 — Playbook Generator")
    parser.add_argument("--input", help="Path to phase6_analyst_reports.jsonl")
    parser.add_argument("--sample", action="store_true",
                        help="Run with built-in sample report (no file needed)")
    parser.add_argument("--output-dir", default=OUTPUT_DIR,
                        help=f"Output directory (default: {OUTPUT_DIR})")
    args = parser.parse_args()

    generator = PlaybookGenerator()

    if args.sample or not args.input:
        # Built-in sample for quick test
        sample = {
            "log_id": "LOG-2025-001",
            "analyzed_at": "2025-03-15T02:14:33Z",
            "attack_classification": {
                "primary": "Brute Force RDP",
                "secondary": "Credential Stuffing",
                "confidence": 0.94,
            },
            "mitre_mapping": {
                "tactic": "Credential Access",
                "technique_id": "T1110",
                "technique_name": "Brute Force",
                "sub_technique": "T1110.001",
                "kill_chain_phase": "Exploitation",
            },
            "threat_narrative": "Repeated RDP login failures from a Dark Web-listed IP at 2AM.",
            "severity": "CRITICAL",
            "analyst_confidence": 0.92,
            "requires_human_review": True,
            "enriched_log": {
                "ip_source": "185.220.101.45",
                "user_id": "admin_martinez",
                "hostname": "WORKSTATION-042",
                "port": 3389,
                "protocol": "TCP",
                "risk_score": 0.92,
                "dark_web_hit": True,
                "geo_location": {"country": "Russia", "city": "Moscow", "asn": "AS60068"},
                "connection_frequency": 47,
                "failed_logins_1h": 15,
            },
        }
        playbook = generator.generate(sample)
        generator.save_playbooks([playbook], args.output_dir)
        print(f"\n{playbook.playbook_id} generated")
        print(f"Attack: {playbook.attack_classification} | MITRE: {playbook.mitre_technique_id} | Steps: {playbook.total_steps}")
        print(f"Saved to {args.output_dir}")

    else:
        playbooks = generator.generate_from_jsonl(args.input)
        if playbooks:
            generator.save_playbooks(playbooks, args.output_dir)
            print(f"\n{len(playbooks)} playbooks generated")
            print(f"Saved to {args.output_dir}")
        else:
            print("No CRITICAL/HIGH reports found in JSONL.")

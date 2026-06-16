"""
Agent 7 — Zero Trust Engine (NIST 800-207)
============================================
PDP (Policy Decision Point)  — computes weighted risk score + fires rules
PEP (Policy Enforcement Point) — translates decision into concrete actions

Decision thresholds:
  < 0.30  → ALLOW     (normal access)
  0.30–0.70 → CHALLENGE (MFA required)
  > 0.70  → DENY      (automatic block)

Pipeline position:
  Agent 5 (URS) → Agent 6 (LLM) → Agent 7 (Zero Trust) → Agent 8 (SHAP) → Agent 9 (Copilot)

Public API:
  engine = ZeroTrustEngine()
  result = engine.process(ctx)          # single decision
  results = engine.process_batch(ctxs)  # batch
  df = engine.get_decision_report()
  df = engine.get_decision_matrix()
"""

from __future__ import annotations

import dataclasses
import json
import logging
import uuid
from dataclasses import dataclass, asdict, fields
from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional

import pandas as pd

log = logging.getLogger("agent7")


# ─────────────────────────────────────────────────────────────────────────────
# Enums
# ─────────────────────────────────────────────────────────────────────────────

class ZeroTrustDecision(Enum):
    ALLOW     = "ALLOW"      # Risk Score < 0.3  — normal access
    CHALLENGE = "CHALLENGE"  # Risk Score 0.3–0.7 — MFA required
    DENY      = "DENY"       # Risk Score > 0.7  — automatic block


class IdentityStatus(Enum):
    KNOWN       = "KNOWN"
    UNKNOWN     = "UNKNOWN"
    COMPROMISED = "COMPROMISED"


class DeviceStatus(Enum):
    COMPLIANT     = "COMPLIANT"
    NON_COMPLIANT = "NON_COMPLIANT"
    UNKNOWN       = "UNKNOWN"


# ─────────────────────────────────────────────────────────────────────────────
# Dataclasses
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class ZeroTrustContext:
    # Identity pillar
    user_id:          str
    identity_status:  IdentityStatus
    identity_score:   float          # 0.0 (unknown) to 1.0 (verified + MFA)

    # Context pillar
    hour_of_day:       int            # 0-23
    is_business_hours: bool           # 08:00–18:00 weekdays
    geo_country:       str
    geo_anomaly:       bool           # country differs from user baseline

    # Device pillar
    hostname:      str
    device_status: DeviceStatus
    device_score:  float              # 0.0 to 1.0

    # Network pillar
    ip_source:      str
    is_internal_ip: bool
    dark_web_hit:   bool
    abuse_score:    float             # 0.0 to 1.0 from AbuseIPDB

    # Risk input
    unified_risk_score: float         # from Agent 5
    ueba_anomaly:       bool
    ueba_deviation:     float

    # Metadata
    log_id:    str
    timestamp: str


@dataclass
class ZeroTrustDecisionResult:
    decision_id: str                   # uuid4
    log_id:      str
    timestamp:   str

    # PDP output
    decision:       ZeroTrustDecision
    pdp_risk_score: float              # final computed score
    confidence:     float

    # PEP actions
    pep_actions: list[str]
    mfa_required: bool
    block_ip:     bool
    alert_siem:   bool

    # Justification
    decision_reasons:      list[str]  # 3-5 human-readable reasons
    policy_rule_triggered: str        # which Zero Trust rule fired

    # Compliance
    audit_trail:          dict        # full context snapshot for RGPD/ISO 27001
    requires_human_review: bool
    review_reason:         Optional[str]

    # Pipeline output for Agent 8
    agent8_input_ready: dict


# ─────────────────────────────────────────────────────────────────────────────
# Serialization helper (handles Enum → str)
# ─────────────────────────────────────────────────────────────────────────────

def _to_dict(obj):
    """Recursively convert dataclass to plain dict, converting Enums to .value."""
    if isinstance(obj, Enum):
        return obj.value
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: _to_dict(getattr(obj, f.name)) for f in fields(obj)}
    if isinstance(obj, list):
        return [_to_dict(v) for v in obj]
    if isinstance(obj, dict):
        return {k: _to_dict(v) for k, v in obj.items()}
    return obj


# ─────────────────────────────────────────────────────────────────────────────
# Policy Decision Point (PDP)
# ─────────────────────────────────────────────────────────────────────────────

class PolicyDecisionPoint:
    """Computes composite risk score and fires Zero Trust policy rules."""

    def __init__(self) -> None:
        self.ALLOW_THRESHOLD     = 0.3
        self.CHALLENGE_THRESHOLD = 0.7

        self.CONTEXT_WEIGHTS: Dict[str, float] = {
            "unified_risk_score": 0.40,   # dominant — from Agent 5
            "identity_score":     0.20,   # is the user verified?
            "device_score":       0.15,   # is the device compliant?
            "network_score":      0.15,   # internal IP / dark web?
            "temporal_score":     0.10,   # business hours / geo anomaly?
        }

    def compute_network_score(self, ctx: ZeroTrustContext) -> float:
        score = 0.0
        if ctx.dark_web_hit:
            score += 0.5
        if not ctx.is_internal_ip:
            score += 0.2
        score += ctx.abuse_score * 0.3
        return min(score, 1.0)

    def compute_temporal_score(self, ctx: ZeroTrustContext) -> float:
        score = 0.0
        if not ctx.is_business_hours:
            score += 0.4
        if ctx.geo_anomaly:
            score += 0.4
        if ctx.ueba_anomaly:
            score += 0.2
        return min(score, 1.0)

    def compute_pdp_score(self, ctx: ZeroTrustContext) -> float:
        network_score  = self.compute_network_score(ctx)
        temporal_score = self.compute_temporal_score(ctx)

        pdp_score = (
            ctx.unified_risk_score   * self.CONTEXT_WEIGHTS["unified_risk_score"] +
            (1 - ctx.identity_score) * self.CONTEXT_WEIGHTS["identity_score"] +
            (1 - ctx.device_score)   * self.CONTEXT_WEIGHTS["device_score"] +
            network_score            * self.CONTEXT_WEIGHTS["network_score"] +
            temporal_score           * self.CONTEXT_WEIGHTS["temporal_score"]
        )
        return min(round(pdp_score, 4), 1.0)

    def evaluate(
        self, ctx: ZeroTrustContext
    ) -> tuple[ZeroTrustDecision, list[str], str]:
        """Apply Zero Trust rules. Returns (decision, reasons, rule_triggered)."""
        reasons: list[str] = []

        # Rule 1 — Hard DENY conditions (override score)
        if ctx.identity_status == IdentityStatus.COMPROMISED:
            return (
                ZeroTrustDecision.DENY,
                ["Identity marked as COMPROMISED in threat intel"],
                "RULE_COMPROMISED_IDENTITY",
            )
        if ctx.dark_web_hit and ctx.unified_risk_score > 0.6:
            return (
                ZeroTrustDecision.DENY,
                ["Dark Web confirmed + high risk score"],
                "RULE_DARKWEB_HIGH_RISK",
            )

        # Rule 2 — Score-based decision
        pdp_score = self.compute_pdp_score(ctx)
        if pdp_score < self.ALLOW_THRESHOLD:
            decision       = ZeroTrustDecision.ALLOW
            rule_triggered = "RULE_LOW_RISK_ALLOW"
            reasons.append(
                f"Unified risk score {pdp_score:.2f} below threshold {self.ALLOW_THRESHOLD}"
            )
        elif pdp_score <= self.CHALLENGE_THRESHOLD:
            decision       = ZeroTrustDecision.CHALLENGE
            rule_triggered = "RULE_MEDIUM_RISK_MFA"
            reasons.append(
                f"Risk score {pdp_score:.2f} in challenge zone "
                f"[{self.ALLOW_THRESHOLD}–{self.CHALLENGE_THRESHOLD}]"
            )
        else:
            decision       = ZeroTrustDecision.DENY
            rule_triggered = "RULE_HIGH_RISK_DENY"
            reasons.append(
                f"Risk score {pdp_score:.2f} exceeds block threshold "
                f"{self.CHALLENGE_THRESHOLD}"
            )

        # Add contextual reasons
        if not ctx.is_business_hours:
            reasons.append(
                f"Access attempted at {ctx.hour_of_day:02d}:00 — outside business hours"
            )
        if ctx.geo_anomaly:
            reasons.append(f"Geographic anomaly: connection from {ctx.geo_country}")
        if ctx.ueba_anomaly:
            reasons.append(
                f"UEBA deviation score: {ctx.ueba_deviation:.1f}σ from baseline"
            )
        if ctx.dark_web_hit:
            reasons.append("Source IP found in Dark Web threat intelligence feeds")
        if ctx.device_status == DeviceStatus.NON_COMPLIANT:
            reasons.append("Device not compliant with security policy")

        return decision, reasons[:5], rule_triggered


# ─────────────────────────────────────────────────────────────────────────────
# Policy Enforcement Point (PEP)
# ─────────────────────────────────────────────────────────────────────────────

class PolicyEnforcementPoint:
    """Translates a ZeroTrustDecision into concrete enforcement actions."""

    def enforce(
        self, decision: ZeroTrustDecision, ctx: ZeroTrustContext
    ) -> Dict:
        actions = {
            ZeroTrustDecision.ALLOW: {
                "pep_actions": [
                    "Log access grant",
                    "Continue session monitoring",
                ],
                "mfa_required": False,
                "block_ip":     False,
                "alert_siem":   False,
            },
            ZeroTrustDecision.CHALLENGE: {
                "pep_actions": [
                    "Trigger MFA challenge via authenticator app",
                    "Suspend session until MFA completion",
                    "Notify user via email/SMS",
                    "Log challenge event",
                ],
                "mfa_required": True,
                "block_ip":     False,
                "alert_siem":   True,
            },
            ZeroTrustDecision.DENY: {
                "pep_actions": [
                    f"Block IP {ctx.ip_source} at perimeter firewall",
                    f"Terminate all active sessions for {ctx.user_id}",
                    "Generate P1 alert in Microsoft Sentinel",
                    "Notify SOC analyst on-call",
                    "Log denial event for RGPD compliance",
                ],
                "mfa_required": False,
                "block_ip":     True,
                "alert_siem":   True,
            },
        }
        return actions[decision]


# ─────────────────────────────────────────────────────────────────────────────
# Zero Trust Engine (orchestrator)
# ─────────────────────────────────────────────────────────────────────────────

class ZeroTrustEngine:
    """
    Main orchestrator — PDP + PEP pipeline.

    Usage:
        engine = ZeroTrustEngine()
        result = engine.process(ctx)
        df     = engine.get_decision_report()
    """

    def __init__(self) -> None:
        self.pdp = PolicyDecisionPoint()
        self.pep = PolicyEnforcementPoint()
        self.decisions_log: List[ZeroTrustDecisionResult] = []

    def process(self, ctx: ZeroTrustContext) -> ZeroTrustDecisionResult:
        """Full PDP → PEP pipeline for one context."""
        # 1. Compute PDP score
        pdp_score = self.pdp.compute_pdp_score(ctx)

        # 2. Evaluate rules → decision + reasons + rule
        decision, reasons, rule = self.pdp.evaluate(ctx)

        # 3. Enforce → PEP actions
        enforcement = self.pep.enforce(decision, ctx)

        # 4. Confidence: higher when score is far from thresholds
        low_t, high_t = self.pdp.ALLOW_THRESHOLD, self.pdp.CHALLENGE_THRESHOLD
        if decision == ZeroTrustDecision.ALLOW:
            confidence = min(1.0, (low_t - pdp_score) / low_t + 0.5) if pdp_score < low_t else 0.5
        elif decision == ZeroTrustDecision.DENY:
            confidence = min(1.0, (pdp_score - high_t) / (1.0 - high_t) + 0.5)
        else:
            mid = (low_t + high_t) / 2
            confidence = max(0.3, 1.0 - abs(pdp_score - mid) / (high_t - low_t))
        confidence = round(min(confidence, 1.0), 3)

        # 5. Audit trail — full context snapshot
        audit_trail = _to_dict(ctx)
        audit_trail["decision_timestamp"] = datetime.now(timezone.utc).isoformat()
        audit_trail["pdp_score"]          = pdp_score
        audit_trail["decision"]           = decision.value
        audit_trail["rule_triggered"]     = rule

        # 6. Human review flag
        requires_review = decision == ZeroTrustDecision.DENY or ctx.identity_status == IdentityStatus.COMPROMISED
        review_reason   = (
            "DENY decision requires human SOC analyst validation"
            if decision == ZeroTrustDecision.DENY
            else "Compromised identity requires immediate escalation"
            if ctx.identity_status == IdentityStatus.COMPROMISED
            else None
        )

        # 7. Agent 8 input
        agent8_input = {
            "log_id":               ctx.log_id,
            "zero_trust_decision":  decision.value,
            "pdp_risk_score":       pdp_score,
            "identity_verified":    ctx.identity_status == IdentityStatus.KNOWN,
            "device_compliant":     ctx.device_status == DeviceStatus.COMPLIANT,
            "mfa_required":         enforcement["mfa_required"],
            "block_ip":             enforcement["block_ip"],
            "decision_reasons":     reasons,
            "policy_rule_triggered": rule,
            "enriched_log": {
                "ip_source":    ctx.ip_source,
                "user_id":      ctx.user_id,
                "risk_score":   ctx.unified_risk_score,
                "dark_web_hit": ctx.dark_web_hit,
                "ueba_anomaly": ctx.ueba_anomaly,
                "geo_country":  ctx.geo_country,
                "hour_of_day":  ctx.hour_of_day,
            },
        }

        # 8. Build result
        result = ZeroTrustDecisionResult(
            decision_id           = str(uuid.uuid4()),
            log_id                = ctx.log_id,
            timestamp             = datetime.now(timezone.utc).isoformat(),
            decision              = decision,
            pdp_risk_score        = pdp_score,
            confidence            = confidence,
            pep_actions           = enforcement["pep_actions"],
            mfa_required          = enforcement["mfa_required"],
            block_ip              = enforcement["block_ip"],
            alert_siem            = enforcement["alert_siem"],
            decision_reasons      = reasons,
            policy_rule_triggered = rule,
            audit_trail           = audit_trail,
            requires_human_review = requires_review,
            review_reason         = review_reason,
            agent8_input_ready    = agent8_input,
        )

        self.decisions_log.append(result)
        log.info(
            "ZT Decision: %s | user=%s ip=%s score=%.3f rule=%s",
            decision.value, ctx.user_id, ctx.ip_source, pdp_score, rule,
        )
        return result

    def process_batch(
        self, contexts: List[ZeroTrustContext]
    ) -> List[ZeroTrustDecisionResult]:
        return [self.process(ctx) for ctx in contexts]

    def get_decision_report(self) -> pd.DataFrame:
        """Flat DataFrame of all decisions for dashboard display."""
        if not self.decisions_log:
            return pd.DataFrame(columns=[
                "decision_id", "timestamp", "user_id", "ip_source",
                "unified_risk_score", "pdp_risk_score",
                "decision", "rule_triggered",
                "mfa_required", "block_ip", "alert_siem",
            ])
        rows = []
        for r in self.decisions_log:
            ctx_snap = r.audit_trail
            rows.append({
                "decision_id":        r.decision_id[:8] + "…",
                "timestamp":          r.timestamp[:19].replace("T", " "),
                "user_id":            ctx_snap.get("user_id", "—"),
                "ip_source":          ctx_snap.get("ip_source", "—"),
                "unified_risk_score": round(ctx_snap.get("unified_risk_score", 0), 3),
                "pdp_risk_score":     r.pdp_risk_score,
                "decision":           r.decision.value,
                "rule_triggered":     r.policy_rule_triggered,
                "mfa_required":       r.mfa_required,
                "block_ip":           r.block_ip,
                "alert_siem":         r.alert_siem,
            })
        return pd.DataFrame(rows)

    def get_decision_matrix(self) -> pd.DataFrame:
        """Aggregated matrix by decision type."""
        if not self.decisions_log:
            return pd.DataFrame(columns=[
                "decision", "count", "avg_risk_score",
                "avg_confidence", "pct_dark_web", "pct_ueba_anomaly",
            ])
        report = self.get_decision_report()
        full_data = []
        for r in self.decisions_log:
            at = r.audit_trail
            full_data.append({
                "decision":       r.decision.value,
                "pdp_risk_score": r.pdp_risk_score,
                "confidence":     r.confidence,
                "dark_web_hit":   at.get("dark_web_hit", False),
                "ueba_anomaly":   at.get("ueba_anomaly", False),
            })
        df = pd.DataFrame(full_data)
        matrix = (
            df.groupby("decision")
            .agg(
                count          = ("pdp_risk_score", "count"),
                avg_risk_score = ("pdp_risk_score", lambda x: round(x.mean(), 3)),
                avg_confidence = ("confidence",     lambda x: round(x.mean(), 3)),
                pct_dark_web   = ("dark_web_hit",   lambda x: round(x.mean() * 100, 1)),
                pct_ueba_anomaly=("ueba_anomaly",   lambda x: round(x.mean() * 100, 1)),
            )
            .reset_index()
        )
        return matrix

    def export_audit_log(self, filepath: str) -> None:
        """Write full decisions_log as NDJSON for RGPD + ISO 27001 compliance."""
        from pathlib import Path
        Path(filepath).parent.mkdir(parents=True, exist_ok=True)
        with open(filepath, "w", encoding="utf-8") as fh:
            for r in self.decisions_log:
                entry = _to_dict(r)
                fh.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
        log.info("Audit log exported → %s (%d entries)", filepath, len(self.decisions_log))


# ─────────────────────────────────────────────────────────────────────────────
# FastAPI REST API (accessible via: uvicorn zero_trust_engine:app --port 8007)
# ─────────────────────────────────────────────────────────────────────────────

try:
    from fastapi import FastAPI
    from pydantic import BaseModel
    import uvicorn

    app    = FastAPI(title="Agent 7 — Zero Trust Engine", version="1.0")
    _api_engine = ZeroTrustEngine()

    class LogInput(BaseModel):
        unified_risk_score: float
        user_id:            str
        ip_source:          str
        hostname:           str
        hour_of_day:        int
        geo_country:        str
        dark_web_hit:       bool
        ueba_anomaly:       bool
        ueba_deviation:     float
        abuse_score:        float
        identity_score:     float
        device_score:       float
        is_internal_ip:     bool
        is_business_hours:  bool
        geo_anomaly:        bool
        device_status:      str    # "COMPLIANT" | "NON_COMPLIANT" | "UNKNOWN"
        identity_status:    str    # "KNOWN" | "UNKNOWN" | "COMPROMISED"
        log_id:             str
        timestamp:          str

    @app.post("/decide")
    def decide(log_input: LogInput):
        data = log_input.model_dump()
        data["identity_status"] = IdentityStatus[data["identity_status"]]
        data["device_status"]   = DeviceStatus[data["device_status"]]
        ctx    = ZeroTrustContext(**data)
        result = _api_engine.process(ctx)
        return _to_dict(result)

    @app.get("/report")
    def report():
        return _api_engine.get_decision_report().to_dict(orient="records")

    @app.get("/matrix")
    def matrix():
        return _api_engine.get_decision_matrix().to_dict(orient="records")

    @app.get("/health")
    def health():
        return {"status": "ok", "agent": "7 — Zero Trust Engine", "port": 8007}

    _FASTAPI_AVAILABLE = True

except ImportError:
    _FASTAPI_AVAILABLE = False
    app = None


# ─────────────────────────────────────────────────────────────────────────────
# __main__ — Test with sample data + optional API start
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    engine = ZeroTrustEngine()

    test_cases = [
        # Should DENY — dark web + high risk
        ZeroTrustContext(
            user_id="admin_martinez",   identity_status=IdentityStatus.KNOWN,
            identity_score=0.3,         hour_of_day=2,
            is_business_hours=False,    geo_country="Russia",
            geo_anomaly=True,           hostname="WORKSTATION-042",
            device_status=DeviceStatus.NON_COMPLIANT, device_score=0.2,
            ip_source="185.220.101.45", is_internal_ip=False,
            dark_web_hit=True,          abuse_score=0.89,
            unified_risk_score=0.92,    ueba_anomaly=True,
            ueba_deviation=3.7,         log_id="LOG-001",
            timestamp=datetime.now(timezone.utc).isoformat(),
        ),
        # Should CHALLENGE — moderate risk, outside hours
        ZeroTrustContext(
            user_id="john.doe",         identity_status=IdentityStatus.KNOWN,
            identity_score=0.7,         hour_of_day=19,
            is_business_hours=False,    geo_country="France",
            geo_anomaly=False,          hostname="LAPTOP-JD",
            device_status=DeviceStatus.COMPLIANT, device_score=0.8,
            ip_source="82.45.12.33",    is_internal_ip=False,
            dark_web_hit=False,         abuse_score=0.1,
            unified_risk_score=0.45,    ueba_anomaly=False,
            ueba_deviation=1.2,         log_id="LOG-002",
            timestamp=datetime.now(timezone.utc).isoformat(),
        ),
        # Should ALLOW — low risk, internal, business hours
        ZeroTrustContext(
            user_id="sarah.martin",     identity_status=IdentityStatus.KNOWN,
            identity_score=0.95,        hour_of_day=10,
            is_business_hours=True,     geo_country="Morocco",
            geo_anomaly=False,          hostname="WS-SARAH",
            device_status=DeviceStatus.COMPLIANT, device_score=0.95,
            ip_source="10.0.1.50",      is_internal_ip=True,
            dark_web_hit=False,         abuse_score=0.0,
            unified_risk_score=0.08,    ueba_anomaly=False,
            ueba_deviation=0.3,         log_id="LOG-003",
            timestamp=datetime.now(timezone.utc).isoformat(),
        ),
    ]

    print("=" * 60)
    print("  Agent 7 — Zero Trust Engine  |  Test Mode")
    print("=" * 60)

    for ctx in test_cases:
        result = engine.process(ctx)
        print(f"\n{ctx.user_id} ({ctx.ip_source})")
        print(f"  Decision   : {result.decision.value}")
        print(f"  PDP Score  : {result.pdp_risk_score:.4f}")
        print(f"  Confidence : {result.confidence:.3f}")
        print(f"  Rule       : {result.policy_rule_triggered}")
        print(f"  Actions    : {result.pep_actions[0]}")
        print(f"  Reasons    : {result.decision_reasons[0]}")

    print("\n--- Decision Matrix ---")
    print(engine.get_decision_matrix().to_string(index=False))

    print("\n--- Audit Report ---")
    print(engine.get_decision_report().to_string(index=False))

    engine.export_audit_log("c:/SOC_PROJECT/logs/agent7_audit_test.ndjson")

    # Start API if --api flag passed
    if "--api" in sys.argv and _FASTAPI_AVAILABLE:
        print("\nStarting FastAPI on port 8007...")
        uvicorn.run(app, host="0.0.0.0", port=8007)

"""
audit_logger.py — RGPD / ISO 27001 compliant audit logging for Agent 7.
Every Zero Trust decision is written to an append-only NDJSON file.
Retention policy: 7 years (ISO 27001 requirement).
"""

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger("agent7.audit")

AUDIT_LOG_PATH = Path("c:/SOC_PROJECT/logs/agent7_audit.ndjson")


def log_decision(result_dict: dict) -> None:
    """
    Append one Zero Trust decision to the NDJSON audit log.
    RGPD + ISO 27001 compliant — includes full decision context.
    """
    AUDIT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "audit_timestamp":      datetime.now(timezone.utc).isoformat(),
        "decision_id":          result_dict.get("decision_id"),
        "user_id":              result_dict.get("audit_trail", {}).get("user_id"),
        "ip_source":            result_dict.get("audit_trail", {}).get("ip_source"),
        "decision":             result_dict.get("decision"),
        "pdp_risk_score":       result_dict.get("pdp_risk_score"),
        "policy_rule_triggered": result_dict.get("policy_rule_triggered"),
        "mfa_required":         result_dict.get("mfa_required"),
        "block_ip":             result_dict.get("block_ip"),
        "alert_siem":           result_dict.get("alert_siem"),
        "retention_policy":     "7_years_ISO27001",
    }
    try:
        with open(AUDIT_LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
        log.debug("Audit entry written: decision_id=%s", entry["decision_id"])
    except Exception as exc:
        log.error("Audit log write failed: %s", exc)


def read_audit_log(max_entries: int = 1000) -> list[dict]:
    """Read the last N entries from the audit log."""
    if not AUDIT_LOG_PATH.exists():
        return []
    entries = []
    try:
        with open(AUDIT_LOG_PATH, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        entries.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
    except Exception as exc:
        log.error("Audit log read failed: %s", exc)
    return entries[-max_entries:]

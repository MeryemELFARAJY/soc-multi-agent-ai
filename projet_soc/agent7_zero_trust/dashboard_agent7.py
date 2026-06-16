"""
dashboard_agent7.py — Streamlit dashboard for SOC Agent 7 (Zero Trust Engine)
==============================================================================
Single-log evaluation + decision matrix + risk zone visualization + audit log.
NIST SP 800-207 compliant Zero Trust Architecture.
"""

import streamlit as st
import sys
import json
import pandas as pd
import plotly.graph_objects as go
from datetime import datetime, timezone
from dataclasses import asdict

SOC_PATH = r"c:\SOC_PROJECT\projet_soc\agent7_zero_trust"
if SOC_PATH not in sys.path:
    sys.path.insert(0, SOC_PATH)

from zero_trust_engine import (
    ZeroTrustEngine, ZeroTrustContext,
    ZeroTrustDecision, IdentityStatus, DeviceStatus,
    _to_dict,
)
from audit_logger import log_decision

# ─── PAGE CONFIG ──────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="SOC Agent 7 — Zero Trust",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─── CSS THEME ────────────────────────────────────────────────────────────────
st.html("""
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Syne:wght@400;700;800&display=swap" rel="stylesheet">
<style>
html, body, [class*="css"] {
    font-family: 'Syne', sans-serif;
    background-color: #080c14;
    color: #c9d1d9;
}
section[data-testid="stSidebar"] {
    background: #0d1117;
    border-right: 1px solid #1e2d40;
}

/* Cards */
.zt-card {
    background: #0d1117;
    border: 1px solid #1e2d40;
    border-radius: 8px;
    padding: 20px;
    margin-bottom: 16px;
}
.zt-card-title {
    font-family: 'JetBrains Mono', monospace;
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 2px;
    color: #58a6ff;
    margin-bottom: 10px;
}

/* Decision badges */
.badge-deny      { background:#ff000022; color:#ff4444; border:1px solid #ff4444; padding:6px 16px; border-radius:4px; font-family:'JetBrains Mono',monospace; font-size:15px; font-weight:700; display:inline-block; }
.badge-challenge { background:#ffcc0022; color:#ffd700; border:1px solid #ffd700; padding:6px 16px; border-radius:4px; font-family:'JetBrains Mono',monospace; font-size:15px; font-weight:700; display:inline-block; }
.badge-allow     { background:#00cc6622; color:#3fb950; border:1px solid #3fb950; padding:6px 16px; border-radius:4px; font-family:'JetBrains Mono',monospace; font-size:15px; font-weight:700; display:inline-block; }

/* Rule tag */
.rule-tag {
    display: inline-block;
    background: #1a1f2e;
    border: 1px solid #e36209;
    color: #e36209;
    padding: 3px 10px;
    border-radius: 4px;
    font-family: 'JetBrains Mono', monospace;
    font-size: 11px;
}

/* Pillar row */
.pillar-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 8px 0;
    border-bottom: 1px solid #1e2d40;
    font-size: 13px;
}
.pillar-name {
    font-family: 'JetBrains Mono', monospace;
    font-size: 11px;
    color: #8b949e;
    width: 80px;
    flex-shrink: 0;
}
.pillar-bar-bg  { background:#1e2d40; border-radius:4px; height:6px; flex:1; margin:0 12px; overflow:hidden; }
.pillar-bar-fill { border-radius:4px; height:6px; }

/* Action item */
.action-item {
    padding: 8px 12px;
    border-left: 3px solid #58a6ff;
    background: #0d1624;
    border-radius: 0 6px 6px 0;
    margin-bottom: 6px;
    font-size: 13px;
}

/* Risk zone bar */
.zone-bar {
    height: 28px;
    border-radius: 6px;
    position: relative;
    background: linear-gradient(90deg, #3fb950 30%, #ffd700 30% 70%, #ff4444 70%);
    margin: 12px 0;
}
.zone-marker {
    position: absolute;
    top: -6px;
    width: 3px;
    height: 40px;
    background: white;
    border-radius: 2px;
    box-shadow: 0 0 8px rgba(255,255,255,0.8);
    transform: translateX(-50%);
}
.zone-label {
    font-family: 'JetBrains Mono', monospace;
    font-size: 10px;
    color: #8b949e;
    margin-top: 4px;
}

/* Audit table */
.stDataFrame { background: #0d1117 !important; }

/* Buttons */
.stButton > button {
    background: #1a2d4a !important;
    border: 1px solid #58a6ff !important;
    color: #58a6ff !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 12px !important;
    letter-spacing: 1px !important;
}
.stButton > button:hover { background: #58a6ff22 !important; }

/* Inputs + sliders */
.stSlider > div > div { color: #58a6ff !important; }
.stTextInput > div > div > input {
    background: #0d1117 !important;
    border: 1px solid #1e2d40 !important;
    color: #c9d1d9 !important;
    font-family: 'JetBrains Mono', monospace !important;
}
.stSelectbox > div > div {
    background: #0d1117 !important;
    border: 1px solid #1e2d40 !important;
    color: #c9d1d9 !important;
}
#MainMenu, footer, header { visibility: hidden; }
.block-container { padding-top: 1.5rem !important; }
</style>
""")

# ─── SESSION STATE ────────────────────────────────────────────────────────────
if "engine"  not in st.session_state: st.session_state.engine  = ZeroTrustEngine()
if "result"  not in st.session_state: st.session_state.result  = None
if "history" not in st.session_state: st.session_state.history = []

# ─── HELPER FUNCTIONS ─────────────────────────────────────────────────────────

def decision_badge(decision_value: str) -> str:
    mapping = {
        "DENY":      '<span class="badge-deny">🔴 DENY</span>',
        "CHALLENGE": '<span class="badge-challenge">🟡 CHALLENGE — MFA</span>',
        "ALLOW":     '<span class="badge-allow">🟢 ALLOW</span>',
    }
    return mapping.get(decision_value, decision_value)


def score_color(score: float) -> str:
    if score > 0.7: return "#ff4444"
    if score > 0.3: return "#ffd700"
    return "#3fb950"


def pillar_bar(label: str, score: float, invert: bool = False) -> str:
    # invert=True → high score = GOOD (identity, device)
    # invert=False → high score = BAD (network, temporal)
    effective = (1.0 - score) if invert else score
    color = score_color(effective)
    width = int(min(1.0, max(0.0, score)) * 100)
    if invert:
        status = "✅" if score >= 0.7 else "🔴" if score < 0.3 else "🟡"
    else:
        status = "✅" if score <= 0.3 else "🔴" if score > 0.7 else "🟡"
    return (
        f'<div class="pillar-row">'
        f'<span class="pillar-name">{label}</span>'
        f'<div class="pillar-bar-bg">'
        f'<div class="pillar-bar-fill" style="width:{width}%;background:{color};"></div>'
        f'</div>'
        f'<span style="font-family:\'JetBrains Mono\',monospace;font-size:11px;'
        f'color:{color};width:36px;text-align:right;flex-shrink:0;">{width}%</span>'
        f'<span style="margin-left:8px;flex-shrink:0;">{status}</span>'
        f'</div>'
    )


def risk_zone_bar(pdp_score: float) -> str:
    pct = int(min(1.0, max(0.0, pdp_score)) * 100)
    color = score_color(pdp_score)
    return (
        f'<div style="position:relative;">'
        f'<div class="zone-bar">'
        f'<div class="zone-marker" style="left:{pct}%;"></div>'
        f'</div>'
        f'<div style="display:flex;justify-content:space-between;margin-top:6px;">'
        f'<span class="zone-label">ALLOW (0–0.3)</span>'
        f'<span class="zone-label">CHALLENGE (0.3–0.7)</span>'
        f'<span class="zone-label">DENY (0.7–1.0)</span>'
        f'</div>'
        f'<div style="font-family:\'JetBrains Mono\',monospace;font-size:12px;'
        f'color:#c9d1d9;margin-top:10px;text-align:center;">'
        f'Current Score: <span style="color:{color};font-weight:700;">{pdp_score:.3f}</span>'
        f'</div>'
        f'</div>'
    )


# ─── SIDEBAR ──────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("### 🛡️ SOC Platform")
    st.markdown(
        '<div style="font-family:\'JetBrains Mono\',monospace;font-size:10px;'
        'color:#58a6ff;letter-spacing:2px;">AGENT 7 — ZERO TRUST ENGINE</div>',
        unsafe_allow_html=True,
    )
    st.markdown("---")
    st.markdown("**Evaluate a Security Log**")

    # RISK INPUTS
    st.markdown(
        '<div style="color:#58a6ff;font-family:\'JetBrains Mono\',monospace;'
        'font-size:10px;letter-spacing:2px;text-transform:uppercase;margin:8px 0 4px;">Risk Inputs</div>',
        unsafe_allow_html=True,
    )
    unified_risk_score = st.slider("Unified Risk Score (Agent 5)", 0.0, 1.0, 0.72, 0.01)
    abuse_score        = st.slider("AbuseIPDB Score",              0.0, 1.0, 0.65, 0.01)
    ueba_deviation     = st.slider("UEBA Deviation (σ)",          0.0, 10.0, 3.7, 0.1)

    # IDENTITY
    st.markdown(
        '<div style="color:#58a6ff;font-family:\'JetBrains Mono\',monospace;'
        'font-size:10px;letter-spacing:2px;text-transform:uppercase;margin:8px 0 4px;">Identity</div>',
        unsafe_allow_html=True,
    )
    user_id         = st.text_input("User ID",         "admin_martinez")
    identity_score  = st.slider("Identity Score",  0.0, 1.0, 0.30, 0.01)
    identity_status = st.selectbox("Identity Status", ["KNOWN", "UNKNOWN", "COMPROMISED"], index=0)

    # DEVICE
    st.markdown(
        '<div style="color:#58a6ff;font-family:\'JetBrains Mono\',monospace;'
        'font-size:10px;letter-spacing:2px;text-transform:uppercase;margin:8px 0 4px;">Device</div>',
        unsafe_allow_html=True,
    )
    hostname      = st.text_input("Hostname",      "WORKSTATION-042")
    device_score  = st.slider("Device Score",  0.0, 1.0, 0.20, 0.01)
    device_status = st.selectbox("Device Status", ["NON_COMPLIANT", "COMPLIANT", "UNKNOWN"], index=0)

    # NETWORK
    st.markdown(
        '<div style="color:#58a6ff;font-family:\'JetBrains Mono\',monospace;'
        'font-size:10px;letter-spacing:2px;text-transform:uppercase;margin:8px 0 4px;">Network</div>',
        unsafe_allow_html=True,
    )
    ip_source      = st.text_input("IP Source",    "185.220.101.45")
    is_internal_ip = st.checkbox("Internal IP",    False)
    dark_web_hit   = st.checkbox("Dark Web Hit",   True)

    # CONTEXT
    st.markdown(
        '<div style="color:#58a6ff;font-family:\'JetBrains Mono\',monospace;'
        'font-size:10px;letter-spacing:2px;text-transform:uppercase;margin:8px 0 4px;">Context</div>',
        unsafe_allow_html=True,
    )
    hour_of_day       = st.number_input("Hour of Day (0–23)", min_value=0, max_value=23, value=2)
    is_business_hours = st.checkbox("Business Hours",  False)
    geo_country       = st.text_input("Geo Country",   "Russia")
    geo_anomaly       = st.checkbox("Geo Anomaly",     True)

    st.markdown("---")
    evaluate_clicked = st.button("▶  EVALUATE DECISION", use_container_width=True)

    if evaluate_clicked:
        ctx = ZeroTrustContext(
            user_id           = user_id,
            identity_status   = IdentityStatus[identity_status],
            identity_score    = identity_score,
            hour_of_day       = int(hour_of_day),
            is_business_hours = is_business_hours,
            geo_country       = geo_country,
            geo_anomaly       = geo_anomaly,
            hostname          = hostname,
            device_status     = DeviceStatus[device_status],
            device_score      = device_score,
            ip_source         = ip_source,
            is_internal_ip    = is_internal_ip,
            dark_web_hit      = dark_web_hit,
            abuse_score       = abuse_score,
            unified_risk_score= unified_risk_score,
            ueba_anomaly      = (ueba_deviation > 2.0),
            ueba_deviation    = ueba_deviation,
            log_id            = f"LOG-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
            timestamp         = datetime.now(timezone.utc).isoformat(),
        )
        result = st.session_state.engine.process(ctx)
        log_decision(_to_dict(result))
        st.session_state.result  = result
        st.session_state.history.append(result)
        st.success("Decision computed")

    st.markdown("---")
    st.markdown(
        '<div style="font-family:\'JetBrains Mono\',monospace;font-size:10px;color:#444;">'
        'NIST 800-207 Zero Trust<br>Alexsys Solutions © 2025</div>',
        unsafe_allow_html=True,
    )


# ─── MAIN AREA ────────────────────────────────────────────────────────────────

if st.session_state.result is None:
    st.markdown(
        '<div style="background:#0d1117;border:1px dashed #1e2d40;border-radius:8px;'
        'padding:60px;text-align:center;color:#444;'
        'font-family:\'JetBrains Mono\',monospace;font-size:13px;">'
        '← Configure a log in the sidebar and click EVALUATE DECISION'
        '</div>',
        unsafe_allow_html=True,
    )
    st.stop()

result = st.session_state.result
d = _to_dict(result)   # fully serialized (Enums → strings)


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 1 — Decision Header
# ═══════════════════════════════════════════════════════════════════════════════
st.markdown("## 🔐 Zero Trust Decision Result")

c1, c2, c3, c4 = st.columns(4)

with c1:
    st.markdown(
        f'<div class="zt-card">'
        f'<div class="zt-card-title">DECISION</div>'
        f'{decision_badge(d["decision"])}'
        f'</div>',
        unsafe_allow_html=True,
    )

with c2:
    risk_col = score_color(d["pdp_risk_score"])
    st.markdown(
        f'<div class="zt-card">'
        f'<div class="zt-card-title">PDP RISK SCORE</div>'
        f'<div style="font-size:32px;font-weight:700;color:{risk_col};'
        f'font-family:\'JetBrains Mono\',monospace;">{d["pdp_risk_score"]:.3f}</div>'
        f'</div>',
        unsafe_allow_html=True,
    )

with c3:
    st.markdown(
        f'<div class="zt-card">'
        f'<div class="zt-card-title">RULE TRIGGERED</div>'
        f'<span class="rule-tag">{d["policy_rule_triggered"]}</span>'
        f'</div>',
        unsafe_allow_html=True,
    )

with c4:
    n_actions = len(d["pep_actions"])
    st.markdown(
        f'<div class="zt-card">'
        f'<div class="zt-card-title">PEP ACTIONS</div>'
        f'<span style="font-size:28px;font-weight:700;color:#58a6ff;'
        f'font-family:\'JetBrains Mono\',monospace;">{n_actions}</span>'
        f'<span style="color:#8b949e;font-size:12px;margin-left:6px;">actions to enforce</span>'
        f'</div>',
        unsafe_allow_html=True,
    )

# Risk zone bar (full width)
st.markdown(
    '<div class="zt-card">'
    '<div class="zt-card-title">Decision Zone — Risk Score Position</div>'
    + risk_zone_bar(d["pdp_risk_score"])
    + '</div>',
    unsafe_allow_html=True,
)


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 2 — Two columns [3:2]
# ═══════════════════════════════════════════════════════════════════════════════
col_left, col_right = st.columns([3, 2])

# ── LEFT ──────────────────────────────────────────────────────────────────────
with col_left:

    # Card: Decision Reasons
    reasons_html = "".join([
        f'<div style="padding:7px 0;border-bottom:1px solid #1e2d40;font-size:13px;">'
        f'<span style="color:#58a6ff;font-family:\'JetBrains Mono\',monospace;">{i}.</span> {r}'
        f'</div>'
        for i, r in enumerate(d["decision_reasons"], 1)
    ])
    st.markdown(
        f'<div class="zt-card">'
        f'<div class="zt-card-title">Decision Reasons</div>'
        f'{reasons_html}'
        f'</div>',
        unsafe_allow_html=True,
    )

    # Card: PEP Enforcement Actions
    _action_colors = ["#ff4444", "#e36209", "#ffd700", "#58a6ff", "#3fb950"]
    actions_html = "".join([
        f'<div class="action-item" style="border-left-color:{_action_colors[i % len(_action_colors)]};">'
        f'{a}</div>'
        for i, a in enumerate(d["pep_actions"])
    ])
    st.markdown(
        f'<div class="zt-card">'
        f'<div class="zt-card-title">PEP Enforcement Actions</div>'
        f'{actions_html}'
        f'</div>',
        unsafe_allow_html=True,
    )

    # Card: Pipeline Output → Agent 8
    agent8 = d["agent8_input_ready"]
    agent8_preview = {
        "decision":          agent8.get("zero_trust_decision"),
        "pdp_risk_score":    agent8.get("pdp_risk_score"),
        "identity_verified": agent8.get("identity_verified"),
        "device_compliant":  agent8.get("device_compliant"),
        "block_ip":          agent8.get("block_ip"),
        "mfa_required":      agent8.get("mfa_required"),
    }
    st.markdown(
        '<div class="zt-card">'
        '<div class="zt-card-title">Pipeline Output → Agent 8</div>'
        '<div style="color:#8b949e;font-size:12px;margin-bottom:8px;">'
        'Key fields forwarded to Agent 8 (SHAP XAI) for explainability:</div>',
        unsafe_allow_html=True,
    )
    st.json(agent8_preview)
    st.markdown('</div>', unsafe_allow_html=True)


# ── RIGHT ─────────────────────────────────────────────────────────────────────
with col_right:

    # Card: Zero Trust Pillars Assessment
    audit = d["audit_trail"]
    network_risk = min(
        float(audit.get("dark_web_hit", False))  * 0.5
        + (1.0 - float(audit.get("is_internal_ip", False))) * 0.2
        + float(audit.get("abuse_score", 0.0))   * 0.3,
        1.0,
    )
    temporal_risk = min(
        float(not audit.get("is_business_hours", True)) * 0.4
        + float(audit.get("geo_anomaly", False))  * 0.4
        + float(audit.get("ueba_anomaly", False)) * 0.2,
        1.0,
    )

    pillars_html = (
        pillar_bar("IDENTITY", float(audit.get("identity_score", 0.5)), invert=True)
        + pillar_bar("DEVICE",   float(audit.get("device_score",   0.5)), invert=True)
        + pillar_bar("NETWORK",  network_risk,  invert=False)
        + pillar_bar("TEMPORAL", temporal_risk, invert=False)
    )
    st.markdown(
        f'<div class="zt-card">'
        f'<div class="zt-card-title">Zero Trust Pillars Assessment</div>'
        f'{pillars_html}'
        f'</div>',
        unsafe_allow_html=True,
    )

    # Card: Compliance Flags
    flags = {
        "MFA Required":    (d["mfa_required"],          "🔐"),
        "IP Blocked":      (d["block_ip"],               "🚫"),
        "SIEM Alert Sent": (d["alert_siem"],             "📡"),
        "Human Review":    (d["requires_human_review"],  "👤"),
    }
    flags_rows = ""
    for label, (value, icon) in flags.items():
        fc = "#ff4444" if value else "#3fb950"
        status = "YES" if value else "NO"
        flags_rows += (
            f'<div style="display:flex;justify-content:space-between;padding:6px 0;'
            f'border-bottom:1px solid #1e2d40;font-size:13px;">'
            f'<span>{icon} {label}</span>'
            f'<span style="color:{fc};font-family:\'JetBrains Mono\',monospace;'
            f'font-weight:700;">{status}</span></div>'
        )
    st.markdown(
        f'<div class="zt-card">'
        f'<div class="zt-card-title">Compliance Flags</div>'
        f'{flags_rows}'
        f'</div>',
        unsafe_allow_html=True,
    )

    # Human review banner (only when flagged)
    if d["requires_human_review"]:
        st.markdown(
            f'<div style="border:1px solid #e36209;background:#1a0f00;border-radius:8px;'
            f'padding:12px 16px;margin-top:4px;">'
            f'<div style="color:#e36209;font-weight:700;font-size:12px;'
            f'font-family:\'JetBrains Mono\',monospace;margin-bottom:6px;">'
            f'⚠️ HUMAN REVIEW REQUIRED</div>'
            f'<div style="color:#c9d1d9;font-size:13px;">{d["review_reason"]}</div>'
            f'</div>',
            unsafe_allow_html=True,
        )


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 3 — Decision History & Matrix
# ═══════════════════════════════════════════════════════════════════════════════
st.markdown("---")
st.markdown("## 📊 Decision Analytics")

col_hist, col_matrix = st.columns(2)

with col_hist:
    st.markdown("#### Last 10 Decisions")
    df_report = st.session_state.engine.get_decision_report()
    if not df_report.empty:
        df_view = df_report.tail(10)[
            ["timestamp", "user_id", "ip_source", "decision", "pdp_risk_score", "rule_triggered"]
        ]
        def _color_decision(val: str) -> str:
            return {"DENY": "color: #ff4444", "CHALLENGE": "color: #ffd700", "ALLOW": "color: #3fb950"}.get(val, "")
        try:
            styled = df_view.style.map(_color_decision, subset=["decision"])
        except AttributeError:
            styled = df_view.style.applymap(_color_decision, subset=["decision"])
        st.dataframe(styled, use_container_width=True, hide_index=True)
    else:
        st.info("No decisions yet.")

with col_matrix:
    st.markdown("#### Decision Matrix")
    df_matrix = st.session_state.engine.get_decision_matrix()
    if not df_matrix.empty:
        st.dataframe(df_matrix, use_container_width=True, hide_index=False)
    else:
        st.info("No matrix data yet.")


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 4 — Plotly Risk Score Distribution
# ═══════════════════════════════════════════════════════════════════════════════
if len(st.session_state.history) >= 2:
    st.markdown("### 📈 Risk Score Distribution by Decision")

    all_dicts  = [_to_dict(r) for r in st.session_state.history]
    scores     = [rd["pdp_risk_score"] for rd in all_dicts]
    dec_labels = [rd["decision"]       for rd in all_dicts]
    color_map  = {"DENY": "#ff4444", "CHALLENGE": "#ffd700", "ALLOW": "#3fb950"}

    fig = go.Figure()
    for dec in ["ALLOW", "CHALLENGE", "DENY"]:
        filtered = [s for s, dv in zip(scores, dec_labels) if dv == dec]
        if filtered:
            fig.add_trace(go.Scatter(
                x=list(range(len(filtered))),
                y=filtered,
                mode="markers+lines",
                name=dec,
                marker=dict(color=color_map[dec], size=10),
                line=dict(color=color_map[dec], width=2),
            ))

    fig.add_hline(y=0.3, line_dash="dash", line_color="#3fb950",
                  annotation_text="ALLOW threshold", annotation_font_color="#3fb950")
    fig.add_hline(y=0.7, line_dash="dash", line_color="#ff4444",
                  annotation_text="DENY threshold",  annotation_font_color="#ff4444")

    fig.update_layout(
        plot_bgcolor="#0d1117", paper_bgcolor="#080c14",
        font_color="#c9d1d9",   font_family="JetBrains Mono",
        xaxis=dict(gridcolor="#1e2d40", title="Decision #"),
        yaxis=dict(gridcolor="#1e2d40", title="PDP Risk Score", range=[0, 1]),
        legend=dict(bgcolor="#0d1117", bordercolor="#1e2d40"),
        margin=dict(l=40, r=20, t=40, b=40),
        title=dict(text="Risk Score History — All Evaluated Logs", font_color="#e6edf3"),
    )
    st.plotly_chart(fig, use_container_width=True)


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 5 — Audit Log Export
# ═══════════════════════════════════════════════════════════════════════════════
st.markdown("---")
st.markdown("### 📋 Audit Log — RGPD / ISO 27001")

df_audit = st.session_state.engine.get_decision_report()
if not df_audit.empty:
    st.dataframe(df_audit, use_container_width=True, hide_index=True)

    col1, col2 = st.columns(2)
    with col1:
        csv = df_audit.to_csv(index=False)
        st.download_button(
            "⬇ Export Audit CSV",
            data=csv,
            file_name=f"agent7_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            mime="text/csv",
            use_container_width=True,
        )
    with col2:
        json_str = df_audit.to_json(orient="records", indent=2)
        st.download_button(
            "⬇ Export Audit JSON",
            data=json_str,
            file_name=f"agent7_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
            mime="application/json",
            use_container_width=True,
        )
else:
    st.info("No decisions recorded yet. Evaluate a log to populate the audit log.")

# Raw JSON expander
with st.expander("📄 Raw Decision JSON"):
    st.json(_to_dict(st.session_state.result))


# ═══════════════════════════════════════════════════════════════════════════════
# FOLDER STRUCTURE — SOC Platform architecture overview
# ═══════════════════════════════════════════════════════════════════════════════
st.markdown("---")
st.markdown("## 🗂️ SOC Platform — Architecture Overview")

st.markdown("""
<div style="background:#0d1117;border:1px solid #1e2d40;border-radius:8px;padding:24px 28px;
            font-family:'JetBrains Mono',monospace;font-size:12px;line-height:2;">

<div style="color:#58a6ff;font-size:10px;letter-spacing:2px;text-transform:uppercase;margin-bottom:18px;">
SOC_PROJECT/ — Multi-Agent Security Operations Platform
</div>

<div style="color:#ffd700;">📁 projet_soc/</div>

<div style="margin-left:22px;">

  <div>
    <span style="color:#3fb950;">✅</span>&nbsp;
    <span style="color:#58a6ff;font-weight:700;">agent1_ingestion/</span>&nbsp;&nbsp;
    <span style="color:#8b949e;">C1 — Data Ingestion &amp; Streaming</span>
  </div>
  <div style="margin-left:18px;color:#484f58;font-size:11px;">
    kafka_raw_producer.py &nbsp;·&nbsp; kafka_to_parquet.py &nbsp;·&nbsp; main_agent1.py
    &nbsp;·&nbsp; datas/ (SIEM, EDR-IDS, CTI, Dark Web)
  </div>

  <div>
    <span style="color:#3fb950;">✅</span>&nbsp;
    <span style="color:#58a6ff;font-weight:700;">agent2_cleaning/</span>&nbsp;&nbsp;
    <span style="color:#8b949e;">C1 — Preprocessing Pipeline (LQS, Anomaly Detection)</span>
  </div>
  <div style="margin-left:18px;color:#484f58;font-size:11px;">
    preprocessing_pipeline.py &nbsp;·&nbsp; api_server.py &nbsp;·&nbsp; fix_parquet.py
  </div>

  <div>
    <span style="color:#3fb950;">✅</span>&nbsp;
    <span style="color:#58a6ff;font-weight:700;">agent3_features/</span>&nbsp;&nbsp;
    <span style="color:#8b949e;">C1 — Feature Engineering (statistical + behavioural)</span>
  </div>
  <div style="margin-left:18px;color:#484f58;font-size:11px;">
    feature_engineer.py
  </div>

  <div>
    <span style="color:#3fb950;">✅</span>&nbsp;
    <span style="color:#58a6ff;font-weight:700;">agent4_ueba/</span>&nbsp;&nbsp;
    <span style="color:#8b949e;">C2 — UEBA (User Entity Behaviour Analytics)</span>
  </div>
  <div style="margin-left:18px;color:#484f58;font-size:11px;">
    context_enricher.py &nbsp;·&nbsp; output/top_10_risky_entities.csv
  </div>

  <div>
    <span style="color:#3fb950;">✅</span>&nbsp;
    <span style="color:#58a6ff;font-weight:700;">agent5_cti/</span>&nbsp;&nbsp;
    <span style="color:#8b949e;">C2+C3 — CTI Fusion (AbuseIPDB · VirusTotal · MITRE ATT&amp;CK · URS)</span>
  </div>
  <div style="margin-left:18px;color:#484f58;font-size:11px;">
    cti_enricher.py &nbsp;·&nbsp; CTICache &nbsp;·&nbsp; RiskScorer &nbsp;·&nbsp; Unified Risk Score
  </div>

  <div>
    <span style="color:#3fb950;">✅</span>&nbsp;
    <span style="color:#58a6ff;font-weight:700;">agent6_analyst/</span>&nbsp;&nbsp;
    <span style="color:#8b949e;">C4 — SOC Analyst LLM (SecAnalyst-AI · Claude API · JSONL/Parquet)</span>
  </div>
  <div style="margin-left:18px;color:#484f58;font-size:11px;">
    analyst_pipeline.py &nbsp;·&nbsp; dashboard_agent6.py
  </div>

  <div>
    <span style="color:#e36209;font-size:14px;">▶</span>&nbsp;
    <span style="color:#e36209;font-weight:700;">agent7_zero_trust/</span>&nbsp;&nbsp;
    <span style="color:#e36209;">← CURRENT — NIST SP 800-207 Zero Trust Engine (PDP + PEP)</span>
  </div>
  <div style="margin-left:18px;color:#484f58;font-size:11px;">
    zero_trust_engine.py &nbsp;·&nbsp; audit_logger.py &nbsp;·&nbsp; dashboard_agent7.py
  </div>

  <div>
    <span style="color:#3fb950;">✅</span>&nbsp;
    <span style="color:#58a6ff;font-weight:700;">agent8_xai/</span>&nbsp;&nbsp;
    <span style="color:#8b949e;">SHAP XAI — Explainability &amp; Model Interpretability</span>
  </div>
  <div style="margin-left:18px;color:#484f58;font-size:11px;">
    xai_explainer.py &nbsp;·&nbsp; report_generator.py &nbsp;·&nbsp; dashboard_agent8.py
  </div>

  <div>
    <span style="color:#3fb950;">✅</span>&nbsp;
    <span style="color:#58a6ff;font-weight:700;">agent9_copilot/</span>&nbsp;&nbsp;
    <span style="color:#8b949e;">SOC Copilot — Interactive Analyst Assistant</span>
  </div>
  <div style="margin-left:18px;color:#484f58;font-size:11px;">
    copilot_agent.py &nbsp;·&nbsp; dashboard_agent9.py
  </div>

  <div style="margin-top:12px;">
    <span style="color:#ffd700;">📁 logs/</span>&nbsp;&nbsp;
    <span style="color:#8b949e;">agent7_audit.ndjson &nbsp;(RGPD / ISO 27001 — 7-year retention)</span>
  </div>

</div>

<div style="margin-top:20px;padding-top:14px;border-top:1px solid #1e2d40;
            color:#8b949e;font-size:10px;letter-spacing:1px;">
  PIPELINE &nbsp;→&nbsp;
  <span style="color:#c9d1d9;">Agent1</span> →
  <span style="color:#c9d1d9;">Agent2</span> →
  <span style="color:#c9d1d9;">Agent3</span> →
  <span style="color:#c9d1d9;">Agent4</span> →
  <span style="color:#c9d1d9;">Agent5</span> →
  <span style="color:#c9d1d9;">Agent6</span> →
  <span style="color:#e36209;font-weight:700;">Agent7 ★</span> →
  <span style="color:#c9d1d9;">Agent8</span> →
  <span style="color:#c9d1d9;">Agent9</span>
</div>
</div>
""", unsafe_allow_html=True)

"""
dashboard_agent9.py — Streamlit dashboard for SOC Agent 9 (Copilot)
=====================================================================
Autonomous Chain-of-Thought decision + multi-turn SOC analyst dialogue.
Contribution C5 — Alexsys SOC Platform.
"""

import streamlit as st
import sys
import json
from datetime import datetime

SOC_PATH = r"c:\SOC_PROJECT\projet_soc\agent9_copilot"
if SOC_PATH not in sys.path:
    sys.path.insert(0, SOC_PATH)

from copilot_agent import SOCCopilotAgent9, check_ollama

# ─── SAMPLE INPUT (default sidebar content) ──────────────────────────────────
SAMPLE_AGENT8_OUTPUT = {
    "shap_explanation": {
        "top_features": [
            {"feature": "dark_web_hit",        "shap_value": 0.42,  "direction": "increases_risk"},
            {"feature": "port_3389_rdp",        "shap_value": 0.31,  "direction": "increases_risk"},
            {"feature": "hour_of_day_2am",      "shap_value": 0.28,  "direction": "increases_risk"},
            {"feature": "connection_frequency", "shap_value": 0.19,  "direction": "increases_risk"},
            {"feature": "known_user_baseline",  "shap_value": -0.12, "direction": "decreases_risk"},
        ],
        "model_prediction":      "MALICIOUS",
        "prediction_confidence": 0.94,
        "base_value":            0.5,
        "final_score":           0.89,
    },
    "zero_trust_decision": "DENY",
    "identity_verified":   False,
    "device_compliant":    False,
    "attack_classification": "Brute Force RDP + Credential Stuffing",
    "mitre_technique":       "T1110 - Brute Force",
    "mitre_tactic":          "Credential Access",
    "severity":              "CRITICAL",
    "threat_narrative":      "Repeated RDP login failures from a Dark Web-listed IP at 2AM.",
    "enriched_log": {
        "ip_source":    "185.220.101.45",
        "user_id":      "admin_martinez",
        "port":         3389,
        "risk_score":   0.92,
        "dark_web_hit": True,
        "dark_web_details": "IP found in BreachForums dump (2024-11-12), tagged as RDP scanner",
        "geo_location": {"country": "Russia"},
        "ueba_anomaly": True,
        "ueba_deviation_score": 3.7,
        "historical_context": [
            {"timestamp": "2025-03-15T01:58:00Z", "event": "Failed RDP login"},
            {"timestamp": "2025-03-15T02:03:00Z", "event": "Failed RDP login"},
            {"timestamp": "2025-03-15T02:08:00Z", "event": "Failed RDP login"},
            {"timestamp": "2025-03-15T02:13:00Z", "event": "Failed RDP login"},
        ],
    },
    "entity_history": {
        "user_id":          "admin_martinez",
        "total_alerts_30d": 3,
        "previous_incidents": [
            {"date": "2025-02-28", "type": "Failed login x5",  "resolved": True},
            {"date": "2025-03-01", "type": "Off-hours access", "resolved": True},
        ],
        "risk_trend": "INCREASING",
    },
}

# ─── PAGE CONFIG ──────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="SOC Agent 9 — Copilot",
    page_icon="🤖",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─── CSS THEME ────────────────────────────────────────────────────────────────
st.html("""
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Syne:wght@400;700;800&display=swap" rel="stylesheet">
<style>
html, body, [class*="css"],
[data-testid="stAppViewContainer"], [data-testid="stApp"] {
    font-family: 'Syne', sans-serif;
    background-color: #080c14;
    color: #c9d1d9;
}
section[data-testid="stSidebar"] {
    background: #0d1117;
    border-right: 1px solid #1e2d40;
}
[data-testid="stSidebar"] * { color: #c9d1d9 !important; }

/* Cards */
.cop-card {
    background: #0d1117;
    border: 1px solid #1e2d40;
    border-radius: 8px;
    padding: 20px;
    margin-bottom: 16px;
}
.cop-card-title {
    font-family: 'JetBrains Mono', monospace;
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 2px;
    color: #58a6ff;
    margin-bottom: 12px;
}

/* Recommendation badges */
.badge-block       { background:#ff000022;color:#ff4444;border:1px solid #ff4444;padding:8px 20px;border-radius:4px;font-family:'JetBrains Mono',monospace;font-size:16px;font-weight:700;display:inline-block; }
.badge-investigate { background:#ffcc0022;color:#ffd700;border:1px solid #ffd700;padding:8px 20px;border-radius:4px;font-family:'JetBrains Mono',monospace;font-size:16px;font-weight:700;display:inline-block; }
.badge-dismiss     { background:#00cc6622;color:#3fb950;border:1px solid #3fb950;padding:8px 20px;border-radius:4px;font-family:'JetBrains Mono',monospace;font-size:16px;font-weight:700;display:inline-block; }

/* Chain of thought */
.cot-section {
    background: #080c14;
    border: 1px solid #1e2d40;
    border-radius: 6px;
    padding: 14px 16px;
    margin-bottom: 10px;
}
.cot-label {
    font-family: 'JetBrains Mono', monospace;
    font-size: 9px;
    text-transform: uppercase;
    letter-spacing: 2px;
    margin-bottom: 6px;
}
.cot-text { font-size: 13px; line-height: 1.7; color: #c9d1d9; }

/* Action items */
.action-immediate { border-left:3px solid #ff4444;background:#0d1117;padding:10px 14px;border-radius:0 6px 6px 0;margin-bottom:8px;font-size:13px; }
.action-shortterm { border-left:3px solid #e36209;background:#0d1117;padding:10px 14px;border-radius:0 6px 6px 0;margin-bottom:8px;font-size:13px; }
.action-invest    { border-left:3px solid #58a6ff;background:#0d1117;padding:10px 14px;border-radius:0 6px 6px 0;margin-bottom:8px;font-size:13px; }

/* SHAP bars */
.shap-row      { display:flex;align-items:center;padding:9px 0;border-bottom:1px solid #1e2d40; }
.shap-name     { font-family:'JetBrains Mono',monospace;font-size:11px;color:#e6edf3;width:200px;flex-shrink:0; }
.shap-bar-wrap { flex:1;margin:0 14px; }
.shap-bar-pos  { background:#ff4444;border-radius:3px;height:10px; }
.shap-bar-neg  { background:#3fb950;border-radius:3px;height:10px; }
.shap-val      { font-family:'JetBrains Mono',monospace;font-size:12px;width:60px;text-align:right; }

/* Chat bubbles */
.chat-analyst {
    background: #1a2332;
    border-left: 3px solid #58a6ff;
    padding: 12px 16px;
    border-radius: 0 8px 8px 0;
    margin: 8px 0;
}
.chat-copilot {
    background: #121c2b;
    border-left: 3px solid #3fb950;
    padding: 12px 16px;
    border-radius: 0 8px 8px 0;
    margin: 8px 0;
}
.chat-label-analyst { font-family:'JetBrains Mono',monospace;font-size:9px;color:#58a6ff;letter-spacing:2px;margin-bottom:5px; }
.chat-label-copilot { font-family:'JetBrains Mono',monospace;font-size:9px;color:#3fb950;letter-spacing:2px;margin-bottom:5px; }
.chat-text { font-size: 13px; line-height: 1.7; color: #c9d1d9; }

/* Escalation banner */
.escalation-banner {
    background: #2d1a0022;
    border: 1px solid #e36209;
    border-radius: 8px;
    padding: 12px 16px;
    color: #e36209;
    font-family: 'JetBrains Mono', monospace;
    font-size: 13px;
    margin-bottom: 16px;
}

/* Confidence bar */
.conf-bg   { background:#1e2d40;border-radius:4px;height:8px;width:100%; }
.conf-fill { border-radius:4px;height:8px; }

/* Buttons */
.stButton > button {
    background: #0d1117 !important;
    border: 1px solid #1e2d40 !important;
    color: #8b949e !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 11px !important;
    text-align: left !important;
    padding: 10px 14px !important;
    border-radius: 6px !important;
}
.stButton > button:hover {
    border-color: #58a6ff !important;
    color: #58a6ff !important;
    background: #1a2d4a22 !important;
}

/* Inputs */
.stTextInput > div > div > input {
    background: #0d1117 !important;
    border: 1px solid #1e2d40 !important;
    color: #c9d1d9 !important;
    font-family: 'JetBrains Mono', monospace !important;
}
.stTextArea textarea {
    background: #0d1117 !important;
    border: 1px solid #1e2d40 !important;
    color: #c9d1d9 !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 12px !important;
}

.stDataFrame { background: #0d1117 !important; }
hr { border-color: #1e2d40 !important; }
#MainMenu, footer, header { visibility: hidden; }
.block-container { padding-top: 1.5rem !important; }
</style>
""")


# ─── HELPER FUNCTIONS ─────────────────────────────────────────────────────────

def recommendation_badge(rec: str) -> str:
    mapping = {
        "BLOCK":       "🔴 BLOCK",
        "INVESTIGATE": "🟡 INVESTIGATE",
        "DISMISS":     "🟢 DISMISS",
    }
    css = {
        "BLOCK":       "badge-block",
        "INVESTIGATE": "badge-investigate",
        "DISMISS":     "badge-dismiss",
    }
    label = mapping.get(rec, rec)
    cls   = css.get(rec, "badge-investigate")
    return f'<span class="{cls}">{label}</span>'


def confidence_bar(value: float) -> str:
    pct   = int(min(max(value, 0.0), 1.0) * 100)
    color = "#ff4444" if pct < 50 else "#ffd700" if pct < 75 else "#3fb950"
    return (
        f'<div style="margin:6px 0;">'
        f'<div class="conf-bg">'
        f'<div class="conf-fill" style="width:{pct}%;background:{color};"></div>'
        f'</div>'
        f'<div style="font-family:\'JetBrains Mono\',monospace;font-size:11px;'
        f'color:{color};margin-top:3px;">{pct}% confidence</div>'
        f'</div>'
    )


def shap_bar_row(feature: str, shap_value: float, max_val: float) -> str:
    """SHAP bar row — max 200px proportional to abs(shap_value) / max_val."""
    width = int(abs(shap_value) / max(max_val, 1e-9) * 200)   # max 200px
    color = "#ff4444" if shap_value > 0 else "#3fb950"
    cls   = "shap-bar-pos" if shap_value > 0 else "shap-bar-neg"
    arrow = "↑" if shap_value > 0 else "↓"
    return (
        f'<div class="shap-row">'
        f'<div class="shap-name">{feature}</div>'
        f'<div class="shap-bar-wrap">'
        f'<div class="{cls}" style="width:{width}px;"></div>'
        f'</div>'
        f'<div class="shap-val" style="color:{color};">'
        f'{arrow} {shap_value:+.3f}</div>'
        f'</div>'
    )


def cot_block(label: str, text: str, label_color: str) -> str:
    safe = str(text).replace("\n", "<br>")
    return (
        f'<div class="cot-section">'
        f'<div class="cot-label" style="color:{label_color};">{label}</div>'
        f'<div class="cot-text">{safe}</div>'
        f'</div>'
    )


def tp_fp_color(text: str) -> str:
    if "True Positive" in text:
        return "#ff4444"
    if "False Positive" in text:
        return "#3fb950"
    return "#ffd700"


# ─── OLLAMA HEALTH CHECK ──────────────────────────────────────────────────────
_ollama_ok, _ollama_msg = check_ollama()
if not _ollama_ok:
    st.error(
        f"**Ollama not available** — {_ollama_msg}\n\n"
        "The Copilot chat and autonomous reasoning require Ollama to be running locally.\n"
        "All other sections of the dashboard are still accessible.",
        icon="🔴",
    )
else:
    st.success(_ollama_msg, icon="🟢")

# ─── SESSION STATE ────────────────────────────────────────────────────────────
if "copilot"          not in st.session_state: st.session_state.copilot          = None
if "initial_decision" not in st.session_state: st.session_state.initial_decision = None
if "agent8_data"      not in st.session_state: st.session_state.agent8_data      = None
if "chat_history"     not in st.session_state: st.session_state.chat_history     = []


# ─── SIDEBAR ──────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("### 🛡️ SOC Platform")
    st.markdown(
        '<div style="font-family:\'JetBrains Mono\',monospace;font-size:10px;'
        'color:#58a6ff;letter-spacing:2px;margin-bottom:16px;">'
        'AGENT 9 — SOC COPILOT</div>',
        unsafe_allow_html=True,
    )
    st.markdown("**Agent 8 Output (JSON)**")

    agent8_input = st.text_area(
        label="agent8_output",
        value=json.dumps(SAMPLE_AGENT8_OUTPUT, indent=2),
        height=380,
        label_visibility="collapsed",
    )

    st.markdown("---")
    init_clicked = st.button("▶  INITIALIZE COPILOT", use_container_width=True)

    if init_clicked:
        try:
            parsed = json.loads(agent8_input)
        except json.JSONDecodeError:
            st.error("Invalid JSON")
            st.stop()

        with st.spinner("Agent 9 reasoning autonomously..."):
            _copilot  = SOCCopilotAgent9(parsed)
            _decision = _copilot.reason_and_decide()

        st.session_state.copilot          = _copilot
        st.session_state.initial_decision = _decision
        st.session_state.agent8_data      = parsed
        st.session_state.chat_history     = []
        st.success("✓ Copilot initialized")

    st.markdown("---")
    st.markdown(
        '<div style="font-family:\'JetBrains Mono\',monospace;font-size:10px;color:#444;">'
        'Ollama llama3 — Chain-of-Thought<br>Contribution C5 — Alexsys © 2025</div>',
        unsafe_allow_html=True,
    )


# ─── EMPTY STATE ──────────────────────────────────────────────────────────────
if st.session_state.copilot is None:
    st.markdown(
        '<div style="background:#0d1117;border:1px dashed #1e2d40;border-radius:8px;'
        'padding:60px;text-align:center;color:#444;'
        'font-family:\'JetBrains Mono\',monospace;font-size:13px;">'
        '← Paste Agent 8 output in the sidebar and click INITIALIZE COPILOT'
        '</div>',
        unsafe_allow_html=True,
    )
    st.stop()

decision = st.session_state.initial_decision
data     = st.session_state.agent8_data
copilot  = st.session_state.copilot


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 1 — Autonomous Decision Header
# ═══════════════════════════════════════════════════════════════════════════════
st.markdown("## 🧠 Agent 9 — Autonomous Chain-of-Thought Decision")

c1, c2, c3 = st.columns(3)

with c1:
    st.markdown(
        f'<div class="cop-card">'
        f'<div class="cop-card-title">Final Recommendation</div>'
        f'{recommendation_badge(decision["final_recommendation"])}'
        f'</div>',
        unsafe_allow_html=True,
    )

with c2:
    st.markdown(
        f'<div class="cop-card">'
        f'<div class="cop-card-title">Recommendation Confidence</div>'
        f'{confidence_bar(decision["recommendation_confidence"])}'
        f'</div>',
        unsafe_allow_html=True,
    )

with c3:
    escalate    = decision.get("escalate_to_human", False)
    icon_text   = "⚠️ YES — escalate" if escalate else "✅ NO — autonomous"
    esc_color   = "#e36209" if escalate else "#3fb950"
    reason_html = (
        f'<div style="font-size:11px;color:#8b949e;margin-top:6px;">'
        f'{decision.get("escalation_reason", "")}</div>'
        if escalate else ""
    )
    st.markdown(
        f'<div class="cop-card">'
        f'<div class="cop-card-title">Human Escalation</div>'
        f'<div style="color:{esc_color};font-family:\'JetBrains Mono\',monospace;'
        f'font-size:14px;font-weight:700;">{icon_text}</div>'
        f'{reason_html}'
        f'</div>',
        unsafe_allow_html=True,
    )

# Full-width escalation banner
if decision.get("escalate_to_human"):
    st.markdown(
        f'<div class="escalation-banner">'
        f'⚠ Escalation required — {decision.get("escalation_reason", "")}'
        f'</div>',
        unsafe_allow_html=True,
    )


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 2 — Chain-of-Thought + Actions [3:2]
# ═══════════════════════════════════════════════════════════════════════════════
left, right = st.columns([3, 2])

# ── LEFT: CoT expander + Justification ───────────────────────────────────────
with left:

    with st.expander("🔍 Chain of Thought — Internal Reasoning", expanded=True):
        cot = decision.get("chain_of_thought", {})
        st.markdown(
            cot_block("SHAP Interpretation", cot.get("shap_interpretation", "—"), "#58a6ff")
            + cot_block("Entity Assessment",   cot.get("entity_assessment",   "—"), "#e36209")
            + cot_block("MITRE Intent",        cot.get("mitre_intent",        "—"), "#a371f7")
            + cot_block("Dark Web Assessment", cot.get("dark_web_assessment", "—"), "#ff4444")
            + cot_block(
                "TP/FP Assessment",
                cot.get("tp_fp_assessment", "—"),
                tp_fp_color(cot.get("tp_fp_assessment", "")),
            ),
            unsafe_allow_html=True,
        )

    st.markdown(
        f'<div class="cop-card">'
        f'<div class="cop-card-title">📋 Justification</div>'
        f'<div style="font-size:13px;line-height:1.8;color:#c9d1d9;">'
        f'{decision.get("justification", "—")}</div>'
        f'</div>',
        unsafe_allow_html=True,
    )

# ── RIGHT: Immediate actions + SHAP bars ─────────────────────────────────────
with right:

    actions     = decision.get("immediate_actions", [])
    css_classes = ["action-immediate", "action-shortterm", "action-invest"]
    labels      = ["⚡ IMMEDIATE", "⏱ SHORT-TERM", "🔍 INVESTIGATIVE"]
    acts_html   = ""
    for i, action in enumerate(actions[:3]):
        cls   = css_classes[i % 3]
        label = labels[i % 3]
        acts_html += (
            f'<div style="font-family:\'JetBrains Mono\',monospace;font-size:9px;'
            f'color:#8b949e;margin-bottom:3px;letter-spacing:1px;">{label}</div>'
            f'<div class="{cls}">{action}</div>'
        )
    st.markdown(
        f'<div class="cop-card">'
        f'<div class="cop-card-title">⚡ Immediate Actions</div>'
        f'{acts_html}'
        f'</div>',
        unsafe_allow_html=True,
    )

    shap_features = copilot.get_shap_table()
    if shap_features:
        max_val   = max(abs(f["shap_value"]) for f in shap_features)
        bars_html = "".join(
            shap_bar_row(f["feature"], f["shap_value"], max_val)
            for f in shap_features
        )
        st.markdown(
            f'<div class="cop-card">'
            f'<div class="cop-card-title">📊 SHAP Feature Contributions</div>'
            f'{bars_html}'
            f'</div>',
            unsafe_allow_html=True,
        )


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 3 — SOC Copilot Chat
# ═══════════════════════════════════════════════════════════════════════════════
st.markdown("---")
st.markdown("## 💬 SOC Copilot — Interactive Investigation")

st.markdown(
    '<div style="font-family:\'JetBrains Mono\',monospace;font-size:11px;'
    'color:#8b949e;margin-bottom:20px;">'
    'Challenge the autonomous decision. Ask for details. '
    'The Copilot remembers the full conversation.</div>',
    unsafe_allow_html=True,
)

# Suggested questions — only when chat is empty
if not st.session_state.chat_history:
    st.markdown(
        '<div style="font-family:\'JetBrains Mono\',monospace;font-size:9px;'
        'color:#58a6ff;letter-spacing:2px;margin-bottom:10px;">SUGGESTED QUESTIONS</div>',
        unsafe_allow_html=True,
    )
    sugg_col1, sugg_col2 = st.columns(2)
    suggestions = [
        ("col1", "Explique les features SHAP les plus importantes"),
        ("col1", "Est-ce un vrai positif ou faux positif ?"),
        ("col2", "Ce pattern correspond à quel groupe APT ?"),
        ("col2", "Quelles preuves supplémentaires collecter ?"),
    ]
    for col_key, question in suggestions:
        target = sugg_col1 if col_key == "col1" else sugg_col2
        with target:
            if st.button(question, key=f"sugg_{question[:20]}", use_container_width=True):
                st.session_state.chat_history.append({"role": "user", "content": question})
                with st.spinner("Copilot reasoning..."):
                    answer = copilot.ask(question)
                st.session_state.chat_history.append({"role": "assistant", "content": answer})
                st.rerun()

# Chat history display
for turn in st.session_state.chat_history:
    if turn["role"] == "user":
        st.markdown(
            f'<div class="chat-analyst">'
            f'<div class="chat-label-analyst">🔵 ANALYST</div>'
            f'<div class="chat-text">{turn["content"]}</div>'
            f'</div>',
            unsafe_allow_html=True,
        )
    else:
        content_html = turn["content"].replace("\n", "<br>")
        st.markdown(
            f'<div class="chat-copilot">'
            f'<div class="chat-label-copilot">🟢 SOC COPILOT</div>'
            f'<div class="chat-text">{content_html}</div>'
            f'</div>',
            unsafe_allow_html=True,
        )

# Input row
input_col, btn_col = st.columns([5, 1])
with input_col:
    user_input = st.text_input(
        "question",
        placeholder="Ask the Copilot about this alert...",
        label_visibility="collapsed",
        key="chat_input",
    )
with btn_col:
    send = st.button("SEND", use_container_width=True, key="send_btn")

if send and user_input.strip():
    st.session_state.chat_history.append({"role": "user", "content": user_input})
    with st.spinner("Copilot reasoning..."):
        answer = copilot.ask(user_input)
    st.session_state.chat_history.append({"role": "assistant", "content": answer})
    st.rerun()

# Reset + metadata — only visible when chat has content
if st.session_state.chat_history:
    col_reset, col_meta = st.columns([1, 3])
    with col_reset:
        if st.button("🗑  Reset conversation", key="reset"):
            st.session_state.chat_history = []
            copilot.reset_session()
            st.rerun()
    with col_meta:
        meta = copilot.get_session_metadata()
        st.markdown(
            f'<div style="font-family:\'JetBrains Mono\',monospace;font-size:11px;'
            f'color:#8b949e;padding:8px 0;">'
            f'Turns: {meta["turns"]} · '
            f'Entity: {meta["entity_analyzed"]} · '
            f'IP: {meta["ip_analyzed"]} · '
            f'Recommendation: {meta["final_recommendation"]}'
            f'</div>',
            unsafe_allow_html=True,
        )


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 4 — Session Metadata Expander
# ═══════════════════════════════════════════════════════════════════════════════
with st.expander("📈 Session Metadata & Pipeline Summary", expanded=False):
    col_meta1, col_meta2 = st.columns(2)

    with col_meta1:
        st.markdown("**Session Info**")
        st.json(copilot.get_session_metadata())

    with col_meta2:
        st.markdown("**Agent 8 Input Summary**")
        summary = {
            "model_prediction":      data.get("shap_explanation", {}).get("model_prediction"),
            "prediction_confidence": data.get("shap_explanation", {}).get("prediction_confidence"),
            "zero_trust_decision":   data.get("zero_trust_decision"),
            "attack_classification": data.get("attack_classification"),
            "mitre_technique":       data.get("mitre_technique"),
            "severity":              data.get("severity"),
            "entity":                data.get("entity_history", {}).get("user_id"),
            "risk_trend":            data.get("entity_history", {}).get("risk_trend"),
            "total_alerts_30d":      data.get("entity_history", {}).get("total_alerts_30d"),
        }
        st.json(summary)

"""
dashboard_agent6.py — Streamlit dashboard for SOC Agent 6 (LLM Analyst)
Displays structured threat reports and hosts the SOC Copilot interactive chat.
"""

import streamlit as st
import json
import sys

SOC_PROJECT_PATH = r"c:\SOC_PROJECT\projet_soc\agent6_analyst"
if SOC_PROJECT_PATH not in sys.path:
    sys.path.insert(0, SOC_PROJECT_PATH)

from analyst_pipeline import run_agent6_analysis, SOCCopilot, DEFAULT_OLLAMA_URL, DEFAULT_MODEL

# ─── PAGE CONFIG ──────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="SOC Agent 6 — Alexsys",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─── DARK SOC THEME ───────────────────────────────────────────────────────────
st.markdown(
    """
<link href="https://fonts.googleapis.com/css2?family=Syne:wght@400;600;700;800&family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet">
<style>
html, body, [data-testid="stAppViewContainer"], [data-testid="stApp"] {
    background-color: #080c14 !important;
    color: #c9d1d9 !important;
    font-family: 'Syne', sans-serif !important;
}
[data-testid="stSidebar"] {
    background-color: #0d1117 !important;
    border-right: 1px solid #1e2d40 !important;
}
[data-testid="stSidebar"] * { color: #c9d1d9 !important; }
.stButton > button {
    background: linear-gradient(135deg, #1f6feb, #58a6ff) !important;
    color: #fff !important;
    border: none !important;
    border-radius: 6px !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-weight: 600 !important;
    letter-spacing: 0.05em;
    padding: 10px 20px !important;
}
.stButton > button:hover { opacity: 0.88 !important; }
.stTextArea textarea {
    background: #161b22 !important;
    color: #c9d1d9 !important;
    border: 1px solid #1e2d40 !important;
    border-radius: 6px !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 0.8em !important;
}
.stTextInput input {
    background: #161b22 !important;
    color: #c9d1d9 !important;
    border: 1px solid #1e2d40 !important;
    border-radius: 6px !important;
    font-family: 'JetBrains Mono', monospace !important;
}
.streamlit-expanderHeader {
    background: #0d1117 !important;
    border: 1px solid #1e2d40 !important;
    border-radius: 6px !important;
    color: #58a6ff !important;
    font-family: 'JetBrains Mono', monospace !important;
}
.streamlit-expanderContent { background: #0d1117 !important; }
hr { border-color: #1e2d40 !important; }
.stSuccess { background: #0d2818 !important; border-color: #3fb950 !important; }
.stError   { background: #2d0a0a !important; border-color: #ff4444 !important; }
#MainMenu, footer, header { visibility: hidden; }
.block-container { padding-top: 1.5rem !important; }
</style>
""",
    unsafe_allow_html=True,
)

# ─── SAMPLE LOG ───────────────────────────────────────────────────────────────
SAMPLE_LOG = """{
  "ip_source": "185.220.101.45",
  "ip_destination": "10.0.1.25",
  "port": 3389,
  "protocol": "TCP",
  "timestamp": "2025-03-15T02:14:33Z",
  "user_id": "admin_martinez",
  "hostname": "WORKSTATION-042",
  "risk_score": 0.92,
  "dark_web_hit": true,
  "dark_web_details": "IP found in BreachForums dump (2024-11-12), tagged as RDP scanner",
  "ueba_anomaly": true,
  "ueba_deviation_score": 3.7,
  "siem_alert_type": "Multiple RDP Failed Logins",
  "geo_location": {"country": "Russia", "city": "Moscow", "asn": "AS60068"},
  "bytes_sent": 1240,
  "bytes_received": 580,
  "connection_frequency": 47,
  "historical_context": [
    {"timestamp": "2025-03-15T01:58:00Z", "event": "Failed RDP login"},
    {"timestamp": "2025-03-15T02:03:00Z", "event": "Failed RDP login"},
    {"timestamp": "2025-03-15T02:08:00Z", "event": "Failed RDP login"},
    {"timestamp": "2025-03-15T02:11:00Z", "event": "Failed RDP login"},
    {"timestamp": "2025-03-15T02:13:00Z", "event": "Failed RDP login"}
  ]
}"""

SEVERITY_COLORS = {
    "CRITICAL":      "#ff4444",
    "HIGH":          "#e36209",
    "MEDIUM":        "#ffd700",
    "LOW":           "#3fb950",
    "INFORMATIONAL": "#58a6ff",
}

# ─── HTML HELPERS ─────────────────────────────────────────────────────────────

def severity_badge(severity: str) -> str:
    sev   = (severity or "UNKNOWN").upper()
    color = SEVERITY_COLORS.get(sev, "#58a6ff")
    return (
        f'<span style="background:{color};color:#000;padding:5px 14px;border-radius:4px;'
        f'font-weight:800;font-family:\'JetBrains Mono\',monospace;font-size:1.05em;'
        f'letter-spacing:0.08em;">{sev}</span>'
    )


def confidence_bar(confidence: float) -> str:
    pct   = max(0, min(100, int(float(confidence) * 100)))
    color = "#ff4444" if pct < 50 else ("#ffd700" if pct < 75 else "#3fb950")
    return (
        f'<div style="background:#1e2d40;border-radius:6px;height:22px;width:100%;overflow:hidden;">'
        f'<div style="background:{color};height:22px;width:{pct}%;display:flex;'
        f'align-items:center;justify-content:center;">'
        f'<span style="color:#000;font-weight:700;font-size:0.8em;'
        f'font-family:\'JetBrains Mono\',monospace;">{pct}%</span></div></div>'
    )


def card(title: str, body: str, border_color: str = "#1e2d40") -> str:
    return (
        f'<div style="background:#0d1117;border:1px solid {border_color};border-radius:8px;'
        f'padding:20px;margin-bottom:16px;">'
        f'<div style="color:#58a6ff;font-size:0.72em;font-weight:700;letter-spacing:0.12em;'
        f'text-transform:uppercase;margin-bottom:12px;font-family:\'JetBrains Mono\',monospace;">'
        f'{title}</div>{body}</div>'
    )


def metric_card_html(label: str, body: str) -> str:
    return (
        f'<div style="background:#0d1117;border:1px solid #1e2d40;border-radius:8px;'
        f'padding:16px;min-height:110px;">'
        f'<div style="color:#8b949e;font-size:0.68em;font-weight:700;letter-spacing:0.12em;'
        f'text-transform:uppercase;margin-bottom:10px;font-family:\'JetBrains Mono\',monospace;">'
        f'{label}</div>{body}</div>'
    )


def chat_bubble(role: str, content: str) -> str:
    if role == "user":
        border, label, bg = "#58a6ff", "🔵 ANALYST", "#0d1f3c"
    else:
        border, label, bg = "#3fb950", "🟢 SOC COPILOT", "#0d2818"
    return (
        f'<div style="border-left:3px solid {border};background:{bg};'
        f'padding:12px 16px;border-radius:0 6px 6px 0;margin-bottom:12px;">'
        f'<div style="color:#8b949e;font-size:0.7em;font-weight:700;letter-spacing:0.1em;'
        f'font-family:\'JetBrains Mono\',monospace;margin-bottom:6px;">{label}</div>'
        f'<div style="line-height:1.6;color:#c9d1d9;">{content}</div></div>'
    )


def action_row(icon: str, label: str, text: str, color: str) -> str:
    return (
        f'<div style="margin-bottom:12px;">'
        f'<div style="font-size:0.72em;font-weight:700;color:{color};'
        f'font-family:\'JetBrains Mono\',monospace;letter-spacing:0.08em;margin-bottom:4px;">'
        f'{icon} {label}</div>'
        f'<div style="color:#c9d1d9;font-size:0.88em;line-height:1.5;'
        f'padding-left:8px;border-left:2px solid {color};">{text}</div></div>'
    )


# ─── OLLAMA HEALTH CHECK ──────────────────────────────────────────────────────
def _check_ollama():
    import urllib.request, json as _json
    try:
        with urllib.request.urlopen(DEFAULT_OLLAMA_URL + "/api/tags", timeout=3) as r:
            data   = _json.loads(r.read())
        models = [m["name"] for m in data.get("models", [])]
        if not any(DEFAULT_MODEL in m for m in models):
            return False, f"Ollama running but model '{DEFAULT_MODEL}' not found — run: ollama pull {DEFAULT_MODEL}"
        return True, f"Ollama OK · model {DEFAULT_MODEL} ready"
    except OSError as exc:
        return False, f"Ollama unreachable at {DEFAULT_OLLAMA_URL} — start with: ollama serve  ({exc})"

_ollama_ok, _ollama_msg = _check_ollama()
if not _ollama_ok:
    st.error(f"**Ollama not available** — {_ollama_msg}", icon="🔴")
else:
    st.success(_ollama_msg, icon="🟢")

# ─── SESSION STATE INIT ───────────────────────────────────────────────────────
if "report"       not in st.session_state: st.session_state.report       = None
if "enriched_log" not in st.session_state: st.session_state.enriched_log = None
if "copilot"      not in st.session_state: st.session_state.copilot      = None
if "chat_history" not in st.session_state: st.session_state.chat_history = []

# ─── SIDEBAR ──────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown(
        '<div style="margin-bottom:4px;">'
        '<span style="font-size:1.6em;">🛡️</span>'
        '<span style="font-size:1.2em;font-weight:800;color:#58a6ff;margin-left:8px;">SOC Platform</span>'
        '</div>'
        '<div style="font-family:\'JetBrains Mono\',monospace;font-size:0.75em;'
        'color:#8b949e;letter-spacing:0.1em;margin-bottom:20px;">AGENT 6 — LLM ANALYSIS</div>',
        unsafe_allow_html=True,
    )

    st.markdown(
        '<div style="font-size:0.78em;color:#8b949e;margin-bottom:6px;'
        'font-family:\'JetBrains Mono\',monospace;">PASTE ENRICHED JSON LOG</div>',
        unsafe_allow_html=True,
    )
    log_input = st.text_area(
        label="enriched_log_input",
        value=SAMPLE_LOG,
        height=320,
        label_visibility="collapsed",
    )

    if st.button("▶  RUN ANALYSIS", use_container_width=True):
        try:
            parsed_log = json.loads(log_input)
        except json.JSONDecodeError as exc:
            st.error(f"Invalid JSON: {exc}")
        else:
            with st.spinner("Agent 6 analyzing..."):
                report = run_agent6_analysis(parsed_log)
            st.session_state.report       = report
            st.session_state.enriched_log = parsed_log
            st.session_state.copilot      = SOCCopilot(parsed_log, report)
            st.session_state.chat_history = []
            st.success("Analysis complete")

    st.markdown(
        '<div style="position:fixed;bottom:16px;left:0;right:0;padding:0 16px;'
        'font-size:0.68em;color:#484f58;font-family:\'JetBrains Mono\',monospace;'
        'text-align:center;">Powered by Ollama llama3 / Alexsys Solutions © 2025</div>',
        unsafe_allow_html=True,
    )

# ─── EMPTY STATE ──────────────────────────────────────────────────────────────
if st.session_state.report is None:
    st.markdown(
        '<div style="display:flex;flex-direction:column;align-items:center;'
        'justify-content:center;height:60vh;text-align:center;">'
        '<div style="font-size:4em;margin-bottom:16px;">🛡️</div>'
        '<div style="font-size:1.4em;font-weight:700;color:#58a6ff;margin-bottom:8px;">'
        'SOC Agent 6 — LLM Analyst</div>'
        '<div style="color:#8b949e;font-size:0.9em;max-width:440px;line-height:1.6;">'
        'Paste an enriched JSON log in the sidebar and click '
        '<b style="color:#c9d1d9;">▶ RUN ANALYSIS</b> to generate a structured threat report '
        'with MITRE ATT&amp;CK mapping and interactive SOC Copilot.</div></div>',
        unsafe_allow_html=True,
    )
    st.stop()

report = st.session_state.report
elog   = st.session_state.enriched_log

# ─── ROW 1 — METRIC CARDS ─────────────────────────────────────────────────────
c1, c2, c3, c4 = st.columns(4)

with c1:
    sev  = report.get("severity", "UNKNOWN")
    body = f'<div style="margin-top:4px;">{severity_badge(sev)}</div>'
    st.markdown(metric_card_html("SEVERITY", body), unsafe_allow_html=True)

with c2:
    conf = float(report.get("analyst_confidence", 0.0))
    st.markdown(metric_card_html("ANALYST CONFIDENCE", confidence_bar(conf)), unsafe_allow_html=True)

with c3:
    risk = float(elog.get("risk_score", 0.0))
    rc   = "#ff4444" if risk > 0.8 else ("#ffd700" if risk > 0.5 else "#3fb950")
    body = (
        f'<div style="font-size:2.2em;font-weight:800;color:{rc};'
        f'font-family:\'JetBrains Mono\',monospace;">{risk:.2f}</div>'
    )
    st.markdown(metric_card_html("RISK SCORE (Agent 5)", body), unsafe_allow_html=True)

with c4:
    needs_review = bool(report.get("requires_human_review", False))
    if needs_review:
        body = '<div style="font-size:1em;font-weight:700;color:#e36209;margin-top:4px;">⚠️ REQUIRED</div>'
    else:
        body = '<div style="font-size:1em;font-weight:700;color:#3fb950;margin-top:4px;">✅ NOT REQUIRED</div>'
    st.markdown(metric_card_html("HUMAN REVIEW", body), unsafe_allow_html=True)

st.markdown("<div style='margin-top:8px;'></div>", unsafe_allow_html=True)

# ─── HUMAN REVIEW BANNER ──────────────────────────────────────────────────────
if report.get("requires_human_review"):
    reason = report.get("review_reason") or "Manual review required."
    st.markdown(
        f'<div style="border:1px solid #e36209;background:#1a0f00;border-radius:8px;'
        f'padding:14px 20px;margin-bottom:16px;">'
        f'<span style="color:#e36209;font-weight:700;font-family:\'JetBrains Mono\',monospace;'
        f'font-size:0.85em;">⚠️ HUMAN REVIEW REQUIRED — </span>'
        f'<span style="color:#c9d1d9;font-size:0.9em;">{reason}</span></div>',
        unsafe_allow_html=True,
    )

# ─── ROW 2 — LEFT / RIGHT ─────────────────────────────────────────────────────
left, right = st.columns([3, 2])

# ── LEFT COLUMN ───────────────────────────────────────────────────────────────
with left:
    # Attack Classification
    atk       = report.get("attack_classification", {})
    primary   = atk.get("primary", "Unknown")
    secondary = atk.get("secondary")
    atk_conf  = float(atk.get("confidence", 0.0))

    sec_html = ""
    if secondary:
        sec_html = (
            f'<div style="color:#8b949e;font-size:0.85em;margin-top:4px;">'
            f'Secondary: <span style="color:#c9d1d9;">{secondary}</span></div>'
        )
    atk_body = (
        f'<div style="font-size:1.4em;font-weight:800;color:#c9d1d9;margin-bottom:8px;">'
        f'{primary}</div>{sec_html}'
        f'<div style="margin-top:12px;">{confidence_bar(atk_conf)}</div>'
    )
    st.markdown(card("Attack Classification", atk_body), unsafe_allow_html=True)

    # MITRE ATT&CK Mapping
    mitre  = report.get("mitre_mapping", {})
    tid    = mitre.get("technique_id", "")
    tname  = mitre.get("technique_name", "")
    tactic = mitre.get("tactic", "")
    kcp    = mitre.get("kill_chain_phase", "")
    sub    = mitre.get("sub_technique")

    sub_html = ""
    if sub:
        sub_html = (
            f'<div style="margin-top:8px;">'
            f'<span style="color:#8b949e;font-size:0.8em;font-family:\'JetBrains Mono\',monospace;">'
            f'Sub-technique: </span>'
            f'<span style="color:#c9d1d9;font-size:0.85em;">{sub}</span></div>'
        )

    mitre_body = (
        f'<span style="background:#2d1b00;color:#e36209;padding:3px 10px;border-radius:4px;'
        f'font-family:\'JetBrains Mono\',monospace;font-weight:700;font-size:0.9em;">{tid}</span>'
        f'<div style="font-size:1.05em;font-weight:600;color:#c9d1d9;margin-top:10px;">{tname}</div>'
        f'<div style="margin-top:8px;display:flex;gap:24px;flex-wrap:wrap;">'
        f'<div><span style="color:#8b949e;font-size:0.78em;font-family:\'JetBrains Mono\',monospace;">'
        f'TACTIC </span><span style="color:#58a6ff;font-size:0.85em;">{tactic}</span></div>'
        f'<div><span style="color:#8b949e;font-size:0.78em;font-family:\'JetBrains Mono\',monospace;">'
        f'KILL CHAIN </span><span style="color:#58a6ff;font-size:0.85em;">{kcp}</span></div>'
        f'</div>{sub_html}'
    )
    st.markdown(card("MITRE ATT&CK Mapping", mitre_body), unsafe_allow_html=True)

    # Threat Narrative
    narrative      = report.get("threat_narrative", "")
    narrative_body = (
        f'<div style="color:#c9d1d9;line-height:1.7;font-size:0.92em;">{narrative}</div>'
    )
    st.markdown(card("Threat Narrative", narrative_body), unsafe_allow_html=True)

# ── RIGHT COLUMN ──────────────────────────────────────────────────────────────
with right:
    # Dark Web Hit
    if elog.get("dark_web_hit"):
        dw_details = elog.get("dark_web_details") or "No additional details."
        dw_body = (
            f'<div style="color:#ff4444;font-weight:700;margin-bottom:8px;'
            f'font-size:0.85em;font-family:\'JetBrains Mono\',monospace;">'
            f'⚠ THREAT INTELLIGENCE MATCH</div>'
            f'<div style="color:#c9d1d9;font-size:0.88em;line-height:1.6;">{dw_details}</div>'
        )
        st.markdown(card("🌑 Dark Web Hit", dw_body, border_color="#ff4444"), unsafe_allow_html=True)

    # Severity Justification
    justifications = report.get("severity_justification", [])
    bullets = "".join(
        f'<li style="margin-bottom:8px;line-height:1.5;color:#c9d1d9;font-size:0.88em;">{j}</li>'
        for j in justifications[:3]
    )
    sj_body = f'<ul style="padding-left:20px;margin:0;">{bullets}</ul>'
    st.markdown(card("Severity Justification", sj_body), unsafe_allow_html=True)

    # Recommended Actions
    actions = report.get("recommended_actions", {})
    imm     = actions.get("immediate", "")
    short   = actions.get("short_term", "")
    inv     = actions.get("investigative", "")

    actions_body = (
        action_row("⚡", "IMMEDIATE (<5 min)",   imm,   "#ff4444") +
        action_row("⏱", "SHORT-TERM (<1 hour)", short, "#ffd700") +
        action_row("🔍", "INVESTIGATIVE",         inv,   "#58a6ff")
    )
    st.markdown(card("Recommended Actions", actions_body), unsafe_allow_html=True)

# ─── SOC COPILOT ──────────────────────────────────────────────────────────────
st.markdown("---")
st.markdown(
    '<div style="font-size:1.2em;font-weight:800;color:#c9d1d9;margin-bottom:4px;">'
    '🤖 SOC Copilot — Interactive Analysis</div>'
    '<div style="font-family:\'JetBrains Mono\',monospace;font-size:0.78em;color:#8b949e;'
    'margin-bottom:20px;">'
    'Ask follow-up questions about this alert. The Copilot remembers your conversation.</div>',
    unsafe_allow_html=True,
)

# Render chat history
for msg in st.session_state.chat_history:
    st.markdown(chat_bubble(msg["role"], msg["content"]), unsafe_allow_html=True)

# Suggested questions (only when history is empty)
if not st.session_state.chat_history:
    suggested = [
        "Pourquoi cette alerte est CRITICAL ?",
        "Quels systèmes dois-je vérifier en priorité ?",
        "Ce pattern ressemble à quel groupe APT ?",
    ]
    sq1, sq2, sq3 = st.columns(3)
    for col, question in zip([sq1, sq2, sq3], suggested):
        with col:
            if st.button(question, use_container_width=True, key=f"sq_{question[:25]}"):
                st.session_state.chat_history.append({"role": "user", "content": question})
                with st.spinner("Copilot thinking..."):
                    answer = st.session_state.copilot.ask(question)
                st.session_state.chat_history.append({"role": "assistant", "content": answer})
                st.rerun()

# Input row
inp_col, send_col = st.columns([5, 1])
with inp_col:
    user_question = st.text_input(
        label="copilot_text_input",
        placeholder="Ask the Copilot about this alert...",
        key="copilot_input",
        label_visibility="collapsed",
    )
with send_col:
    send_clicked = st.button("SEND", use_container_width=True, key="copilot_send")

if send_clicked and user_question.strip():
    q = user_question.strip()
    st.session_state.chat_history.append({"role": "user", "content": q})
    with st.spinner("Copilot thinking..."):
        answer = st.session_state.copilot.ask(q)
    st.session_state.chat_history.append({"role": "assistant", "content": answer})
    st.rerun()

# Reset button
if st.session_state.chat_history:
    if st.button("🗑 Reset conversation", key="copilot_reset"):
        st.session_state.chat_history = []
        st.session_state.copilot.reset_session()
        st.rerun()

# ─── RAW JSON EXPANDER ────────────────────────────────────────────────────────
st.markdown("<div style='margin-top:24px;'></div>", unsafe_allow_html=True)
with st.expander("📄 View raw JSON report"):
    st.json(report)

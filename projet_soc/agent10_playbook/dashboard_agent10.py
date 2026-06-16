"""
Agent 10 — Incident Response Playbook Generator Dashboard
Contribution C6 — Alexsys SOC Platform
"""

import io
import json
import sys
import zipfile
from collections import defaultdict
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).parent))
from playbook_generator import PlaybookGenerator

# ---------------------------------------------------------------------------
# Page config
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="SOC Agent 10 — Playbook",
    page_icon="📋",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# Sample report (default for paste mode)
# ---------------------------------------------------------------------------
SAMPLE_AGENT6_REPORT = {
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
    "threat_narrative": "Repeated RDP login failures from a Dark Web-listed IP at 2AM targeting admin account.",
    "severity": "CRITICAL",
    "severity_justification": [
        "IP found in BreachForums Dark Web dump",
        "47 connection attempts in 1 hour",
        "Off-hours access at 02:14 AM",
    ],
    "recommended_actions": {
        "immediate": "Block IP 185.220.101.45 at perimeter firewall",
        "short_term": "Force password reset for admin_martinez",
        "investigative": "Review all RDP sessions from AS60068 subnet",
    },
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
        "dark_web_details": "IP in BreachForums dump 2024-11-12",
        "ueba_anomaly": True,
        "ueba_deviation_score": 3.7,
        "geo_location": {"country": "Russia", "city": "Moscow", "asn": "AS60068"},
        "connection_frequency": 47,
        "failed_logins_1h": 15,
    },
}

# ---------------------------------------------------------------------------
# CSS — dark SOC theme
# ---------------------------------------------------------------------------
st.markdown("""
<link href="https://fonts.googleapis.com/css2?family=Syne:wght@400;600;700;800&family=JetBrains+Mono:wght@400;500;700&display=swap" rel="stylesheet">
<style>
    /* ── Base ── */
    html, body, [class*="css"] {
        font-family: 'Syne', sans-serif;
        background-color: #080c14;
        color: #c9d1d9;
    }
    .main .block-container {
        background-color: #080c14;
        padding-top: 1.5rem;
        padding-bottom: 3rem;
    }
    /* ── Sidebar ── */
    [data-testid="stSidebar"] {
        background-color: #0a0f1a;
        border-right: 1px solid #1e2d40;
    }
    [data-testid="stSidebar"] * { color: #c9d1d9 !important; }
    /* ── Cards ── */
    .pb-card {
        background: #0d1117;
        border: 1px solid #1e2d40;
        border-radius: 8px;
        padding: 14px 16px;
        margin-bottom: 8px;
    }
    .pb-card-title {
        font-family: 'JetBrains Mono', monospace;
        font-size: 11px;
        color: #58a6ff;
        letter-spacing: 2px;
        text-transform: uppercase;
        margin-bottom: 8px;
    }
    /* ── Metric cards ── */
    .metric-card {
        background: #0d1117;
        border: 1px solid #1e2d40;
        border-radius: 8px;
        padding: 16px;
        text-align: center;
    }
    .metric-label {
        font-family: 'JetBrains Mono', monospace;
        font-size: 10px;
        color: #8b949e;
        letter-spacing: 2px;
        text-transform: uppercase;
        margin-bottom: 6px;
    }
    .metric-value {
        font-family: 'JetBrains Mono', monospace;
        font-size: 26px;
        font-weight: 700;
    }
    /* ── Context row ── */
    .context-card {
        background: #0d1117;
        border: 1px solid #1e2d40;
        border-radius: 8px;
        padding: 14px 20px;
        display: flex;
        gap: 32px;
        flex-wrap: wrap;
        margin-bottom: 20px;
    }
    .ctx-item { display: flex; flex-direction: column; }
    .ctx-label {
        font-family: 'JetBrains Mono', monospace;
        font-size: 10px;
        color: #8b949e;
        letter-spacing: 1.5px;
        text-transform: uppercase;
        margin-bottom: 3px;
    }
    .ctx-value {
        font-family: 'JetBrains Mono', monospace;
        font-size: 13px;
        color: #e6edf3;
    }
    /* ── Severity badges ── */
    .badge-critical { color: #ff4444; font-weight: 700; font-family: 'JetBrains Mono',monospace; }
    .badge-high     { color: #ff8c00; font-weight: 700; font-family: 'JetBrains Mono',monospace; }
    .badge-medium   { color: #ffd700; font-weight: 700; font-family: 'JetBrains Mono',monospace; }
    .badge-low      { color: #58a6ff; font-weight: 700; font-family: 'JetBrains Mono',monospace; }
    /* ── Streamlit overrides ── */
    .stButton > button {
        background: #1e2d40;
        border: 1px solid #2d4a6e;
        color: #c9d1d9;
        font-family: 'JetBrains Mono', monospace;
        font-size: 13px;
        border-radius: 6px;
        transition: all 0.2s;
    }
    .stButton > button:hover {
        background: #2d4a6e;
        border-color: #58a6ff;
        color: #ffffff;
    }
    .stTextArea textarea, .stTextInput input {
        background: #0d1117 !important;
        border: 1px solid #1e2d40 !important;
        color: #c9d1d9 !important;
        font-family: 'JetBrains Mono', monospace !important;
        font-size: 12px !important;
    }
    .stSelectbox > div > div {
        background: #0d1117 !important;
        border: 1px solid #1e2d40 !important;
        color: #c9d1d9 !important;
    }
    .stDataFrame { background: #0d1117 !important; }
    .stExpander {
        background: #0d1117 !important;
        border: 1px solid #1e2d40 !important;
        border-radius: 6px !important;
    }
    div[data-testid="stExpander"] summary {
        font-family: 'JetBrains Mono', monospace;
        font-size: 13px;
    }
    .stDownloadButton > button {
        background: #1a3a5c !important;
        border: 1px solid #2d6a9f !important;
        color: #58a6ff !important;
    }
    .stDownloadButton > button:hover {
        background: #2d4a6e !important;
        color: #ffffff !important;
    }
    hr { border-color: #1e2d40; }
    h1, h2, h3, h4 { color: #e6edf3; }
    /* ── Empty state ── */
    .empty-state {
        text-align: center;
        padding: 80px 40px;
        color: #8b949e;
    }
    .empty-state h2 { color: #c9d1d9; font-size: 24px; margin-bottom: 12px; }
    .empty-state p  { font-size: 15px; line-height: 1.6; }
</style>
""", unsafe_allow_html=True)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
SEVERITY_COLOR = {
    "CRITICAL": "#ff4444",
    "HIGH":     "#ff8c00",
    "MEDIUM":   "#ffd700",
    "LOW":      "#58a6ff",
}
PHASE_COLOR = {
    "CONTAIN":     "#ff4444",
    "INVESTIGATE": "#ffd700",
    "REMEDIATE":   "#58a6ff",
    "NOTIFY":      "#a371f7",
}
PHASE_ICON = {
    "CONTAIN":     "🔴",
    "INVESTIGATE": "🟡",
    "REMEDIATE":   "🔵",
    "NOTIFY":      "🟣",
}
URGENCY_DOT = {
    "IMMEDIATE":     "🔴",
    "SHORT_TERM":    "🟡",
    "INVESTIGATIVE": "🔵",
}
URGENCY_COLOR = {
    "IMMEDIATE":     "#ff4444",
    "SHORT_TERM":    "#ffd700",
    "INVESTIGATIVE": "#58a6ff",
}


def severity_badge(sev: str) -> str:
    cls = f"badge-{sev.lower()}"
    return f'<span class="{cls}">{sev}</span>'


def metric_card(label: str, value: str, color: str = "#58a6ff") -> str:
    return f"""
    <div class="metric-card">
        <div class="metric-label">{label}</div>
        <div class="metric-value" style="color:{color};">{value}</div>
    </div>"""


# ---------------------------------------------------------------------------
# Persistent generator instance in session state
# ---------------------------------------------------------------------------
if "generator" not in st.session_state:
    st.session_state.generator = PlaybookGenerator()

generator: PlaybookGenerator = st.session_state.generator

# ---------------------------------------------------------------------------
# SIDEBAR
# ---------------------------------------------------------------------------
with st.sidebar:
    st.markdown(
        '<div style="font-family:\'Syne\',sans-serif;font-size:20px;font-weight:800;'
        'color:#58a6ff;margin-bottom:2px;">🛡️ SOC Platform</div>',
        unsafe_allow_html=True,
    )
    st.markdown(
        '<div style="font-family:\'JetBrains Mono\',monospace;font-size:11px;'
        'color:#8b949e;letter-spacing:2px;margin-bottom:24px;">AGENT 10 — PLAYBOOK GENERATOR</div>',
        unsafe_allow_html=True,
    )

    mode = st.radio(
        "Mode",
        options=["Single Alert (paste JSON)", "Batch from Agent 6 output (JSONL)"],
        label_visibility="collapsed",
    )

    st.markdown("---")

    if mode == "Single Alert (paste JSON)":
        json_input = st.text_area(
            "Agent 6 Report (JSON)",
            value=json.dumps(SAMPLE_AGENT6_REPORT, indent=2),
            height=320,
            key="json_input",
        )
        if st.button("▶  GENERATE PLAYBOOK", use_container_width=True, key="btn_single"):
            try:
                parsed = json.loads(json_input)
            except json.JSONDecodeError as e:
                st.error(f"Invalid JSON: {e}")
                st.stop()
            with st.spinner("Generating playbook..."):
                playbook = generator.generate(parsed)
            st.session_state.playbook  = playbook
            st.session_state.mode      = "single"
            st.session_state.pop("playbooks", None)
            st.success(f"Playbook {playbook.playbook_id} generated")

    else:  # Batch mode
        jsonl_path = st.text_input(
            "JSONL path",
            value=r"c:\SOC_PROJECT\output\phase6_analyst_reports.jsonl",
            key="jsonl_path",
        )
        severity_filter = st.multiselect(
            "Severity filter",
            options=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            default=["CRITICAL", "HIGH"],
            key="sev_filter",
        )
        if st.button("▶  GENERATE BATCH PLAYBOOKS", use_container_width=True, key="btn_batch"):
            with st.spinner("Processing Agent 6 reports..."):
                playbooks = generator.generate_from_jsonl(jsonl_path, severity_filter)
            if not playbooks:
                st.warning("No reports found for selected severities.")
            else:
                st.session_state.playbooks = playbooks
                st.session_state.mode      = "batch"
                st.session_state.pop("playbook", None)
                st.success(f"{len(playbooks)} playbooks generated")

    st.markdown("---")
    st.markdown(
        '<div style="font-family:\'JetBrains Mono\',monospace;font-size:10px;'
        'color:#3d5a80;text-align:center;margin-top:8px;">'
        'Contribution C6 — Alexsys Solutions © 2025</div>',
        unsafe_allow_html=True,
    )

# ---------------------------------------------------------------------------
# MAIN — empty state
# ---------------------------------------------------------------------------
if "playbook" not in st.session_state and "playbooks" not in st.session_state:
    st.markdown(
        '<div class="empty-state">'
        "<h2>📋 Incident Response Playbook Generator</h2>"
        "<p>Paste an Agent 6 JSON alert in the sidebar and click<br>"
        "<strong>▶ GENERATE PLAYBOOK</strong> to create an automated response playbook.</p>"
        "<p style='margin-top:16px;font-size:13px;color:#3d5a80;'>"
        "Powered by Ollama LLM · MITRE ATT&CK templates · Auto-generated CISO emails</p>"
        "</div>",
        unsafe_allow_html=True,
    )
    st.stop()

# ---------------------------------------------------------------------------
# BATCH MODE
# ---------------------------------------------------------------------------
if st.session_state.get("mode") == "batch" and "playbooks" in st.session_state:
    playbooks = st.session_state.playbooks

    st.markdown("## 📦 Batch Playbook Generation")

    # Summary metrics
    critical_count = sum(1 for pb in playbooks if pb.severity == "CRITICAL")
    high_count     = sum(1 for pb in playbooks if pb.severity == "HIGH")
    avg_time       = int(sum(pb.estimated_total_minutes for pb in playbooks) / len(playbooks)) if playbooks else 0

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.markdown(metric_card("TOTAL PLAYBOOKS", str(len(playbooks)), "#58a6ff"), unsafe_allow_html=True)
    with c2:
        st.markdown(metric_card("CRITICAL", str(critical_count), "#ff4444"), unsafe_allow_html=True)
    with c3:
        st.markdown(metric_card("HIGH", str(high_count), "#ff8c00"), unsafe_allow_html=True)
    with c4:
        st.markdown(metric_card("AVG TIME", f"{avg_time} min", "#a371f7"), unsafe_allow_html=True)

    st.markdown("---")

    # Playbooks table
    table_data = [
        {
            "Playbook ID":  pb.playbook_id,
            "Severity":     pb.severity,
            "Attack":       pb.attack_classification,
            "MITRE":        pb.mitre_technique_id,
            "User":         pb.user_id,
            "IP":           pb.ip_source,
            "Steps":        pb.total_steps,
            "Est. Time":    f"{pb.estimated_total_minutes} min",
        }
        for pb in playbooks
    ]
    df = pd.DataFrame(table_data)
    st.dataframe(df, use_container_width=True, hide_index=True)

    st.markdown("---")

    # Click to view individual playbook
    col_sel, col_exp = st.columns([3, 1])
    with col_sel:
        selected_id = st.selectbox(
            "View playbook details:",
            options=[pb.playbook_id for pb in playbooks],
            key="batch_select",
        )
    with col_exp:
        st.markdown("<br>", unsafe_allow_html=True)
        if st.button("Open →", use_container_width=True, key="btn_open"):
            selected = next(pb for pb in playbooks if pb.playbook_id == selected_id)
            st.session_state.playbook = selected
            st.session_state.mode     = "single"
            st.rerun()

    st.markdown("---")

    # Batch export
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w") as zf:
        for pb in playbooks:
            zf.writestr(f"{pb.playbook_id}.md",
                        generator._to_markdown(pb))
            zf.writestr(f"{pb.playbook_id}.json",
                        json.dumps(asdict(pb), indent=2, default=str))
    zip_buffer.seek(0)

    st.download_button(
        "⬇ Download All Playbooks (ZIP)",
        data=zip_buffer.getvalue(),
        file_name=f"playbooks_batch_{datetime.now().strftime('%Y%m%d_%H%M%S')}.zip",
        mime="application/zip",
        use_container_width=True,
    )
    st.stop()

# ---------------------------------------------------------------------------
# SINGLE MODE
# ---------------------------------------------------------------------------
playbook = st.session_state.playbook

# ── Header ──────────────────────────────────────────────────────────────────
st.markdown(
    f'<h2 style="color:#e6edf3;margin-bottom:4px;">📋 {playbook.playbook_id} — {playbook.attack_classification}</h2>',
    unsafe_allow_html=True,
)

sev_color  = SEVERITY_COLOR.get(playbook.severity, "#8b949e")
c1, c2, c3, c4 = st.columns(4)
with c1:
    st.markdown(
        metric_card("SEVERITY", playbook.severity, sev_color),
        unsafe_allow_html=True,
    )
with c2:
    st.markdown(
        metric_card("ESTIMATED TIME", f"{playbook.estimated_total_minutes} min", "#58a6ff"),
        unsafe_allow_html=True,
    )
with c3:
    st.markdown(
        metric_card("TOTAL STEPS", str(playbook.total_steps), "#58a6ff"),
        unsafe_allow_html=True,
    )
with c4:
    st.markdown(
        metric_card("MITRE", playbook.mitre_technique_id or "—", "#e36209"),
        unsafe_allow_html=True,
    )

st.markdown("<br>", unsafe_allow_html=True)

# Alert context row
dw_color = "#ff4444" if playbook.dark_web_hit else "#3fb950"
dw_text  = "YES ⚠️"  if playbook.dark_web_hit else "NO ✓"
st.markdown(
    f'<div class="context-card">'
    f'  <div class="ctx-item"><div class="ctx-label">IP SOURCE</div><div class="ctx-value" style="color:#ff4444;">{playbook.ip_source}</div></div>'
    f'  <div class="ctx-item"><div class="ctx-label">USER</div><div class="ctx-value">{playbook.user_id}</div></div>'
    f'  <div class="ctx-item"><div class="ctx-label">HOSTNAME</div><div class="ctx-value">{playbook.hostname}</div></div>'
    f'  <div class="ctx-item"><div class="ctx-label">RISK SCORE</div><div class="ctx-value" style="color:{sev_color};">{playbook.risk_score:.2f}</div></div>'
    f'  <div class="ctx-item"><div class="ctx-label">DARK WEB</div><div class="ctx-value" style="color:{dw_color};">{dw_text}</div></div>'
    f'  <div class="ctx-item"><div class="ctx-label">TACTIC</div><div class="ctx-value" style="color:#a371f7;">{playbook.mitre_tactic}</div></div>'
    f'  <div class="ctx-item"><div class="ctx-label">TECHNIQUE</div><div class="ctx-value" style="color:#e36209;">{playbook.mitre_technique_name}</div></div>'
    f'</div>',
    unsafe_allow_html=True,
)

# Executive summary
st.markdown(
    f'<div class="pb-card">'
    f'<div class="pb-card-title">EXECUTIVE SUMMARY</div>'
    f'<div style="font-size:15px;line-height:1.6;color:#c9d1d9;">{playbook.executive_summary}</div>'
    f'</div>',
    unsafe_allow_html=True,
)

# ── Response Steps ──────────────────────────────────────────────────────────
st.markdown("### ⚡ Response Steps")

# Group steps by phase preserving order
phase_order = ["CONTAIN", "INVESTIGATE", "REMEDIATE", "NOTIFY"]
by_phase: dict = defaultdict(list)
extra_phases   = []
for s in playbook.steps:
    by_phase[s.phase].append(s)
    if s.phase not in phase_order and s.phase not in extra_phases:
        extra_phases.append(s.phase)

for phase in phase_order + extra_phases:
    if phase not in by_phase:
        continue
    color = PHASE_COLOR.get(phase, "#8b949e")
    icon  = PHASE_ICON.get(phase, "⚪")
    st.markdown(
        f'<div style="border-left:4px solid {color};padding-left:12px;margin:20px 0 10px;">'
        f'<span style="font-family:\'JetBrains Mono\',monospace;font-size:11px;'
        f'color:{color};letter-spacing:2px;">{icon} PHASE: {phase}</span>'
        f'</div>',
        unsafe_allow_html=True,
    )

    for step in by_phase[phase]:
        urgency_dot   = URGENCY_DOT.get(step.urgency, "⚪")
        urgency_color = URGENCY_COLOR.get(step.urgency, "#8b949e")

        with st.expander(
            f"Step {step.step_number} — {step.title}  {urgency_dot}  {step.estimated_minutes} min",
            expanded=(step.urgency == "IMMEDIATE"),
        ):
            col_main, col_meta = st.columns([3, 1])
            with col_main:
                st.markdown(f"**Why:** {step.description}")
                st.markdown("**Command:**")
                st.code(step.command, language="powershell")
                st.markdown(f"**Expected:** `{step.expected_output}`")
            with col_meta:
                st.markdown(
                    f'<div class="pb-card">'
                    f'  <div style="font-size:11px;color:#8b949e;margin-bottom:4px;">TOOL</div>'
                    f'  <div style="font-size:13px;color:#c9d1d9;">{step.tool}</div>'
                    f'  <div style="font-size:11px;color:#8b949e;margin-top:8px;margin-bottom:4px;">URGENCY</div>'
                    f'  <div style="color:{urgency_color};font-family:\'JetBrains Mono\',monospace;font-size:12px;font-weight:700;">{step.urgency}</div>'
                    f'  <div style="font-size:11px;color:#8b949e;margin-top:8px;margin-bottom:4px;">MITRE</div>'
                    f'  <div style="font-size:11px;color:#e36209;">{step.mitre_reference or "—"}</div>'
                    f'</div>',
                    unsafe_allow_html=True,
                )

# ── Communications ──────────────────────────────────────────────────────────
st.markdown("---")
st.markdown("### 📧 Auto-Generated Communications")

col_email, col_ticket = st.columns(2)

with col_email:
    st.markdown('<div class="pb-card-title">CISO NOTIFICATION EMAIL</div>', unsafe_allow_html=True)
    st.text_area(
        "ciso_email",
        value=playbook.ciso_email_template,
        height=200,
        label_visibility="collapsed",
        key="ciso_email_area",
    )
    st.button("📋 Copy Email", key="copy_email")

with col_ticket:
    st.markdown('<div class="pb-card-title">ITSM TICKET (ServiceNow / Jira)</div>', unsafe_allow_html=True)
    st.text_area(
        "ticket",
        value=playbook.ticket_summary,
        height=100,
        label_visibility="collapsed",
        key="ticket_area",
    )
    priority = "P1" if playbook.severity == "CRITICAL" else "P2"
    st.markdown(f"**Priority:** {priority}")
    st.markdown(f"**Assigned to:** {playbook.analyst_assigned}")
    st.markdown(f"**LLM Confidence:** {playbook.llm_confidence:.0%}")

# ── Export ──────────────────────────────────────────────────────────────────
st.markdown("---")
st.markdown("### ⬇ Export Playbook")

col_json, col_md, col_hint = st.columns(3)

with col_json:
    json_content = json.dumps(asdict(playbook), indent=2, default=str)
    st.download_button(
        "⬇ JSON",
        json_content,
        f"{playbook.playbook_id}.json",
        "application/json",
        use_container_width=True,
        key="dl_json",
    )

with col_md:
    md_content = generator._to_markdown(playbook)
    st.download_button(
        "⬇ Markdown",
        md_content,
        f"{playbook.playbook_id}.md",
        "text/markdown",
        use_container_width=True,
        key="dl_md",
    )

with col_hint:
    st.info("💡 To export PDF: open the .md file and print to PDF from your browser")

# Back to batch button (if coming from batch mode)
if "playbooks" in st.session_state:
    st.markdown("---")
    if st.button("← Back to Batch View", key="back_batch"):
        st.session_state.mode = "batch"
        st.session_state.pop("playbook", None)
        st.rerun()

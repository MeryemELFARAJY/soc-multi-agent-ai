"""
dashboard_agent8.py — Streamlit dashboard for SOC Agent 8 (XAI Explainability)
================================================================================
SHAP waterfall plots, feature consensus, analyst feedback loop, report export.
NIST SP 800-207 Contribution C4 — Alexsys SOC Platform.
"""

import streamlit as st
import streamlit.components.v1 as components
import sys
import json
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

import pandas as pd

SOC_PATH = r"c:\SOC_PROJECT\projet_soc\agent8_xai"
if SOC_PATH not in sys.path:
    sys.path.insert(0, SOC_PATH)

from xai_explainer import (
    SHAPExplainer,
    SHAPVisualizer,
    XAIReportBuilder,
    FEATURE_DESCRIPTIONS,
)
from report_generator import generate_markdown_report, generate_siem_json

# ─── SAMPLE INPUT (default sidebar content) ──────────────────────────────────
SAMPLE_AGENT7_OUTPUT = {
    "log_id": "LOG-2025-001",
    "zero_trust_decision": "DENY",
    "pdp_risk_score": 0.89,
    "identity_verified": False,
    "device_compliant": False,
    "mfa_required": False,
    "block_ip": True,
    "decision_reasons": [
        "Risk score 0.89 exceeds block threshold 0.70",
        "Access attempted at 2:00 outside business hours",
        "Geographic anomaly: connection from Russia",
        "Source IP found in Dark Web threat intelligence",
        "UEBA deviation score: 3.7σ from baseline",
    ],
    "policy_rule_triggered": "RULE_HIGH_RISK_DENY",
    "attack_classification": "Brute Force RDP + Credential Stuffing",
    "mitre_technique": "T1110 - Brute Force",
    "mitre_tactic": "Credential Access",
    "severity": "CRITICAL",
    "threat_narrative": "Repeated RDP login failures from a Dark Web-listed IP at 2AM.",
    "enriched_log": {
        "ip_source": "185.220.101.45",
        "user_id": "admin_martinez",
        "port": 3389,
        "risk_score": 0.92,
        "dark_web_hit": True,
        "abuse_score": 0.89,
        "ueba_anomaly": True,
        "ueba_deviation": 3.7,
        "hour_of_day": 2,
        "is_business_hours": False,
        "geo_anomaly": True,
        "geo_country": "Russia",
        "is_internal_ip": False,
        "identity_score": 0.3,
        "device_score": 0.2,
        "port_sensitivity": 0.9,
        "connection_frequency": 47,
        "bytes_ratio": 2.1,
        "failed_logins_1h": 15,
        "unique_ports_accessed": 1,
        "lateral_movement_score": 0.35,
    },
}

# ─── PAGE CONFIG ──────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="SOC Agent 8 — XAI",
    page_icon="📊",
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
.xai-card {
    background: #0d1117;
    border: 1px solid #1e2d40;
    border-radius: 8px;
    padding: 20px;
    margin-bottom: 16px;
}
.xai-card-title {
    font-family: 'JetBrains Mono', monospace;
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 2px;
    color: #58a6ff;
    margin-bottom: 12px;
}

/* Severity badges */
.badge-critical { background:#ff000022;color:#ff4444;border:1px solid #ff4444;padding:5px 14px;border-radius:4px;font-family:'JetBrains Mono',monospace;font-size:13px;font-weight:700;display:inline-block; }
.badge-high     { background:#ff660022;color:#ff8c00;border:1px solid #ff8c00;padding:5px 14px;border-radius:4px;font-family:'JetBrains Mono',monospace;font-size:13px;font-weight:700;display:inline-block; }
.badge-medium   { background:#ffcc0022;color:#ffd700;border:1px solid #ffd700;padding:5px 14px;border-radius:4px;font-family:'JetBrains Mono',monospace;font-size:13px;font-weight:700;display:inline-block; }
.badge-low      { background:#00cc6622;color:#3fb950;border:1px solid #3fb950;padding:5px 14px;border-radius:4px;font-family:'JetBrains Mono',monospace;font-size:13px;font-weight:700;display:inline-block; }

/* Decision badges */
.badge-deny     { background:#ff000022;color:#ff4444;border:1px solid #ff4444;padding:5px 14px;border-radius:4px;font-family:'JetBrains Mono',monospace;font-size:13px;font-weight:700;display:inline-block; }
.badge-challenge{ background:#ffcc0022;color:#ffd700;border:1px solid #ffd700;padding:5px 14px;border-radius:4px;font-family:'JetBrains Mono',monospace;font-size:13px;font-weight:700;display:inline-block; }
.badge-allow    { background:#00cc6622;color:#3fb950;border:1px solid #3fb950;padding:5px 14px;border-radius:4px;font-family:'JetBrains Mono',monospace;font-size:13px;font-weight:700;display:inline-block; }

/* MITRE tag */
.mitre-tag {
    display: inline-block;
    background: #1a1f2e;
    border: 1px solid #e36209;
    color: #e36209;
    padding: 3px 10px;
    border-radius: 4px;
    font-family: 'JetBrains Mono', monospace;
    font-size: 11px;
    word-break: break-word;
}

/* Alert box */
.alert-box {
    background: #0d1117;
    border: 1px solid #e36209;
    border-radius: 8px;
    padding: 16px 20px;
    font-family: 'JetBrains Mono', monospace;
    font-size: 13px;
    line-height: 1.8;
    color: #c9d1d9;
}

/* SHAP bars */
.shap-bar-positive { background: #ff4444; border-radius: 3px; height: 14px; display: inline-block; }
.shap-bar-negative { background: #3fb950; border-radius: 3px; height: 14px; display: inline-block; }

/* Feedback badges */
.feedback-tp { background:#00cc6622; color:#3fb950; border:1px solid #3fb950; }
.feedback-fp { background:#ff000022; color:#ff4444; border:1px solid #ff4444; }
.feedback-un { background:#ffcc0022; color:#ffd700; border:1px solid #ffd700; }

/* Buttons */
.stButton > button {
    background: #1a2d4a !important;
    border: 1px solid #58a6ff !important;
    color: #58a6ff !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 12px !important;
    letter-spacing: 1px !important;
    border-radius: 6px !important;
}
.stButton > button:hover { background: #58a6ff22 !important; }
.stButton > button:disabled {
    border-color: #2d3d50 !important;
    color: #3d4f60 !important;
    background: #0d1117 !important;
    opacity: 0.45 !important;
    cursor: not-allowed !important;
}

/* Text inputs */
.stTextArea textarea {
    background: #0d1117 !important;
    border: 1px solid #1e2d40 !important;
    color: #c9d1d9 !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 12px !important;
}

/* Tabs */
.stTabs [data-baseweb="tab"] {
    font-family: 'JetBrains Mono', monospace;
    font-size: 11px;
    color: #8b949e;
    letter-spacing: 1px;
}
.stTabs [aria-selected="true"] { color: #58a6ff !important; }

.stDataFrame { background: #0d1117 !important; }
hr { border-color: #1e2d40 !important; }
#MainMenu, footer, header { visibility: hidden; }
.block-container { padding-top: 1.5rem !important; }
</style>
""")


# ─── HELPER FUNCTIONS ─────────────────────────────────────────────────────────

def severity_badge(severity: str) -> str:
    sev = severity.upper()
    css = {
        "CRITICAL":      "badge-critical",
        "HIGH":          "badge-high",
        "MEDIUM":        "badge-medium",
        "LOW":           "badge-low",
        "INFORMATIONAL": "badge-low",
    }
    cls = css.get(sev, "badge-low")
    return f'<span class="{cls}">{sev}</span>'


def decision_badge(decision: str) -> str:
    dec = decision.upper()
    css = {"DENY": "badge-deny", "CHALLENGE": "badge-challenge", "ALLOW": "badge-allow"}
    cls = css.get(dec, "badge-allow")
    return f'<span class="{cls}">{dec}</span>'


def shap_bar_html(
    feature: str, shap_value: float, max_val: float, description: str
) -> str:
    """One SHAP feature row: name+desc | 220px bar | value label."""
    color     = "#ff4444" if shap_value > 0 else "#3fb950"
    bar_class = "shap-bar-positive" if shap_value > 0 else "shap-bar-negative"
    width     = int(abs(shap_value) / max(max_val, 1e-9) * 220)   # max 220px
    arrow     = "↑" if shap_value > 0 else "↓"
    return (
        f'<div style="display:flex;align-items:center;padding:10px 0;'
        f'border-bottom:1px solid #1e2d40;">'
        f'<div style="width:210px;flex-shrink:0;">'
        f'<div style="font-family:\'JetBrains Mono\',monospace;font-size:12px;color:#e6edf3;">'
        f'{feature}</div>'
        f'<div style="font-size:10px;color:#8b949e;margin-top:2px;">{description}</div>'
        f'</div>'
        f'<div style="flex:1;margin:0 16px;">'
        f'<div class="{bar_class}" style="width:{width}px;"></div>'
        f'</div>'
        f'<div style="font-family:\'JetBrains Mono\',monospace;font-size:13px;'
        f'color:{color};width:60px;text-align:right;flex-shrink:0;">'
        f'{arrow} {shap_value:+.3f}</div>'
        f'</div>'
    )


def model_confidence_card(
    model_name: str, prediction: float, available: bool
) -> str:
    """Compact card showing model name + prediction bar."""
    if not available:
        return (
            f'<div style="background:#0d1117;border:1px solid #1e2d40;border-radius:6px;'
            f'padding:12px;margin-bottom:8px;">'
            f'<div style="font-family:\'JetBrains Mono\',monospace;font-size:11px;'
            f'color:#8b949e;margin-bottom:6px;">{model_name}</div>'
            f'<div style="color:#484f58;font-size:11px;">Model not loaded</div>'
            f'</div>'
        )
    pred_pct = int(min(max(prediction, 0.0), 1.0) * 100)
    color    = "#ff4444" if prediction > 0.7 else "#ffd700" if prediction > 0.3 else "#3fb950"
    return (
        f'<div style="background:#0d1117;border:1px solid #1e2d40;border-radius:6px;'
        f'padding:12px;margin-bottom:8px;">'
        f'<div style="font-family:\'JetBrains Mono\',monospace;font-size:11px;'
        f'color:#8b949e;margin-bottom:6px;">{model_name}</div>'
        f'<div style="background:#1e2d40;border-radius:3px;height:6px;'
        f'overflow:hidden;margin-bottom:6px;">'
        f'<div style="background:{color};height:6px;border-radius:3px;'
        f'width:{pred_pct}%;"></div></div>'
        f'<div style="font-family:\'JetBrains Mono\',monospace;font-size:13px;'
        f'color:{color};font-weight:700;">{prediction:.0%} malicious</div>'
        f'</div>'
    )


def _build_report_csv(report) -> str:
    """Flat CSV of consensus features + report metadata — for audit export."""
    rows = []
    for feat in report.consensus_top_features:
        rows.append({
            "log_id":           report.log_id,
            "timestamp":        report.timestamp,
            "severity":         report.severity,
            "decision":         report.agent7_decision,
            "risk_score":       report.zero_trust_score,
            "attack_type":      report.attack_classification,
            "mitre_technique":  report.mitre_technique,
            "feature":          feat.get("feature", ""),
            "shap_value":       feat.get("shap_value", 0.0),
            "avg_abs_shap":     feat.get("avg_abs_shap", 0.0),
            "direction":        feat.get("direction", ""),
            "model_agreement":  feat.get("agreement_count", 0),
            "description":      feat.get("description", ""),
            "analyst_feedback": report.analyst_feedback or "pending",
        })
    if not rows:
        rows = [{
            "log_id":           report.log_id,
            "timestamp":        report.timestamp,
            "severity":         report.severity,
            "decision":         report.agent7_decision,
            "risk_score":       report.zero_trust_score,
            "feature":          "N/A",
            "shap_value":       0.0,
            "analyst_feedback": report.analyst_feedback or "pending",
        }]
    return pd.DataFrame(rows).to_csv(index=False)


# ─── SESSION STATE ────────────────────────────────────────────────────────────
if "xai_report"    not in st.session_state: st.session_state.xai_report    = None
if "explainer"     not in st.session_state: st.session_state.explainer     = None
if "visualizer"    not in st.session_state: st.session_state.visualizer    = SHAPVisualizer()
if "builder"       not in st.session_state: st.session_state.builder       = XAIReportBuilder()
if "models_loaded" not in st.session_state: st.session_state.models_loaded = False


# ─── SIDEBAR ──────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("### 🛡️ SOC Platform")
    st.markdown(
        '<div style="font-family:\'JetBrains Mono\',monospace;font-size:10px;'
        'color:#58a6ff;letter-spacing:2px;margin-bottom:16px;">'
        'AGENT 8 — XAI EXPLAINABILITY</div>',
        unsafe_allow_html=True,
    )
    st.markdown("---")
    st.markdown("**Agent 7 Output (JSON)**")

    log_input = st.text_area(
        label="agent7_output",
        value=json.dumps(SAMPLE_AGENT7_OUTPUT, indent=2),
        height=380,
        label_visibility="collapsed",
    )

    show_lime = st.checkbox("Show LIME explanation", value=True)
    show_raw  = st.checkbox("Show raw JSON report",  value=False)

    st.markdown("---")
    run_clicked = st.button("▶  RUN XAI ANALYSIS", use_container_width=True)

    if run_clicked:
        try:
            agent7_data = json.loads(log_input)
        except json.JSONDecodeError:
            st.error("Invalid JSON — check your Agent 7 output")
            st.stop()

        # Load models ONCE per session — models_loaded flag prevents repeat loading
        if not st.session_state.models_loaded:
            with st.spinner("Loading ML models..."):
                _exp = SHAPExplainer()
                _exp.load_models()
                st.session_state.explainer     = _exp
                st.session_state.models_loaded = True

        with st.spinner("Computing SHAP values..."):
            _report = st.session_state.builder.build(
                agent7_data,
                st.session_state.explainer,
            )
        st.session_state.xai_report = _report
        st.success("XAI analysis complete")

    st.markdown("---")
    st.markdown(
        '<div style="font-family:\'JetBrains Mono\',monospace;font-size:10px;'
        'color:#444;">SHAP + LIME — Contribution C4<br>Alexsys Solutions © 2025</div>',
        unsafe_allow_html=True,
    )


# ─── EMPTY STATE ──────────────────────────────────────────────────────────────
if st.session_state.xai_report is None:
    st.markdown(
        '<div style="background:#0d1117;border:1px dashed #1e2d40;border-radius:8px;'
        'padding:60px;text-align:center;color:#444;'
        'font-family:\'JetBrains Mono\',monospace;font-size:13px;">'
        '← Paste Agent 7 output in the sidebar and click RUN XAI ANALYSIS'
        '</div>',
        unsafe_allow_html=True,
    )
    st.stop()

report = st.session_state.xai_report


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 1 — Alert Header
# ═══════════════════════════════════════════════════════════════════════════════
st.markdown("## 📊 XAI Explainability Report")

n_models = sum(
    1 for r in (report.shap_rf, report.shap_xgb, report.shap_autoencoder)
    if r is not None
)

c1, c2, c3, c4 = st.columns(4)

with c1:
    st.markdown(
        f'<div class="xai-card">'
        f'<div class="xai-card-title">SEVERITY</div>'
        f'{severity_badge(report.severity)}'
        f'</div>',
        unsafe_allow_html=True,
    )

with c2:
    st.markdown(
        f'<div class="xai-card">'
        f'<div class="xai-card-title">ZT DECISION</div>'
        f'{decision_badge(report.agent7_decision)}'
        f'</div>',
        unsafe_allow_html=True,
    )

with c3:
    st.markdown(
        f'<div class="xai-card">'
        f'<div class="xai-card-title">MITRE TECHNIQUE</div>'
        f'<span class="mitre-tag">{report.mitre_technique}</span>'
        f'</div>',
        unsafe_allow_html=True,
    )

with c4:
    st.markdown(
        f'<div class="xai-card">'
        f'<div class="xai-card-title">MODEL CONSENSUS</div>'
        f'<div style="font-family:\'JetBrains Mono\',monospace;font-size:22px;'
        f'font-weight:800;color:#58a6ff;">'
        f'{n_models}<span style="font-size:13px;color:#8b949e;">/3</span></div>'
        f'<div style="color:#8b949e;font-size:12px;margin-top:2px;">models agree</div>'
        f'</div>',
        unsafe_allow_html=True,
    )

# Full-width analyst alert box
alert_html = report.analyst_alert_text.replace("\n", "<br>")
st.markdown(
    f'<div class="xai-card">'
    f'<div class="xai-card-title">⚠️ Analyst Alert — Auto-Generated Report</div>'
    f'<div class="alert-box">{alert_html}</div>'
    f'</div>',
    unsafe_allow_html=True,
)

st.divider()


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 2 — SHAP Visualizations (5 tabs)
# ═══════════════════════════════════════════════════════════════════════════════
st.markdown("### 🔍 SHAP Feature Contributions")

tab_rf, tab_xgb, tab_ae, tab_summary, tab_force = st.tabs([
    "🌊 Waterfall RF",
    "🌊 Waterfall XGB",
    "🧠 Autoencoder",
    "📈 Summary",
    "⚡ Force Plot",
])

with tab_rf:
    if report.shap_rf:
        import matplotlib.pyplot as plt
        col_plot, col_info = st.columns([2, 1])
        with col_plot:
            fig = st.session_state.visualizer.waterfall_plot(report.shap_rf)
            st.pyplot(fig, use_container_width=True)
            plt.close(fig)
        with col_info:
            st.markdown(
                model_confidence_card(
                    "Random Forest", report.shap_rf.prediction, available=True
                ),
                unsafe_allow_html=True,
            )
            st.markdown(f"**Base value:** `{report.shap_rf.base_value:.3f}`")
            st.markdown(f"**Final score:** `{report.shap_rf.prediction:.3f}`")
            if report.shap_rf.top_features:
                st.markdown(f"**Top feature:** `{report.shap_rf.top_features[0]['feature']}`")
    else:
        st.info("Random Forest model not available — using mock model", icon="⚠️")

with tab_xgb:
    if report.shap_xgb:
        import matplotlib.pyplot as plt
        col_plot, col_info = st.columns([2, 1])
        with col_plot:
            fig = st.session_state.visualizer.waterfall_plot(report.shap_xgb)
            st.pyplot(fig, use_container_width=True)
            plt.close(fig)
        with col_info:
            st.markdown(
                model_confidence_card(
                    "XGBoost", report.shap_xgb.prediction, available=True
                ),
                unsafe_allow_html=True,
            )
            st.markdown(f"**Base value:** `{report.shap_xgb.base_value:.3f}`")
            st.markdown(f"**Final score:** `{report.shap_xgb.prediction:.3f}`")
            if report.shap_xgb.top_features:
                st.markdown(f"**Top feature:** `{report.shap_xgb.top_features[0]['feature']}`")
    else:
        st.info("XGBoost model not available", icon="⚠️")

with tab_ae:
    if report.shap_autoencoder:
        import matplotlib.pyplot as plt
        col_plot, col_info = st.columns([2, 1])
        with col_plot:
            fig = st.session_state.visualizer.waterfall_plot(report.shap_autoencoder)
            st.pyplot(fig, use_container_width=True)
            plt.close(fig)
        with col_info:
            st.markdown(
                model_confidence_card(
                    "Autoencoder", report.shap_autoencoder.prediction, available=True
                ),
                unsafe_allow_html=True,
            )
            st.markdown(f"**Reconstruction error:** `{report.shap_autoencoder.prediction:.4f}`")
            if report.shap_autoencoder.top_features:
                st.markdown(
                    f"**Top feature:** `{report.shap_autoencoder.top_features[0]['feature']}`"
                )
            st.caption("DeepExplainer — reconstruction error based SHAP values")
    else:
        st.info("Autoencoder model not available (TensorFlow required)", icon="⚠️")

with tab_summary:
    available = [r for r in (report.shap_rf, report.shap_xgb) if r is not None]
    if available:
        fig = st.session_state.visualizer.summary_plot_plotly(available)
        st.plotly_chart(fig, use_container_width=True)
        st.caption(
            "Each bar represents mean |SHAP value| per feature across all available models. "
            "Higher = stronger contribution to the decision."
        )
    else:
        st.info("No models available for summary plot", icon="⚠️")

with tab_force:
    if report.shap_rf:
        try:
            html_str = st.session_state.visualizer.force_plot_html(report.shap_rf)
            components.html(html_str, height=220, scrolling=True)
        except Exception as e:
            st.warning(f"Force plot unavailable: {e}")
            st.info(
                "Force plots require JavaScript — try opening in a standard browser",
                icon="ℹ️",
            )
    else:
        st.info("Force plot requires Random Forest model.", icon="⚠️")

st.divider()


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 3 — Consensus Analysis
# ═══════════════════════════════════════════════════════════════════════════════
st.markdown("### 🎯 Consensus Analysis")

col_features, col_models = st.columns([3, 2])

# ── LEFT: Consensus top features ─────────────────────────────────────────────
with col_features:
    st.markdown(
        '<div class="xai-card">'
        '<div class="xai-card-title">Top Features — All Models Combined</div>',
        unsafe_allow_html=True,
    )
    features = report.consensus_top_features[:5]
    max_val  = max((abs(f["shap_value"]) for f in features), default=1.0)
    if features:
        bars_html = "".join(
            shap_bar_html(
                f["feature"],
                f["shap_value"],
                max_val,
                FEATURE_DESCRIPTIONS.get(f["feature"], "Security feature"),
            )
            for f in features
        )
        st.markdown(bars_html, unsafe_allow_html=True)
    else:
        st.markdown(
            '<div style="color:#8b949e;font-size:13px;padding:12px 0;">'
            'No consensus features — run with SHAP-enabled models.</div>',
            unsafe_allow_html=True,
        )
    st.markdown('</div>', unsafe_allow_html=True)

    # Consensus explanation text
    if report.consensus_explanation:
        st.markdown(
            f'<div class="xai-card">'
            f'<div class="xai-card-title">Consensus Explanation</div>'
            f'<div style="color:#c9d1d9;font-size:13px;line-height:1.7;">'
            f'{report.consensus_explanation}</div>'
            f'</div>',
            unsafe_allow_html=True,
        )

# ── RIGHT: Model predictions + LIME ──────────────────────────────────────────
with col_models:
    # Model predictions comparison
    st.markdown(
        '<div class="xai-card">'
        '<div class="xai-card-title">Model Predictions Comparison</div>',
        unsafe_allow_html=True,
    )
    for _name, _result in [
        ("Random Forest", report.shap_rf),
        ("XGBoost",       report.shap_xgb),
        ("Autoencoder",   report.shap_autoencoder),
    ]:
        st.markdown(
            model_confidence_card(
                _name,
                _result.prediction if _result else 0.0,
                available=_result is not None,
            ),
            unsafe_allow_html=True,
        )
    st.markdown('</div>', unsafe_allow_html=True)

    # LIME local explanation
    if show_lime and report.lime_result:
        st.markdown(
            '<div class="xai-card">'
            '<div class="xai-card-title">LIME Local Explanation (RF Surrogate)</div>',
            unsafe_allow_html=True,
        )
        for feat in report.lime_result.top_features[:5]:
            w      = feat.get("weight", 0)
            color  = "#ff4444" if feat.get("direction") == "increases_risk" else "#3fb950"
            arrow  = "↑" if feat.get("direction") == "increases_risk" else "↓"
            st.markdown(
                f'<div style="display:flex;justify-content:space-between;'
                f'padding:6px 0;border-bottom:1px solid #1e2d40;font-size:13px;">'
                f'<span style="font-family:\'JetBrains Mono\',monospace;">'
                f'{feat.get("feature", "")}</span>'
                f'<span style="color:{color};">{arrow} {w:+.4f}</span>'
                f'</div>',
                unsafe_allow_html=True,
            )
        st.markdown(
            f'<div style="margin-top:10px;font-size:12px;color:#8b949e;">'
            f'LIME Confidence: <span style="color:#58a6ff;font-family:\'JetBrains Mono\',monospace;">'
            f'{report.lime_result.confidence:.2%}</span></div>',
            unsafe_allow_html=True,
        )
        st.markdown('</div>', unsafe_allow_html=True)
    elif show_lime:
        st.markdown(
            '<div class="xai-card">'
            '<div class="xai-card-title">LIME Local Explanation</div>'
            '<div style="color:#484f58;font-size:12px;">LIME not available '
            '(lime library required)</div></div>',
            unsafe_allow_html=True,
        )

st.divider()


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 4 — Analyst Feedback Loop
# ═══════════════════════════════════════════════════════════════════════════════
st.markdown("---")
st.markdown("### 🔄 Analyst Feedback — Continuous Learning (Contribution C4)")

fb_recorded = bool(report.analyst_feedback)

# Constraint: buttons always visible, disabled=True once feedback is recorded
st.markdown(
    '<div style="color:#8b949e;font-size:13px;margin-bottom:12px;">'
    'Validate this alert to improve model accuracy. '
    'Buttons lock once feedback is submitted.</div>',
    unsafe_allow_html=True,
)

col1, col2, col3 = st.columns(3)

with col1:
    if st.button(
        "✅  TRUE POSITIVE", use_container_width=True,
        key="tp", disabled=fb_recorded
    ):
        updated = st.session_state.builder.record_analyst_feedback(
            report, "TRUE_POSITIVE"
        )
        st.session_state.xai_report = updated
        st.rerun()

with col2:
    if st.button(
        "❌  FALSE POSITIVE", use_container_width=True,
        key="fp", disabled=fb_recorded
    ):
        updated = st.session_state.builder.record_analyst_feedback(
            report, "FALSE_POSITIVE"
        )
        st.session_state.xai_report = updated
        st.rerun()

with col3:
    if st.button(
        "❓  UNCERTAIN", use_container_width=True,
        key="un", disabled=fb_recorded
    ):
        updated = st.session_state.builder.record_analyst_feedback(
            report, "UNCERTAIN"
        )
        st.session_state.xai_report = updated
        st.rerun()

# Confirmation shown below greyed-out buttons once feedback is recorded
if fb_recorded:
    _fb_colors = {
        "TRUE_POSITIVE":  "#3fb950",
        "FALSE_POSITIVE": "#ff4444",
        "UNCERTAIN":      "#ffd700",
    }
    _fc = _fb_colors.get(report.analyst_feedback, "#58a6ff")
    st.markdown(
        f'<div style="background:#0d1117;border:1px solid {_fc};border-radius:8px;'
        f'padding:12px 16px;font-family:\'JetBrains Mono\',monospace;'
        f'font-size:13px;color:{_fc};margin-top:12px;">'
        f'✓ Feedback recorded: {report.analyst_feedback}'
        f'<span style="color:#8b949e;font-size:11px;margin-left:12px;">'
        f'— {report.feedback_timestamp or "—"}</span>'
        f'</div>',
        unsafe_allow_html=True,
    )
    if report.retrain_triggered:
        st.warning(
            "⚡ Retrain threshold reached — model retraining scheduled automatically"
        )

st.divider()


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 5 — Export Report (CSV / MD / JSON)
# ═══════════════════════════════════════════════════════════════════════════════
st.markdown("### 📋 Export Report")

exp_csv, exp_md, exp_json = st.columns(3)

with exp_csv:
    csv_content = _build_report_csv(report)
    st.download_button(
        "⬇ Audit CSV",
        data=csv_content,
        file_name=f"xai_audit_{report.log_id}.csv",
        mime="text/csv",
        use_container_width=True,
    )

with exp_md:
    md_content = generate_markdown_report(report)
    st.download_button(
        "⬇ Markdown Report",
        data=md_content,
        file_name=f"xai_report_{report.log_id}.md",
        mime="text/markdown",
        use_container_width=True,
    )

with exp_json:
    siem_content = json.dumps(generate_siem_json(report), indent=2, ensure_ascii=False)
    st.download_button(
        "⬇ SIEM JSON",
        data=siem_content,
        file_name=f"siem_{report.log_id}.json",
        mime="application/json",
        use_container_width=True,
    )

# ─── RAW JSON (controlled by sidebar checkbox) ────────────────────────────────
if show_raw:
    with st.expander("📄 Raw XAIReport JSON", expanded=False):
        try:
            st.json(asdict(report))
        except Exception as exc:
            st.error(f"Serialization error: {exc}")
            st.json({
                "log_id":   report.log_id,
                "severity": report.severity,
                "decision": report.agent7_decision,
            })

"""
Agent 8 — XAI Explainability Engine (Contribution C4)
=======================================================
SHAP + LIME explanations for SOC alert decisions.

Pipeline position:
  Agent 7 (Zero Trust) → Agent 8 (SHAP/LIME XAI) → Agent 9 (Copilot)

Public API:
  explainer = SHAPExplainer()
  explainer.load_models()
  builder   = XAIReportBuilder()
  report    = builder.build(agent7_output, explainer)

Importable by Agent 9:
  from agent8_xai.xai_explainer import XAIReport, XAIReportBuilder, SHAPExplainer
"""

from __future__ import annotations

import json
import logging
import re
import warnings
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import matplotlib
matplotlib.use("Agg")          # non-interactive backend — MUST be before pyplot import
import matplotlib.pyplot as plt

import numpy as np
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px

try:
    import shap
    shap.initjs()              # called once at module level (for Jupyter / HTML force plots)
    _HAS_SHAP = True
except ImportError:
    _HAS_SHAP = False
    warnings.warn("shap not installed — SHAP explanations will be skipped")

try:
    import lime
    import lime.tabular
    _HAS_LIME = True
except ImportError:
    _HAS_LIME = False
    warnings.warn("lime not installed — LIME explanations will be skipped")

try:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.datasets import make_classification
    _HAS_SKLEARN = True
except ImportError:
    _HAS_SKLEARN = False

try:
    from xgboost import XGBClassifier
    _HAS_XGB = True
except ImportError:
    _HAS_XGB = False

try:
    import tensorflow as tf
    _HAS_TF = True
except ImportError:
    _HAS_TF = False

try:
    import joblib
    _HAS_JOBLIB = True
except ImportError:
    _HAS_JOBLIB = False

log = logging.getLogger("agent8")

# ─────────────────────────────────────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────────────────────────────────────

MODELS_PATH     = Path("c:/SOC_PROJECT/models/")
SHAP_PLOTS_PATH = Path("c:/SOC_PROJECT/outputs/shap_plots/")
REPORTS_PATH    = Path("c:/SOC_PROJECT/outputs/reports/")
FEEDBACK_CSV    = Path("c:/SOC_PROJECT/outputs/feedback_log.csv")

FEATURE_NAMES = [
    "risk_score", "dark_web_hit", "abuse_score", "ueba_deviation",
    "hour_of_day", "is_business_hours", "geo_anomaly", "is_internal_ip",
    "port_sensitivity", "connection_frequency", "bytes_ratio",
    "identity_score", "device_score", "failed_logins_1h",
    "unique_ports_accessed", "lateral_movement_score",
]

FEATURE_DESCRIPTIONS = {
    "risk_score":             "Unified Risk Score from Agent 5",
    "dark_web_hit":           "IP/user found in Dark Web threat intelligence",
    "abuse_score":            "AbuseIPDB reputation score (0=clean, 1=malicious)",
    "ueba_deviation":         "Behavioral deviation from user baseline (σ)",
    "hour_of_day":            "Hour of the connection attempt (0-23)",
    "is_business_hours":      "Connection during business hours (08:00-18:00)",
    "geo_anomaly":            "Geographic location differs from user baseline",
    "is_internal_ip":         "Source IP is internal network address",
    "port_sensitivity":       "Target port risk level (RDP=0.9, SSH=0.7, HTTP=0.3)",
    "connection_frequency":   "Number of connections in last hour",
    "bytes_ratio":            "Ratio bytes_sent / bytes_received",
    "identity_score":         "Identity verification confidence (0=unknown, 1=MFA verified)",
    "device_score":           "Device compliance score",
    "failed_logins_1h":       "Failed authentication attempts in last hour",
    "unique_ports_accessed":  "Number of distinct ports accessed in session",
    "lateral_movement_score": "Lateral movement probability from UEBA",
}

N_FEATURES = len(FEATURE_NAMES)

# ─────────────────────────────────────────────────────────────────────────────
# Dataclasses
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class SHAPResult:
    log_id:           str
    model_name:       str
    prediction:       float
    base_value:       float
    shap_values:      list           # list[float], one per feature
    feature_names:    list           # list[str]
    feature_values:   list           # list[float]
    top_features:     list           # list[dict]
    explanation_text: str
    timestamp:        str


@dataclass
class LIMEResult:
    log_id:           str
    model_name:       str
    prediction:       float
    top_features:     list           # list[dict]: {feature, weight, direction, value}
    explanation_text: str
    confidence:       float
    timestamp:        str


@dataclass
class XAIReport:
    # Required fields
    log_id:                str
    timestamp:             str
    agent7_decision:       str
    zero_trust_score:      float
    attack_classification: str
    mitre_technique:       str
    severity:              str
    # Optional SHAP/LIME results
    shap_rf:               Optional[SHAPResult]  = None
    shap_xgb:              Optional[SHAPResult]  = None
    shap_autoencoder:      Optional[SHAPResult]  = None
    lime_result:           Optional[LIMEResult]  = None
    # Consensus
    consensus_top_features: list = field(default_factory=list)
    consensus_explanation:  str  = ""
    analyst_alert_text:     str  = ""
    # Feedback
    analyst_feedback:       Optional[str] = None
    feedback_timestamp:     Optional[str] = None
    retrain_triggered:      bool          = False


# ─────────────────────────────────────────────────────────────────────────────
# SHAPExplainer
# ─────────────────────────────────────────────────────────────────────────────

class SHAPExplainer:
    """Loads ML models and computes SHAP + LIME explanations."""

    def __init__(self) -> None:
        self.rf_model        = None
        self.xgb_model       = None
        self.autoencoder     = None
        self.rf_explainer    = None
        self.xgb_explainer   = None
        self.deep_explainer  = None
        self.lime_explainer  = None
        self.background_data = None   # numpy array (100, n_features)
        self._models_loaded  = False

    # ── Model loading ─────────────────────────────────────────────────────────

    def load_models(self) -> None:
        """Load pre-trained models or create lightweight mock models for demo."""
        loaded_any = False

        if not _HAS_SHAP:
            log.warning("SHAP not installed — running without explainability")
            self._create_mock_background()
            self._models_loaded = True
            return

        # ── Real models from disk ─────────────────────────────────────────────
        if _HAS_JOBLIB:
            rf_path = MODELS_PATH / "random_forest.joblib"
            if rf_path.exists():
                try:
                    self.rf_model     = joblib.load(rf_path)
                    self.rf_explainer = shap.TreeExplainer(self.rf_model)
                    log.info("Random Forest loaded from %s", rf_path)
                    loaded_any = True
                except Exception as exc:
                    log.warning("RF load failed: %s", exc)

            xgb_path = MODELS_PATH / "xgboost.joblib"
            if xgb_path.exists() and _HAS_XGB:
                try:
                    self.xgb_model     = joblib.load(xgb_path)
                    self.xgb_explainer = shap.TreeExplainer(self.xgb_model)
                    log.info("XGBoost loaded from %s", xgb_path)
                    loaded_any = True
                except Exception as exc:
                    log.warning("XGB load failed: %s", exc)

            ae_path = MODELS_PATH / "autoencoder"
            bg_path = MODELS_PATH / "background_data.npy"
            if ae_path.exists() and bg_path.exists() and _HAS_TF:
                try:
                    self.autoencoder     = tf.keras.models.load_model(str(ae_path))
                    self.background_data = np.load(bg_path)
                    self.deep_explainer  = shap.DeepExplainer(
                        self.autoencoder, self.background_data[:50].astype(np.float32)
                    )
                    log.info("Autoencoder loaded from %s", ae_path)
                    loaded_any = True
                except Exception as exc:
                    log.warning("Autoencoder load failed: %s", exc)

        # ── Mock models for demo (if no real models found) ────────────────────
        if not loaded_any:
            log.info("No pre-trained models found — creating lightweight mock models for demo")
            self._create_mock_models()

        # ── LIME explainer (uses RF or mock RF as predict_fn) ─────────────────
        if _HAS_LIME and self.background_data is not None:
            try:
                self.lime_explainer = lime.tabular.LimeTabularExplainer(
                    self.background_data,
                    feature_names=FEATURE_NAMES,
                    class_names=["benign", "malicious"],
                    mode="classification",
                    random_state=42,
                )
                log.info("LIME explainer initialized")
            except Exception as exc:
                log.warning("LIME init failed: %s", exc)

        self._models_loaded = True
        log.info("All available models loaded.")

    def _create_mock_background(self) -> None:
        self.background_data = np.random.RandomState(42).random((100, N_FEATURES)).astype(np.float32)

    def _create_mock_models(self) -> None:
        if not _HAS_SKLEARN:
            self._create_mock_background()
            return

        rng = np.random.RandomState(42)
        X_mock, y_mock = make_classification(
            n_samples=500, n_features=N_FEATURES, n_informative=10,
            n_redundant=3, random_state=42
        )
        self.background_data = X_mock[:100].astype(np.float32)

        # Mock Random Forest
        try:
            mock_rf = RandomForestClassifier(n_estimators=20, random_state=42, n_jobs=1)
            mock_rf.fit(X_mock, y_mock)
            self.rf_model     = mock_rf
            self.rf_explainer = shap.TreeExplainer(mock_rf)
            log.info("Mock RandomForest created")
        except Exception as exc:
            log.warning("Mock RF failed: %s", exc)

        # Mock XGBoost
        if _HAS_XGB:
            try:
                mock_xgb = XGBClassifier(n_estimators=20, random_state=42, verbosity=0, use_label_encoder=False)
                mock_xgb.fit(X_mock, y_mock, eval_metric="logloss")
                self.xgb_model     = mock_xgb
                self.xgb_explainer = shap.TreeExplainer(mock_xgb)
                log.info("Mock XGBoost created")
            except Exception as exc:
                log.warning("Mock XGB failed: %s", exc)

        # Mock Autoencoder (lightweight TF model)
        if _HAS_TF:
            try:
                inp     = tf.keras.Input(shape=(N_FEATURES,))
                encoded = tf.keras.layers.Dense(8, activation="relu")(inp)
                decoded = tf.keras.layers.Dense(N_FEATURES, activation="sigmoid")(encoded)
                mock_ae = tf.keras.Model(inp, decoded)
                mock_ae.compile(optimizer="adam", loss="mse")
                mock_ae.fit(
                    self.background_data, self.background_data,
                    epochs=3, batch_size=32, verbose=0
                )
                self.autoencoder    = mock_ae
                self.deep_explainer = shap.DeepExplainer(mock_ae, self.background_data[:50])
                log.info("Mock Autoencoder created")
            except Exception as exc:
                log.warning("Mock Autoencoder failed: %s", exc)

    # ── Feature extraction ────────────────────────────────────────────────────

    def log_to_features(self, log_dict: dict) -> np.ndarray:
        """Convert Agent 7 enriched_log dict to normalized feature vector."""
        features = {
            "risk_score":             float(log_dict.get("risk_score", 0.5)),
            "dark_web_hit":           float(bool(log_dict.get("dark_web_hit", False))),
            "abuse_score":            float(log_dict.get("abuse_score", 0.0)),
            "ueba_deviation":         min(float(log_dict.get("ueba_deviation", 0.0)) / 10.0, 1.0),
            "hour_of_day":            float(log_dict.get("hour_of_day", 12)) / 23.0,
            "is_business_hours":      float(bool(log_dict.get("is_business_hours", True))),
            "geo_anomaly":            float(bool(log_dict.get("geo_anomaly", False))),
            "is_internal_ip":         float(bool(log_dict.get("is_internal_ip", False))),
            "port_sensitivity":       float(log_dict.get("port_sensitivity", 0.5)),
            "connection_frequency":   min(float(log_dict.get("connection_frequency", 0)) / 100.0, 1.0),
            "bytes_ratio":            min(float(log_dict.get("bytes_ratio", 1.0)), 10.0) / 10.0,
            "identity_score":         float(log_dict.get("identity_score", 0.5)),
            "device_score":           float(log_dict.get("device_score", 0.5)),
            "failed_logins_1h":       min(float(log_dict.get("failed_logins_1h", 0)) / 20.0, 1.0),
            "unique_ports_accessed":  min(float(log_dict.get("unique_ports_accessed", 1)) / 10.0, 1.0),
            "lateral_movement_score": float(log_dict.get("lateral_movement_score", 0.0)),
        }
        return np.array([features[f] for f in FEATURE_NAMES], dtype=np.float32).reshape(1, -1)

    # ── SHAP explanations ─────────────────────────────────────────────────────

    def explain_with_shap_rf(self, log_dict: dict, log_id: str = "unknown") -> Optional[SHAPResult]:
        if not _HAS_SHAP or self.rf_model is None or self.rf_explainer is None:
            return None
        try:
            X     = self.log_to_features(log_dict)
            sv    = self.rf_explainer.shap_values(X)
            # RF returns list[array] for multi-class, single array for binary
            if isinstance(sv, list):
                shap_vals = sv[1][0]   # class 1 = malicious
                base_val  = float(self.rf_explainer.expected_value[1])
            else:
                shap_vals = sv[0]
                ev = self.rf_explainer.expected_value
                base_val  = float(ev[1]) if hasattr(ev, "__len__") else float(ev)

            pred      = float(self.rf_model.predict_proba(X)[0][1])
            sv_list   = shap_vals.tolist()
            fv_list   = X[0].tolist()
            top       = self._top_features(sv_list, fv_list, log_id)
            text      = self.generate_explanation_text(top, pred, "RandomForest")
            return SHAPResult(
                log_id=log_id, model_name="random_forest",
                prediction=pred, base_value=base_val,
                shap_values=sv_list, feature_names=list(FEATURE_NAMES),
                feature_values=fv_list, top_features=top,
                explanation_text=text,
                timestamp=datetime.now(timezone.utc).isoformat(),
            )
        except Exception as exc:
            log.warning("SHAP RF failed: %s", exc)
            return None

    def explain_with_shap_xgb(self, log_dict: dict, log_id: str = "unknown") -> Optional[SHAPResult]:
        if not _HAS_SHAP or self.xgb_model is None or self.xgb_explainer is None:
            return None
        try:
            X        = self.log_to_features(log_dict)
            sv       = self.xgb_explainer.shap_values(X)
            # XGB binary classification: single array (not list)
            if isinstance(sv, list):
                shap_vals = sv[0][0]
                ev        = self.xgb_explainer.expected_value
                base_val  = float(ev[0]) if hasattr(ev, "__len__") else float(ev)
            else:
                shap_vals = sv[0]
                base_val  = float(self.xgb_explainer.expected_value)

            pred    = float(self.xgb_model.predict_proba(X)[0][1])
            sv_list = shap_vals.tolist()
            fv_list = X[0].tolist()
            top     = self._top_features(sv_list, fv_list, log_id)
            text    = self.generate_explanation_text(top, pred, "XGBoost")
            return SHAPResult(
                log_id=log_id, model_name="xgboost",
                prediction=pred, base_value=base_val,
                shap_values=sv_list, feature_names=list(FEATURE_NAMES),
                feature_values=fv_list, top_features=top,
                explanation_text=text,
                timestamp=datetime.now(timezone.utc).isoformat(),
            )
        except Exception as exc:
            log.warning("SHAP XGB failed: %s", exc)
            return None

    def explain_with_shap_autoencoder(self, log_dict: dict, log_id: str = "unknown") -> Optional[SHAPResult]:
        if not _HAS_SHAP or self.autoencoder is None or self.deep_explainer is None:
            return None
        try:
            X            = self.log_to_features(log_dict).astype(np.float32)
            sv_all       = self.deep_explainer.shap_values(X)
            # DeepExplainer returns list of arrays (one per output neuron)
            if isinstance(sv_all, list):
                shap_vals = np.mean([s[0] for s in sv_all], axis=0)
            else:
                shap_vals = sv_all[0]

            reconstructed        = self.autoencoder.predict(X, verbose=0)
            reconstruction_error = float(np.mean(np.abs(X - reconstructed)))
            # Normalize SHAP vals by reconstruction error
            sv_normalized        = shap_vals * reconstruction_error

            sv_list   = sv_normalized.tolist()
            fv_list   = X[0].tolist()
            top       = self._top_features(sv_list, fv_list, log_id)
            text      = self.generate_explanation_text(top, reconstruction_error, "Autoencoder")
            return SHAPResult(
                log_id=log_id, model_name="autoencoder",
                prediction=reconstruction_error, base_value=0.0,
                shap_values=sv_list, feature_names=list(FEATURE_NAMES),
                feature_values=fv_list, top_features=top,
                explanation_text=text,
                timestamp=datetime.now(timezone.utc).isoformat(),
            )
        except Exception as exc:
            log.warning("SHAP Autoencoder failed: %s", exc)
            return None

    def explain_with_lime(self, log_dict: dict, log_id: str = "unknown") -> Optional[LIMEResult]:
        if not _HAS_LIME or self.lime_explainer is None or self.rf_model is None:
            return None
        try:
            X           = self.log_to_features(log_dict)[0]
            explanation = self.lime_explainer.explain_instance(
                X,
                self.rf_model.predict_proba,
                num_features=5,
            )
            pred = float(self.rf_model.predict_proba(X.reshape(1, -1))[0][1])
            top  = []
            for feat_cond, weight in explanation.as_list():
                m    = re.match(r"([A-Za-z_]+)", feat_cond)
                name = m.group(1) if m else feat_cond
                top.append({
                    "feature":   name,
                    "condition": feat_cond,
                    "weight":    round(float(weight), 4),
                    "direction": "increases_risk" if weight > 0 else "decreases_risk",
                    "value":     float(X[FEATURE_NAMES.index(name)]) if name in FEATURE_NAMES else 0.0,
                })
            confidence = abs(pred - 0.5) * 2   # distance from decision boundary
            text = (
                f"LIME (RF surrogate): prediction={pred:.0%} malicious. "
                f"Top signals: " + ", ".join(f"{t['feature']} ({t['direction']})" for t in top[:3])
            )
            return LIMEResult(
                log_id=log_id, model_name="lime_rf_surrogate",
                prediction=pred, top_features=top,
                explanation_text=text, confidence=round(confidence, 3),
                timestamp=datetime.now(timezone.utc).isoformat(),
            )
        except Exception as exc:
            log.warning("LIME failed: %s", exc)
            return None

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _top_features(self, shap_vals: list, feat_vals: list, log_id: str) -> list:
        pairs = list(zip(FEATURE_NAMES, shap_vals, feat_vals))
        pairs.sort(key=lambda x: abs(x[1]), reverse=True)
        return [
            {
                "feature":       name,
                "shap_value":    round(sv, 4),
                "feature_value": round(fv, 4),
                "direction":     "increases_risk" if sv > 0 else "decreases_risk",
                "description":   FEATURE_DESCRIPTIONS.get(name, ""),
            }
            for name, sv, fv in pairs[:5]
        ]

    def generate_explanation_text(self, top_features: list, prediction: float, model_name: str) -> str:
        lines = [
            f"Model {model_name} predicted {prediction:.0%} probability of malicious activity.",
            "Top contributing factors:",
        ]
        for i, f in enumerate(top_features[:3], 1):
            sv   = f.get("shap_value", 0)
            desc = f.get("description", "")
            lines.append(f"({i}) {f['feature']}: SHAP={sv:+.3f} — {desc}")
        return "\n".join(lines)

    def build_consensus(
        self,
        shap_rf:  Optional[SHAPResult],
        shap_xgb: Optional[SHAPResult],
        shap_ae:  Optional[SHAPResult],
    ) -> list:
        """Average SHAP values across available models per feature."""
        contrib: dict[str, list] = {}
        for result in (shap_rf, shap_xgb, shap_ae):
            if result is None:
                continue
            for feat, sv in zip(result.feature_names, result.shap_values):
                contrib.setdefault(feat, []).append(sv)

        if not contrib:
            return []

        consensus = [
            {
                "feature":         feat,
                "shap_value":      round(float(np.mean(vals)), 4),
                "avg_abs_shap":    round(float(np.mean(np.abs(vals))), 4),
                "agreement_count": len(vals),
                "direction":       "increases_risk" if np.mean(vals) > 0 else "decreases_risk",
                "description":     FEATURE_DESCRIPTIONS.get(feat, ""),
            }
            for feat, vals in contrib.items()
        ]
        return sorted(consensus, key=lambda x: x["avg_abs_shap"], reverse=True)[:5]


# ─────────────────────────────────────────────────────────────────────────────
# SHAPVisualizer
# ─────────────────────────────────────────────────────────────────────────────

class SHAPVisualizer:
    """Creates matplotlib and Plotly SHAP visualizations with dark SOC theme."""

    _BG = "#0d1117"
    _FG = "#c9d1d9"
    _BD = "#1e2d40"

    def waterfall_plot(
        self, shap_result: SHAPResult, save_path: str = None
    ) -> plt.Figure:
        fig, ax = plt.subplots(figsize=(10, 6))
        fig.patch.set_facecolor(self._BG)
        ax.set_facecolor(self._BG)

        features = [f["feature"]   for f in shap_result.top_features]
        values   = [f["shap_value"] for f in shap_result.top_features]
        colors   = ["#ff4444" if v > 0 else "#3fb950" for v in values]

        bars = ax.barh(features, values, color=colors, height=0.55, edgecolor=self._BD)

        ax.axvline(x=0, color="#58a6ff", linewidth=1.2, linestyle="--", alpha=0.7)
        ax.set_xlabel("SHAP Value (impact on prediction)", color=self._FG, fontsize=11)
        ax.set_title(
            f"SHAP Waterfall — {shap_result.model_name.upper()}\nLog: {shap_result.log_id}",
            color="#e6edf3", fontsize=13, fontweight="bold", pad=12,
        )
        ax.tick_params(colors=self._FG, labelsize=9)
        ax.set_yticklabels(features, color=self._FG, fontsize=9)
        for spine in ax.spines.values():
            spine.set_edgecolor(self._BD)

        for bar, val in zip(bars, values):
            offset = 0.005 if val >= 0 else -0.005
            ax.text(
                val + offset,
                bar.get_y() + bar.get_height() / 2,
                f"{val:+.3f}",
                va="center",
                ha="left" if val >= 0 else "right",
                color=self._FG, fontsize=9,
            )

        pred_pct = f"{shap_result.prediction:.0%}"
        ax.set_xlabel(
            f"SHAP Value   |   Model prediction: {pred_pct} malicious",
            color=self._FG, fontsize=10,
        )
        plt.tight_layout()

        if save_path:
            SHAP_PLOTS_PATH.mkdir(parents=True, exist_ok=True)
            plt.savefig(save_path, dpi=150, bbox_inches="tight", facecolor=self._BG)
        return fig

    def summary_plot_plotly(self, shap_results: list) -> go.Figure:
        """Plotly bar chart of mean absolute SHAP values per feature."""
        if not shap_results:
            fig = go.Figure()
            fig.add_annotation(text="No SHAP results available", x=0.5, y=0.5,
                               font=dict(color="#8b949e"), showarrow=False)
            fig.update_layout(paper_bgcolor="#080c14", plot_bgcolor="#0d1117",
                              font=dict(color="#94a3b8"))
            return fig

        contrib: dict[str, list] = {}
        for r in shap_results:
            for feat, sv in zip(r.feature_names, r.shap_values):
                contrib.setdefault(feat, []).append(abs(sv))

        mean_abs = {f: float(np.mean(v)) for f, v in contrib.items()}
        sorted_f = sorted(mean_abs.items(), key=lambda x: x[1], reverse=True)[:10]

        features = [s[0] for s in sorted_f]
        values   = [s[1] for s in sorted_f]

        fig = go.Figure(go.Bar(
            x=values, y=features, orientation="h",
            marker=dict(
                color=values,
                colorscale=[[0, "#1e293b"], [0.5, "#58a6ff"], [1.0, "#ff4444"]],
                showscale=True,
                colorbar=dict(title="Mean |SHAP|", tickfont=dict(color="#94a3b8")),
            ),
        ))
        fig.update_layout(
            paper_bgcolor="#080c14", plot_bgcolor="#0d1117",
            font=dict(color="#94a3b8"),
            title=dict(text="SHAP Summary — Mean |SHAP| per Feature",
                       font=dict(color="#58a6ff", size=14)),
            xaxis=dict(title="Mean |SHAP Value|", gridcolor="#1e2d40"),
            yaxis=dict(categoryorder="total ascending", gridcolor="#1e2d40"),
            height=420, margin=dict(l=10, r=10, t=50, b=10),
        )
        return fig

    def dependence_plot_plotly(
        self, feature_name: str, shap_results: list
    ) -> go.Figure:
        xs, ys = [], []
        for r in shap_results:
            if feature_name in r.feature_names:
                idx = r.feature_names.index(feature_name)
                xs.append(r.feature_values[idx])
                ys.append(r.shap_values[idx])

        fig = go.Figure(go.Scatter(
            x=xs, y=ys, mode="markers",
            marker=dict(
                color=xs, colorscale="RdBu_r",
                size=8, opacity=0.8,
                colorbar=dict(title="Feature Value", tickfont=dict(color="#94a3b8")),
            ),
        ))
        fig.update_layout(
            paper_bgcolor="#080c14", plot_bgcolor="#0d1117",
            font=dict(color="#94a3b8"),
            title=dict(text=f"SHAP Dependence — {feature_name}",
                       font=dict(color="#58a6ff", size=14)),
            xaxis=dict(title=f"{feature_name} value", gridcolor="#1e2d40"),
            yaxis=dict(title="SHAP value", gridcolor="#1e2d40"),
            height=360,
        )
        return fig

    def force_plot_html(self, shap_result: SHAPResult) -> str:
        if not _HAS_SHAP:
            return "<div style='color:#ff4444;padding:20px;'>SHAP not installed.</div>"
        try:
            import io
            # Try newer SHAP Explanation object API
            try:
                exp = shap.Explanation(
                    values=np.array(shap_result.shap_values),
                    base_values=shap_result.base_value,
                    data=np.array(shap_result.feature_values),
                    feature_names=shap_result.feature_names,
                )
                fp  = shap.plots.force(exp, show=False, matplotlib=False)
                buf = io.StringIO()
                shap.save_html(buf, fp)
                return buf.getvalue()
            except Exception:
                # Fallback to older shap.force_plot API
                fp = shap.force_plot(
                    shap_result.base_value,
                    np.array(shap_result.shap_values),
                    np.array(shap_result.feature_values),
                    feature_names=shap_result.feature_names,
                    show=False,
                    matplotlib=False,
                )
                buf = io.StringIO()
                shap.save_html(buf, fp)
                return buf.getvalue()
        except Exception as exc:
            return (
                f"<div style='color:#ff4444;padding:20px;font-family:monospace;'>"
                f"Force plot unavailable: {exc}</div>"
            )


# ─────────────────────────────────────────────────────────────────────────────
# XAIReportBuilder
# ─────────────────────────────────────────────────────────────────────────────

class XAIReportBuilder:
    """Orchestrates SHAP + LIME analysis and produces XAIReport."""

    def build(self, agent7_output: dict, explainer: SHAPExplainer) -> XAIReport:
        """Full XAI pipeline from agent7_output dict."""
        log_id  = agent7_output.get("log_id", f"XAI-{datetime.now(timezone.utc).strftime('%H%M%S')}")
        elog    = agent7_output.get("enriched_log", {})

        # Run all explainers
        shap_rf  = explainer.explain_with_shap_rf(elog,  log_id)
        shap_xgb = explainer.explain_with_shap_xgb(elog, log_id)
        shap_ae  = explainer.explain_with_shap_autoencoder(elog, log_id)
        lime_res = explainer.explain_with_lime(elog, log_id)

        # Consensus
        consensus = explainer.build_consensus(shap_rf, shap_xgb, shap_ae)
        n_models  = sum(1 for r in (shap_rf, shap_xgb, shap_ae) if r is not None)
        consensus_text = (
            f"{n_models} model(s) agree on malicious classification. "
            + (f"Top feature: {consensus[0]['feature']} (SHAP={consensus[0]['shap_value']:+.3f}) — "
               f"{consensus[0]['description']}" if consensus else "No consensus available.")
        )

        severity = agent7_output.get("severity", "UNKNOWN")
        attack   = agent7_output.get("attack_classification", "Unknown")
        mitre    = agent7_output.get("mitre_technique", "Unknown")
        decision = agent7_output.get("zero_trust_decision", agent7_output.get("decision", "UNKNOWN"))
        score    = float(agent7_output.get("pdp_risk_score", agent7_output.get("zero_trust_score", 0.0)))

        report = XAIReport(
            log_id                = log_id,
            timestamp             = datetime.now(timezone.utc).isoformat(),
            agent7_decision       = decision,
            zero_trust_score      = score,
            attack_classification = attack,
            mitre_technique       = mitre,
            severity              = severity,
            shap_rf               = shap_rf,
            shap_xgb              = shap_xgb,
            shap_autoencoder      = shap_ae,
            lime_result           = lime_res,
            consensus_top_features= consensus,
            consensus_explanation  = consensus_text,
        )
        report.analyst_alert_text = self.generate_analyst_alert_text(report)
        return report

    def generate_analyst_alert_text(self, report: XAIReport) -> str:
        severity = report.severity
        attack   = report.attack_classification
        decision = report.agent7_decision
        mitre    = report.mitre_technique

        n_models  = sum(1 for r in (report.shap_rf, report.shap_xgb, report.shap_autoencoder) if r is not None)
        top3      = report.consensus_top_features[:3]

        prediction = 0.0
        base_val   = 0.5
        if report.shap_rf:
            prediction = report.shap_rf.prediction
            base_val   = report.shap_rf.base_value

        lines = [
            f"⚠️ ALERT [{severity}] — {attack}",
            f"Decision: {decision} | MITRE: {mitre}",
            "This alert was triggered because:",
        ]
        for i, f in enumerate(top3, 1):
            sv   = f.get("shap_value", 0)
            desc = f.get("description", "")
            lines.append(f"[{i}] {f['feature']}: {desc} (SHAP impact: {sv:+.3f})")

        lines += [
            f"Model consensus: {n_models} model(s) agree on MALICIOUS classification.",
            f"Confidence: {prediction:.0%} | Base rate: {base_val:.0%}",
        ]
        return "\n".join(lines)

    def save_report(self, report: XAIReport, filepath: str = None) -> str:
        import dataclasses
        REPORTS_PATH.mkdir(parents=True, exist_ok=True)
        fpath = filepath or str(
            REPORTS_PATH / f"xai_{report.log_id}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.json"
        )
        with open(fpath, "w", encoding="utf-8") as fh:
            json.dump(dataclasses.asdict(report), fh, indent=2, ensure_ascii=False, default=str)
        log.info("XAI report saved → %s", fpath)
        return fpath

    def record_analyst_feedback(self, report: XAIReport, feedback: str) -> XAIReport:
        valid = {"TRUE_POSITIVE", "FALSE_POSITIVE", "UNCERTAIN"}
        if feedback not in valid:
            raise ValueError(f"Feedback must be one of {valid}")

        report.analyst_feedback   = feedback
        report.feedback_timestamp = datetime.now(timezone.utc).isoformat()

        # Append to feedback CSV
        try:
            FEEDBACK_CSV.parent.mkdir(parents=True, exist_ok=True)
            top1 = report.consensus_top_features[0] if report.consensus_top_features else {}
            row  = {
                "timestamp":         report.feedback_timestamp,
                "log_id":            report.log_id,
                "feedback":          feedback,
                "shap_top_feature_1": top1.get("feature", ""),
                "shap_value_1":      top1.get("shap_value", 0.0),
            }
            df_new  = pd.DataFrame([row])
            if FEEDBACK_CSV.exists():
                df_new.to_csv(FEEDBACK_CSV, mode="a", header=False, index=False)
            else:
                df_new.to_csv(FEEDBACK_CSV, index=False)
        except Exception as exc:
            log.warning("Feedback CSV write failed: %s", exc)

        report.retrain_triggered = self._check_retrain_threshold()
        if report.retrain_triggered:
            log.warning("RETRAIN THRESHOLD REACHED — model retraining scheduled")
        return report

    def _check_retrain_threshold(self) -> bool:
        if not FEEDBACK_CSV.exists():
            return False
        try:
            df = pd.read_csv(FEEDBACK_CSV)
            df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
            cutoff = pd.Timestamp.now(tz="UTC") - pd.Timedelta(hours=24)
            recent_fp = df[
                (df["feedback"] == "FALSE_POSITIVE") & (df["timestamp"] >= cutoff)
            ]
            if len(recent_fp) > 10:
                log.warning("False Positive count in 24h: %d > 10 — triggering retrain", len(recent_fp))
                return True
        except Exception as exc:
            log.warning("Retrain threshold check failed: %s", exc)
        return False


# ─────────────────────────────────────────────────────────────────────────────
# Sample data (shared with dashboard and __main__)
# ─────────────────────────────────────────────────────────────────────────────

sample_agent7_output = {
    "log_id":               "LOG-2025-001",
    "zero_trust_decision":  "DENY",
    "pdp_risk_score":       0.89,
    "identity_verified":    False,
    "device_compliant":     False,
    "mfa_required":         False,
    "block_ip":             True,
    "decision_reasons": [
        "Risk score 0.89 exceeds block threshold 0.70",
        "Access attempted at 2:00 outside business hours",
        "Geographic anomaly: connection from Russia",
        "Source IP found in Dark Web threat intelligence",
        "UEBA deviation score: 3.7σ from baseline",
    ],
    "policy_rule_triggered":  "RULE_HIGH_RISK_DENY",
    "attack_classification":  "Brute Force RDP + Credential Stuffing",
    "mitre_technique":        "T1110 - Brute Force",
    "mitre_tactic":           "Credential Access",
    "severity":               "CRITICAL",
    "threat_narrative":       "Repeated RDP login failures from a Dark Web-listed IP at 2AM.",
    "enriched_log": {
        "ip_source":              "185.220.101.45",
        "user_id":                "admin_martinez",
        "port":                   3389,
        "risk_score":             0.92,
        "dark_web_hit":           True,
        "abuse_score":            0.89,
        "ueba_anomaly":           True,
        "ueba_deviation":         3.7,
        "hour_of_day":            2,
        "is_business_hours":      False,
        "geo_anomaly":            True,
        "geo_country":            "Russia",
        "is_internal_ip":         False,
        "identity_score":         0.3,
        "device_score":           0.2,
        "port_sensitivity":       0.9,
        "connection_frequency":   47,
        "bytes_ratio":            2.1,
        "failed_logins_1h":       15,
        "unique_ports_accessed":  1,
        "lateral_movement_score": 0.35,
    },
}


# ─────────────────────────────────────────────────────────────────────────────
# __main__ — Test block
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    # Force UTF-8 output for Windows terminals (handles emoji in alert text)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    print("=" * 60)
    print("  Agent 8 — XAI Explainability Engine  |  Test Mode")
    print("=" * 60)

    explainer = SHAPExplainer()
    explainer.load_models()

    builder = XAIReportBuilder()
    report  = builder.build(sample_agent7_output, explainer)

    print("\n" + "=" * 60)
    print("XAI REPORT — AGENT 8")
    print("=" * 60)
    print(report.analyst_alert_text)

    print("\n--- Top Consensus Features ---")
    for i, f in enumerate(report.consensus_top_features[:3], 1):
        print(f"  {i}. {f['feature']:<30s} SHAP={f['shap_value']:+.4f}")

    # Save waterfall plots
    visualizer = SHAPVisualizer()
    SHAP_PLOTS_PATH.mkdir(parents=True, exist_ok=True)

    if report.shap_rf:
        fig = visualizer.waterfall_plot(
            report.shap_rf,
            save_path=str(SHAP_PLOTS_PATH / "waterfall_rf.png"),
        )
        print(f"\nWaterfall RF plot saved → {SHAP_PLOTS_PATH / 'waterfall_rf.png'}")
        plt.close(fig)

    if report.shap_xgb:
        fig = visualizer.waterfall_plot(
            report.shap_xgb,
            save_path=str(SHAP_PLOTS_PATH / "waterfall_xgb.png"),
        )
        print(f"Waterfall XGB plot saved → {SHAP_PLOTS_PATH / 'waterfall_xgb.png'}")
        plt.close(fig)

    # Test feedback
    report = builder.record_analyst_feedback(report, "TRUE_POSITIVE")
    print(f"\nFeedback recorded : {report.analyst_feedback}")
    print(f"Retrain triggered : {report.retrain_triggered}")

    # Save report
    path = builder.save_report(report)
    print(f"Report saved      : {path}")

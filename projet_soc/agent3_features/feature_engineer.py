#!/usr/bin/env python3
"""
Agent 3 — Normalisation & Feature Engineering
SOC Platform — Contribution C2

Input  : cleaned_data_fixed.parquet  (output de l'Agent 2)
Output : phase3_features_ml_ready.parquet  (snappy)
         transformers_agent3.pkl
         feature_documentation.md
         PNG visualisations (distributions, MITRE heatmap, correlation)

Pipeline:
  1. Lecture streaming PyArrow (row-group chunks)
  2. Nettoyage défensif (NaN / types)
  3. Features temporelles
  4. Features réseau SOC
  5. Features comportementales
  6. Sévérité MITRE ATT&CK
  7. Encodage numérique  (MinMaxScaler / StandardScaler)
  8. Encodage catégoriel (LabelEncoder / OneHotEncoder)
  9. Sérialisation transformeurs → pickle
 10. Rapport + visualisations
"""
import sys
sys.stdout.reconfigure(encoding='utf-8', errors='replace')

import argparse
import gc
import json
import logging
import os
import pickle
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
from sklearn.preprocessing import (
    LabelEncoder, MinMaxScaler, OneHotEncoder, StandardScaler,
)

# ─────────────────────────────────────────────────────────────
# Paths
# ─────────────────────────────────────────────────────────────
BASE_DIR   = os.path.dirname(os.path.abspath(__file__))
OUTPUT_DIR = os.path.join(BASE_DIR, "output")
LOG_DIR    = os.path.join(BASE_DIR, "logs")
os.makedirs(OUTPUT_DIR, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)

# Defaults (overridable via CLI)
DEFAULT_INPUT  = os.path.join(
    BASE_DIR, "..", "agent2_cleaning", "output", "agent2_reports", "cleaned_data_fixed.parquet"
)
DEFAULT_OUTPUT = os.path.join(OUTPUT_DIR, "phase3_features_ml_ready.parquet")
DEFAULT_PICKLE = os.path.join(OUTPUT_DIR, "transformers_agent3.pkl")
DEFAULT_DOC    = os.path.join(OUTPUT_DIR, "feature_documentation.md")

# ─────────────────────────────────────────────────────────────
# Logging
# ─────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(
            os.path.join(LOG_DIR, "agent3_features.log"),
            mode='a', encoding='utf-8'
        ),
    ]
)
logger = logging.getLogger("Agent3")

# ─────────────────────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────────────────────
CHUNK_SIZE = 100_000

# Ports considérés sensibles / privilégiés en SOC
SENSITIVE_PORTS = {
    21, 22, 23, 25, 53, 80, 110, 135, 137, 138, 139,
    143, 389, 443, 445, 514, 636, 1433, 1521, 3306,
    3389, 5432, 5900, 8080, 8443, 27017,
}

# RFC 1918 — plages IP privées
_PRIVATE_NETS = [
    (re.compile(r'^10\.'), None),
    (re.compile(r'^172\.(1[6-9]|2\d|3[01])\.'), None),
    (re.compile(r'^192\.168\.'), None),
    (re.compile(r'^127\.'), None),
    (re.compile(r'^169\.254\.'), None),
]

# MITRE ATT&CK tactic severity (0–5 scale)
MITRE_SEVERITY: Dict[str, int] = {
    "impact":              5,
    "exfiltration":        4,
    "lateral-movement":    4,
    "credential-access":   4,
    "command-and-control": 4,
    "execution":           3,
    "initial-access":      3,
    "persistence":         3,
    "privilege-escalation":3,
    "defense-evasion":     3,
    "collection":          3,
    "discovery":           2,
    "resource-development":1,
    "reconnaissance":      1,
    "unknown":             0,
}

# Colonnes numériques → MinMaxScaler (bornées physiquement)
MINMAX_COLS = ["source.port", "destination.port", "network.bytes", "network.packets"]

# Colonnes numériques → StandardScaler (distributions ouvertes)
STANDARD_COLS = [
    "event.severity", "event.risk_score", "threat.confidence",
    "file.size", "process.pid",
    "lqs_score", "ae_anomaly_score",
]

# Colonnes catégorielles → LabelEncoder (ordinal/haute cardinalité)
LABEL_COLS = ["network.transport", "event.action", "host.os.name", "agent.name"]

# Colonnes catégorielles → OneHotEncoder (faible cardinalité, non-ordinal)
OHE_COLS = ["event.category", "source_original.tool", "threat.mitre.tactic"]


# ─────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────

def _is_private_ip(ip_series: pd.Series) -> pd.Series:
    """Vectorized private-IP detection using regex on string series."""
    s = ip_series.fillna("").astype(str)
    result = pd.Series(False, index=ip_series.index)
    for pattern, _ in _PRIVATE_NETS:
        result |= s.str.match(pattern)
    return result


def _safe_numeric(series: pd.Series, fill: float = np.nan) -> pd.Series:
    return pd.to_numeric(series, errors='coerce').fillna(fill)


def _safe_str(series: pd.Series, fill: str = "") -> pd.Series:
    return series.fillna(fill).astype(str).str.strip()


def _normalise_tactic(raw: str) -> str:
    """Lowercase + strip brackets/quotes → canonical tactic key."""
    s = raw.lower().strip(" []'\"")
    # Handle list-like strings: take first element
    if s.startswith("["):
        s = s.lstrip("[").split(",")[0].strip(" '\"")
    return s


# ─────────────────────────────────────────────────────────────
# Feature Engineering — per-chunk transforms
# ─────────────────────────────────────────────────────────────

def add_temporal_features(df: pd.DataFrame) -> pd.DataFrame:
    """Hour, day-of-week, business-hours, night, weekend flags."""
    ts = pd.to_datetime(df.get("@timestamp", pd.Series(dtype="object")), errors='coerce', utc=True)
    df["hour_of_day"]       = ts.dt.hour.fillna(-1).astype(np.int8)
    df["day_of_week"]       = ts.dt.dayofweek.fillna(-1).astype(np.int8)  # 0=Mon
    df["is_business_hours"] = ((ts.dt.hour >= 8) & (ts.dt.hour < 18)
                                & (ts.dt.dayofweek < 5)).fillna(False).astype(np.int8)
    df["is_night_activity"] = ((ts.dt.hour >= 22) | (ts.dt.hour < 6)).fillna(False).astype(np.int8)
    df["is_weekend"]        = (ts.dt.dayofweek >= 5).fillna(False).astype(np.int8)
    return df


def add_network_soc_features(df: pd.DataFrame) -> pd.DataFrame:
    """Internal/external IP flags, sensitive-port and high-port flags."""
    src_priv = _is_private_ip(df.get("source.ip",      pd.Series(dtype=object, index=df.index)))
    dst_priv = _is_private_ip(df.get("destination.ip", pd.Series(dtype=object, index=df.index)))

    df["is_internal_src"] = src_priv.astype(np.int8)
    df["is_internal_dst"] = dst_priv.astype(np.int8)
    df["is_external_src"] = (~src_priv).astype(np.int8)
    df["is_external_dst"] = (~dst_priv).astype(np.int8)

    dport = _safe_numeric(df.get("destination.port", pd.Series(dtype=object, index=df.index)))
    sport = _safe_numeric(df.get("source.port",      pd.Series(dtype=object, index=df.index)))

    df["is_sensitive_port"] = (
        dport.isin(SENSITIVE_PORTS) | sport.isin(SENSITIVE_PORTS)
    ).astype(np.int8)
    df["is_high_port"] = ((dport > 1023) | (sport > 1023)).fillna(False).astype(np.int8)
    return df


def add_behavioral_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Bytes ratio (src→dst asymmetry), connection frequency proxy,
    bytes-per-hour (throughput), unique-ports proxy.
    These are computed per-chunk; session-level aggregates would require
    a full-scan groupby (deferred to Agent 4).
    """
    net_bytes   = _safe_numeric(df.get("network.bytes",   pd.Series(dtype=object, index=df.index)), 0.0)
    net_packets = _safe_numeric(df.get("network.packets", pd.Series(dtype=object, index=df.index)), 1.0)
    net_packets = net_packets.replace(0, 1.0)  # avoid /0

    # bytes_per_packet as a size-signal proxy
    df["bytes_per_packet"] = (net_bytes / net_packets).clip(0, 1e9).astype(np.float32)

    # Ratio: large = asymmetric traffic (potential exfil or download)
    total = net_bytes + 1.0
    df["bytes_ratio"] = (net_bytes / total).clip(0, 1).astype(np.float32)

    # connection_frequency_proxy: 1/inter-packet gap (if 0 → high frequency)
    # We approximate via packets/bytes (higher → smaller packets, burst-like)
    df["pkt_density"] = (net_packets / total).clip(0, 1e6).astype(np.float32)

    # bytes_per_hour (throughput) — requires duration; approximate via event.duration if present
    duration_s = _safe_numeric(df.get("event.duration", pd.Series(dtype=object, index=df.index)), 0.0)
    duration_h = (duration_s / 3600).clip(1e-6, None)
    df["bytes_per_hour"] = (net_bytes / duration_h).clip(0, 1e12).astype(np.float32)

    # unique_ports_count per source IP — per-chunk approximation: port diversity flag
    # (true aggregation requires groupby over full dataset; done as flag here)
    dport = _safe_numeric(df.get("destination.port", pd.Series(dtype=object, index=df.index)), 0.0)
    df["port_entropy_proxy"] = (dport % 1024 / 1024.0).fillna(0.0).astype(np.float32)

    return df


def add_mitre_severity(df: pd.DataFrame) -> pd.DataFrame:
    """
    Map threat.mitre.tactic → mitre_severity_score (0–5).
    Also creates mitre_is_critical (severity >= 4).
    """
    raw_tactic = _safe_str(df.get("threat.mitre.tactic", pd.Series(dtype=object, index=df.index)))
    severity = raw_tactic.apply(
        lambda r: MITRE_SEVERITY.get(_normalise_tactic(r), 0) if r else 0
    )
    df["mitre_severity_score"] = severity.astype(np.int8)
    df["mitre_is_critical"]    = (severity >= 4).astype(np.int8)
    return df


# ─────────────────────────────────────────────────────────────
# Transformer fitting (Pass 1 — subsample)
# ─────────────────────────────────────────────────────────────

class TransformerBundle:
    """
    Holds fitted sklearn transformers.
    Serialisable via pickle for downstream agents.
    """
    def __init__(self):
        self.minmax: Dict[str, MinMaxScaler]  = {}
        self.std:    Dict[str, StandardScaler] = {}
        self.le:     Dict[str, LabelEncoder]   = {}
        self.ohe:    Dict[str, OneHotEncoder]  = {}
        self.ohe_feature_names: Dict[str, List[str]] = {}
        self.fitted = False

    def fit(self, df: pd.DataFrame) -> None:
        logger.info("TransformerBundle.fit() — %d rows", len(df))

        # MinMaxScaler
        for col in MINMAX_COLS:
            if col in df.columns:
                vals = _safe_numeric(df[col]).dropna().values.reshape(-1, 1)
                if len(vals):
                    sc = MinMaxScaler()
                    sc.fit(vals)
                    self.minmax[col] = sc

        # StandardScaler
        for col in STANDARD_COLS:
            if col in df.columns:
                vals = _safe_numeric(df[col]).dropna().values.reshape(-1, 1)
                if len(vals):
                    sc = StandardScaler()
                    sc.fit(vals)
                    self.std[col] = sc

        # LabelEncoder
        for col in LABEL_COLS:
            if col in df.columns:
                vals = _safe_str(df[col]).unique().tolist()
                le = LabelEncoder()
                le.fit(vals + ["__unknown__"])
                self.le[col] = le

        # OneHotEncoder
        for col in OHE_COLS:
            if col in df.columns:
                vals = np.array(_safe_str(df[col]).unique()).reshape(-1, 1)
                enc = OneHotEncoder(
                    sparse_output=False,
                    handle_unknown='ignore',
                    dtype=np.int8,
                )
                enc.fit(vals)
                self.ohe[col] = enc
                self.ohe_feature_names[col] = [
                    f"{col}_{c}" for c in enc.categories_[0]
                ]

        self.fitted = True
        logger.info("TransformerBundle fitted: minmax=%d std=%d le=%d ohe=%d",
                    len(self.minmax), len(self.std), len(self.le), len(self.ohe))

    def transform_chunk(self, df: pd.DataFrame) -> pd.DataFrame:
        """Apply all transformers in-place (adds new columns, keeps originals)."""
        # MinMax
        for col, sc in self.minmax.items():
            if col in df.columns:
                vals = _safe_numeric(df[col]).values.reshape(-1, 1)
                df[f"{col}_scaled"] = sc.transform(
                    np.where(np.isnan(vals), sc.data_min_, vals)
                ).ravel().astype(np.float32)

        # StandardScaler
        for col, sc in self.std.items():
            if col in df.columns:
                vals = _safe_numeric(df[col]).values.reshape(-1, 1)
                fill = sc.mean_
                df[f"{col}_zscored"] = sc.transform(
                    np.where(np.isnan(vals), fill, vals)
                ).ravel().astype(np.float32)

        # LabelEncoder
        for col, le in self.le.items():
            if col in df.columns:
                s = _safe_str(df[col])
                known = set(le.classes_)
                s = s.apply(lambda x: x if x in known else "__unknown__")
                df[f"{col}_enc"] = le.transform(s).astype(np.int32)

        # OneHotEncoder
        for col, enc in self.ohe.items():
            if col in df.columns:
                vals = np.array(_safe_str(df[col])).reshape(-1, 1)
                ohe_arr = enc.transform(vals)
                feat_names = self.ohe_feature_names[col]
                for i, fname in enumerate(feat_names):
                    df[fname] = ohe_arr[:, i].astype(np.int8)

        return df


# ─────────────────────────────────────────────────────────────
# Main pipeline
# ─────────────────────────────────────────────────────────────

class FeatureEngineer:
    def __init__(self, input_path: str, output_path: str,
                 pickle_path: str, doc_path: str, max_rows: int = 0):
        self.input_path  = input_path
        self.output_path = output_path
        self.pickle_path = pickle_path
        self.doc_path    = doc_path
        self.max_rows    = max_rows
        self.transformers = TransformerBundle()
        self._stats: Dict = {
            "rows_in": 0, "rows_out": 0, "chunks": 0,
            "new_features": [], "dropped_cols": [],
            "elapsed_s": 0.0,
        }

    # ── Pass 1 : fit transformers on subsample ────────────────
    def _fit_on_subsample(self) -> None:
        logger.info("=" * 60)
        logger.info("PASS 1 — Fitting transformers (subsample ≤ %d rows)", CHUNK_SIZE * 2)
        logger.info("=" * 60)

        pf = pq.ParquetFile(self.input_path)
        frames: List[pd.DataFrame] = []
        total = 0

        for batch in pf.iter_batches(batch_size=CHUNK_SIZE):
            chunk = batch.to_pandas()
            chunk = _chunk_basic_clean(chunk)
            chunk = add_temporal_features(chunk)
            chunk = add_network_soc_features(chunk)
            chunk = add_behavioral_features(chunk)
            chunk = add_mitre_severity(chunk)
            frames.append(chunk)
            total += len(chunk)
            if total >= CHUNK_SIZE * 2:
                break

        if frames:
            sub = pd.concat(frames, ignore_index=True)
            self.transformers.fit(sub)
            del sub, frames
            gc.collect()

    # ── Pass 2 : transform + write ────────────────────────────
    def _transform_and_write(self) -> None:
        logger.info("=" * 60)
        logger.info("PASS 2 — Transform & write to %s", self.output_path)
        logger.info("=" * 60)

        pf = pq.ParquetFile(self.input_path)
        writer: Optional[pq.ParquetWriter] = None
        unified_schema: Optional[pa.Schema] = None
        chunk_idx = 0
        rows_in = rows_out = 0

        for batch in pf.iter_batches(batch_size=CHUNK_SIZE):
            if self.max_rows > 0 and rows_in >= self.max_rows:
                break

            chunk = batch.to_pandas()
            n = len(chunk)
            rows_in += n
            chunk_idx += 1

            chunk = _chunk_basic_clean(chunk)
            chunk = add_temporal_features(chunk)
            chunk = add_network_soc_features(chunk)
            chunk = add_behavioral_features(chunk)
            chunk = add_mitre_severity(chunk)
            chunk = self.transformers.transform_chunk(chunk)

            # Drop raw string columns that are now encoded (optional — keep originals for traceability)
            # We keep originals and just add _scaled / _zscored / _enc / OHE columns.

            table = pa.Table.from_pandas(chunk, preserve_index=False)

            if unified_schema is None:
                unified_schema = table.schema
                writer = pq.ParquetWriter(
                    self.output_path, unified_schema,
                    compression='snappy',
                    write_statistics=True,
                )
                # Capture new feature names on first chunk
                base_cols = set(batch.schema.names)
                new_cols  = [c for c in chunk.columns if c not in base_cols]
                self._stats["new_features"] = new_cols
            else:
                table = _reconcile_schema(table, unified_schema)

            writer.write_table(table)
            rows_out += len(chunk)

            logger.info("  chunk %3d | +%d rows | total_out=%d", chunk_idx, len(chunk), rows_out)
            del chunk, table
            gc.collect()

        if writer:
            writer.close()

        self._stats["rows_in"]  = rows_in
        self._stats["rows_out"] = rows_out
        self._stats["chunks"]   = chunk_idx
        logger.info("Pass 2 done — %d rows written.", rows_out)

    # ── Serialise transformers ────────────────────────────────
    def _save_transformers(self) -> None:
        with open(self.pickle_path, 'wb') as f:
            pickle.dump(self.transformers, f, protocol=pickle.HIGHEST_PROTOCOL)
        logger.info("Transformers saved → %s", self.pickle_path)

    # ── Visualisations ────────────────────────────────────────
    def _generate_visuals(self) -> None:
        logger.info("Generating visualisations...")
        try:
            pf = pq.ParquetFile(self.output_path)
            sample_batch = next(pf.iter_batches(batch_size=50_000))
            df = sample_batch.to_pandas()
        except Exception as exc:
            logger.warning("Cannot load sample for visuals: %s", exc)
            return

        # 1. MITRE severity distribution
        if "mitre_severity_score" in df.columns:
            fig, ax = plt.subplots(figsize=(8, 4))
            counts = df["mitre_severity_score"].value_counts().sort_index()
            ax.bar(counts.index.astype(str), counts.values, color='steelblue')
            ax.set_title("MITRE ATT&CK Severity Distribution (sample 50k)")
            ax.set_xlabel("Severity (0=Unknown → 5=Impact)")
            ax.set_ylabel("Count")
            fig.tight_layout()
            out = os.path.join(OUTPUT_DIR, "mitre_severity_dist.png")
            fig.savefig(out, dpi=100)
            plt.close(fig)
            logger.info("  → %s", out)

        # 2. Temporal features
        if "hour_of_day" in df.columns:
            fig, axes = plt.subplots(1, 2, figsize=(12, 4))
            df["hour_of_day"].value_counts().sort_index().plot(
                kind='bar', ax=axes[0], color='tomato')
            axes[0].set_title("Events by Hour of Day")
            axes[0].set_xlabel("Hour")
            df["day_of_week"].value_counts().sort_index().plot(
                kind='bar', ax=axes[1], color='mediumseagreen')
            axes[1].set_title("Events by Day of Week (0=Mon)")
            axes[1].set_xlabel("Day")
            fig.tight_layout()
            out = os.path.join(OUTPUT_DIR, "temporal_features.png")
            fig.savefig(out, dpi=100)
            plt.close(fig)
            logger.info("  → %s", out)

        # 3. Network flags heatmap
        flag_cols = [c for c in [
            "is_internal_src", "is_external_src",
            "is_sensitive_port", "is_high_port",
            "is_business_hours", "is_night_activity", "is_weekend",
            "mitre_is_critical",
        ] if c in df.columns]
        if flag_cols:
            means = df[flag_cols].mean()
            fig, ax = plt.subplots(figsize=(10, 3))
            bars = ax.barh(means.index, means.values, color='darkorange')
            ax.set_xlim(0, 1)
            ax.set_title("SOC Binary Feature Prevalence (sample 50k)")
            ax.set_xlabel("Fraction of events = 1")
            for bar, val in zip(bars, means.values):
                ax.text(bar.get_width() + 0.01, bar.get_y() + bar.get_height()/2,
                        f"{val:.2%}", va='center', fontsize=8)
            fig.tight_layout()
            out = os.path.join(OUTPUT_DIR, "soc_flags_prevalence.png")
            fig.savefig(out, dpi=100)
            plt.close(fig)
            logger.info("  → %s", out)

        # 4. Correlation matrix (scaled numeric only)
        scaled_cols = [c for c in df.columns if c.endswith(("_scaled", "_zscored"))]
        if len(scaled_cols) >= 2:
            corr = df[scaled_cols].corr()
            fig, ax = plt.subplots(figsize=(max(6, len(scaled_cols)), max(5, len(scaled_cols)-1)))
            im = ax.imshow(corr.values, cmap='RdBu_r', vmin=-1, vmax=1, aspect='auto')
            ax.set_xticks(range(len(scaled_cols)))
            ax.set_yticks(range(len(scaled_cols)))
            ax.set_xticklabels(scaled_cols, rotation=45, ha='right', fontsize=7)
            ax.set_yticklabels(scaled_cols, fontsize=7)
            plt.colorbar(im, ax=ax)
            ax.set_title("Correlation — Scaled Features (sample 50k)")
            fig.tight_layout()
            out = os.path.join(OUTPUT_DIR, "feature_correlation.png")
            fig.savefig(out, dpi=100)
            plt.close(fig)
            logger.info("  → %s", out)

    # ── Feature documentation ─────────────────────────────────
    def _write_documentation(self) -> None:
        pf = pq.ParquetFile(self.output_path)
        all_cols = pf.schema_arrow.names

        lines = [
            "# Agent 3 — Feature Documentation",
            f"\nGenerated: {datetime.now().isoformat()}  ",
            f"Input:  `{self.input_path}`  ",
            f"Output: `{self.output_path}`  ",
            f"Rows:   {self._stats['rows_out']:,}  ",
            f"Elapsed: {self._stats['elapsed_s']:.1f}s  ",
            "",
            "## New Features Added",
            "",
            "| Feature | Type | Description |",
            "|---------|------|-------------|",
        ]

        FEATURE_DOCS = {
            # Temporal
            "hour_of_day":        ("int8",    "Hour of event (0–23)"),
            "day_of_week":        ("int8",    "Day of week (0=Mon, 6=Sun)"),
            "is_business_hours":  ("int8",    "1 if event in 08h–18h weekday"),
            "is_night_activity":  ("int8",    "1 if event in 22h–06h"),
            "is_weekend":         ("int8",    "1 if Saturday or Sunday"),
            # Network SOC
            "is_internal_src":    ("int8",    "1 if source.ip is RFC-1918"),
            "is_internal_dst":    ("int8",    "1 if destination.ip is RFC-1918"),
            "is_external_src":    ("int8",    "1 if source.ip is public"),
            "is_external_dst":    ("int8",    "1 if destination.ip is public"),
            "is_sensitive_port":  ("int8",    "1 if src or dst port in SOC sensitive list"),
            "is_high_port":       ("int8",    "1 if src or dst port > 1023"),
            # Behavioral
            "bytes_per_packet":   ("float32", "network.bytes / network.packets"),
            "bytes_ratio":        ("float32", "network.bytes / (network.bytes+1) asymmetry proxy"),
            "pkt_density":        ("float32", "network.packets / (network.bytes+1) burst proxy"),
            "bytes_per_hour":     ("float32", "Throughput: network.bytes / event.duration in hours"),
            "port_entropy_proxy": ("float32", "destination.port % 1024 / 1024 — port spread proxy"),
            # MITRE
            "mitre_severity_score": ("int8",  "MITRE ATT&CK tactic severity 0–5"),
            "mitre_is_critical":    ("int8",  "1 if mitre_severity_score >= 4"),
        }

        for col in self._stats["new_features"]:
            dtype, desc = FEATURE_DOCS.get(col, ("auto", "Encoded / scaled feature"))
            lines.append(f"| `{col}` | {dtype} | {desc} |")

        lines += [
            "",
            "## Scaling Applied",
            "",
            "| Column | Scaler |",
            "|--------|--------|",
        ]
        for col in MINMAX_COLS:
            if col in self.transformers.minmax:
                lines.append(f"| `{col}` | MinMaxScaler → `{col}_scaled` |")
        for col in STANDARD_COLS:
            if col in self.transformers.std:
                lines.append(f"| `{col}` | StandardScaler → `{col}_zscored` |")

        lines += [
            "",
            "## Encoding Applied",
            "",
            "| Column | Encoder | Output |",
            "|--------|---------|--------|",
        ]
        for col in LABEL_COLS:
            if col in self.transformers.le:
                lines.append(f"| `{col}` | LabelEncoder | `{col}_enc` |")
        for col in OHE_COLS:
            if col in self.transformers.ohe:
                names = ", ".join(f"`{n}`" for n in self.transformers.ohe_feature_names[col][:5])
                if len(self.transformers.ohe_feature_names[col]) > 5:
                    names += " …"
                lines.append(f"| `{col}` | OneHotEncoder | {names} |")

        lines += [
            "",
            "## MITRE ATT&CK Severity Mapping",
            "",
            "| Tactic | Score |",
            "|--------|-------|",
        ]
        for tactic, score in sorted(MITRE_SEVERITY.items(), key=lambda x: -x[1]):
            lines.append(f"| {tactic} | {score} |")

        lines += [
            "",
            "## All Output Columns",
            "",
            "```",
        ]
        for col in sorted(all_cols):
            lines.append(col)
        lines.append("```")

        Path(self.doc_path).write_text("\n".join(lines), encoding='utf-8')
        logger.info("Feature documentation → %s", self.doc_path)

    # ── Entry point ───────────────────────────────────────────
    def run(self) -> Dict:
        t0 = time.time()
        logger.info("=" * 60)
        logger.info("AGENT 3 — NORMALISATION & FEATURE ENGINEERING")
        logger.info("=" * 60)
        logger.info("Input  : %s", self.input_path)
        logger.info("Output : %s", self.output_path)

        if not os.path.exists(self.input_path):
            raise FileNotFoundError(f"Input parquet not found: {self.input_path}")

        pf = pq.ParquetFile(self.input_path)
        total_rows = pf.metadata.num_rows
        logger.info("Input rows: %d | row-groups: %d", total_rows, pf.metadata.num_row_groups)

        self._fit_on_subsample()
        self._transform_and_write()
        self._save_transformers()
        self._generate_visuals()
        self._write_documentation()

        self._stats["elapsed_s"] = time.time() - t0
        logger.info("=" * 60)
        logger.info("AGENT 3 DONE — %.1fs | %d rows | %d new features",
                    self._stats["elapsed_s"],
                    self._stats["rows_out"],
                    len(self._stats["new_features"]))
        logger.info("=" * 60)

        _write_status(self._stats, self.output_path)
        return self._stats


# ─────────────────────────────────────────────────────────────
# Schema reconciliation helper
# ─────────────────────────────────────────────────────────────

def _reconcile_schema(table: pa.Table, target: pa.Schema) -> pa.Table:
    """Cast table columns to match target schema; add null columns for missing ones."""
    cols = {}
    for field in target:
        if field.name in table.schema.names:
            col = table.column(field.name)
            if col.type != field.type:
                try:
                    col = col.cast(field.type, safe=False)
                except Exception:
                    col = pa.nulls(len(table), type=field.type)
        else:
            col = pa.nulls(len(table), type=field.type)
        cols[field.name] = col
    return pa.table(cols, schema=target)


def _chunk_basic_clean(df: pd.DataFrame) -> pd.DataFrame:
    """Minimal defensive cleanup per chunk."""
    # Normalise column names (strip whitespace)
    df.columns = df.columns.str.strip()
    # Replace inf values in numeric columns
    num_cols = df.select_dtypes(include=[np.number]).columns
    df[num_cols] = df[num_cols].replace([np.inf, -np.inf], np.nan)
    return df


def _write_status(stats: Dict, output_path: str) -> None:
    status = {
        "agent": "agent3_features",
        "status": "success",
        "timestamp": datetime.now().isoformat(),
        "output_file": output_path,
        "rows_processed": stats["rows_out"],
        "new_features_count": len(stats["new_features"]),
        "elapsed_seconds": round(stats["elapsed_s"], 1),
    }
    status_path = os.path.join(OUTPUT_DIR, "agent3_status.json")
    with open(status_path, 'w', encoding='utf-8') as f:
        json.dump(status, f, indent=2)
    logger.info("Status → %s", status_path)


# ─────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Agent 3 — SOC Feature Engineering"
    )
    parser.add_argument("--input",   default=DEFAULT_INPUT,
                        help="Path to cleaned_data_fixed.parquet")
    parser.add_argument("--output",  default=DEFAULT_OUTPUT,
                        help="Output parquet path")
    parser.add_argument("--pickle",  default=DEFAULT_PICKLE,
                        help="Output pickle path for transformers")
    parser.add_argument("--doc",     default=DEFAULT_DOC,
                        help="Output markdown documentation path")
    parser.add_argument("--max-rows", type=int, default=0,
                        help="Max rows to process (0 = all)")
    args = parser.parse_args()

    engineer = FeatureEngineer(
        input_path  = os.path.normpath(args.input),
        output_path = os.path.normpath(args.output),
        pickle_path = os.path.normpath(args.pickle),
        doc_path    = os.path.normpath(args.doc),
        max_rows    = args.max_rows,
    )
    engineer.run()


if __name__ == "__main__":
    main()

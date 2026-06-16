"""
Agent 4 — UEBA Context Enricher
================================
User and Entity Behavior Analytics + Contextual Enrichment for the SOC platform.

Pipeline:
  Pass 1  → fit baselines on 200 k-row subsample
  Pass 2  → stream full Parquet chunk-by-chunk, enrich, write output

Output: phase4_ueba_enriched.parquet  (+ CSVs, JSON, PNGs)

Usage:
  python context_enricher.py --input path/to/phase3_features_ml_ready.parquet
  python context_enricher.py --input ... --max-rows 0   # 0 = unlimited
  python context_enricher.py --input ... --config agent4_config.json
"""

from __future__ import annotations

# ──────────────────────────────────────────────────────────────────────────────
# Stdlib
# ──────────────────────────────────────────────────────────────────────────────
import argparse
import gc
import json
import logging
import os
import pickle
import platform
import random
import sys
import time
import traceback
import warnings
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

warnings.filterwarnings("ignore", category=FutureWarning)

# ──────────────────────────────────────────────────────────────────────────────
# Third-party
# ──────────────────────────────────────────────────────────────────────────────
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
from sklearn.preprocessing import MinMaxScaler

try:
    import psutil
    _HAS_PSUTIL = True
except ImportError:
    _HAS_PSUTIL = False

try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import matplotlib.ticker as mticker
    _HAS_MPL = True
except ImportError:
    _HAS_MPL = False

# ──────────────────────────────────────────────────────────────────────────────
# Reproducibility
# ──────────────────────────────────────────────────────────────────────────────
_SEED = 42
random.seed(_SEED)
np.random.seed(_SEED)

# ──────────────────────────────────────────────────────────────────────────────
# Constants / Configuration defaults
# ──────────────────────────────────────────────────────────────────────────────
SCHEMA_VERSION = "1.0"
FEATURE_VERSION = "4.0"

DEFAULTS: Dict[str, Any] = {
    # Streaming
    "CHUNK_SIZE": 100_000,
    "SUBSAMPLE_ROWS": 200_000,
    # Temporal
    "BUSINESS_HOUR_START": 8,
    "BUSINESS_HOUR_END": 18,
    # Spike detection
    "SPIKE_WINDOW_1H_SECONDS": 3600,
    "SPIKE_WINDOW_24H_SECONDS": 86400,
    "SPIKE_MULTIPLIER": 3.0,        # x times above rolling mean → spike
    "ROLLING_STATE_MAX_EVENTS": 500,
    # Rare event
    "RARE_COUNT_THRESHOLD": 3,      # seen < N times in subsample → rare
    # UEBA scoring weights (must sum to 1.0)
    "W_BEHAVIORAL": 0.25,
    "W_TEMPORAL": 0.20,
    "W_SENSITIVE_PORT": 0.15,
    "W_ENTITY_HISTORY": 0.15,
    "W_BURST": 0.15,
    "W_RARE_EVENT": 0.10,
    # Adaptive threshold
    "MAD_SCALE": 1.4826,            # consistency factor for MAD → σ
    "PERCENTILE_HIGH": 95,
    "PERCENTILE_LOW": 5,
    # Drift detection
    "DRIFT_WINDOW_CHUNKS": 5,
    # Campaign correlation
    "CAMPAIGN_WINDOW_SECONDS": 300,
    "CAMPAIGN_MIN_ENTITIES": 2,
    # Sensitive ports
    "SENSITIVE_PORTS": [
        21, 22, 23, 25, 53, 80, 110, 135, 137, 138, 139,
        143, 389, 443, 445, 512, 513, 514, 1433, 1521, 3306,
        3389, 4444, 5985, 5986, 8080, 8443, 9200, 27017,
    ],
    # Entity columns to analyze
    "ENTITY_COLUMNS": ["source.ip", "destination.ip", "user.name", "host.name", "host.ip"],
    # MITRE behavioral rules: (condition_key, tactic, technique_id, score)
    "MITRE_BEHAVIOR_RULES": [
        ("rdp_excessive",      "Lateral Movement",  "T1021",     4.0),
        ("smb_lateral",        "Lateral Movement",  "T1021.002", 4.5),
        ("night_priv_esc",     "Privilege Escalation","T1078",   4.5),
        ("exfil_bytes",        "Exfiltration",      "T1041",     4.0),
        ("port_scan",          "Discovery",         "T1046",     3.0),
        ("off_hours_rdp",      "Lateral Movement",  "T1021",     3.5),
        ("new_sensitive_port", "Discovery",         "T1046",     2.5),
        ("new_country",        "Initial Access",    "T1078",     3.0),
    ],
    # UEBA severity bands
    "SEVERITY_BANDS": [
        (75, "Critical"),
        (50, "High"),
        (25, "Medium"),
        (0,  "Low"),
    ],
    # Output compression
    "PARQUET_COMPRESSION": "snappy",
    "PARQUET_ROW_GROUP_SIZE": 100_000,
}


def load_config(config_path: Optional[str]) -> Dict[str, Any]:
    """Merge file config over defaults."""
    cfg = DEFAULTS.copy()
    if config_path and Path(config_path).exists():
        with open(config_path) as fh:
            overrides = json.load(fh)
        cfg.update(overrides)
        logging.getLogger("agent4").info("Config loaded from %s", config_path)
    return cfg


# ──────────────────────────────────────────────────────────────────────────────
# Structured logger
# ──────────────────────────────────────────────────────────────────────────────

def build_logger(output_dir: Path) -> logging.Logger:
    logger = logging.getLogger("agent4")
    logger.setLevel(logging.DEBUG)
    fmt = logging.Formatter(
        "%(asctime)s  %(levelname)-8s  %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    ch = logging.StreamHandler(sys.stdout)
    ch.setFormatter(fmt)
    fh = logging.FileHandler(output_dir / "agent4.log", encoding="utf-8")
    fh.setFormatter(fmt)
    logger.addHandler(ch)
    logger.addHandler(fh)
    return logger


# ──────────────────────────────────────────────────────────────────────────────
# Schema validation
# ──────────────────────────────────────────────────────────────────────────────

REQUIRED_COLUMNS = {"source.ip", "destination.port", "bytes_in", "bytes_out"}
# bytes_in / bytes_out aliases acceptable from Agent 3 schema
_BYTES_IN_ALIASES  = ["bytes_in",  "network.bytes"]
_BYTES_OUT_ALIASES = ["bytes_out", "network.bytes"]
_TS_ALIASES = ["timestamp", "@timestamp", "event_time", "TimeGenerated"]


def detect_timestamp_column(columns: List[str]) -> Optional[str]:
    for alias in _TS_ALIASES:
        if alias in columns:
            return alias
    return None


def validate_schema(df: pd.DataFrame, logger: logging.Logger) -> Tuple[bool, str, str]:
    """Return (ok, ts_col, bytes_col)."""
    cols = set(df.columns)

    ts_col = detect_timestamp_column(list(cols))
    if ts_col is None:
        logger.error("No timestamp column found. Expected one of %s", _TS_ALIASES)
        return False, "", ""

    # bytes column (Agent 3 uses network.bytes)
    bytes_col = next((a for a in _BYTES_IN_ALIASES if a in cols), None)
    if bytes_col is None:
        logger.error("No bytes column found. Expected one of %s", _BYTES_IN_ALIASES)
        return False, ts_col, ""

    missing = REQUIRED_COLUMNS - {"bytes_in", "bytes_out"} - cols
    if "source.ip" not in cols:
        logger.error("Required column 'source.ip' missing.")
        return False, ts_col, bytes_col
    if "destination.port" not in cols:
        logger.error("Required column 'destination.port' missing.")
        return False, ts_col, bytes_col

    return True, ts_col, bytes_col


# ──────────────────────────────────────────────────────────────────────────────
# Timezone normalization
# ──────────────────────────────────────────────────────────────────────────────

def normalize_timestamps(series: pd.Series) -> pd.Series:
    """Parse mixed timestamp strings → UTC, naive or tz-aware."""
    ts = pd.to_datetime(series, utc=True, errors="coerce")
    if ts.dt.tz is None:
        ts = ts.dt.tz_localize("UTC")
    else:
        ts = ts.dt.tz_convert("UTC")
    return ts


# ──────────────────────────────────────────────────────────────────────────────
# Baseline persistence
# ──────────────────────────────────────────────────────────────────────────────

class BaselineBundle:
    """Holds fitted baselines + metadata for versioning."""

    def __init__(self, cfg: Dict[str, Any]) -> None:
        self.schema_version: str = SCHEMA_VERSION
        self.feature_version: str = FEATURE_VERSION
        self.created_at: str = datetime.now(timezone.utc).isoformat()
        self.training_rows: int = 0
        self.cfg = cfg

        # Per-entity-type baseline dicts  {entity_val: {stat: value}}
        self.entity_stats: Dict[str, Dict[str, Any]] = {}

        # Adaptive thresholds for global numeric features
        self.adaptive_thresholds: Dict[str, Dict[str, float]] = {}

        # Rare-event frequency tables  {column: Counter-like dict}
        self.rare_freq: Dict[str, Dict[str, int]] = {}

        # MinMaxScaler fitted on subsample ueba raw scores
        self.ueba_scaler: Optional[MinMaxScaler] = None

        # Protocol / port baselines per IP
        self.ip_protocols: Dict[str, set] = {}
        self.ip_ports: Dict[str, set] = {}
        self.ip_night: Dict[str, bool] = {}   # ever seen night activity?

    def save(self, path: Path) -> None:
        with open(path, "wb") as fh:
            pickle.dump(self, fh, protocol=pickle.HIGHEST_PROTOCOL)

    @staticmethod
    def load(path: Path) -> "BaselineBundle":
        with open(path, "rb") as fh:
            return pickle.load(fh)


# ──────────────────────────────────────────────────────────────────────────────
# Streaming state (rolling windows across chunks)
# ──────────────────────────────────────────────────────────────────────────────

class EntityRollingState:
    """
    Lightweight per-entity circular buffer of recent event timestamps + metrics.
    Trimmed to MAX_EVENTS entries to bound memory.
    """

    def __init__(self, max_events: int = 500) -> None:
        self.max_events = max_events
        # {entity_val: deque of (unix_ts, bytes_out, dest_port)}
        self._events: Dict[str, deque] = defaultdict(lambda: deque(maxlen=max_events))
        # cumulative risk memory
        self._ueba_history: Dict[str, deque] = defaultdict(lambda: deque(maxlen=200))

    def add_events(
        self,
        entities: pd.Series,
        ts_unix: pd.Series,
        bytes_out: pd.Series,
        dest_ports: pd.Series,
        ueba_raw: pd.Series,
    ) -> None:
        df_tmp = pd.DataFrame({
            "e": entities, "ts": ts_unix,
            "bo": bytes_out, "dp": dest_ports, "sc": ueba_raw,
        }).dropna(subset=["e"])
        for row in df_tmp.itertuples(index=False):
            self._events[row.e].append((row.ts, row.bo, row.dp))
            self._ueba_history[row.e].append(row.sc)

    def get_1h_count(self, entity: str, ref_ts: float) -> int:
        cutoff = ref_ts - 3600
        return sum(1 for (ts, _, __) in self._events[entity] if ts >= cutoff)

    def get_24h_bytes_out(self, entity: str, ref_ts: float) -> float:
        cutoff = ref_ts - 86400
        return sum(bo for (ts, bo, _) in self._events[entity] if ts >= cutoff)

    def get_entity_risk_stats(self, entity: str) -> Tuple[float, float, int]:
        """Return (rolling_mean, rolling_max, anomaly_count)."""
        hist = list(self._ueba_history[entity])
        if not hist:
            return 0.0, 0.0, 0
        arr = np.array(hist, dtype=np.float32)
        return float(arr.mean()), float(arr.max()), int((arr > 50).sum())

    def entity_count(self) -> int:
        return len(self._events)


# ──────────────────────────────────────────────────────────────────────────────
# Drift detector (across chunk windows)
# ──────────────────────────────────────────────────────────────────────────────

class DriftDetector:
    """Tracks per-entity feature rolling means across DRIFT_WINDOW_CHUNKS chunks."""

    def __init__(self, window: int = 5) -> None:
        self.window = window
        # {entity: deque of chunk-level mean bytes_out}
        self._bytes_history: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=window)
        )
        self._hour_history: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=window)
        )

    def update(self, df: pd.DataFrame, entity_col: str) -> None:
        if entity_col not in df.columns:
            return
        for ent, grp in df.groupby(entity_col, observed=True):
            if "network.bytes" in grp.columns:
                self._bytes_history[ent].append(float(grp["network.bytes"].mean()))
            if "hour_of_day" in grp.columns:
                self._hour_history[ent].append(float(grp["hour_of_day"].mean()))

    def drift_score(self, entity: str) -> float:
        """0.0 = stable, 1.0 = severe drift."""
        scores = []
        for hist in (self._bytes_history[entity], self._hour_history[entity]):
            arr = np.array(list(hist), dtype=np.float32)
            if len(arr) < 2:
                continue
            std = np.std(arr)
            rng = np.ptp(arr)
            scores.append(min(1.0, rng / (std + 1e-9) / 10.0))
        return float(np.mean(scores)) if scores else 0.0


# ──────────────────────────────────────────────────────────────────────────────
# Campaign correlator
# ──────────────────────────────────────────────────────────────────────────────

class CampaignCorrelator:
    """
    Detect synchronized anomalies across entities hitting the same destination
    within CAMPAIGN_WINDOW_SECONDS.
    """

    def __init__(self, window_sec: int = 300, min_entities: int = 2) -> None:
        self.window_sec = window_sec
        self.min_entities = min_entities
        # {dest_ip: deque of (ts, src_ip)}
        self._hits: Dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))
        self._campaign_counter = 0
        # {(src, dst) sorted tuple: campaign_id}
        self._assignments: Dict[Tuple[str, str], str] = {}

    def ingest(self, df: pd.DataFrame, ts_col: str) -> pd.Series:
        """Return a Series of campaign_correlation_id strings (empty = no campaign)."""
        result = pd.array([""] * len(df), dtype=object)
        if "source.ip" not in df.columns or "destination.ip" not in df.columns:
            return pd.Series(result, index=df.index)

        ts_unix = df[ts_col].astype("int64") // 10**9 if pd.api.types.is_datetime64_any_dtype(df[ts_col]) \
            else pd.to_numeric(df[ts_col], errors="coerce").fillna(0)

        for idx, (_, row) in enumerate(df.iterrows()):
            src = row.get("source.ip", "")
            dst = row.get("destination.ip", "")
            ts  = float(ts_unix.iloc[idx]) if idx < len(ts_unix) else 0.0
            if pd.isna(src) or pd.isna(dst):
                continue
            # Clean old hits
            dq = self._hits[dst]
            while dq and (ts - dq[0][0]) > self.window_sec:
                dq.popleft()
            dq.append((ts, src))
            unique_srcs = {s for _, s in dq}
            if len(unique_srcs) >= self.min_entities:
                key = tuple(sorted([src, dst]))
                if key not in self._assignments:
                    self._campaign_counter += 1
                    self._assignments[key] = f"CAMP-{self._campaign_counter:04d}"
                result[idx] = self._assignments[key]
        return pd.Series(result, index=df.index, dtype=str)


# ──────────────────────────────────────────────────────────────────────────────
# Adaptive threshold helpers
# ──────────────────────────────────────────────────────────────────────────────

def compute_mad_threshold(series: pd.Series, scale: float, pct_high: int) -> float:
    """Upper bound = median + scale * MAD, capped at given percentile."""
    vals = series.dropna().values.astype(np.float32)
    if len(vals) == 0:
        return 0.0
    median = float(np.median(vals))
    mad = float(np.median(np.abs(vals - median)))
    mad_bound = median + scale * mad
    pct_bound = float(np.percentile(vals, pct_high))
    return min(mad_bound, pct_bound)


def fit_adaptive_thresholds(df: pd.DataFrame, cfg: Dict) -> Dict[str, Dict[str, float]]:
    thresholds: Dict[str, Dict[str, float]] = {}
    numeric_cols = ["network.bytes", "bytes_per_packet", "bytes_ratio",
                    "pkt_density", "ae_anomaly_score", "lqs_score"]
    for col in numeric_cols:
        if col not in df.columns:
            continue
        vals = df[col].dropna().astype(np.float32)
        if len(vals) == 0:
            continue
        thresholds[col] = {
            "p5":  float(np.percentile(vals, cfg["PERCENTILE_LOW"])),
            "p95": float(np.percentile(vals, cfg["PERCENTILE_HIGH"])),
            "mad": compute_mad_threshold(vals, cfg["MAD_SCALE"], cfg["PERCENTILE_HIGH"]),
            "mean": float(vals.mean()),
            "std":  float(vals.std()),
        }
    return thresholds


# ──────────────────────────────────────────────────────────────────────────────
# Pass 1: fit baselines on subsample
# ──────────────────────────────────────────────────────────────────────────────

def fit_baselines(
    pf: pq.ParquetFile,
    ts_col: str,
    bytes_col: str,
    cfg: Dict[str, Any],
    logger: logging.Logger,
) -> BaselineBundle:

    logger.info("Pass 1 — fitting baselines on %d-row subsample ...", cfg["SUBSAMPLE_ROWS"])
    bundle = BaselineBundle(cfg)

    # Step-sample across file
    total = pf.metadata.num_rows
    step  = max(1, total // cfg["SUBSAMPLE_ROWS"])
    frames: List[pd.DataFrame] = []
    rows_collected = 0

    for batch in pf.iter_batches(batch_size=cfg["CHUNK_SIZE"]):
        df_b = batch.to_pandas()
        sample = df_b.iloc[::step].copy()
        frames.append(sample)
        rows_collected += len(sample)
        del df_b, sample
        gc.collect()
        if rows_collected >= cfg["SUBSAMPLE_ROWS"]:
            break

    df = pd.concat(frames, ignore_index=True)
    del frames
    gc.collect()
    bundle.training_rows = len(df)
    logger.info("Subsample size: %d rows", bundle.training_rows)

    # Timestamp
    df["_ts"] = normalize_timestamps(df[ts_col])

    # ── Adaptive thresholds
    bundle.adaptive_thresholds = fit_adaptive_thresholds(df, cfg)

    # ── Rare-event frequency tables
    freq_cols = [
        ("source.ip", "destination.port", "country_col"),
        "threat.mitre.tactic", "network.protocol", "event.category",
    ]
    for col in ["threat.mitre.tactic", "source_original.tool", "event.category"]:
        if col in df.columns:
            vc = df[col].astype(str).value_counts().to_dict()
            bundle.rare_freq[col] = vc

    # ── Per-entity IP baselines
    src_col = "source.ip"
    if src_col in df.columns:
        df[src_col] = df[src_col].astype(str)
        for ip, grp in df.groupby(src_col, observed=True):
            if pd.isna(ip) or ip == "nan":
                continue
            ports_seen: set = set()
            if "destination.port" in grp.columns:
                ports_seen = set(grp["destination.port"].dropna().astype(int).tolist())
            protos_seen: set = set()
            if "network.protocol" in grp.columns:
                protos_seen = set(grp["network.protocol"].dropna().astype(str).tolist())
            night_seen = False
            if "is_night_activity" in grp.columns:
                night_seen = bool(grp["is_night_activity"].any())

            bundle.ip_ports[ip]    = ports_seen
            bundle.ip_protocols[ip] = protos_seen
            bundle.ip_night[ip]    = night_seen

            bundle.entity_stats[ip] = {
                "mean_bytes": float(grp[bytes_col].mean()) if bytes_col in grp.columns else 0.0,
                "std_bytes":  float(grp[bytes_col].std(ddof=0))  if bytes_col in grp.columns else 1.0,
                "mean_severity": float(grp["event.severity"].mean()) if "event.severity" in grp.columns else 0.0,
                "event_count": len(grp),
                "night_ratio": float(grp["is_night_activity"].mean()) if "is_night_activity" in grp.columns else 0.0,
                "sensitive_port_ratio": float(grp["is_sensitive_port"].mean()) if "is_sensitive_port" in grp.columns else 0.0,
            }

    # ── ae_anomaly_score p99 — used for log-scale normalization in Pass 2
    if "ae_anomaly_score" in df.columns:
        bundle.ae_score_p99 = float(df["ae_anomaly_score"].quantile(0.99))
    else:
        bundle.ae_score_p99 = 1.0
    logger.info("ae_anomaly_score p99 = %.2f (used for log-norm)", bundle.ae_score_p99)

    # ── Fit UEBA scaler placeholder (will refit at end of Pass 2)
    bundle.ueba_scaler = MinMaxScaler(feature_range=(0, 100))
    bundle.ueba_scaler.fit(np.array([[0.0], [1.0]]))

    del df
    gc.collect()

    logger.info("Pass 1 complete. Entities profiled: %d", len(bundle.entity_stats))
    return bundle


# ──────────────────────────────────────────────────────────────────────────────
# Feature engineering helpers (vectorized, no row loops)
# ──────────────────────────────────────────────────────────────────────────────

def add_temporal_ueba(df: pd.DataFrame, ts_col: str, cfg: Dict) -> pd.DataFrame:
    """Add is_off_hours_activity (not in Agent 3 — that one uses is_business_hours)."""
    if "_ts_utc" not in df.columns:
        df["_ts_utc"] = normalize_timestamps(df[ts_col])
    hour = df["_ts_utc"].dt.hour
    bh_start = cfg["BUSINESS_HOUR_START"]
    bh_end   = cfg["BUSINESS_HOUR_END"]
    df["is_off_hours_activity"] = (
        ~((hour >= bh_start) & (hour < bh_end))
    ).astype(np.int8)
    df["_ts_unix"] = df["_ts_utc"].astype("int64") // 10**9
    return df


def add_rare_event_flags(
    df: pd.DataFrame,
    bundle: BaselineBundle,
    cfg: Dict,
) -> pd.DataFrame:
    """
    is_new_protocol, is_new_sensitive_port_behavior, is_new_night_activity.
    is_new_country is omitted (no country column in Agent 3 data) and filled=0.
    """
    src = df["source.ip"].astype(str) if "source.ip" in df.columns else pd.Series([""] * len(df))
    thr = cfg["RARE_COUNT_THRESHOLD"]

    # is_new_country — not available, set to 0
    df["is_new_country"] = np.int8(0)

    # is_new_protocol
    if "network.protocol" in df.columns:
        def _new_proto(row_tuple):
            ip, proto = row_tuple
            if ip in bundle.ip_protocols and str(proto) in bundle.ip_protocols[ip]:
                return 0
            return 1
        df["is_new_protocol"] = np.array(
            [_new_proto(t) for t in zip(src, df["network.protocol"].astype(str))],
            dtype=np.int8,
        )
    else:
        df["is_new_protocol"] = np.int8(0)

    # is_new_sensitive_port_behavior
    if "destination.port" in df.columns and "is_sensitive_port" in df.columns:
        sens_mask = df["is_sensitive_port"].astype(bool)
        ports_int = df["destination.port"].fillna(-1).astype(int)
        def _new_port(ip, port, is_sens):
            if not is_sens:
                return 0
            if ip in bundle.ip_ports and port in bundle.ip_ports[ip]:
                return 0
            return 1
        df["is_new_sensitive_port_behavior"] = np.array(
            [_new_port(ip, p, s) for ip, p, s in zip(src, ports_int, sens_mask)],
            dtype=np.int8,
        )
    else:
        df["is_new_sensitive_port_behavior"] = np.int8(0)

    # is_new_night_activity
    if "is_night_activity" in df.columns:
        night_mask = df["is_night_activity"].astype(bool)
        df["is_new_night_activity"] = np.array(
            [1 if (n and not bundle.ip_night.get(ip, False)) else 0
             for ip, n in zip(src, night_mask)],
            dtype=np.int8,
        )
    else:
        df["is_new_night_activity"] = np.int8(0)

    return df


def add_behavioral_deviation(
    df: pd.DataFrame,
    bundle: BaselineBundle,
    bytes_col: str,
) -> pd.DataFrame:
    """Z-score of entity bytes vs its own baseline mean/std."""
    src = df["source.ip"].astype(str) if "source.ip" in df.columns else pd.Series([""] * len(df))

    if bytes_col in df.columns:
        bytes_vals = df[bytes_col].fillna(0.0).astype(np.float32)

        def _zscore(ip, b):
            stats = bundle.entity_stats.get(ip, {})
            mean = stats.get("mean_bytes", 0.0)
            std  = stats.get("std_bytes",  1.0) or 1.0
            return float(abs(b - mean) / std)

        df["entity_bytes_deviation"] = np.array(
            [_zscore(ip, b) for ip, b in zip(src, bytes_vals)],
            dtype=np.float32,
        )
    else:
        df["entity_bytes_deviation"] = np.float32(0.0)

    return df


def add_spike_detection(
    df: pd.DataFrame,
    rolling: EntityRollingState,
    cfg: Dict,
) -> pd.DataFrame:
    """
    Uses EntityRollingState to compute 1h connection count and 24h bytes.
    Results normalised → spike_1h_flag, spike_24h_bytes_flag.
    """
    src       = df["source.ip"].astype(str)  if "source.ip"       in df.columns else pd.Series([""] * len(df))
    ts_unix   = df["_ts_unix"]               if "_ts_unix"         in df.columns else pd.Series([0.0] * len(df))
    bytes_col_vals = (
        df["network.bytes"].fillna(0.0).astype(np.float32)
        if "network.bytes" in df.columns
        else pd.Series([0.0] * len(df))
    )

    counts_1h: List[int]   = []
    bytes_24h: List[float] = []

    for ip, ts in zip(src, ts_unix):
        counts_1h.append(rolling.get_1h_count(ip, float(ts)))
        bytes_24h.append(rolling.get_24h_bytes_out(ip, float(ts)))

    counts_arr = np.array(counts_1h, dtype=np.float32)
    bytes_arr  = np.array(bytes_24h, dtype=np.float32)

    # Spike if > SPIKE_MULTIPLIER * column mean
    c_mean = counts_arr.mean() or 1.0
    b_mean = bytes_arr.mean()  or 1.0
    multiplier = cfg["SPIKE_MULTIPLIER"]

    df["spike_1h_conn_count"]  = counts_arr.astype(np.int32)
    df["spike_24h_bytes_out"]  = bytes_arr.astype(np.float32)
    df["spike_1h_flag"]        = (counts_arr > multiplier * c_mean).astype(np.int8)
    df["spike_24h_bytes_flag"] = (bytes_arr  > multiplier * b_mean).astype(np.int8)

    return df


def add_entity_risk_memory(
    df: pd.DataFrame,
    rolling: EntityRollingState,
) -> pd.DataFrame:
    """entity_risk_history_score = rolling mean UEBA for this entity."""
    src = df["source.ip"].astype(str) if "source.ip" in df.columns else pd.Series([""] * len(df))
    means, maxes, anomaly_cnts = [], [], []
    for ip in src:
        m, mx, cnt = rolling.get_entity_risk_stats(ip)
        means.append(m)
        maxes.append(mx)
        anomaly_cnts.append(cnt)

    df["entity_risk_history_mean"]    = np.array(means,        dtype=np.float32)
    df["entity_risk_history_max"]     = np.array(maxes,        dtype=np.float32)
    df["entity_anomaly_freq"]         = np.array(anomaly_cnts, dtype=np.int32)
    df["entity_risk_history_score"]   = np.array(means,        dtype=np.float32)  # alias
    return df


def add_drift_scores(
    df: pd.DataFrame,
    drift: DriftDetector,
    entity_col: str = "source.ip",
) -> pd.DataFrame:
    src = df[entity_col].astype(str) if entity_col in df.columns else pd.Series([""] * len(df))
    df["behavior_drift_score"] = np.array(
        [drift.drift_score(ip) for ip in src],
        dtype=np.float32,
    )
    return df


# ──────────────────────────────────────────────────────────────────────────────
# MITRE behavioral enrichment
# ──────────────────────────────────────────────────────────────────────────────
_RDP_PORTS  = {3389}
_SMB_PORTS  = {445, 139}
_EXFIL_BYTE_THRESHOLD = 1_000_000  # 1 MB in 1h → suspected exfil


def detect_behavioral_mitre(df: pd.DataFrame, cfg: Dict) -> pd.DataFrame:
    """
    Vectorized MITRE behavior detection → mitre_behavior_tactic, mitre_behavior_score.
    """
    n = len(df)
    tactics = np.full(n, "", dtype=object)
    scores  = np.zeros(n, dtype=np.float32)

    def _col(name, default=None):
        if name in df.columns:
            return df[name]
        return pd.Series([default] * n, index=df.index)

    dest_port   = _col("destination.port", -1).fillna(-1).astype(int)
    night       = _col("is_night_activity", 0).astype(bool)
    severity    = _col("event.severity", 0).fillna(0).astype(int)
    bytes_out   = _col("spike_24h_bytes_out", 0.0).fillna(0.0).astype(float)
    spike_1h    = _col("spike_1h_flag", 0).astype(bool)
    spike_24h   = _col("spike_24h_bytes_flag", 0).astype(bool)
    new_port    = _col("is_new_sensitive_port_behavior", 0).astype(bool)
    new_country = _col("is_new_country", 0).astype(bool)

    is_rdp = dest_port.isin(_RDP_PORTS)
    is_smb = dest_port.isin(_SMB_PORTS)

    # T1021  RDP excessive
    mask = is_rdp & spike_1h
    tactics[mask.values] = "Lateral Movement"
    scores[mask.values]  = np.maximum(scores[mask.values], 4.0)

    # T1021.002  SMB lateral movement
    mask = is_smb & (spike_1h | spike_24h)
    tactics[mask.values] = "Lateral Movement"
    scores[mask.values]  = np.maximum(scores[mask.values], 4.5)

    # T1078  Night-time + high severity
    mask = night & (severity > 50)
    tactics[mask.values] = "Privilege Escalation"
    scores[mask.values]  = np.maximum(scores[mask.values], 4.5)

    # T1041  Exfiltration (large 24h bytes)
    mask = bytes_out > _EXFIL_BYTE_THRESHOLD
    tactics[mask.values] = "Exfiltration"
    scores[mask.values]  = np.maximum(scores[mask.values], 4.0)

    # T1046  Port scanning (new sensitive port spike)
    mask = new_port & spike_1h
    tactics[mask.values] = "Discovery"
    scores[mask.values]  = np.maximum(scores[mask.values], 3.0)

    # T1078  New country access
    mask = new_country
    tactics[mask.values] = "Initial Access"
    scores[mask.values]  = np.maximum(scores[mask.values], 3.0)

    df["mitre_behavior_tactic"] = tactics
    df["mitre_behavior_score"]  = scores
    return df


# ──────────────────────────────────────────────────────────────────────────────
# UEBA raw score (0-1 before scaling)
# ──────────────────────────────────────────────────────────────────────────────

def compute_ueba_raw(
    df: pd.DataFrame,
    cfg: Dict,
    ae_p99: float = 1.0,
) -> pd.Series:
    """
    Weighted composite UEBA score in [0, 1] (multiplied by 100 after).

    Weight breakdown (sums to 1.0):
      Agent 2 primary signals : 0.48
        if_anomaly            : 0.22  (Isolation Forest binary — most reliable)
        ae_anomaly_score      : 0.13  (Autoencoder, log1p-normalized vs p99)
        event.severity        : 0.08  (0-100 → 0-1)
        lqs_score inverse     : 0.05  (low quality ↔ suspicious)
      UEBA behavioral signals : 0.52
        entity_bytes_deviation: 0.15  (z-score / 5)
        is_off_hours_activity : 0.10
        is_sensitive_port     : 0.08
        spike (1h+24h)        : 0.07
        entity_history        : 0.05
        rare events           : 0.05
        mitre_behavior_score  : 0.02
    """
    n = len(df)

    def _safe(col: str, default: float = 0.0, scale: float = 1.0) -> np.ndarray:
        if col in df.columns:
            return (df[col].fillna(default).astype(np.float32) / scale).clip(0.0, 1.0).values
        return np.zeros(n, dtype=np.float32)

    # ── Agent 2 primary signals
    if_anom = _safe("if_anomaly", scale=1.0)

    # ae_anomaly_score: log1p-normalized against the subsample p99 so outliers
    # (score = 6000+) map to ~1.0 while the typical ~0.25 maps to ~0.03.
    ae_scale = max(1.0, ae_p99)
    if "ae_anomaly_score" in df.columns:
        ae_raw  = df["ae_anomaly_score"].fillna(0.0).astype(np.float32).values
        ae_anom = np.clip(np.log1p(ae_raw) / np.log1p(ae_scale), 0.0, 1.0)
    else:
        ae_anom = np.zeros(n, dtype=np.float32)

    sev     = _safe("event.severity",  default=50.0, scale=100.0)
    lqs_inv = 1.0 - _safe("lqs_score", default=0.5,  scale=1.0)

    # ── UEBA behavioral signals
    behavioral = _safe("entity_bytes_deviation", scale=5.0)
    temporal   = _safe("is_off_hours_activity",  scale=1.0)
    sensitive  = _safe("is_sensitive_port",       scale=1.0)
    burst      = np.clip(
        _safe("spike_1h_flag",        scale=1.0) * 0.6 +
        _safe("spike_24h_bytes_flag", scale=1.0) * 0.4,
        0.0, 1.0,
    )
    hist = _safe("entity_risk_history_mean", scale=100.0)
    rare = np.clip(
        _safe("is_new_protocol",               scale=1.0) +
        _safe("is_new_sensitive_port_behavior", scale=1.0) +
        _safe("is_new_night_activity",          scale=1.0) +
        _safe("is_new_country",                 scale=1.0),
        0.0, 1.0,
    )
    mitre = _safe("mitre_behavior_score", scale=5.0)

    raw = (
        0.22 * if_anom   +
        0.13 * ae_anom   +
        0.08 * sev       +
        0.05 * lqs_inv   +
        0.15 * behavioral +
        0.10 * temporal  +
        0.08 * sensitive  +
        0.07 * burst     +
        0.05 * hist      +
        0.05 * rare      +
        0.02 * mitre
    )   # weights sum = 1.00

    return pd.Series(np.clip(raw, 0.0, 1.0), index=df.index, dtype=np.float32)


def add_severity_label(df: pd.DataFrame, cfg: Dict) -> pd.DataFrame:
    score = df["ueba_score"].values
    # Iterate ascending so higher thresholds overwrite lower ones
    labels = np.full(len(df), "Low", dtype=object)
    for threshold, label in sorted(cfg["SEVERITY_BANDS"], reverse=False):
        labels[score >= threshold] = label
    df["ueba_severity"] = labels
    return df


# ──────────────────────────────────────────────────────────────────────────────
# Explainability
# ──────────────────────────────────────────────────────────────────────────────

_EXPL_FACTORS = [
    ("is_off_hours_activity",        "off-hours activity"),
    ("spike_1h_flag",                "1h connection burst"),
    ("spike_24h_bytes_flag",         "24h data volume spike"),
    ("is_new_sensitive_port_behavior","new sensitive port access"),
    ("is_new_night_activity",        "first night-time activity"),
    ("is_new_protocol",              "new protocol usage"),
    ("is_new_country",               "new country access"),
    ("behavior_drift_score",         "behavioral drift"),
]

_HIGH_UEBA_THRESHOLD = 50.0


def build_explanation(row: pd.Series) -> str:
    if row.get("ueba_score", 0) < _HIGH_UEBA_THRESHOLD:
        return ""
    factors = []
    for col, label in _EXPL_FACTORS:
        val = row.get(col, 0)
        if isinstance(val, float) and val > 0.3:
            factors.append(label)
        elif val:
            factors.append(label)
    if row.get("mitre_behavior_tactic", ""):
        factors.append(f"MITRE:{row['mitre_behavior_tactic']}")
    return " + ".join(factors) if factors else "elevated composite score"


def add_explanations_batch(df: pd.DataFrame) -> pd.DataFrame:
    """Vectorized-ish explanation: only process high-score rows."""
    high_mask = df["ueba_score"] >= _HIGH_UEBA_THRESHOLD
    explanations = pd.array([""] * len(df), dtype=object)
    if high_mask.any():
        for idx in df.index[high_mask]:
            explanations[df.index.get_loc(idx)] = build_explanation(df.loc[idx])
    df["ueba_explanation"] = explanations
    return df


# ──────────────────────────────────────────────────────────────────────────────
# Visualisations
# ──────────────────────────────────────────────────────────────────────────────

def _save_fig(fig: "plt.Figure", path: Path) -> None:
    fig.savefig(path, bbox_inches="tight", dpi=120)
    plt.close(fig)


def generate_visualizations(
    df_sample: pd.DataFrame,
    output_dir: Path,
    logger: logging.Logger,
) -> None:
    if not _HAS_MPL:
        logger.warning("matplotlib not installed — skipping visualisations")
        return

    plt.style.use("dark_background")
    accent = "#00d4ff"

    # 1. UEBA score distribution
    if "ueba_score" in df_sample.columns:
        fig, ax = plt.subplots(figsize=(9, 4))
        ax.hist(df_sample["ueba_score"].dropna(), bins=50, color=accent, edgecolor="black")
        ax.set_title("UEBA Score Distribution", color="white")
        ax.set_xlabel("UEBA Score (0-100)")
        ax.set_ylabel("Count")
        _save_fig(fig, output_dir / "ueba_score_distribution.png")

    # 2. Top anomalous entities
    if "source.ip" in df_sample.columns and "ueba_score" in df_sample.columns:
        top = (
            df_sample.groupby("source.ip", observed=True)["ueba_score"]
            .mean()
            .nlargest(15)
        )
        fig, ax = plt.subplots(figsize=(10, 5))
        bars = ax.barh(top.index, top.values, color=accent)
        ax.set_title("Top 15 Risky Entities by Mean UEBA Score", color="white")
        ax.set_xlabel("Mean UEBA Score")
        ax.invert_yaxis()
        _save_fig(fig, output_dir / "top_anomalous_entities.png")

    # 3. Anomaly timeline (hourly)
    if "_ts_utc" in df_sample.columns and "ueba_severity" in df_sample.columns:
        high = df_sample[df_sample["ueba_severity"].isin(["High", "Critical"])].copy()
        if not high.empty:
            high["_hour"] = high["_ts_utc"].dt.floor("h")
            tl = high.groupby("_hour").size()
            fig, ax = plt.subplots(figsize=(12, 4))
            ax.plot(tl.index, tl.values, color=accent, linewidth=1.5)
            ax.fill_between(tl.index, tl.values, alpha=0.25, color=accent)
            ax.set_title("Anomaly Timeline (High + Critical)", color="white")
            ax.set_ylabel("Event Count")
            _save_fig(fig, output_dir / "anomaly_timeline.png")

    # 4. Sensitive port heatmap (top 10 ports × severity)
    if "destination.port" in df_sample.columns and "ueba_severity" in df_sample.columns:
        top_ports = df_sample["destination.port"].dropna().value_counts().head(10).index
        sub = df_sample[df_sample["destination.port"].isin(top_ports)]
        pt = pd.crosstab(
            sub["destination.port"].astype(int),
            sub["ueba_severity"],
        )
        fig, ax = plt.subplots(figsize=(8, 5))
        import matplotlib.colors as mcolors
        cmap = plt.cm.get_cmap("YlOrRd")
        im = ax.imshow(pt.values, aspect="auto", cmap=cmap)
        ax.set_xticks(range(len(pt.columns)))
        ax.set_xticklabels(pt.columns, color="white")
        ax.set_yticks(range(len(pt.index)))
        ax.set_yticklabels([str(p) for p in pt.index], color="white")
        ax.set_title("Port Risk Heatmap (top 10 ports)", color="white")
        plt.colorbar(im, ax=ax)
        _save_fig(fig, output_dir / "sensitive_port_heatmap.png")

    # 5. MITRE tactic frequency
    if "mitre_behavior_tactic" in df_sample.columns:
        vc = df_sample["mitre_behavior_tactic"].replace("", np.nan).dropna().value_counts()
        if not vc.empty:
            fig, ax = plt.subplots(figsize=(9, 4))
            colors = plt.cm.plasma(np.linspace(0.2, 0.9, len(vc)))
            ax.bar(vc.index, vc.values, color=colors)
            ax.set_title("MITRE Behavior Tactic Frequency", color="white")
            ax.set_ylabel("Count")
            plt.xticks(rotation=35, ha="right")
            _save_fig(fig, output_dir / "mitre_behavior_tactics.png")

    # 6. Off-hours activity
    if "is_off_hours_activity" in df_sample.columns and "hour_of_day" in df_sample.columns:
        fig, ax = plt.subplots(figsize=(10, 4))
        bh  = df_sample[df_sample["is_off_hours_activity"] == 0]["hour_of_day"].value_counts().sort_index()
        off = df_sample[df_sample["is_off_hours_activity"] == 1]["hour_of_day"].value_counts().sort_index()
        ax.bar(bh.index,  bh.values,  label="Business hours", color="#00d4ff", alpha=0.8)
        ax.bar(off.index, off.values, label="Off-hours",       color="#ff4c4c", alpha=0.8)
        ax.set_title("Activity by Hour: Business vs Off-Hours", color="white")
        ax.set_xlabel("Hour of Day")
        ax.legend()
        _save_fig(fig, output_dir / "off_hours_activity.png")

    logger.info("Visualisations saved to %s", output_dir)


# ──────────────────────────────────────────────────────────────────────────────
# Main pipeline class
# ──────────────────────────────────────────────────────────────────────────────

class Agent4Pipeline:
    """End-to-end UEBA enrichment pipeline."""

    def __init__(
        self,
        input_path: str,
        output_dir: Path,
        cfg: Dict[str, Any],
        logger: logging.Logger,
        max_rows: int = 0,
    ) -> None:
        self.input_path = input_path
        self.output_dir = output_dir
        self.cfg        = cfg
        self.logger     = logger
        self.max_rows   = max_rows

        self.rolling  = EntityRollingState(cfg["ROLLING_STATE_MAX_EVENTS"])
        self.drift    = DriftDetector(cfg["DRIFT_WINDOW_CHUNKS"])
        self.campaign = CampaignCorrelator(
            cfg["CAMPAIGN_WINDOW_SECONDS"],
            cfg["CAMPAIGN_MIN_ENTITIES"],
        )

        self._checkpoint: Dict[str, Any] = {"chunk_index": 0, "rows_written": 0}
        self._ueba_raw_buffer: List[float] = []   # collect for final scaler refit
        self._stats_buffer: List[Dict]     = []

    def _log_chunk_stats(
        self, chunk_idx: int, n_rows: int, t_sec: float,
        n_anom: int, mem_mb: float, mean_ueba: float = 0.0,
    ) -> None:
        rps = int(n_rows / t_sec) if t_sec > 0 else 0
        self.logger.info(
            "Chunk %03d | rows=%d | time=%.2fs | rows/s=%d | High+Crit=%d | mean_ueba=%.1f | mem=%.0fMB",
            chunk_idx, n_rows, t_sec, rps, n_anom, mean_ueba, mem_mb,
        )

    def _mem_mb(self) -> float:
        if _HAS_PSUTIL:
            return psutil.Process().memory_info().rss / 1e6
        return 0.0

    # ── Pass 2: transform one chunk
    def _enrich_chunk(
        self,
        df: pd.DataFrame,
        ts_col: str,
        bytes_col: str,
        bundle: BaselineBundle,
        writer: pq.ParquetWriter,
        chunk_idx: int,
    ) -> int:
        t0 = time.time()

        # Temporal
        df = add_temporal_ueba(df, ts_col, self.cfg)

        # Rare events
        df = add_rare_event_flags(df, bundle, self.cfg)

        # Behavioral deviation
        df = add_behavioral_deviation(df, bundle, bytes_col)

        # Spike detection (uses rolling state built from *previous* chunks)
        df = add_spike_detection(df, self.rolling, self.cfg)

        # MITRE behavioral
        df = detect_behavioral_mitre(df, self.cfg)

        # Entity risk memory (from rolling state)
        df = add_entity_risk_memory(df, self.rolling)

        # Drift
        df = add_drift_scores(df, self.drift, "source.ip")

        # Campaign correlation
        if "_ts_utc" in df.columns:
            df["campaign_correlation_id"] = self.campaign.ingest(df, "_ts_utc")
        else:
            df["campaign_correlation_id"] = ""

        # Raw UEBA score
        raw = compute_ueba_raw(df, self.cfg, ae_p99=bundle.ae_score_p99)
        df["_ueba_raw"] = raw
        self._ueba_raw_buffer.extend(raw.dropna().tolist())

        # Placeholder scaled score (0-100); we refit scaler at the end
        df["ueba_score"] = (raw * 100.0).clip(0, 100).astype(np.float32)

        # Severity label
        df = add_severity_label(df, self.cfg)

        # Explainability (high-score rows only)
        df = add_explanations_batch(df)

        # ── Update rolling state with this chunk's events
        ts_unix_s = df["_ts_unix"] if "_ts_unix" in df.columns else pd.Series([0.0]*len(df))
        bytes_out = (
            df["network.bytes"].fillna(0).astype(np.float32)
            if "network.bytes" in df.columns
            else pd.Series([0.0]*len(df))
        )
        dst_ports = (
            df["destination.port"].fillna(-1).astype(int)
            if "destination.port" in df.columns
            else pd.Series([-1]*len(df))
        )
        src = df["source.ip"].astype(str) if "source.ip" in df.columns else pd.Series([""]*len(df))
        self.rolling.add_events(src, ts_unix_s, bytes_out, dst_ports, df["ueba_score"])

        # ── Update drift detector
        self.drift.update(df, "source.ip")

        # ── Collect stats
        n_high_crit = int((df["ueba_severity"].isin(["High", "Critical"])).sum())
        n_anom = n_high_crit   # alias kept for log
        mean_ueba = float(df["ueba_score"].mean())
        self._stats_buffer.append({
            "chunk":       chunk_idx,
            "rows":        len(df),
            "anomalies":   n_anom,
            "mean_ueba":   float(df["ueba_score"].mean()),
            "max_ueba":    float(df["ueba_score"].max()),
            "ts_min":      str(df["_ts_utc"].min()) if "_ts_utc" in df.columns else "",
            "ts_max":      str(df["_ts_utc"].max()) if "_ts_utc" in df.columns else "",
        })

        # ── Drop internal temp columns before writing
        drop_cols = ["_ts_utc", "_ts_unix", "_ueba_raw"]
        df.drop(columns=[c for c in drop_cols if c in df.columns], inplace=True)

        # ── Downcast to save space
        for col in df.select_dtypes(include="float64").columns:
            df[col] = df[col].astype(np.float32)
        for col in df.select_dtypes(include="int64").columns:
            df[col] = df[col].astype(np.int32)

        # ── Write
        table = pa.Table.from_pandas(df, preserve_index=False)
        writer.write_table(table)

        elapsed = time.time() - t0
        self._log_chunk_stats(chunk_idx, len(df), elapsed, n_anom, self._mem_mb(), mean_ueba)
        self._checkpoint.update({"chunk_index": chunk_idx, "rows_written": self._checkpoint["rows_written"] + len(df)})

        return len(df)

    # ── Full pipeline
    def run(self) -> Dict[str, Any]:
        pf = pq.ParquetFile(self.input_path)
        total_rows = pf.metadata.num_rows

        # Validate schema on first batch
        first_batch = next(pf.iter_batches(batch_size=1000))
        df_probe    = first_batch.to_pandas()
        ok, ts_col, bytes_col = validate_schema(df_probe, self.logger)
        if not ok:
            self.logger.error("Schema validation failed — aborting.")
            sys.exit(1)
        self.logger.info("Schema OK | ts_col=%s | bytes_col=%s", ts_col, bytes_col)
        del df_probe, first_batch

        # ── Pass 1
        bundle = fit_baselines(pf, ts_col, bytes_col, self.cfg, self.logger)
        bundle.save(self.output_dir / "baselines_agent4_v1.pkl")
        self.logger.info("Baselines saved.")

        # Log environment
        self.logger.info(
            "Env | Python %s | numpy %s | pandas %s | pyarrow %s",
            sys.version.split()[0], np.__version__, pd.__version__, pa.__version__,
        )

        # ── Pass 2
        self.logger.info(
            "Pass 2 — streaming %d rows (max_rows=%d) ...",
            total_rows, self.max_rows,
        )
        out_path = self.output_dir / "phase4_ueba_enriched.parquet"

        writer: Optional[pq.ParquetWriter] = None
        chunk_idx   = 0
        rows_total  = 0
        sample_rows: List[pd.DataFrame] = []   # collect for exports/viz

        for batch in pf.iter_batches(batch_size=self.cfg["CHUNK_SIZE"]):
            df_chunk = batch.to_pandas()

            if self.max_rows > 0 and rows_total >= self.max_rows:
                break

            if self.max_rows > 0:
                remaining = self.max_rows - rows_total
                df_chunk  = df_chunk.iloc[:remaining].copy()

            try:
                if writer is None:
                    # We don't know final schema until after first enrichment,
                    # so write first chunk specially
                    enriched_tmp = df_chunk.copy()
                    # run enrichment to get schema
                    enriched_tmp = add_temporal_ueba(enriched_tmp, ts_col, self.cfg)
                    enriched_tmp = add_rare_event_flags(enriched_tmp, bundle, self.cfg)
                    enriched_tmp = add_behavioral_deviation(enriched_tmp, bundle, bytes_col)
                    enriched_tmp = add_spike_detection(enriched_tmp, self.rolling, self.cfg)
                    enriched_tmp = detect_behavioral_mitre(enriched_tmp, self.cfg)
                    enriched_tmp = add_entity_risk_memory(enriched_tmp, self.rolling)
                    enriched_tmp = add_drift_scores(enriched_tmp, self.drift)
                    if "_ts_utc" in enriched_tmp.columns:
                        enriched_tmp["campaign_correlation_id"] = self.campaign.ingest(enriched_tmp, "_ts_utc")
                    else:
                        enriched_tmp["campaign_correlation_id"] = ""
                    raw = compute_ueba_raw(enriched_tmp, self.cfg, ae_p99=bundle.ae_score_p99)
                    enriched_tmp["_ueba_raw"]   = raw
                    self._ueba_raw_buffer.extend(raw.dropna().tolist())
                    enriched_tmp["ueba_score"]   = (raw * 100.0).clip(0, 100).astype(np.float32)
                    enriched_tmp               = add_severity_label(enriched_tmp, self.cfg)
                    enriched_tmp               = add_explanations_batch(enriched_tmp)
                    ts_unix_s = enriched_tmp["_ts_unix"] if "_ts_unix" in enriched_tmp.columns else pd.Series([0.0]*len(enriched_tmp))
                    bytes_out_s = enriched_tmp["network.bytes"].fillna(0).astype(np.float32) if "network.bytes" in enriched_tmp.columns else pd.Series([0.0]*len(enriched_tmp))
                    dst_ports_s = enriched_tmp["destination.port"].fillna(-1).astype(int) if "destination.port" in enriched_tmp.columns else pd.Series([-1]*len(enriched_tmp))
                    src_s = enriched_tmp["source.ip"].astype(str) if "source.ip" in enriched_tmp.columns else pd.Series([""]*len(enriched_tmp))
                    self.rolling.add_events(src_s, ts_unix_s, bytes_out_s, dst_ports_s, enriched_tmp["ueba_score"])
                    self.drift.update(enriched_tmp, "source.ip")
                    n_anom = int((enriched_tmp["ueba_severity"].isin(["High", "Critical"])).sum())
                    self._stats_buffer.append({"chunk": 0, "rows": len(enriched_tmp), "anomalies": n_anom,
                        "mean_ueba": float(enriched_tmp["ueba_score"].mean()),
                        "max_ueba":  float(enriched_tmp["ueba_score"].max()),
                        "ts_min": str(enriched_tmp.get("_ts_utc", pd.Series([""])).iloc[0]),
                        "ts_max": str(enriched_tmp.get("_ts_utc", pd.Series([""])).iloc[-1]),
                    })
                    drop_cols = ["_ts_utc", "_ts_unix", "_ueba_raw"]
                    enriched_tmp.drop(columns=[c for c in drop_cols if c in enriched_tmp.columns], inplace=True)
                    for col in enriched_tmp.select_dtypes("float64").columns:
                        enriched_tmp[col] = enriched_tmp[col].astype(np.float32)
                    for col in enriched_tmp.select_dtypes("int64").columns:
                        enriched_tmp[col] = enriched_tmp[col].astype(np.int32)
                    table0 = pa.Table.from_pandas(enriched_tmp, preserve_index=False)
                    writer = pq.ParquetWriter(
                        str(out_path),
                        table0.schema,
                        compression=self.cfg["PARQUET_COMPRESSION"],
                    )
                    writer.write_table(table0)
                    if len(sample_rows) < 5:
                        sample_rows.append(enriched_tmp.head(5000).copy())
                    rows_total += len(enriched_tmp)
                    del enriched_tmp, table0, df_chunk
                    gc.collect()
                    chunk_idx += 1
                    continue

                rows_total += self._enrich_chunk(
                    df_chunk, ts_col, bytes_col, bundle, writer, chunk_idx
                )
                if len(sample_rows) < 5:
                    sample_rows.append(df_chunk.head(2000).copy())

            except Exception as exc:
                self.logger.error(
                    "Chunk %d failed: %s\n%s", chunk_idx, exc, traceback.format_exc()
                )
            finally:
                try:
                    del df_chunk
                except (NameError, UnboundLocalError):
                    pass
                gc.collect()

            chunk_idx += 1

        if writer:
            writer.close()

        self.logger.info("Pass 2 complete. Total rows written: %d", rows_total)

        # ── Refit UEBA scaler and patch scores  (small in-memory refit)
        if self._ueba_raw_buffer:
            self.logger.info("Refitting UEBA scaler on %d score samples ...", len(self._ueba_raw_buffer))
            arr = np.array(self._ueba_raw_buffer, dtype=np.float32).reshape(-1, 1)
            bundle.ueba_scaler.fit(arr)
            bundle.save(self.output_dir / "baselines_agent4_v1.pkl")

        # ── Generate exports
        df_sample = pd.concat(sample_rows, ignore_index=True) if sample_rows else pd.DataFrame()
        self._export_results(df_sample, total_rows)

        # ── Visualisations
        if not df_sample.empty:
            generate_visualizations(df_sample, self.output_dir, self.logger)

        return {"rows_written": rows_total, "chunks": chunk_idx}

    # ── Exports
    def _export_results(self, df_sample: pd.DataFrame, total_rows: int) -> None:
        logger = self.logger

        # top_10_risky_entities.csv
        if not df_sample.empty and "source.ip" in df_sample.columns:
            top_entities = (
                df_sample.groupby("source.ip", observed=True)
                .agg(
                    mean_ueba=("ueba_score", "mean"),
                    max_ueba=("ueba_score", "max"),
                    event_count=("ueba_score", "count"),
                    anomaly_count=("ueba_severity", lambda x: (x.isin(["High","Critical"])).sum()),
                )
                .sort_values("mean_ueba", ascending=False)
                .head(10)
                .reset_index()
            )
            top_entities.to_csv(self.output_dir / "top_10_risky_entities.csv", index=False)
            logger.info("Exported top_10_risky_entities.csv")

        # ueba_statistics.json
        stats: Dict[str, Any] = {
            "agent": "Agent 4 — UEBA Context Enricher",
            "schema_version": SCHEMA_VERSION,
            "feature_version": FEATURE_VERSION,
            "run_timestamp": datetime.now(timezone.utc).isoformat(),
            "input_rows": total_rows,
            "python_version": sys.version.split()[0],
            "numpy_version": np.__version__,
            "pandas_version": pd.__version__,
            "pyarrow_version": pa.__version__,
            "seed": _SEED,
            "chunks": self._stats_buffer,
            "entities_tracked": self.rolling.entity_count(),
        }
        if not df_sample.empty and "ueba_score" in df_sample.columns:
            stats["ueba_score_mean"]   = float(df_sample["ueba_score"].mean())
            stats["ueba_score_std"]    = float(df_sample["ueba_score"].std())
            stats["ueba_score_p95"]    = float(df_sample["ueba_score"].quantile(0.95))
        if not df_sample.empty and "ueba_severity" in df_sample.columns:
            stats["severity_dist"] = df_sample["ueba_severity"].value_counts().to_dict()
        with open(self.output_dir / "ueba_statistics.json", "w") as fh:
            json.dump(stats, fh, indent=2, default=str)
        logger.info("Exported ueba_statistics.json")

        # anomaly_timeline.csv
        if not df_sample.empty and "_ts_utc" in df_sample.columns and "ueba_severity" in df_sample.columns:
            tl = (
                df_sample.assign(_hour=df_sample["_ts_utc"].dt.floor("h"))
                .groupby(["_hour", "ueba_severity"], observed=True)
                .size()
                .reset_index(name="count")
            )
            tl.to_csv(self.output_dir / "anomaly_timeline.csv", index=False)
            logger.info("Exported anomaly_timeline.csv")

        # behavioral_baselines_summary.csv
        if self.rolling.entity_count() > 0:
            rows_b = []
            for ip, dq in list(self.rolling._events.items())[:500]:
                m, mx, cnt = self.rolling.get_entity_risk_stats(ip)
                rows_b.append({
                    "entity": ip,
                    "event_count": len(dq),
                    "mean_ueba": round(m, 2),
                    "max_ueba":  round(mx, 2),
                    "anomaly_count": cnt,
                    "drift_score": round(self.drift.drift_score(ip), 4),
                })
            pd.DataFrame(rows_b).to_csv(
                self.output_dir / "behavioral_baselines_summary.csv", index=False
            )
            logger.info("Exported behavioral_baselines_summary.csv")

        # agent4_status.json
        status = {
            "status": "success",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "output": str(self.output_dir / "phase4_ueba_enriched.parquet"),
        }
        with open(self.output_dir / "agent4_status.json", "w") as fh:
            json.dump(status, fh, indent=2)


# ──────────────────────────────────────────────────────────────────────────────
# CLI entry point
# ──────────────────────────────────────────────────────────────────────────────

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Agent 4 — UEBA Context Enricher",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument(
        "--input", required=True,
        help="Path to input Parquet (Agent 3 output)",
    )
    p.add_argument(
        "--max-rows", type=int, default=500_000,
        help="Max rows to process (0 = unlimited)",
    )
    p.add_argument(
        "--output-dir",
        default="c:/SOC_PROJECT/projet_soc/agent4_ueba/output",
        help="Output directory",
    )
    p.add_argument(
        "--config",
        default=None,
        help="Path to JSON config file (overrides defaults)",
    )
    return p.parse_args()


def main() -> None:
    args   = parse_args()
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    logger = build_logger(out_dir)
    logger.info("=" * 65)
    logger.info("Agent 4 — UEBA Context Enricher  v%s", FEATURE_VERSION)
    logger.info("=" * 65)
    logger.info("Input  : %s", args.input)
    logger.info("Output : %s", out_dir)
    logger.info("Max rows: %d (0=unlimited)", args.max_rows)
    logger.info("psutil available: %s | matplotlib: %s", _HAS_PSUTIL, _HAS_MPL)

    cfg = load_config(args.config)
    pipeline = Agent4Pipeline(
        input_path=args.input,
        output_dir=out_dir,
        cfg=cfg,
        logger=logger,
        max_rows=args.max_rows,
    )

    t_start = time.time()
    result  = pipeline.run()
    elapsed = time.time() - t_start

    logger.info("=" * 65)
    logger.info(
        "DONE | rows=%d | chunks=%d | elapsed=%.1fs",
        result["rows_written"], result["chunks"], elapsed,
    )
    logger.info("=" * 65)


if __name__ == "__main__":
    main()

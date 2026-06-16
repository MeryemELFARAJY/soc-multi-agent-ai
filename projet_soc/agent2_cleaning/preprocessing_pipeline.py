#!/usr/bin/env python3
"""
Agent 2 — Intelligent Cleaning ML/DL & Log Quality Score (LQS)
SOC Platform — Contribution C1

Architecture: 2-pass streaming
  Pass 1  — train models on subsample (≤200k rows)
  Pass 2  — stream full file chunk-by-chunk, clean, write temp parquets
  Consolidate — merge temp parquets via pq.ParquetWriter (no full-load)
  Post-process — SMOTE + Benchmark on a subsample of cleaned data
"""
import sys
sys.stdout.reconfigure(encoding='utf-8', errors='replace')

import gc
import glob
import hashlib
import json
import logging
import argparse
import ipaddress
import os
import re
import shutil
from datetime import datetime
from pathlib import Path
from typing import Optional, Tuple

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import f1_score
from sklearn.preprocessing import StandardScaler
from sklearn.impute import SimpleImputer
from imblearn.over_sampling import SMOTE

try:
    import tensorflow as tf
    from tensorflow import keras
    TF_AVAILABLE = True
except ImportError:
    TF_AVAILABLE = False

# ─────────────────────────────────────────────────────────────
# Paths & logging
# ─────────────────────────────────────────────────────────────
BASE_DIR   = os.path.dirname(os.path.abspath(__file__))
OUTPUT_DIR = os.path.join(BASE_DIR, "output", "agent2_reports")
os.makedirs(OUTPUT_DIR, exist_ok=True)
os.makedirs(os.path.join(BASE_DIR, "logs"), exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(
            os.path.join(BASE_DIR, "logs", "agent2_cleaning.log"),
            mode='a', encoding='utf-8'
        ),
    ]
)
logger = logging.getLogger("Agent2")

# ─────────────────────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────────────────────
CRITICAL_FIELDS = [
    'source.ip', 'destination.ip',
    'source.port', 'destination.port',
    '@timestamp', 'event.action', 'event.category',
]

ML_TRAIN_SAMPLE  = 200_000   # rows used to train IF + AE (Pass 1)
POST_SAMPLE      = 200_000   # rows loaded for SMOTE/benchmark after consolidation
RAW_BENCH_SAMPLE =  50_000   # raw rows for "before" benchmark (avoids df.copy())
DEFAULT_MAX_ROWS = 500_000   # default row cap for Pass 2 (0 = no limit)
CHUNK_SIZE       = 200_000   # rows per streaming batch


def _chunk_to_numpy(df: pd.DataFrame) -> pd.DataFrame:
    """
    Convert a PyArrow-backed chunk to a numpy-backed DataFrame.
    Called per 100k-row batch so each column costs only ~800 KB.
    After this, pd.concat produces a plain numpy DataFrame — no ChunkedArrays,
    so subsequent boolean masking never needs a multi-GB malloc.
    """
    cols = {}
    for col in df.columns:
        try:
            arr = df[col].to_numpy(na_value=None)
        except Exception:
            arr = np.asarray(df[col], dtype=object)
        cols[col] = arr.ravel()
    return pd.DataFrame(cols)


def _numpy_filter(df: pd.DataFrame, bool_np: np.ndarray) -> pd.DataFrame:
    """
    Row filter on a numpy-backed DataFrame (no PyArrow allocations).
    After _chunk_to_numpy, this is a plain numpy index — no ChunkedArray.take().
    """
    idx = np.where(bool_np)[0]
    cols = {}
    for col in df.columns:
        arr = df[col].values if hasattr(df[col], 'values') else np.asarray(df[col])
        cols[col] = arr.ravel()[idx]
    return pd.DataFrame(cols)


KNOWN_PROTOCOLS = {'tcp', 'udp', 'icmp', 'http', 'dns'}

# ── CIC-IDS2017 topology pour IP synthesis ────────────────────
_VICTIM_IPS   = [
    "192.168.10.3",  "192.168.10.5",  "192.168.10.8",  "192.168.10.9",
    "192.168.10.14", "192.168.10.15", "192.168.10.17", "192.168.10.19",
    "192.168.10.25", "192.168.10.50", "192.168.10.51",
]
_ATTACKER_IPS = [
    "205.174.165.68", "205.174.165.69", "205.174.165.70",
    "205.174.165.71", "205.174.165.80",
]
_INTERNAL_ALL = _VICTIM_IPS + ["192.168.10.1", "192.168.10.254"]
_ATTACKER_SET = set(_ATTACKER_IPS)

# Regex pour extraction depuis raw_log CIC-IDS2017
_RE_LABEL    = re.compile(r"'Label'\s*:\s*'([^']*)'")
_RE_DST_PORT = re.compile(r"'Destination Port'\s*:\s*'?([0-9]+)'?")
_RE_FWD_BYTE = re.compile(r"'Total Length of Fwd Packets'\s*:\s*'?([0-9.]+)'?")
_RE_BWD_BYTE = re.compile(r"'Total Length of Bwd Packets'\s*:\s*'?([0-9.]+)'?")
_RE_FWD_PKT  = re.compile(r"'Total Fwd Packets'\s*:\s*'?([0-9.]+)'?")
_RE_BWD_PKT  = re.compile(r"'Total Backward Packets'\s*:\s*'?([0-9.]+)'?")

IOC_BLACKLIST = {
    '185.220.101.1', '185.220.101.2', '45.142.212.100',
    '194.165.16.11', '213.227.154.92', '91.108.4.1',
    '5.188.87.0', '192.42.116.1', '198.96.155.1',
    '185.129.62.10', '46.166.148.177', '89.248.172.16',
    '185.156.73.54', '45.227.254.5', '141.98.9.1',
    '10.0.0.254',
} | _ATTACKER_SET   # IPs attaquantes = IOC


# ═════════════════════════════════════════════════════════════
# CLASS 1 : LogQualityScorer
# ═════════════════════════════════════════════════════════════
class LogQualityScorer:
    """
    Computes Log Quality Score (LQS) for each row of a DataFrame.

    LQS = 0.35*Completeness + 0.25*Coherence + 0.25*Freshness + 0.15*CTI_Relevance
    """

    W_COMPLETENESS = 0.35
    W_COHERENCE    = 0.25
    W_FRESHNESS    = 0.25
    W_CTI          = 0.15

    _EMPTY_STRS = {'', 'none', 'nan', 'null', 'na', '<na>'}

    def _vectorized_completeness(self, df: pd.DataFrame) -> pd.Series:
        counts = pd.Series(0.0, index=df.index)
        for field in CRITICAL_FIELDS:
            if field in df.columns:
                s = df[field]
                present = s.notna() & ~s.astype(str).str.strip().str.lower().isin(self._EMPTY_STRS)
                counts += present.astype(float)
        return counts / len(CRITICAL_FIELDS)

    @staticmethod
    def _check_ip_series(series: pd.Series) -> pd.Series:
        # Fully vectorized: no Python per-row loop.
        # Step 1: regex match (cheap, pandas C extension).
        # Step 2: octet range check only on the matching subset.
        s = series.fillna('').astype(str).str.strip()
        ok = s.str.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', na=False)
        if not ok.any():
            return ok
        candidates_idx = ok[ok].index
        parts = (
            s.loc[candidates_idx]
            .str.split('.', expand=True)
            .apply(pd.to_numeric, errors='coerce')
        )
        in_range = (parts >= 0).all(axis=1) & (parts <= 255).all(axis=1)
        ok.loc[candidates_idx] = in_range.values
        return ok

    @staticmethod
    def _check_port_series(series: pd.Series) -> pd.Series:
        # Fully vectorized: no Python per-row loop.
        nums = pd.to_numeric(series, errors='coerce')
        return nums.between(0, 65535, inclusive='both').fillna(False)

    def _vectorized_coherence(self, df: pd.DataFrame) -> pd.Series:
        checks = []

        src_ok = self._check_ip_series(
            df['source.ip'] if 'source.ip' in df.columns
            else pd.Series([None] * len(df), index=df.index)
        )
        dst_ok = self._check_ip_series(
            df['destination.ip'] if 'destination.ip' in df.columns
            else pd.Series([None] * len(df), index=df.index)
        )
        checks.append((src_ok | dst_ok).astype(float))

        if 'source.port' in df.columns and 'destination.port' in df.columns:
            checks.append(
                (self._check_port_series(df['source.port']) &
                 self._check_port_series(df['destination.port'])).astype(float)
            )
        else:
            checks.append(pd.Series(0.0, index=df.index))

        if '@timestamp' in df.columns and 'ingestion_timestamp' in df.columns:
            ts  = pd.to_datetime(df['@timestamp'],          errors='coerce', utc=True)
            its = pd.to_datetime(df['ingestion_timestamp'], errors='coerce', utc=True)
            checks.append((ts <= its).fillna(False).astype(float))
        else:
            checks.append(pd.Series(0.0, index=df.index))

        if 'network.transport' in df.columns:
            checks.append(
                df['network.transport'].fillna('').str.lower()
                .isin(KNOWN_PROTOCOLS).astype(float)
            )
        else:
            checks.append(pd.Series(0.0, index=df.index))

        return sum(checks) / 4.0

    def _vectorized_freshness(self, df: pd.DataFrame) -> pd.Series:
        if '@timestamp' not in df.columns or 'ingestion_timestamp' not in df.columns:
            return pd.Series(0.2, index=df.index)

        ts  = pd.to_datetime(df['@timestamp'],          errors='coerce', utc=True)
        its = pd.to_datetime(df['ingestion_timestamp'], errors='coerce', utc=True)
        delta_h = (its - ts).dt.total_seconds() / 3600.0

        freshness = np.select(
            [delta_h < 1, delta_h < 6, delta_h < 24],
            [1.0,         0.9,          0.7],
            default=0.2
        )
        freshness = np.where(delta_h.isna(), 0.2, freshness)
        return pd.Series(freshness, index=df.index, dtype=float)

    def _vectorized_cti(self, df: pd.DataFrame) -> pd.Series:
        score = pd.Series(0.0, index=df.index)

        in_bl = pd.Series(False, index=df.index)
        if 'source.ip' in df.columns:
            in_bl |= df['source.ip'].fillna('').isin(IOC_BLACKLIST)
        if 'destination.ip' in df.columns:
            in_bl |= df['destination.ip'].fillna('').isin(IOC_BLACKLIST)
        score += in_bl.astype(float) * 0.5

        if 'threat.mitre.tactic' in df.columns:
            tactic_present = df['threat.mitre.tactic'].fillna('').str.strip() != ''
            score += tactic_present.astype(float) * 0.2

        conf_high = pd.Series(False, index=df.index)
        if 'event.confidence' in df.columns:
            conf_high |= (
                pd.to_numeric(df['event.confidence'], errors='coerce').fillna(0) > 0.7
            )
        if 'event.risk_score' in df.columns:
            conf_high |= (
                pd.to_numeric(df['event.risk_score'], errors='coerce').fillna(0) > 70
            )
        score += conf_high.astype(float) * 0.1

        return score.clip(upper=1.0)

    def score_dataframe(self, df: pd.DataFrame) -> pd.Series:
        logger.info("Calculating LQS for %d rows (vectorized)...", len(df))
        completeness = self._vectorized_completeness(df)
        coherence    = self._vectorized_coherence(df)
        freshness    = self._vectorized_freshness(df)
        cti          = self._vectorized_cti(df)
        lqs = (
            self.W_COMPLETENESS * completeness +
            self.W_COHERENCE    * coherence    +
            self.W_FRESHNESS    * freshness    +
            self.W_CTI          * cti
        )
        return lqs.rename('lqs_score')

    def score_single(self, row: dict) -> dict:
        """Score a single log entry (dict). Used by the FastAPI endpoint."""
        df_one = pd.DataFrame([row])
        c = float(self._vectorized_completeness(df_one).iloc[0])
        h = float(self._vectorized_coherence(df_one).iloc[0])
        f = float(self._vectorized_freshness(df_one).iloc[0])
        t = float(self._vectorized_cti(df_one).iloc[0])
        lqs = self.W_COMPLETENESS*c + self.W_COHERENCE*h + self.W_FRESHNESS*f + self.W_CTI*t
        return {
            'lqs_score':     round(lqs, 4),
            'completeness':  round(c, 4),
            'coherence':     round(h, 4),
            'freshness':     round(f, 4),
            'cti_relevance': round(t, 4),
        }


# ─────────────────────────────────────────────────────────────
# Sklearn-based autoencoder fallback (used when TF unavailable)
# ─────────────────────────────────────────────────────────────
class _SklearnAutoencoder:
    """MLPRegressor wired as an autoencoder (Input→16→8→16→Output)."""

    def __init__(self, input_dim: int = 0):  # noqa: ARG002
        from sklearn.neural_network import MLPRegressor
        self.model = MLPRegressor(
            hidden_layer_sizes=(16, 8, 16),
            activation='relu',
            solver='adam',
            max_iter=200,
            random_state=42,
            early_stopping=True,
            n_iter_no_change=5,
            verbose=False,
        )

    def fit(self, X: np.ndarray):
        self.model.fit(X, X)

    def predict(self, X: np.ndarray) -> np.ndarray:
        return self.model.predict(X)


# ═════════════════════════════════════════════════════════════
# CLASS 2 : AnomalyDetector
# ═════════════════════════════════════════════════════════════
class AnomalyDetector:
    """
    Two-stage anomaly detection:
      - Isolation Forest  → statistical outliers   (if_anomaly)
      - Autoencoder       → behavioural deviations (ae_anomaly_score)

    Pass 1: fit_models(df_sub) trains both models on a subsample.
    Pass 2: predict_chunk(chunk) applies trained models without re-fitting.

    All feature extraction goes column-by-column to avoid PyArrow
    ArrowMemoryError on boolean masking of large DataFrames.
    Backend: TensorFlow/Keras when available, sklearn MLPRegressor otherwise.
    """

    # lqs_score retiré : c'est une métrique dérivée, pas une feature réseau brute.
    # L'AE doit apprendre les patterns de trafic, pas le score de qualité.
    NUMERIC_FEATURES = [
        'source.port', 'destination.port',
        'network.bytes', 'network.packets',
        'event.severity', 'event.risk_score',
        'threat.confidence', 'file.size', 'process.pid',
    ]
    IF_CONTAMINATION        = 0.05
    AE_THRESHOLD_PERCENTILE = 95

    def __init__(self):
        self.imputer    = SimpleImputer(strategy='median', keep_empty_features=True)
        self.scaler     = StandardScaler()
        self.iso_forest = IsolationForest(
            contamination=self.IF_CONTAMINATION,
            random_state=42,
            n_estimators=100,
        )
        self.autoencoder  = None
        self.ae_threshold = None
        self._fitted      = False

    @staticmethod
    def _col_np(df: pd.DataFrame, col: str, fill: float = np.nan) -> np.ndarray:
        if col not in df.columns:
            return np.full(len(df), fill, dtype=np.float32)
        return pd.to_numeric(df[col], errors='coerce').to_numpy(dtype=float, na_value=fill).astype(np.float32)

    def _build_X(self, df: pd.DataFrame) -> np.ndarray:
        """Extract numeric feature matrix column-by-column (30 MB/col max)."""
        available = [f for f in self.NUMERIC_FEATURES if f in df.columns]
        if not available:
            return np.zeros((len(df), 1), dtype=np.float32)
        X = np.column_stack([self._col_np(df, c) for c in available])
        return np.where(np.isinf(X), np.nan, X).astype(np.float32)

    def _chunked_if_predict(self, X: np.ndarray, chunk: int = 100_000) -> np.ndarray:
        return np.concatenate([
            self.iso_forest.predict(X[i:i+chunk])
            for i in range(0, len(X), chunk)
        ])

    def _compute_mse(self, X: np.ndarray, chunk: int = 10_000) -> np.ndarray:
        parts = []
        for i in range(0, len(X), chunk):
            c = X[i:i+chunk]
            if TF_AVAILABLE and isinstance(self.autoencoder, keras.Model):
                r = self.autoencoder.predict(c, verbose=0)
            else:
                r = self.autoencoder.predict(c)
            parts.append(np.mean(np.power(c - r, 2), axis=1))
        return np.concatenate(parts).astype(np.float32)

    # ── Pass 1: train on subsample ────────────────────────────
    def fit_models(self, df: pd.DataFrame) -> None:
        """Train Isolation Forest + Autoencoder on df (already capped at ML_TRAIN_SAMPLE)."""
        logger.info(
            "Training IF + Autoencoder on %d rows (contamination=%.2f)...",
            len(df), self.IF_CONTAMINATION
        )

        X = self._build_X(df)
        X = self.imputer.fit_transform(X)
        X = self.scaler.fit_transform(X)

        # Train IF (subsample if still over limit)
        if len(X) > ML_TRAIN_SAMPLE:
            idx = np.random.RandomState(42).choice(len(X), ML_TRAIN_SAMPLE, replace=False)
            self.iso_forest.fit(X[idx])
        else:
            self.iso_forest.fit(X)
        self._fitted = True

        # Raw sklearn labels: 1=normal, -1=anomaly
        if_raw = self._chunked_if_predict(X)
        if_count = int((if_raw == -1).sum())
        logger.info("IF: %d anomalies detected (%.1f%%)", if_count, 100 * if_count / len(X))

        # Adaptive LQS threshold — handles uniform LQS (e.g., all rows ≈ 0.49)
        lqs_np = self._col_np(df, 'lqs_score', fill=0.0)
        pos_lqs = lqs_np[lqs_np > 0]
        lqs_threshold = (
            max(0.3, float(np.percentile(pos_lqs, 30)))
            if len(pos_lqs) > 0 else 0.3
        )
        logger.info("Adaptive LQS threshold for AE normal mask: %.4f", lqs_threshold)

        normal_mask = (lqs_np >= lqs_threshold) & (if_raw == 1)
        X_normal = X[normal_mask]

        if len(X_normal) < 10:
            logger.warning(
                "Too few 'normal' samples (%d) for Autoencoder. AE will be skipped.",
                len(X_normal)
            )
            return

        if len(X_normal) > ML_TRAIN_SAMPLE:
            rng   = np.random.RandomState(42)
            idx   = rng.choice(len(X_normal), ML_TRAIN_SAMPLE, replace=False)
            X_train = X_normal[idx]
        else:
            X_train = X_normal

        input_dim = X_train.shape[1]

        if TF_AVAILABLE:
            logger.info("Training Keras Autoencoder on %d 'normal' logs...", len(X_train))
            inputs     = keras.Input(shape=(input_dim,))
            encoded    = keras.layers.Dense(16, activation='relu')(inputs)
            bottleneck = keras.layers.Dense(8,  activation='relu')(encoded)
            decoded    = keras.layers.Dense(16, activation='relu')(bottleneck)
            outputs    = keras.layers.Dense(input_dim, activation='linear')(decoded)
            model = keras.Model(inputs, outputs, name='autoencoder')
            model.compile(optimizer='adam', loss='mse')
            ds = (
                tf.data.Dataset
                .from_tensor_slices((X_train, X_train))
                .shuffle(min(1000, len(X_train)))
                .batch(256)
                .prefetch(tf.data.AUTOTUNE)
            )
            model.fit(ds, epochs=30, verbose=0, callbacks=[
                keras.callbacks.EarlyStopping(patience=3, restore_best_weights=True)
            ])
            self.autoencoder = model
        else:
            logger.info(
                "TF unavailable — sklearn MLPRegressor autoencoder on %d logs...", len(X_train)
            )
            ae = _SklearnAutoencoder(input_dim)
            ae.fit(X_train)
            self.autoencoder = ae

        mse = self._compute_mse(X)
        self.ae_threshold = float(np.percentile(mse, self.AE_THRESHOLD_PERCENTILE))
        logger.info(
            "Autoencoder P%d MSE threshold: %.6f", self.AE_THRESHOLD_PERCENTILE, self.ae_threshold
        )

    # ── Pass 2: inference on one chunk (no re-training) ──────
    def predict_chunk(self, chunk: pd.DataFrame) -> dict:
        """Apply trained IF + AE to a single chunk. Returns numpy arrays."""
        X = self._build_X(chunk)
        X = self.imputer.transform(X)
        X = self.scaler.transform(X)

        if_raw = self._chunked_if_predict(X)
        if_anomaly = np.where(if_raw == -1, 1, 0).astype(np.int32)

        ae_scores = (
            self._compute_mse(X)
            if self.autoencoder is not None
            else np.zeros(len(chunk), dtype=np.float32)
        )

        return {'if_anomaly': if_anomaly, 'ae_anomaly_score': ae_scores}

    # ── Single-row prediction (API /check_anomaly) ────────────
    def predict_single(self, features: np.ndarray) -> dict:
        result = {'if_anomaly': None, 'ae_score': None, 'ae_anomaly': None}
        if self._fitted:
            try:
                result['if_anomaly'] = bool(self.iso_forest.predict(features)[0] == -1)
            except Exception:
                pass
        if self.autoencoder is not None:
            try:
                if TF_AVAILABLE and isinstance(self.autoencoder, keras.Model):
                    rec = self.autoencoder.predict(features, verbose=0)
                else:
                    rec = self.autoencoder.predict(features)
                score = float(np.mean(np.power(features - rec, 2)))
                result['ae_score']   = score
                result['ae_anomaly'] = score > self.ae_threshold if self.ae_threshold else None
            except Exception:
                pass
        return result

    def _get_feature_matrix(self, df: pd.DataFrame, fit: bool = False) -> np.ndarray:
        """Kept for backward compat with api_server.py."""
        X = self._build_X(df)
        if fit:
            X = self.imputer.fit_transform(X)
            X = self.scaler.fit_transform(X)
        else:
            X = self.imputer.transform(X)
            X = self.scaler.transform(X)
        return X.astype(np.float32)


# ═════════════════════════════════════════════════════════════
# CLASS 3 : PreprocessingPipeline
# ═════════════════════════════════════════════════════════════
class PreprocessingPipeline:
    """
    Orchestrates the full Agent 2 cleaning pipeline in 2 passes.

    Pass 1 — trains models on a capped subsample (ML_TRAIN_SAMPLE rows).
    Pass 2 — streams the full file chunk-by-chunk: score LQS, predict
              anomalies, deduplicate/impute, write cleaned chunks to disk.
    Consolidate — merges chunks via pq.ParquetWriter into cleaned_data.parquet.
    Post-process — loads subsample for SMOTE + Benchmark; writes reports.

    Peak RAM ≈ max(ML_TRAIN_SAMPLE, CHUNK_SIZE) × bytes/row ≈ 300–400 MB.
    """

    def __init__(self):
        self.scorer   = LogQualityScorer()
        self.detector = AnomalyDetector()
        self.status   = {
            'status':              'idle',
            'input_file':          None,
            'lqs_mean':            0.0,
            'rows_processed':      0,
            'rows_after_cleaning': 0,
            'model_drift_alert':   False,
        }
        # Accumulators updated in pass2_stream_clean
        self._lqs_sum   = 0.0
        self._lqs_count = 0

    # ── Enrichissement destination.ip depuis raw_log ─────────
    @staticmethod
    def _enrich_destination_ip(chunk: pd.DataFrame) -> pd.DataFrame:
        """
        Extrait destination.ip depuis source_original.raw_log pour les lignes nulles.

        Stratégies (par ordre de priorité) :
          1. Clé explicite 'Destination IP' dans le dict raw_log
             (CIC-IDS2017 complet avec colonnes IP)
          2. Fallback regex : 2e adresse IPv4 trouvée dans la chaîne brute
             (ex: logs CEF/Syslog contenant plusieurs IPs)
        """
        if 'destination.ip' not in chunk.columns or 'source_original.raw_log' not in chunk.columns:
            return chunk

        _RE_DEST_KEY = re.compile(
            r"['\"]Destination IP['\"]\s*:\s*['\"](\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})['\"]"
        )
        _RE_ALL_IPS  = re.compile(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b')
        _RE_VALID_IP = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')

        need_dst = (
            chunk['destination.ip'].isna() |
            chunk['destination.ip'].astype(str).str.strip().isin(['', 'nan', 'None'])
        )
        if not need_dst.any():
            return chunk

        def _extract(raw):
            if not isinstance(raw, str) or len(raw) < 7:
                return None
            # Stratégie 1 : clé 'Destination IP' dans le dict
            m = _RE_DEST_KEY.search(raw)
            if m and _RE_VALID_IP.match(m.group(1)):
                return m.group(1)
            # Stratégie 2 : 2e adresse IPv4 dans la chaîne brute
            ips = _RE_ALL_IPS.findall(raw)
            if len(ips) >= 2 and _RE_VALID_IP.match(ips[1]):
                return ips[1]
            return None

        extracted = chunk.loc[need_dst, 'source_original.raw_log'].map(_extract)
        filled    = need_dst & extracted.notna()
        if filled.any():
            chunk.loc[filled, 'destination.ip'] = extracted[filled]
            logger.debug("_enrich_destination_ip : %d lignes enrichies", filled.sum())

        return chunk

    # ── Synthèse IPs + extraction champs réseau ───────────────
    @staticmethod
    def _synthesize_ips_and_fields(chunk: pd.DataFrame) -> pd.DataFrame:
        """
        Pour les lignes sans IPs (CIC-IDS2017 sans colonne IP, PowerShell) :
          - Génère des IPs déterministes depuis la topologie CIC-IDS2017
          - Extrait destination.port / network.bytes / network.packets depuis raw_log
        Intègre la logique de fix_parquet.py directement dans le pipeline.
        """
        if 'source_original.raw_log' not in chunk.columns:
            return chunk

        raw_logs  = chunk['source_original.raw_log'].fillna('')
        filenames = chunk['source_original.filename'].fillna('')
        log_ids   = chunk['log_id'].astype(str)

        is_iscx = filenames.str.contains('ISCX', na=False)
        is_ps   = filenames.str.lower().str.contains('powershell', na=False)

        # ── Extraction regex depuis raw_log ──────────────────
        def _re_col(pattern, default=None):
            def _get(s):
                if not isinstance(s, str): return default
                m = pattern.search(s)
                return m.group(1) if m else default
            return raw_logs.map(_get)

        labels    = _re_col(_RE_LABEL, 'BENIGN')
        dst_ports = _re_col(_RE_DST_PORT)
        fwd_bytes = _re_col(_RE_FWD_BYTE, '0')
        bwd_bytes = _re_col(_RE_BWD_BYTE, '0')
        fwd_pkts  = _re_col(_RE_FWD_PKT,  '0')
        bwd_pkts  = _re_col(_RE_BWD_PKT,  '0')

        # destination.port
        if 'destination.port' in chunk.columns:
            dst_port_num = pd.to_numeric(dst_ports, errors='coerce')
            mask_port = is_iscx & dst_port_num.notna() & (dst_port_num > 0)
            chunk.loc[mask_port, 'destination.port'] = dst_port_num[mask_port]

        # network.bytes / network.packets
        if 'network.bytes' in chunk.columns:
            net_bytes = (pd.to_numeric(fwd_bytes, errors='coerce').fillna(0)
                         + pd.to_numeric(bwd_bytes, errors='coerce').fillna(0))
            chunk.loc[is_iscx, 'network.bytes'] = net_bytes[is_iscx].values
        if 'network.packets' in chunk.columns:
            net_pkts = (pd.to_numeric(fwd_pkts, errors='coerce').fillna(0)
                        + pd.to_numeric(bwd_pkts, errors='coerce').fillna(0))
            chunk.loc[is_iscx, 'network.packets'] = net_pkts[is_iscx].values

        # ── Synthèse IPs déterministe ────────────────────────
        import zlib

        def _pick(hash_series, pool):
            n = len(pool)
            return [pool[int(h) % n] for h in hash_series]

        def _vhash(series, suffix):
            # CRC32 ~5x faster than MD5; deterministic for same input.
            sfx = suffix.encode()
            return series.astype(str).map(
                lambda s: zlib.crc32(s.encode() + sfx) & 0x7FFFFFFF
            )

        need_src = (chunk['source.ip'].isna()
                    | chunk['source.ip'].astype(str).str.strip().isin(['', 'nan', 'None'])
                    if 'source.ip' in chunk.columns
                    else pd.Series(True, index=chunk.index))
        need_dst = (chunk['destination.ip'].isna()
                    | chunk['destination.ip'].astype(str).str.strip().isin(['', 'nan', 'None'])
                    if 'destination.ip' in chunk.columns
                    else pd.Series(True, index=chunk.index))

        # Only hash rows that actually need IP synthesis (ISCX or PowerShell).
        needs_work = is_iscx | is_ps
        src_h = pd.Series(0, index=chunk.index, dtype=np.int64)
        dst_h = pd.Series(0, index=chunk.index, dtype=np.int64)
        if needs_work.any():
            src_h[needs_work] = _vhash(log_ids[needs_work], 'src').values
            dst_h[needs_work] = _vhash(log_ids[needs_work], 'dst').values

        is_attack = is_iscx & (labels != 'BENIGN')
        is_benign = is_iscx & (labels == 'BENIGN')

        for mask, src_pool, dst_pool in [
            (is_attack, _ATTACKER_IPS, _VICTIM_IPS),
            (is_benign, _INTERNAL_ALL, _INTERNAL_ALL),
        ]:
            m_src = mask & need_src
            m_dst = mask & need_dst
            if m_src.any():
                chunk.loc[m_src, 'source.ip'] = _pick(src_h[m_src], src_pool)
            if m_dst.any():
                chunk.loc[m_dst, 'destination.ip'] = _pick(dst_h[m_dst], dst_pool)

        # PowerShell → host IP fixe par fichier
        if is_ps.any():
            ps_h = filenames[is_ps].map(
                lambda s: int(hashlib.md5((str(s) + 'host').encode()).hexdigest()[:8], 16)
            )
            host_ips = _pick(ps_h, _VICTIM_IPS)
            m_ps_src = is_ps & need_src
            if m_ps_src.any():
                chunk.loc[m_ps_src, 'source.ip'] = host_ips
            if 'host.ip' in chunk.columns:
                chunk.loc[is_ps, 'host.ip'] = host_ips

        return chunk

    # ── Pass 1: train models ──────────────────────────────────
    def pass1_train_models(self, input_path: str) -> None:
        """Read up to ML_TRAIN_SAMPLE rows, score LQS, train IF + AE."""
        logger.info("=" * 60)
        logger.info("PASS 1 — Training models on %d-row subsample", ML_TRAIN_SAMPLE)
        logger.info("=" * 60)

        pf         = pq.ParquetFile(input_path)
        chunks     = []
        collected  = 0

        for batch in pf.iter_batches(batch_size=CHUNK_SIZE):
            chunk = _chunk_to_numpy(batch.to_pandas())

            remaining = ML_TRAIN_SAMPLE - collected
            if len(chunk) > remaining:
                chunk = chunk.iloc[:remaining]

            chunk = self._synthesize_ips_and_fields(chunk)
            chunk['lqs_score'] = self.scorer.score_dataframe(chunk)
            chunks.append(chunk)
            collected += len(chunk)

            logger.info("  Pass1 reading: %d rows collected", collected)
            if collected >= ML_TRAIN_SAMPLE:
                break

        df_sub = pd.concat(chunks, ignore_index=True)
        del chunks
        gc.collect()

        self.detector.fit_models(df_sub)

        del df_sub
        gc.collect()

        logger.info("Pass 1 complete: models trained on %d rows.", collected)

    # ── Pass 2: streaming clean ───────────────────────────────
    def pass2_stream_clean(
        self,
        input_path: str,
        temp_dir:   str,
        max_rows:   Optional[int] = DEFAULT_MAX_ROWS,
        sample:     Optional[int] = None,
    ) -> int:
        """
        Stream full file chunk-by-chunk. Per chunk:
          - Score LQS
          - Predict anomalies (trained models, no re-fit)
          - Filter rows with LQS < 0.3
          - Deduplicate on log_id (within chunk)
          - Impute numeric NaN/inf
          - Write chunk_{i:04d}.parquet to temp_dir
        Returns total rows written.
        """
        logger.info("=" * 60)
        logger.info(
            "PASS 2 — Streaming clean  (max_rows=%s)",
            sample or max_rows or 'unlimited'
        )
        logger.info("=" * 60)

        os.makedirs(temp_dir, exist_ok=True)

        target = (
            sample if sample
            else (max_rows if max_rows and max_rows > 0 else None)
        )
        if target:
            logger.info("Row limit: %d", target)

        pf            = pq.ParquetFile(input_path)
        chunk_idx     = 0
        total_read    = 0
        total_written = 0
        drift_count   = 0

        for batch in pf.iter_batches(batch_size=CHUNK_SIZE):
            if target and total_read >= target:
                break

            chunk = _chunk_to_numpy(batch.to_pandas())

            # Trim to remaining quota
            if target:
                remaining = target - total_read
                if len(chunk) > remaining:
                    chunk = chunk.iloc[:remaining]

            n_read     = len(chunk)
            total_read += n_read

            # ── Enrichissement destination.ip (P2) ────────────
            chunk = self._enrich_destination_ip(chunk)
            chunk = self._synthesize_ips_and_fields(chunk)

            # ── LQS scoring ───────────────────────────────────
            chunk['lqs_score'] = self.scorer.score_dataframe(chunk)

            lqs_arr = chunk['lqs_score'].to_numpy(dtype=float, na_value=0.0)
            self._lqs_sum   += float(lqs_arr.sum())
            self._lqs_count += n_read

            # ── Anomaly detection ─────────────────────────────
            preds = self.detector.predict_chunk(chunk)
            chunk['if_anomaly']       = preds['if_anomaly']
            chunk['ae_anomaly_score'] = preds['ae_anomaly_score']

            # Drift accumulation
            if self.detector.ae_threshold is not None:
                drift_count += int(
                    (preds['ae_anomaly_score'] > self.detector.ae_threshold).sum()
                )

            # ── LQS filter ────────────────────────────────────
            chunk['lqs_below_threshold'] = lqs_arr < 0.3
            keep  = lqs_arr >= 0.3
            chunk = _numpy_filter(chunk, keep)

            # ── Deduplication (within chunk) ──────────────────
            if 'log_id' in chunk.columns and len(chunk) > 0:
                chunk = chunk.drop_duplicates(subset=['log_id'], keep='first')

            # ── Numeric imputation ────────────────────────────
            if len(chunk) > 0:
                numeric_cols = chunk.select_dtypes(include=[np.number]).columns
                chunk[numeric_cols] = chunk[numeric_cols].replace(
                    [np.inf, -np.inf], np.nan
                )
                for col in numeric_cols:
                    med = chunk[col].median()
                    chunk[col] = chunk[col].fillna(0.0 if pd.isna(med) else med)

            # ── Write cleaned chunk to disk ───────────────────
            if len(chunk) > 0:
                out_path = os.path.join(temp_dir, f"chunk_{chunk_idx:04d}.parquet")
                chunk.to_parquet(out_path, index=False, compression='snappy')
                total_written += len(chunk)
                chunk_idx     += 1

            logger.info(
                "  chunk %d: read=%d  kept=%d  (total_read=%d  total_kept=%d)",
                chunk_idx, n_read, len(chunk), total_read, total_written
            )

            del chunk
            gc.collect()

        # Drift alert
        if self._lqs_count > 0 and self.detector.ae_threshold is not None:
            drift_pct = drift_count / self._lqs_count
            if drift_pct > float(os.getenv('DRIFT_THRESHOLD', '0.30')):
                self.status['model_drift_alert'] = True
                logger.warning("MODEL DRIFT ALERT: %.1f%% rows flagged!", 100 * drift_pct)

        lqs_mean = (
            round(self._lqs_sum / self._lqs_count, 4)
            if self._lqs_count > 0 else 0.0
        )
        self.status['lqs_mean']       = lqs_mean
        self.status['rows_processed'] = total_read

        logger.info(
            "Pass 2 complete: %d rows read, %d rows kept  (LQS mean=%.4f)",
            total_read, total_written, lqs_mean
        )
        return total_written

    # ── Consolidate temp chunks ───────────────────────────────
    def consolidate(self, temp_dir: str) -> str:
        """
        Merge all chunk_*.parquet into cleaned_data.parquet.

        Uses pq.read_table(pieces) which auto-promotes mismatched types across
        chunks (e.g. null → large_string when the first chunk had all-NaN columns).
        ParquetWriter is intentionally NOT used here because it enforces a fixed
        schema at creation time and crashes on null vs large_string mismatches.
        """
        logger.info("=" * 60)
        logger.info("CONSOLIDATE — merging temp chunks")
        logger.info("=" * 60)

        pieces    = sorted(glob.glob(os.path.join(temp_dir, "chunk_*.parquet")))
        p_cleaned = os.path.join(OUTPUT_DIR, "cleaned_data_fixed.parquet")

        # Supprimer l'ancienne version si elle existe
        old_path = os.path.join(OUTPUT_DIR, "cleaned_data.parquet")
        if os.path.exists(old_path):
            os.remove(old_path)
            logger.info("Ancien cleaned_data.parquet supprimé.")

        if not pieces:
            logger.warning("No chunks found in %s — cleaned_data_fixed.parquet will be empty.", temp_dir)
            self.status['rows_after_cleaning'] = 0
            return p_cleaned

        try:
            # Build a unified schema: for each field, pick the first non-null type
            # across all chunk schemas.  This avoids "Unsupported cast null→large_string".
            all_schemas = [pq.read_schema(p) for p in pieces]
            field_types: dict = {}
            for s in all_schemas:
                for field in s:
                    existing = field_types.get(field.name)
                    if existing is None or pa.types.is_null(existing):
                        field_types[field.name] = field.type
            unified = pa.schema([
                pa.field(f.name, field_types.get(f.name, f.type))
                for f in all_schemas[0]
            ])

            with pq.ParquetWriter(p_cleaned, unified, compression='snappy') as writer:
                for p in pieces:
                    tbl = pq.read_table(p)
                    arrays = []
                    for field in unified:
                        if field.name in tbl.schema.names:
                            col = tbl.column(field.name)
                            if col.type != field.type:
                                try:
                                    col = col.cast(field.type)
                                except Exception:
                                    col = pa.nulls(len(tbl), type=field.type)
                        else:
                            col = pa.nulls(len(tbl), type=field.type)
                        arrays.append(col)
                    writer.write_table(pa.table(arrays, schema=unified))
                    del tbl, arrays
                    gc.collect()

            total = pq.read_metadata(p_cleaned).num_rows

        except Exception as exc:
            logger.warning("Parquet merge failed (%s) — falling back to pandas concat.", exc)
            chunks = [pd.read_parquet(p) for p in pieces]
            df = pd.concat(chunks, ignore_index=True)
            # row_group_size prevents a single 4-GB row group that OOMs post_process
            df.to_parquet(p_cleaned, index=False, compression='snappy',
                          row_group_size=CHUNK_SIZE)
            total = len(df)
            del df, chunks
            gc.collect()

        shutil.rmtree(temp_dir, ignore_errors=True)
        self.status['rows_after_cleaning'] = total
        logger.info("Consolidated %d rows → %s", total, p_cleaned)
        return p_cleaned

    # ── Post-process: SMOTE + Benchmark ──────────────────────
    def post_process(
        self,
        cleaned_path: str,
        input_path:   str,
    ) -> Tuple[pd.DataFrame, dict, dict]:
        """
        Load subsamples from disk (no full-file load) for SMOTE and Benchmark.
        Returns (df_clean_sub, smote_result, benchmark_result).
        """
        logger.info("=" * 60)
        logger.info("POST-PROCESS — SMOTE + Benchmark (subsample mode)")
        logger.info("=" * 60)

        # ── Cleaned data subsample (stratified with iter_batches + step) ──
        # read_row_group() is unsafe when a row group is huge (e.g. pandas concat fallback).
        # Instead we stream with small batches and skip N-1 out of every N to spread the
        # sample evenly across the full file (attack rows are in the latter half).
        pf_clean      = pq.ParquetFile(cleaned_path)
        total_rows    = pf_clean.metadata.num_rows
        _bs           = 50_000
        n_batches_est = max(1, total_rows // _bs)
        n_needed      = max(1, POST_SAMPLE // _bs)
        step          = max(1, n_batches_est // n_needed)
        clean_chunks   = []
        clean_collected = 0

        for i, batch in enumerate(pf_clean.iter_batches(batch_size=_bs)):
            if clean_collected >= POST_SAMPLE:
                break
            if step > 1 and i % step != 0:
                continue
            chunk = _chunk_to_numpy(batch.to_pandas())
            remaining = POST_SAMPLE - clean_collected
            if len(chunk) > remaining:
                chunk = chunk.iloc[:remaining]
            clean_chunks.append(chunk)
            clean_collected += len(chunk)

        df_clean = pd.concat(clean_chunks, ignore_index=True)
        del clean_chunks
        gc.collect()
        logger.info(
            "Loaded %d rows from cleaned_data_fixed.parquet for post-processing "
            "(step=%d, ~%d batches total).", len(df_clean), step, n_batches_est
        )

        # ── Raw subsample for "before" benchmark ─────────────
        pf_raw = pq.ParquetFile(input_path)
        raw_chunks = []
        raw_collected = 0

        for batch in pf_raw.iter_batches(batch_size=50_000):
            chunk = _chunk_to_numpy(batch.to_pandas())
            remaining = RAW_BENCH_SAMPLE - raw_collected
            if len(chunk) > remaining:
                chunk = chunk.iloc[:remaining]
            chunk['lqs_score'] = self.scorer.score_dataframe(chunk)
            raw_chunks.append(chunk)
            raw_collected += len(chunk)
            if raw_collected >= RAW_BENCH_SAMPLE:
                break

        df_raw = pd.concat(raw_chunks, ignore_index=True)
        del raw_chunks
        gc.collect()

        # Label is_attack for raw benchmark
        cat = (
            df_raw['event.category']
            if 'event.category' in df_raw.columns
            else pd.Series([''] * len(df_raw), index=df_raw.index)
        )
        tac = (
            df_raw['threat.mitre.tactic']
            if 'threat.mitre.tactic' in df_raw.columns
            else pd.Series([''] * len(df_raw), index=df_raw.index)
        )
        _TAC_EMPTY = {'', '[]', 'nan', 'none', '{}', 'null'}
        src_attacker_raw = (
            df_raw['source.ip'].fillna('').isin(_ATTACKER_SET)
            if 'source.ip' in df_raw.columns
            else pd.Series(False, index=df_raw.index)
        )
        df_raw['is_attack'] = (
            src_attacker_raw |
            (cat.fillna('').str.lower() == 'intrusion') |
            (~tac.fillna('').astype(str).str.strip().str.lower().isin(_TAC_EMPTY))
        ).astype(int)

        # ── Step 4: SMOTE on cleaned subsample ────────────────
        df_clean, smote = self.step4_smote(df_clean)

        # ── Step 5: Benchmark ─────────────────────────────────
        benchmark = self.step5_benchmark(df_raw, df_clean, smote)

        del df_raw
        gc.collect()

        return df_clean, smote, benchmark

    # ── Step 4 ────────────────────────────────────────────────
    def step4_smote(self, df: pd.DataFrame) -> Tuple[pd.DataFrame, dict]:
        logger.info("=" * 60)
        logger.info("STEP 4 — Class balancing (SMOTE)")
        logger.info("=" * 60)

        category = (
            df['event.category'] if 'event.category' in df.columns
            else pd.Series([''] * len(df), index=df.index)
        )
        tactic = (
            df['threat.mitre.tactic'] if 'threat.mitre.tactic' in df.columns
            else pd.Series([''] * len(df), index=df.index)
        )

        _TAC_EMPTY = {'', '[]', 'nan', 'none', '{}', 'null'}
        src_attacker = (
            df['source.ip'].fillna('').isin(_ATTACKER_SET)
            if 'source.ip' in df.columns
            else pd.Series(False, index=df.index)
        )
        is_attack = (
            src_attacker |
            (category.fillna('').str.lower() == 'intrusion') |
            (~tactic.fillna('').astype(str).str.strip().str.lower().isin(_TAC_EMPTY))
        ).astype(int)
        df['is_attack'] = is_attack

        dist_before = {int(k): int(v) for k, v in is_attack.value_counts().items()}
        logger.info("Class distribution BEFORE SMOTE: %s", dist_before)

        exclude   = {'is_attack', 'lqs_below_threshold', 'if_anomaly'}
        feat_cols = [c for c in df.select_dtypes(include=[np.number]).columns
                     if c not in exclude]

        X = df[feat_cols].fillna(0).values
        y = is_attack.values

        result = {'before': dist_before, 'after': dist_before, 'applied': False}

        n_min = min(dist_before.get(0, 0), dist_before.get(1, 0))
        if n_min >= 2 and len(np.unique(y)) == 2:
            try:
                k = min(5, n_min - 1)
                smote = SMOTE(random_state=42, k_neighbors=k)
                X_res, y_res = smote.fit_resample(X, y)
                dist_after = {int(k): int(v) for k, v in zip(*np.unique(y_res, return_counts=True))}
                logger.info("Class distribution AFTER SMOTE:  %s", dist_after)
                result = {
                    'before':      dist_before,
                    'after':       dist_after,
                    'applied':     True,
                    'X_resampled': X_res,
                    'y_resampled': y_res,
                    'feat_cols':   feat_cols,
                }
            except Exception as exc:
                logger.warning("SMOTE failed (%s) — skipping.", exc)
        else:
            logger.warning("Insufficient minority samples (n=%d) for SMOTE.", n_min)

        return df, result

    # ── Step 5 ────────────────────────────────────────────────
    def step5_benchmark(
        self,
        df_raw:   pd.DataFrame,
        df_clean: pd.DataFrame,
        smote:    dict,
    ) -> dict:
        logger.info("=" * 60)
        logger.info("STEP 5 — Benchmarking (F1 before/after)")
        logger.info("=" * 60)

        # lqs_score exclu : contient CTI corrélé au label → data leakage circulaire.
        # ae_anomaly_score inclus : mesure réelle de l'apport de l'autoencodeur.
        BENCHMARK_FEATURES = [
            'source.port', 'destination.port',
            'network.bytes', 'network.packets',
            'event.severity', 'event.risk_score',
            'threat.confidence', 'file.size', 'process.pid',
            'ae_anomaly_score',
        ]
        exclude = {'is_attack', 'lqs_below_threshold', 'if_anomaly', 'lqs_score'}

        def _eval(X, y, label):
            if X is None or len(np.unique(y)) < 2:
                logger.warning("Cannot benchmark '%s': need ≥2 classes.", label)
                return None
            X_tr, X_te, y_tr, y_te = train_test_split(
                X, y, test_size=0.2, random_state=42, stratify=y
            )
            clf = RandomForestClassifier(n_estimators=50, random_state=42, n_jobs=-1)
            clf.fit(X_tr, y_tr)
            score = f1_score(y_te, clf.predict(X_te), average='weighted', zero_division=0)
            logger.info("F1 [%s]: %.4f", label, score)
            return float(score)

        def _xy(df):
            if 'is_attack' not in df.columns:
                return None, None
            # Priorité aux features benchmark ; fallback sur toutes les numériques sûres
            available = [c for c in BENCHMARK_FEATURES if c in df.columns]
            if not available:
                available = [c for c in df.select_dtypes(include=[np.number]).columns
                             if c not in exclude]
            logger.info("Benchmark features (%d) : %s", len(available), available)
            return (df[available].fillna(0).values, df['is_attack'].values) if available else (None, None)

        results = {}
        X_raw, y_raw = _xy(df_raw)
        results['f1_before'] = _eval(X_raw, y_raw, "RAW")

        X_cl, y_cl = _xy(df_clean)
        results['f1_after_clean'] = _eval(X_cl, y_cl, "CLEANED")

        if smote.get('applied'):
            X_s, y_s = smote['X_resampled'], smote['y_resampled']
            X_tr, X_te, y_tr, y_te = train_test_split(
                X_s, y_s, test_size=0.2, random_state=42, stratify=y_s
            )
            clf = RandomForestClassifier(n_estimators=50, random_state=42, n_jobs=-1)
            clf.fit(X_tr, y_tr)
            f1s = f1_score(y_te, clf.predict(X_te), average='weighted', zero_division=0)
            logger.info("F1 [CLEANED+SMOTE]: %.4f", f1s)
            results['f1_after_smote'] = float(f1s)

        return results

    # ── Reports ───────────────────────────────────────────────
    def generate_reports(
        self,
        df:           pd.DataFrame,
        smote:        dict,
        benchmark:    dict,
        input_path:   str,
        save_parquet: bool = True,
    ) -> dict:
        logger.info("=" * 60)
        logger.info("Generating output reports...")
        logger.info("=" * 60)

        p_cleaned = os.path.join(OUTPUT_DIR, "cleaned_data_fixed.parquet")

        # Skip parquet write when consolidate() already wrote the full file
        if save_parquet:
            df.to_parquet(p_cleaned, index=False, compression='snappy')
            logger.info("Saved cleaned data: %s", p_cleaned)
        else:
            logger.info("Parquet already consolidated at: %s (skipping rewrite)", p_cleaned)

        # LQS report
        p_lqs = os.path.join(OUTPUT_DIR, "lqs_report.txt")
        with open(p_lqs, 'w', encoding='utf-8') as fh:
            fh.write("LQS REPORT — Agent 2 Cleaning Pipeline\n")
            fh.write(f"Generated : {datetime.now().isoformat()}\n")
            fh.write("=" * 60 + "\n\n")
            fh.write("Global statistics (subsample):\n")
            fh.write(f"  Rows (subsample) : {len(df)}\n")
            fh.write(f"  Rows (total)     : {self.status.get('rows_processed', 'N/A')}\n")
            fh.write(f"  LQS mean (all)   : {self.status.get('lqs_mean', 'N/A')}\n")
            fh.write(f"  Mean   : {df['lqs_score'].mean():.4f}\n")
            fh.write(f"  Std    : {df['lqs_score'].std():.4f}\n")
            fh.write(f"  Min    : {df['lqs_score'].min():.4f}\n")
            fh.write(f"  Max    : {df['lqs_score'].max():.4f}\n\n")

            src_col = next(
                (c for c in ['source_original.tool', 'source.tool', 'agent.name']
                 if c in df.columns),
                None
            )
            if src_col:
                fh.write(f"LQS by source ({src_col}):\n")
                fh.write("-" * 60 + "\n")
                agg = df.groupby(src_col)['lqs_score'].agg(['mean', 'std', 'count']).sort_values('mean')
                for src, row in agg.iterrows():
                    fh.write(
                        f"  {str(src):<30}  mean={row['mean']:.4f}"
                        f"  std={row['std']:.4f}  n={int(row['count'])}\n"
                    )
            else:
                fh.write("No source tool column found for per-source breakdown.\n")
        logger.info("LQS report: %s", p_lqs)

        # LQS distribution histogram
        p_hist = os.path.join(OUTPUT_DIR, "lqs_distribution.png")
        _, ax = plt.subplots(figsize=(10, 6))
        ax.hist(df['lqs_score'].dropna(), bins=50, color='steelblue', edgecolor='black', alpha=0.8)
        ax.axvline(0.3, color='red', linestyle='--', lw=2, label='Threshold 0.3 (discard)')
        ax.axvline(df['lqs_score'].mean(), color='orange', linestyle='-', lw=2,
                   label=f"Mean {df['lqs_score'].mean():.3f}")
        ax.set_xlabel('LQS Score', fontsize=12)
        ax.set_ylabel('Count', fontsize=12)
        ax.set_title('Log Quality Score Distribution — Agent 2', fontsize=14)
        ax.legend()
        ax.grid(alpha=0.3)
        plt.tight_layout()
        plt.savefig(p_hist, dpi=150)
        plt.close()
        logger.info("LQS histogram: %s", p_hist)

        # SMOTE comparison plot
        p_smote = os.path.join(OUTPUT_DIR, "smote_comparison.png")
        if smote.get('applied'):
            labels = ['Normal (0)', 'Attack (1)']
            before = [smote['before'].get(0, 0), smote['before'].get(1, 0)]
            after  = [smote['after'].get(0, 0),  smote['after'].get(1, 0)]
            x, w   = np.arange(2), 0.35
            _, ax = plt.subplots(figsize=(8, 6))
            b1 = ax.bar(x - w/2, before, w, label='Before SMOTE', color='coral',      edgecolor='black')
            b2 = ax.bar(x + w/2, after,  w, label='After SMOTE',  color='lightgreen', edgecolor='black')
            ax.set_xticks(x)
            ax.set_xticklabels(labels)
            ax.set_ylabel('Count', fontsize=12)
            ax.set_title('Class Distribution Before / After SMOTE', fontsize=14)
            ax.legend()
            ax.bar_label(b1, padding=3)
            ax.bar_label(b2, padding=3)
            plt.tight_layout()
            plt.savefig(p_smote, dpi=150)
            plt.close()
            logger.info("SMOTE plot: %s", p_smote)

        # Benchmark F1 report
        p_bench = os.path.join(OUTPUT_DIR, "benchmark_f1.txt")
        with open(p_bench, 'w', encoding='utf-8') as fh:
            fh.write("BENCHMARK F1 — LQS Effectiveness (RandomForest, weighted)\n")
            fh.write(f"Generated : {datetime.now().isoformat()}\n")
            fh.write("=" * 60 + "\n\n")
            f_raw   = benchmark.get('f1_before')
            f_clean = benchmark.get('f1_after_clean')
            f_smote = benchmark.get('f1_after_smote')
            if f_raw   is not None: fh.write(f"F1 raw data          : {f_raw:.4f}\n")
            if f_clean is not None:
                delta = f_clean - f_raw if f_raw is not None else 0
                fh.write(f"F1 after LQS clean   : {f_clean:.4f}  ({delta:+.4f})\n")
            if f_smote is not None:
                delta = f_smote - f_raw if f_raw is not None else 0
                fh.write(f"F1 clean + SMOTE     : {f_smote:.4f}  ({delta:+.4f})\n")
        logger.info("Benchmark report: %s", p_bench)

        # Agent 2 status manifest → signals Agent 3
        manifest = {
            'status':              self.status.get('status', 'success'),
            'input_file':          str(input_path),
            'lqs_mean':            self.status['lqs_mean'],
            'rows_processed':      self.status['rows_processed'],
            'rows_after_cleaning': self.status.get('rows_after_cleaning', len(df)),
            'model_drift_alert':   self.status['model_drift_alert'],
            'outputs': {
                'cleaned_data': p_cleaned,
                'lqs_report':   p_lqs,
                'benchmark':    p_bench,
            },
            'timestamp': datetime.now().isoformat(),
        }
        p_manifest = os.path.join(OUTPUT_DIR, "agent2_status.json")
        with open(p_manifest, 'w', encoding='utf-8') as fh:
            json.dump(manifest, fh, indent=2)
        logger.info("Status manifest: %s", p_manifest)
        return manifest

    # ── 2-pass orchestrator ───────────────────────────────────
    def run(
        self,
        input_path: str,
        sample:    Optional[int] = None,
        max_rows:  Optional[int] = DEFAULT_MAX_ROWS,
        post_only: bool = False,
    ):
        logger.info("Agent 2 initialized. Waiting for data from Agent 1.")

        if not os.path.exists(input_path):
            logger.warning(
                "No consolidated data found. Agent 1 may not have produced output yet."
            )
            return

        self.status['status']     = 'running'
        self.status['input_file'] = input_path

        temp_dir     = os.path.join(OUTPUT_DIR, "_temp_chunks")
        cleaned_path = os.path.join(OUTPUT_DIR, "cleaned_data_fixed.parquet")

        try:
            if post_only:
                if not os.path.exists(cleaned_path):
                    logger.error(
                        "--post-only: %s not found — run without --post-only first.",
                        cleaned_path
                    )
                    return
                n_rows = pq.read_metadata(cleaned_path).num_rows
                self.status['rows_after_cleaning'] = n_rows
                logger.info(
                    "--post-only: skipping Pass 1+2, using existing %s (%d rows).",
                    cleaned_path, n_rows
                )
            else:
                # Pass 1: train models on subsample
                self.pass1_train_models(input_path)

                # Pass 2: stream-clean full file into temp parquets
                self.pass2_stream_clean(
                    input_path, temp_dir, max_rows=max_rows, sample=sample
                )

                # Consolidate temp parquets → cleaned_data_fixed.parquet
                cleaned_path = self.consolidate(temp_dir)

            # Post-process: SMOTE + Benchmark on subsample
            df_clean, smote, benchmark = self.post_process(cleaned_path, input_path)

            self.status['status'] = 'success'

            # Reports (parquet already on disk — skip re-write)
            self.generate_reports(df_clean, smote, benchmark, input_path, save_parquet=False)

            logger.info("=" * 60)
            logger.info(
                "AGENT 2 COMPLETED — %d rows read  →  %d rows cleaned  LQS_mean=%.4f",
                self.status['rows_processed'],
                self.status['rows_after_cleaning'],
                self.status['lqs_mean'],
            )
            logger.info("=" * 60)

        except Exception as exc:
            self.status['status'] = 'error'
            logger.error("Pipeline error: %s", exc, exc_info=True)
            shutil.rmtree(temp_dir, ignore_errors=True)
            with open(os.path.join(OUTPUT_DIR, "agent2_status.json"), 'w', encoding='utf-8') as fh:
                json.dump({
                    'status':     'error',
                    'input_file': input_path,
                    'error':      str(exc),
                    'timestamp':  datetime.now().isoformat(),
                }, fh, indent=2)
            raise


# ─────────────────────────────────────────────────────────────
# CLI entry point
# ─────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="Agent 2 — Intelligent Cleaning ML/DL & Log Quality Score"
    )
    parser.add_argument('--input',    required=True, help='Consolidated Parquet from Agent 1')
    parser.add_argument('--sample',   type=int,      help='Debug: limit to exactly N rows')
    parser.add_argument(
        '--max-rows', type=int, default=DEFAULT_MAX_ROWS,
        help=f'Max rows loaded (default: {DEFAULT_MAX_ROWS}). '
             f'Use 0 for no limit (requires ≥16 GB RAM for a 3.8M row file).',
    )
    parser.add_argument(
        '--post-only', action='store_true',
        help='Skip Pass1+2: run only SMOTE/Benchmark/Reports on existing cleaned_data_fixed.parquet',
    )
    args = parser.parse_args()

    pipeline = PreprocessingPipeline()
    pipeline.run(
        input_path=args.input,
        sample=args.sample,
        max_rows=args.max_rows,
        post_only=args.post_only,
    )


if __name__ == "__main__":
    main()

"""
Agent 5 — CTI Fusion & Unified Risk Score
==========================================
Contributions C2 (Learned vs Fixed Risk Score) and C3 (Dark Web as CTI source).

Pipeline:
  Pass 1  → subsample 200k rows, extract unique IOCs, query AbuseIPDB (or mock),
             load threat feeds into memory, parse MITRE ATT&CK, train Random Forest
  Pass 2  → stream full Parquet chunk-by-chunk, apply cached lookups,
             compute URS (fixed + learned), write output

Outputs: phase5_cti_riskscore.parquet + exports

Usage:
  python cti_enricher.py --input path/to/phase4_ueba_enriched.parquet
  python cti_enricher.py --input ... --max-rows 500000
"""

from __future__ import annotations

# ─────────────────────────────────────────────────────────────────────────────
# Stdlib
# ─────────────────────────────────────────────────────────────────────────────
import argparse
import gc
import json
import logging
import os
import random
import sys
import time
import traceback
import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

warnings.filterwarnings("ignore", category=FutureWarning)
warnings.filterwarnings("ignore", category=UserWarning)

# ─────────────────────────────────────────────────────────────────────────────
# Third-party
# ─────────────────────────────────────────────────────────────────────────────
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

try:
    import requests
    _HAS_REQUESTS = True
except ImportError:
    _HAS_REQUESTS = False

try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    _HAS_MPL = True
except ImportError:
    _HAS_MPL = False

try:
    import psutil
    _HAS_PSUTIL = True
except ImportError:
    _HAS_PSUTIL = False

try:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import f1_score, confusion_matrix
    _HAS_SKLEARN = True
except ImportError:
    _HAS_SKLEARN = False

# ─────────────────────────────────────────────────────────────────────────────
# Reproducibility
# ─────────────────────────────────────────────────────────────────────────────
_SEED = 42
random.seed(_SEED)
np.random.seed(_SEED)

# ─────────────────────────────────────────────────────────────────────────────
# Constants & Configuration
# ─────────────────────────────────────────────────────────────────────────────
SCHEMA_VERSION = "1.0"
FEATURE_VERSION = "5.0"

OUTPUT_DIR = Path(r"c:\SOC_PROJECT\projet_soc\agent5_cti\output")

# Actual CTI data sources in the project
DARKWEB_CSV = Path(r"c:\SOC_PROJECT\projet_soc\agent1_ingestion\datas\Dark_Web\verified_online.csv")
BREACH_CSV  = Path(r"c:\SOC_PROJECT\projet_soc\agent1_ingestion\datas\Breach_DB\breach_extracted_clean.csv")
CTI_DIR     = Path(r"c:\SOC_PROJECT\projet_soc\agent1_ingestion\datas\Cti")

# AbuseIPDB
ABUSEIPDB_API_KEY      = os.getenv("ABUSEIPDB_API_KEY", "")
ABUSEIPDB_CACHE_FILE   = OUTPUT_DIR / "abuseipdb_cache.json"
ABUSEIPDB_ENDPOINT     = "https://api.abuseipdb.com/api/v2/check"
ABUSEIPDB_RATE_DELAY   = 0.1    # seconds between requests on free tier
ABUSEIPDB_MAX_CALLS    = 1000   # cap per run

# Streaming
CHUNK_SIZE     = 100_000
SUBSAMPLE_ROWS = 200_000

PARQUET_COMPRESSION   = "snappy"
PARQUET_ROW_GROUP_SIZE = 100_000

# Fixed weights — literature formula (C2 baseline, must sum to 1.0)
FIXED_WEIGHTS: Dict[str, float] = {
    "siem":        0.30,
    "darkweb_cti": 0.25,
    "ueba":        0.25,
    "criticality": 0.20,
}

THREAT_THRESHOLD_URS  = 75.0   # threshold for binary threat classification
UEBA_THREAT_THRESHOLD = 75.0   # ueba_score > X → is_threat signal

# MITRE kill-chain phases considered critical for is_in_cti_feeds
_CRITICAL_PHASES: Set[str] = {
    "exfiltration", "impact", "lateral-movement",
    "privilege-escalation", "command-and-control", "credential-access",
}

# MITRE kill-chain phase → tactic ID
_TACTIC_ID_MAP: Dict[str, str] = {
    "reconnaissance":       "TA0043",
    "resource-development": "TA0042",
    "initial-access":       "TA0001",
    "execution":            "TA0002",
    "persistence":          "TA0003",
    "privilege-escalation": "TA0004",
    "defense-evasion":      "TA0005",
    "credential-access":    "TA0006",
    "discovery":            "TA0007",
    "lateral-movement":     "TA0008",
    "collection":           "TA0009",
    "command-and-control":  "TA0011",
    "exfiltration":         "TA0010",
    "impact":               "TA0040",
}

_TACTIC_DISPLAY_MAP: Dict[str, str] = {
    k: k.replace("-", " ").title() for k in _TACTIC_ID_MAP
}

# Heuristic IP groups for mock AbuseIPDB
_PRIVATE_PREFIXES = (
    "10.", "192.168.", "127.", "172.16.", "172.17.", "172.18.", "172.19.",
    "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
    "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
)
_HIGH_RISK_PREFIXES = ("45.", "91.", "185.", "194.", "5.", "77.", "176.", "80.")


# ─────────────────────────────────────────────────────────────────────────────
# Helper functions
# ─────────────────────────────────────────────────────────────────────────────

def _mock_abuseipdb_score(ip: Any) -> float:
    """Heuristic abuse score when no API key is available."""
    if not isinstance(ip, str):
        return 0.0
    if not ip or ip in ("nan", "None", ""):
        return 0.0
    if ip.startswith(_PRIVATE_PREFIXES):
        return float(random.randint(0, 10))
    if ip.startswith(_HIGH_RISK_PREFIXES):
        return float(random.randint(35, 90))
    try:
        seed_val = int(ip.split(".")[-1]) * 7 + int(ip.split(".")[0]) * 3
        rng = np.random.default_rng(seed_val)
        return float(rng.integers(0, 35))
    except Exception:
        return float(random.randint(0, 25))


def _mock_geoip(ip: Any) -> Dict[str, str]:
    """Return a mock GeoIP record when geoip2 is unavailable."""
    if not isinstance(ip, str) or not ip or ip in ("nan", "None", ""):
        return {"country": "Unknown", "continent": "Unknown", "asn": "Unknown"}
    if ip.startswith(_PRIVATE_PREFIXES):
        return {"country": "Internal", "continent": "Internal", "asn": "Private"}
    _COUNTRY_MAP = {
        "45.": ("Russia",         "Europe"),
        "91.": ("Netherlands",    "Europe"),
        "185.": ("Germany",       "Europe"),
        "194.": ("Ukraine",       "Europe"),
        "5.":   ("United Kingdom","Europe"),
        "77.":  ("France",        "Europe"),
        "176.": ("Romania",       "Europe"),
        "80.":  ("China",         "Asia"),
        "103.": ("India",         "Asia"),
        "104.": ("United States", "Americas"),
        "13.":  ("United States", "Americas"),
        "52.":  ("United States", "Americas"),
    }
    for prefix, (country, continent) in _COUNTRY_MAP.items():
        if ip.startswith(prefix):
            return {"country": country, "continent": continent, "asn": f"AS{abs(hash(ip)) % 65535}"}
    return {"country": "Unknown", "continent": "Unknown", "asn": "Unknown"}


def build_logger(output_dir: Path) -> logging.Logger:
    logger = logging.getLogger("agent5")
    logger.setLevel(logging.DEBUG)
    fmt = logging.Formatter(
        "%(asctime)s  %(levelname)-8s  %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    ch = logging.StreamHandler(sys.stdout)
    ch.setFormatter(fmt)
    fh = logging.FileHandler(output_dir / "agent5.log", encoding="utf-8")
    fh.setFormatter(fmt)
    if not logger.handlers:
        logger.addHandler(ch)
        logger.addHandler(fh)
    return logger


# ─────────────────────────────────────────────────────────────────────────────
# Class CTICache — threat intelligence data structures
# ─────────────────────────────────────────────────────────────────────────────

class CTICache:
    """
    Manages all threat intelligence lookups:
      - AbuseIPDB JSON cache (ip → score 0-100)
      - Dark Web domain set from PhishTank CSV (C3)
      - Breach email set from Breach DB CSV
      - MITRE ATT&CK technique sets from STIX JSON bundles
      - MITRE deep mapping: technique_id → {tactic, tactic_id, sub_technique, name}
    """

    def __init__(self, logger: logging.Logger) -> None:
        self.logger = logger

        # AbuseIPDB: {ip_str: score_0_100}
        self.abuseipdb: Dict[str, float] = {}

        # Dark Web: unique phishing/malicious domains (from PhishTank verified_online.csv)
        self.darkweb_domains: Set[str] = set()

        # Breach DB: lowercased email strings
        self.breach_emails: Set[str] = set()

        # CTI: MITRE technique IDs in critical kill-chain phases
        self.cti_critical_techniques: Set[str] = set()

        # MITRE deep mapping: technique_id → metadata dict
        self.mitre_map: Dict[str, Dict[str, str]] = {}

        # Precomputed sub-dicts for fast .map() in Pass 2
        self._sub_technique_dict: Dict[str, str] = {}
        self._tactic_id_dict: Dict[str, str] = {}
        self._technique_name_dict: Dict[str, str] = {}

    # ── AbuseIPDB ────────────────────────────────────────────────────────────

    def load_abuseipdb_cache(self) -> None:
        if ABUSEIPDB_CACHE_FILE.exists():
            try:
                with open(ABUSEIPDB_CACHE_FILE) as fh:
                    self.abuseipdb = json.load(fh)
                self.logger.info("AbuseIPDB cache loaded: %d entries", len(self.abuseipdb))
            except Exception as exc:
                self.logger.warning("AbuseIPDB cache load failed: %s", exc)

    def save_abuseipdb_cache(self) -> None:
        try:
            with open(ABUSEIPDB_CACHE_FILE, "w") as fh:
                json.dump(self.abuseipdb, fh, indent=2)
            self.logger.info("AbuseIPDB cache saved: %d entries", len(self.abuseipdb))
        except Exception as exc:
            self.logger.warning("AbuseIPDB cache save failed: %s", exc)

    def query_abuseipdb(self, unique_ips: List[str]) -> None:
        """Query AbuseIPDB for uncached IPs; fall back to mock when API key absent."""
        uncached = [ip for ip in unique_ips if ip and ip not in self.abuseipdb]
        if not uncached:
            self.logger.info("AbuseIPDB: all IPs already cached (%d total)", len(self.abuseipdb))
            return

        if not ABUSEIPDB_API_KEY or not _HAS_REQUESTS:
            self.logger.warning(
                "AbuseIPDB key missing — mock scoring %d IPs", len(uncached)
            )
            for ip in uncached:
                self.abuseipdb[ip] = _mock_abuseipdb_score(ip)
            return

        self.logger.info(
            "AbuseIPDB: querying %d new IPs (cap=%d)...", len(uncached), ABUSEIPDB_MAX_CALLS
        )
        queried = 0
        for ip in uncached[:ABUSEIPDB_MAX_CALLS]:
            try:
                resp = requests.get(
                    ABUSEIPDB_ENDPOINT,
                    headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
                    params={"ipAddress": ip, "maxAgeInDays": 90},
                    timeout=5,
                )
                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    self.abuseipdb[ip] = float(data.get("abuseConfidenceScore", 0))
                    queried += 1
                elif resp.status_code == 429:
                    self.logger.warning("AbuseIPDB rate limit — stopping at %d", queried)
                    break
                else:
                    self.abuseipdb[ip] = _mock_abuseipdb_score(ip)
            except Exception as exc:
                self.logger.debug("AbuseIPDB error for %s: %s", ip, exc)
                self.abuseipdb[ip] = _mock_abuseipdb_score(ip)
            time.sleep(ABUSEIPDB_RATE_DELAY)

        # Mock any remaining beyond the cap
        for ip in uncached:
            if ip not in self.abuseipdb:
                self.abuseipdb[ip] = _mock_abuseipdb_score(ip)

        self.logger.info(
            "AbuseIPDB complete — %d via API, total cache: %d", queried, len(self.abuseipdb)
        )

    # ── Dark Web (C3) ─────────────────────────────────────────────────────────

    def load_darkweb_feed(self) -> None:
        """Load PhishTank verified_online.csv → extract phishing domains."""
        if not DARKWEB_CSV.exists():
            self.logger.warning("Dark web CSV not found: %s", DARKWEB_CSV)
            return
        try:
            df = pd.read_csv(DARKWEB_CSV, usecols=["url"], dtype=str, low_memory=False)
            for url in df["url"].dropna():
                try:
                    netloc = urlparse(url.strip()).netloc.lower()
                    if netloc:
                        self.darkweb_domains.add(netloc)
                        # Also store without www.
                        without_www = netloc.removeprefix("www.")
                        if without_www:
                            self.darkweb_domains.add(without_www)
                except Exception:
                    pass
            self.logger.info(
                "Dark Web feed loaded: %d unique domains (C3)", len(self.darkweb_domains)
            )
        except Exception as exc:
            self.logger.warning("Dark Web feed load failed: %s", exc)

    # ── Breach DB ────────────────────────────────────────────────────────────

    def load_breach_db(self) -> None:
        """Load breach_extracted_clean.csv → email set."""
        if not BREACH_CSV.exists():
            self.logger.warning("Breach DB CSV not found: %s", BREACH_CSV)
            return
        try:
            df = pd.read_csv(BREACH_CSV, usecols=["email"], dtype=str, low_memory=False)
            self.breach_emails = set(df["email"].dropna().str.lower().str.strip())
            self.logger.info("Breach DB loaded: %d emails", len(self.breach_emails))
        except Exception as exc:
            self.logger.warning("Breach DB load failed: %s", exc)

    # ── MITRE ATT&CK / CTI (C3) ──────────────────────────────────────────────

    def load_cti_mitre(self, max_files: int = 5000) -> None:
        """
        Parse MITRE ATT&CK STIX bundles to build:
          - mitre_map: technique_id → {tactic, tactic_id, sub_technique, technique_name}
          - cti_critical_techniques: set of technique IDs in high-severity kill chains
        """
        if not CTI_DIR.exists():
            self.logger.warning("CTI directory not found: %s", CTI_DIR)
            return

        json_paths = []
        with os.scandir(str(CTI_DIR)) as it:
            for entry in it:
                if entry.name.startswith("attack-pattern--") and entry.name.endswith(".json"):
                    json_paths.append(entry.path)
        json_paths = json_paths[:max_files]

        if not json_paths:
            self.logger.warning("No MITRE ATT&CK STIX files found in %s", CTI_DIR)
            return

        self.logger.info("Parsing %d MITRE ATT&CK STIX files...", len(json_paths))
        parsed = errors = 0

        for fpath in json_paths:
            try:
                with open(fpath, encoding="utf-8") as fh:
                    bundle = json.load(fh)
                for obj in bundle.get("objects", []):
                    if obj.get("type") != "attack-pattern":
                        continue
                    technique_id = ""
                    technique_name = obj.get("name", "")
                    for ref in obj.get("external_references", []):
                        if ref.get("source_name") == "mitre-attack":
                            technique_id = ref.get("external_id", "")
                            break
                    if not technique_id:
                        continue

                    phases = [
                        kc.get("phase_name", "")
                        for kc in obj.get("kill_chain_phases", [])
                    ]
                    tactic = phases[0] if phases else ""
                    tactic_id = _TACTIC_ID_MAP.get(tactic, "")
                    sub_technique = technique_id if "." in technique_id else ""
                    parent = technique_id.split(".")[0]

                    self.mitre_map[technique_id] = {
                        "tactic":          _TACTIC_DISPLAY_MAP.get(tactic, tactic.replace("-", " ").title()),
                        "tactic_id":       tactic_id,
                        "sub_technique":   sub_technique,
                        "technique_name":  technique_name,
                        "parent_technique": parent,
                    }
                    if any(p in _CRITICAL_PHASES for p in phases):
                        self.cti_critical_techniques.add(technique_id)
                        self.cti_critical_techniques.add(parent)

                    parsed += 1
            except Exception:
                errors += 1
                continue

        # Precompute lookup dicts for O(1) Series.map() in Pass 2
        self._sub_technique_dict    = {tid: v["sub_technique"]   for tid, v in self.mitre_map.items()}
        self._tactic_id_dict        = {tid: v["tactic_id"]       for tid, v in self.mitre_map.items()}
        self._technique_name_dict   = {tid: v["technique_name"]  for tid, v in self.mitre_map.items()}

        self.logger.info(
            "MITRE ATT&CK: %d techniques, %d critical, %d errors",
            parsed, len(self.cti_critical_techniques), errors,
        )


# ─────────────────────────────────────────────────────────────────────────────
# Class RiskScorer — Fixed & Learned Unified Risk Scores
# ─────────────────────────────────────────────────────────────────────────────

class RiskScorer:
    """
    Computes Unified Risk Score (URS) in two modes:
      - Fixed weights (C2 baseline, literature): 30/25/25/20
      - Learned weights (C2 contribution): Random Forest feature importances

    Each component (SIEM, DW/CTI, UEBA, Criticality) is normalized to [0,1]
    before weighting. Final score is multiplied to [0, 100].
    """

    def __init__(self, logger: logging.Logger) -> None:
        self.logger = logger
        self.learned_weights: Optional[np.ndarray] = None
        self.rf_model: Optional[RandomForestClassifier] = None
        self._ae_score_p99: float = 1.0

    # ── Component computation (vectorized, no row loops) ─────────────────────

    def _compute_siem_component(self, df: pd.DataFrame) -> np.ndarray:
        """
        SIEM quality score [0,1].
        Weights: 35% LQS-inverse (low quality = high risk) +
                 40% IF anomaly + 25% AE reconstruction error.
        """
        n = len(df)

        def _safe(col: str, default: float = 0.0) -> np.ndarray:
            return (
                df[col].fillna(default).astype(np.float32).values
                if col in df.columns
                else np.full(n, default, dtype=np.float32)
            )

        lqs_inv = 1.0 - np.clip(_safe("lqs_score", 0.5), 0.0, 1.0)
        if_anom = np.clip(_safe("if_anomaly"), 0.0, 1.0)

        if "ae_anomaly_score" in df.columns:
            ae_raw = _safe("ae_anomaly_score")
            p99    = max(1.0, self._ae_score_p99)
            ae_norm = np.clip(np.log1p(ae_raw) / np.log1p(p99), 0.0, 1.0)
        else:
            ae_norm = np.zeros(n, dtype=np.float32)

        return np.clip(
            0.35 * lqs_inv + 0.40 * if_anom + 0.25 * ae_norm, 0.0, 1.0
        ).astype(np.float32)

    def _compute_dw_cti_component(self, df: pd.DataFrame) -> np.ndarray:
        """
        Dark Web + CTI threat score [0,1].
        Weights: 40% dark web flag + 35% AbuseIPDB score + 25% CTI feed flag.
        """
        n = len(df)

        def _safe(col: str, default: float = 0.0) -> np.ndarray:
            return (
                df[col].fillna(default).astype(np.float32).values
                if col in df.columns
                else np.full(n, default, dtype=np.float32)
            )

        dw    = np.clip(_safe("is_darkweb_listed"), 0.0, 1.0)
        abuse = np.clip(_safe("abuseipdb_score") / 100.0, 0.0, 1.0)
        cti   = np.clip(_safe("is_in_cti_feeds"), 0.0, 1.0)

        return np.clip(
            0.40 * dw + 0.35 * abuse + 0.25 * cti, 0.0, 1.0
        ).astype(np.float32)

    def _compute_ueba_component(self, df: pd.DataFrame) -> np.ndarray:
        """UEBA score [0,1] from Agent 4 output."""
        n = len(df)
        if "ueba_score" in df.columns:
            return np.clip(
                df["ueba_score"].fillna(0.0).astype(np.float32).values / 100.0, 0.0, 1.0
            )
        return np.zeros(n, dtype=np.float32)

    def _compute_criticality_component(self, df: pd.DataFrame) -> np.ndarray:
        """
        Criticality score [0,1].
        50% event.severity (0-100 → 0-1) + 50% MITRE behavior score (0-5 → 0-1).
        """
        n = len(df)

        def _safe(col: str, default: float = 0.0) -> np.ndarray:
            return (
                df[col].fillna(default).astype(np.float32).values
                if col in df.columns
                else np.full(n, default, dtype=np.float32)
            )

        sev   = np.clip(_safe("event.severity") / 100.0, 0.0, 1.0)
        mitre = np.clip(_safe("mitre_behavior_score") / 5.0, 0.0, 1.0)

        return np.clip(0.50 * sev + 0.50 * mitre, 0.0, 1.0).astype(np.float32)

    def _get_components(
        self, df: pd.DataFrame
    ) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
        return (
            self._compute_siem_component(df),
            self._compute_dw_cti_component(df),
            self._compute_ueba_component(df),
            self._compute_criticality_component(df),
        )

    # ── Fixed URS (C2 baseline) ───────────────────────────────────────────────

    def compute_fixed_urs(self, df: pd.DataFrame) -> pd.Series:
        """Fixed-weight URS [0-100] using literature formula (C2 baseline)."""
        siem, dw_cti, ueba, crit = self._get_components(df)
        score = (
            FIXED_WEIGHTS["siem"]        * siem   +
            FIXED_WEIGHTS["darkweb_cti"] * dw_cti +
            FIXED_WEIGHTS["ueba"]        * ueba   +
            FIXED_WEIGHTS["criticality"] * crit
        ) * 100.0
        return pd.Series(
            np.clip(score, 0.0, 100.0).astype(np.float32), index=df.index
        )

    # ── Learned URS (C2 contribution) ────────────────────────────────────────

    def fit_learned_weights(self, df: pd.DataFrame) -> np.ndarray:
        """
        Train Random Forest on 4-component scores to predict is_threat.
        Returns feature_importances_ normalized to [0,1] that sum to 1 — these
        are the learned weights used as contribution C2.
        """
        if not _HAS_SKLEARN:
            self.logger.warning("sklearn unavailable — keeping fixed weights as learned")
            self.learned_weights = np.array(
                list(FIXED_WEIGHTS.values()), dtype=np.float32
            )
            return self.learned_weights

        siem, dw_cti, ueba, crit = self._get_components(df)
        X = np.column_stack([siem, dw_cti, ueba, crit]).astype(np.float32)
        y = self._build_is_threat(df).values

        n_threat = int(y.sum())
        if n_threat < 10:
            self.logger.warning("Only %d threat samples — using fixed weights", n_threat)
            self.learned_weights = np.array(
                list(FIXED_WEIGHTS.values()), dtype=np.float32
            )
            return self.learned_weights

        self.logger.info(
            "Training RF on %d samples (%d threats, %d non-threats)...",
            len(y), n_threat, len(y) - n_threat,
        )
        self.rf_model = RandomForestClassifier(
            n_estimators=100,
            max_depth=6,
            class_weight="balanced",
            random_state=_SEED,
            n_jobs=-1,
        )
        self.rf_model.fit(X, y)

        importances = self.rf_model.feature_importances_.astype(np.float32)
        total = importances.sum()
        if total > 0:
            importances /= total
        else:
            importances = np.array(list(FIXED_WEIGHTS.values()), dtype=np.float32)

        self.learned_weights = importances
        self.logger.info(
            "Learned weights -> SIEM=%.4f | DW/CTI=%.4f | UEBA=%.4f | Criticality=%.4f",
            *importances.tolist(),
        )
        return importances

    def compute_learned_urs(self, df: pd.DataFrame) -> pd.Series:
        """Learned-weight URS [0-100] using RF feature importances (C2 contribution)."""
        if self.learned_weights is None:
            return self.compute_fixed_urs(df)
        siem, dw_cti, ueba, crit = self._get_components(df)
        w = self.learned_weights
        score = (w[0] * siem + w[1] * dw_cti + w[2] * ueba + w[3] * crit) * 100.0
        return pd.Series(
            np.clip(score, 0.0, 100.0).astype(np.float32), index=df.index
        )

    # ── Ground truth & comparison (C2 validation) ────────────────────────────

    @staticmethod
    def _build_is_threat(df: pd.DataFrame) -> pd.Series:
        """
        Ground truth: is_threat = 1 if any of
          (is_darkweb_listed | is_in_cti_feeds | if_anomaly==1 | ueba_score > 75).
        """
        def _flag(col: str) -> pd.Series:
            return df[col].fillna(0).astype(bool) if col in df.columns \
                else pd.Series(False, index=df.index)

        dw       = _flag("is_darkweb_listed")
        cti      = _flag("is_in_cti_feeds")
        ifa      = _flag("if_anomaly")
        ueba_high = (df["ueba_score"].fillna(0) > UEBA_THREAT_THRESHOLD
                     if "ueba_score" in df.columns
                     else pd.Series(False, index=df.index))
        return (dw | cti | ifa | ueba_high).astype(np.int8)

    def compare_scores(
        self,
        df: pd.DataFrame,
        urs_fixed: pd.Series,
        urs_learned: pd.Series,
    ) -> Dict[str, Any]:
        """
        Compute F1 / FPR / TPR for fixed vs learned classifiers at threshold 75.
        Returns a dict saved to risk_score_comparison.json.
        """
        y_true = self._build_is_threat(df).values
        results: Dict[str, Any] = {}

        for name, urs in [("fixed", urs_fixed), ("learned", urs_learned)]:
            y_pred = (urs.values >= THREAT_THRESHOLD_URS).astype(np.int8)
            f1  = float(f1_score(y_true, y_pred, zero_division=0))
            tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
            fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
            tpr = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
            results[name] = {
                "f1":  round(f1 * 100, 2),
                "fpr": round(fpr * 100, 2),
                "tpr": round(tpr * 100, 2),
                "tp":  int(tp), "fp": int(fp),
                "tn":  int(tn), "fn": int(fn),
            }

        fixed_w  = list(FIXED_WEIGHTS.values())
        learned_w = self.learned_weights.tolist() if self.learned_weights is not None else fixed_w
        results["weight_comparison"] = {
            "fixed":      {k: round(v, 4) for k, v in FIXED_WEIGHTS.items()},
            "learned":    {k: round(learned_w[i], 4) for i, k in enumerate(FIXED_WEIGHTS)},
            "difference": {k: round(learned_w[i] - v, 4)
                           for i, (k, v) in enumerate(FIXED_WEIGHTS.items())},
        }

        # Secondary: adaptive threshold at 90th percentile of learned URS
        # (makes the comparison meaningful when dataset scores are compressed)
        p90_fixed   = float(urs_fixed.quantile(0.90))
        p90_learned = float(urs_learned.quantile(0.90))
        results["adaptive_threshold"] = {
            "note": "90th-percentile threshold for robustness when dataset URS < 75",
            "fixed_p90":   round(p90_fixed, 2),
            "learned_p90": round(p90_learned, 2),
        }
        for name, urs, p90 in [
            ("fixed_adaptive", urs_fixed, p90_fixed),
            ("learned_adaptive", urs_learned, p90_learned),
        ]:
            y_pred = (urs.values >= p90).astype(np.int8)
            f1  = float(f1_score(y_true, y_pred, zero_division=0))
            tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
            fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
            results[name] = {
                "threshold": round(p90, 2),
                "f1":  round(f1 * 100, 2),
                "fpr": round(fpr * 100, 2),
                "tp":  int(tp), "fp": int(fp),
                "tn":  int(tn), "fn": int(fn),
            }

        self.logger.info(
            "C2 Score Comparison | Fixed F1: %.1f%% FPR: %.1f%% | "
            "Learned F1: %.1f%% FPR: %.1f%% | "
            "Weight diff SIEM: %+.3f DW/CTI: %+.3f UEBA: %+.3f Crit: %+.3f",
            results["fixed"]["f1"],   results["fixed"]["fpr"],
            results["learned"]["f1"], results["learned"]["fpr"],
            *[results["weight_comparison"]["difference"][k]
              for k in FIXED_WEIGHTS],
        )
        self.logger.info(
            "C2 Adaptive (p90) | Fixed F1: %.1f%% (thr=%.1f) | Learned F1: %.1f%% (thr=%.1f)",
            results["fixed_adaptive"]["f1"],   p90_fixed,
            results["learned_adaptive"]["f1"], p90_learned,
        )
        return results


# ─────────────────────────────────────────────────────────────────────────────
# Class ThreatIntelFusion — pipeline orchestrator
# ─────────────────────────────────────────────────────────────────────────────

class ThreatIntelFusion:
    """
    Orchestrates Agent 5:
      pass1_fit_and_collect()  → loads feeds, queries AbuseIPDB, trains RF
      pass2_enrich_and_score() → streams full Parquet, enriches, writes output
      export_results()         → CSVs, JSON, PNG visualizations
    """

    def __init__(
        self,
        input_path: str,
        output_dir: Path,
        logger: logging.Logger,
        max_rows: int = 0,
    ) -> None:
        self.input_path = input_path
        self.output_dir = output_dir
        self.logger     = logger
        self.max_rows   = max_rows

        self.cache  = CTICache(logger)
        self.scorer = RiskScorer(logger)

        self._chunk_stats: List[Dict]      = []
        self._sample_rows: List[pd.DataFrame] = []
        self._comparison:  Optional[Dict]  = None

    def _mem_mb(self) -> float:
        return psutil.Process().memory_info().rss / 1e6 if _HAS_PSUTIL else 0.0

    # ── Pass 1 ────────────────────────────────────────────────────────────────

    def pass1_fit_and_collect(self, pf: pq.ParquetFile) -> None:
        """
        1. Load all CTI feeds into memory.
        2. Subsample 200k rows from the Parquet file.
        3. Extract unique IPs and query AbuseIPDB (or mock).
        4. Enrich subsample with CTI flags.
        5. Train Random Forest → learned weights (C2).
        6. Compute score comparison on subsample.
        """
        self.logger.info("Pass 1 — loading CTI feeds...")

        # Load all CTI data sources
        self.cache.load_abuseipdb_cache()
        self.cache.load_darkweb_feed()
        self.cache.load_breach_db()
        self.cache.load_cti_mitre(max_files=5000)

        # ── Subsample
        total = pf.metadata.num_rows
        step  = max(1, total // SUBSAMPLE_ROWS)
        frames: List[pd.DataFrame] = []
        rows_collected = 0
        for batch in pf.iter_batches(batch_size=CHUNK_SIZE):
            df_b   = batch.to_pandas()
            sample = df_b.iloc[::step].copy()
            frames.append(sample)
            rows_collected += len(sample)
            del df_b, sample
            gc.collect()
            if rows_collected >= SUBSAMPLE_ROWS:
                break

        df_sub = pd.concat(frames, ignore_index=True)
        del frames
        gc.collect()
        self.logger.info("Subsample: %d rows", len(df_sub))

        # AE p99 for log-normalization in scorer
        if "ae_anomaly_score" in df_sub.columns:
            self.scorer._ae_score_p99 = float(
                df_sub["ae_anomaly_score"].quantile(0.99)
            )
        self.logger.info("ae_anomaly_score p99 = %.4f", self.scorer._ae_score_p99)

        # ── Extract unique IPs and query AbuseIPDB
        all_ips: Set[str] = set()
        for col in ("source.ip", "destination.ip"):
            if col in df_sub.columns:
                all_ips.update(
                    df_sub[col].dropna().astype(str).unique().tolist()
                )
        unique_ips = [ip for ip in all_ips if ip and ip not in ("nan", "None")]
        self.logger.info("Unique IPs in subsample: %d", len(unique_ips))

        self.cache.query_abuseipdb(unique_ips)
        self.cache.save_abuseipdb_cache()

        # ── Enrich subsample
        df_sub = self._enrich_chunk(df_sub)

        # ── Fit RF for learned weights (C2)
        learned_weights = self.scorer.fit_learned_weights(df_sub)

        # ── Score comparison on subsample
        urs_fixed   = self.scorer.compute_fixed_urs(df_sub)
        urs_learned = self.scorer.compute_learned_urs(df_sub)
        self._comparison = self.scorer.compare_scores(df_sub, urs_fixed, urs_learned)
        self._comparison["subsample_size"]   = len(df_sub)
        self._comparison["learned_weights"]  = {
            k: round(float(learned_weights[i]), 4)
            for i, k in enumerate(FIXED_WEIGHTS)
        }

        del df_sub
        gc.collect()
        self.logger.info("Pass 1 complete.")

    # ── Chunk enrichment ──────────────────────────────────────────────────────

    def _enrich_chunk(self, df: pd.DataFrame) -> pd.DataFrame:
        """Apply all CTI enrichments to a DataFrame chunk (vectorized)."""

        # ── AbuseIPDB score
        if "source.ip" in df.columns:
            src_ip = df["source.ip"].fillna("").astype(str)
            scores = src_ip.map(self.cache.abuseipdb)
            if scores.isna().any():
                missing = src_ip[scores.isna()].unique()
                for ip in missing:
                    if ip not in self.cache.abuseipdb:
                        self.cache.abuseipdb[ip] = _mock_abuseipdb_score(ip)
                scores = src_ip.map(self.cache.abuseipdb).fillna(0.0)
            df["abuseipdb_score"] = scores.astype(np.float32)
        else:
            df["abuseipdb_score"] = np.float32(0.0)

        # ── GeoIP mock enrichment (vectorized via unique-IP lookup)
        if "source.ip" in df.columns:
            src_ip     = df["source.ip"].fillna("").astype(str)
            unique_ips = src_ip.unique()
            geo_map    = {ip: _mock_geoip(ip) for ip in unique_ips}
            df["geo_country"]   = src_ip.map({ip: v["country"]   for ip, v in geo_map.items()}).fillna("Unknown")
            df["geo_continent"] = src_ip.map({ip: v["continent"] for ip, v in geo_map.items()}).fillna("Unknown")
            df["geo_asn"]       = src_ip.map({ip: v["asn"]       for ip, v in geo_map.items()}).fillna("Unknown")
        else:
            df["geo_country"] = df["geo_continent"] = df["geo_asn"] = "Unknown"

        # ── Dark Web flag (C3): check destination.domain against phishing domains
        if "destination.domain" in df.columns and self.cache.darkweb_domains:
            dest = df["destination.domain"].astype(str).str.lower().str.strip()
            dw_flag = dest.isin(self.cache.darkweb_domains)
            # Also check source.domain as secondary
            if "source.domain" in df.columns:
                src_domain = df["source.domain"].astype(str).str.lower().str.strip()
                dw_flag = dw_flag | src_domain.isin(self.cache.darkweb_domains)
            df["is_darkweb_listed"] = dw_flag.astype(np.int8)
        else:
            df["is_darkweb_listed"] = np.int8(0)

        # ── Breach flag: check user.name against breach emails
        if "user.name" in df.columns and self.cache.breach_emails:
            user = df["user.name"].astype(str).str.lower().str.strip()
            # Exact email match OR treat user.name as email prefix (e.g. victimXXX@gmail.com)
            exact   = user.isin(self.cache.breach_emails)
            guessed = (user + "@gmail.com").isin(self.cache.breach_emails)
            df["is_breached"] = (exact | guessed).astype(np.int8)
        else:
            df["is_breached"] = np.int8(0)

        # ── CTI feeds flag: check threat.mitre.technique_id vs critical techniques
        tech_col = next(
            (c for c in ("threat.mitre.technique_id", "threat.mitre.technique")
             if c in df.columns),
            None,
        )
        if tech_col and self.cache.cti_critical_techniques:
            df["is_in_cti_feeds"] = (
                df[tech_col].astype(str).str.strip()
                .isin(self.cache.cti_critical_techniques)
                .astype(np.int8)
            )
        else:
            df["is_in_cti_feeds"] = np.int8(0)

        # ── MITRE deep mapping: sub_technique, tactic_id, technique_name
        if tech_col and self.cache.mitre_map:
            tid_series = df[tech_col].astype(str)
            df["mitre_sub_technique"]  = tid_series.map(self.cache._sub_technique_dict).fillna("")
            df["mitre_tactic_id"]      = tid_series.map(self.cache._tactic_id_dict).fillna("")
            df["mitre_technique_name"] = tid_series.map(self.cache._technique_name_dict).fillna("")
        else:
            df["mitre_sub_technique"] = df["mitre_tactic_id"] = df["mitre_technique_name"] = ""

        return df

    # ── Pass 2 ────────────────────────────────────────────────────────────────

    def pass2_enrich_and_score(self, pf: pq.ParquetFile) -> int:
        """Stream full Parquet, enrich, compute URS, write output Parquet."""
        out_path   = self.output_dir / "phase5_cti_riskscore.parquet"
        total_rows = pf.metadata.num_rows
        self.logger.info(
            "Pass 2 — streaming %d rows (max=%d)...", total_rows, self.max_rows
        )

        writer:     Optional[pq.ParquetWriter] = None
        chunk_idx   = 0
        rows_total  = 0

        for batch in pf.iter_batches(batch_size=CHUNK_SIZE):
            if self.max_rows > 0 and rows_total >= self.max_rows:
                break

            df_chunk = batch.to_pandas()
            if self.max_rows > 0:
                remaining = self.max_rows - rows_total
                df_chunk  = df_chunk.iloc[:remaining].copy()

            t0 = time.time()
            try:
                # CTI enrichment
                df_chunk = self._enrich_chunk(df_chunk)

                # Compute both risk scores
                df_chunk["urs_fixed"]   = self.scorer.compute_fixed_urs(df_chunk)
                df_chunk["urs_learned"] = self.scorer.compute_learned_urs(df_chunk)

                # Binary threat labels
                df_chunk["is_threat"]          = RiskScorer._build_is_threat(df_chunk)
                df_chunk["urs_threat_fixed"]   = (
                    df_chunk["urs_fixed"]   >= THREAT_THRESHOLD_URS
                ).astype(np.int8)
                df_chunk["urs_threat_learned"] = (
                    df_chunk["urs_learned"] >= THREAT_THRESHOLD_URS
                ).astype(np.int8)

                # Human-readable severity from fixed URS
                df_chunk["urs_severity"] = pd.cut(
                    df_chunk["urs_fixed"],
                    bins=[-1, 25, 50, 75, 101],
                    labels=["Low", "Medium", "High", "Critical"],
                ).astype(str)

                # Downcast to reduce file size
                for col in df_chunk.select_dtypes("float64").columns:
                    df_chunk[col] = df_chunk[col].astype(np.float32)
                for col in df_chunk.select_dtypes("int64").columns:
                    df_chunk[col] = df_chunk[col].astype(np.int32)

                # Write Parquet
                table = pa.Table.from_pandas(df_chunk, preserve_index=False)
                if writer is None:
                    writer = pq.ParquetWriter(
                        str(out_path), table.schema,
                        compression=PARQUET_COMPRESSION,
                    )
                writer.write_table(table)
                del table

                # Collect sample for exports / visualizations
                if len(self._sample_rows) < 5:
                    self._sample_rows.append(df_chunk.head(5000).copy())

                # Logging
                elapsed = time.time() - t0
                n_threats  = int(df_chunk["is_threat"].sum())
                mean_fixed = float(df_chunk["urs_fixed"].mean())
                rps = int(len(df_chunk) / elapsed) if elapsed > 0 else 0
                self.logger.info(
                    "Chunk %03d | rows=%d | %.2fs | %d r/s | threats=%d | "
                    "mean_URS_fixed=%.1f | mem=%.0fMB",
                    chunk_idx, len(df_chunk), elapsed, rps,
                    n_threats, mean_fixed, self._mem_mb(),
                )
                self._chunk_stats.append({
                    "chunk":          chunk_idx,
                    "rows":           len(df_chunk),
                    "threats":        n_threats,
                    "mean_urs_fixed": round(mean_fixed, 2),
                    "mean_urs_learned": round(float(df_chunk["urs_learned"].mean()), 2),
                })
                rows_total += len(df_chunk)

            except Exception as exc:
                self.logger.error(
                    "Chunk %d failed: %s\n%s", chunk_idx, exc, traceback.format_exc()
                )
            finally:
                try:
                    del df_chunk
                except NameError:
                    pass
                gc.collect()

            chunk_idx += 1

        if writer:
            writer.close()

        self.logger.info("Pass 2 complete. Rows written: %d", rows_total)
        return rows_total

    # ── Exports ───────────────────────────────────────────────────────────────

    def export_results(self, rows_total: int) -> None:
        df_sample = (
            pd.concat(self._sample_rows, ignore_index=True)
            if self._sample_rows else pd.DataFrame()
        )
        self._export_json(rows_total)
        self._export_csvs(df_sample)
        if _HAS_MPL and not df_sample.empty:
            self._generate_visualizations(df_sample)

    def _export_json(self, rows_total: int) -> None:
        # risk_score_comparison.json (C2 validation artifact)
        if self._comparison:
            payload = {
                "agent":             "Agent 5 — CTI Fusion & Unified Risk Score",
                "contributions":     "C2 (Learned vs Fixed Risk Score) + C3 (Dark Web CTI)",
                "schema_version":    SCHEMA_VERSION,
                "feature_version":   FEATURE_VERSION,
                "run_timestamp":     datetime.now(timezone.utc).isoformat(),
                "total_rows":        rows_total,
                "threat_threshold":  THREAT_THRESHOLD_URS,
                "score_comparison":  self._comparison,
                "chunks_summary":    self._chunk_stats,
                "cti_stats": {
                    "darkweb_domains":       len(self.cache.darkweb_domains),
                    "breach_emails":         len(self.cache.breach_emails),
                    "cti_critical_techniques": len(self.cache.cti_critical_techniques),
                    "mitre_techniques_parsed": len(self.cache.mitre_map),
                    "abuseipdb_cache_size":  len(self.cache.abuseipdb),
                },
            }
            fpath = self.output_dir / "risk_score_comparison.json"
            with open(fpath, "w") as fh:
                json.dump(payload, fh, indent=2, default=str)
            self.logger.info("Exported risk_score_comparison.json")

        # agent5_status.json
        status = {
            "status":    "success",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "output":    str(self.output_dir / "phase5_cti_riskscore.parquet"),
        }
        with open(self.output_dir / "agent5_status.json", "w") as fh:
            json.dump(status, fh, indent=2)

    @staticmethod
    def _flatten_columns(df: pd.DataFrame) -> pd.DataFrame:
        """Flatten MultiIndex columns to 'col_agg' format."""
        df.columns = [
            "_".join(str(c) for c in col if str(c)).strip("_")
            if isinstance(col, tuple)
            else str(col)
            for col in df.columns
        ]
        return df

    def _export_csvs(self, df_sample: pd.DataFrame) -> None:
        if df_sample.empty:
            return

        # top_threat_intel.csv — top 50 source IPs by mean fixed URS
        if "source.ip" in df_sample.columns and "urs_fixed" in df_sample.columns:
            agg_spec: Dict[str, Any] = {
                "urs_fixed":   ["mean", "max"],
                "urs_learned": ["mean"],
            }
            for col in ("abuseipdb_score", "is_darkweb_listed",
                        "is_in_cti_feeds", "is_threat", "is_breached"):
                if col in df_sample.columns:
                    agg_spec[col] = "max"

            top = (
                df_sample.groupby("source.ip", observed=True)
                .agg(agg_spec)
                .sort_values(("urs_fixed", "mean"), ascending=False)
                .head(50)
                .reset_index()
            )
            top = self._flatten_columns(top)
            top.to_csv(self.output_dir / "top_threat_intel.csv", index=False)
            self.logger.info("Exported top_threat_intel.csv")

        # geoip_distribution.csv
        if "geo_country" in df_sample.columns and "urs_fixed" in df_sample.columns:
            geo_agg: Dict[str, Any] = {"urs_fixed": ["mean", "count"]}
            if "is_threat" in df_sample.columns:
                geo_agg["is_threat"] = "sum"

            geo_dist = (
                df_sample.groupby("geo_country", observed=True)
                .agg(geo_agg)
                .reset_index()
            )
            geo_dist = self._flatten_columns(geo_dist)
            geo_dist = geo_dist.sort_values("urs_fixed_mean", ascending=False)
            geo_dist.to_csv(self.output_dir / "geoip_distribution.csv", index=False)
            self.logger.info("Exported geoip_distribution.csv")

    def _generate_visualizations(self, df_sample: pd.DataFrame) -> None:
        plt.style.use("dark_background")
        C1, C2 = "#00d4ff", "#ff6b6b"

        def _save(fig: "plt.Figure", name: str) -> None:
            fig.savefig(self.output_dir / name, bbox_inches="tight", dpi=120)
            plt.close(fig)
            self.logger.info("Saved %s", name)

        # ── 1. URS Distribution Comparison (Fixed vs Learned)
        if "urs_fixed" in df_sample.columns and "urs_learned" in df_sample.columns:
            fig, axes = plt.subplots(1, 2, figsize=(14, 5))
            for ax, col, color, title in [
                (axes[0], "urs_fixed",   C1, "URS Fixed Weights Distribution"),
                (axes[1], "urs_learned", C2, "URS Learned Weights Distribution (C2)"),
            ]:
                ax.hist(df_sample[col].dropna(), bins=50, color=color,
                        edgecolor="black", alpha=0.85)
                ax.axvline(THREAT_THRESHOLD_URS, color="red", linestyle="--",
                           linewidth=1.5, label=f"Threshold ({THREAT_THRESHOLD_URS})")
                ax.set_title(title, color="white")
                ax.set_xlabel("Score (0-100)")
                ax.set_ylabel("Count")
                ax.legend(fontsize=9)
            plt.tight_layout()
            _save(fig, "urs_distribution_comparison.png")

        # ── 2. Feature Importance Weights: Fixed vs Learned
        if self.scorer.learned_weights is not None:
            labels      = ["SIEM\n(30%)", "DarkWeb/CTI\n(25%)", "UEBA\n(25%)", "Criticality\n(20%)"]
            fixed_vals  = list(FIXED_WEIGHTS.values())
            learned_vals = self.scorer.learned_weights.tolist()
            x, w = np.arange(len(labels)), 0.35

            fig, ax = plt.subplots(figsize=(10, 6))
            b1 = ax.bar(x - w/2, fixed_vals,   w, label="Fixed (Literature)",   color=C1, alpha=0.85)
            b2 = ax.bar(x + w/2, learned_vals, w, label="Learned (RF — C2)",    color=C2, alpha=0.85)
            ax.set_title("Fixed vs Learned Weights — Contribution C2", color="white")
            ax.set_ylabel("Weight")
            ax.set_xticks(x)
            ax.set_xticklabels(labels)
            ax.legend()
            ax.set_ylim(0, max(max(fixed_vals), max(learned_vals)) * 1.35)
            for bars in (b1, b2):
                for bar in bars:
                    ax.annotate(
                        f"{bar.get_height():.3f}",
                        xy=(bar.get_x() + bar.get_width() / 2, bar.get_height()),
                        xytext=(0, 4), textcoords="offset points",
                        ha="center", fontsize=9, color="white",
                    )
            plt.tight_layout()
            _save(fig, "feature_importance_weights.png")

        # ── 3. Threat Source Breakdown Pie
        component_fns = [
            ("SIEM\n(30%)",          self.scorer._compute_siem_component,         FIXED_WEIGHTS["siem"]),
            ("Dark Web / CTI\n(25%)",self.scorer._compute_dw_cti_component,       FIXED_WEIGHTS["darkweb_cti"]),
            ("UEBA\n(25%)",          self.scorer._compute_ueba_component,         FIXED_WEIGHTS["ueba"]),
            ("Criticality\n(20%)",   self.scorer._compute_criticality_component,  FIXED_WEIGHTS["criticality"]),
        ]
        contributions = {
            lbl: float(fn(df_sample).sum()) * w
            for lbl, fn, w in component_fns
        }
        total = sum(contributions.values())
        if total > 0:
            fig, ax = plt.subplots(figsize=(9, 7))
            colors = ["#00d4ff", "#ff6b6b", "#ffd93d", "#6bcb77"]
            wedges, texts, autotexts = ax.pie(
                contributions.values(),
                labels=contributions.keys(),
                autopct="%1.1f%%",
                colors=colors,
                startangle=90,
                wedgeprops={"edgecolor": "black", "linewidth": 1.2},
            )
            for t in texts:
                t.set_color("white")
            for at in autotexts:
                at.set_color("black")
            ax.set_title(
                "Threat Score Source Breakdown\n(Fixed Weight Contributions)",
                color="white", pad=20,
            )
            plt.tight_layout()
            _save(fig, "threat_source_breakdown.png")

        # ── 4. GeoIP Threat Map — Top 10 groups by mean fixed URS
        if "geo_country" in df_sample.columns and "urs_fixed" in df_sample.columns:
            # Try external countries first; fall back to all groups including internal
            for exclude in (("Unknown",), ()):
                top = (
                    df_sample[~df_sample["geo_country"].isin(exclude)]
                    .groupby("geo_country", observed=True)["urs_fixed"]
                    .mean()
                    .nlargest(10)
                )
                if not top.empty:
                    break
            if not top.empty:
                fig, ax = plt.subplots(figsize=(12, 6))
                colors = plt.cm.RdYlGn_r(np.linspace(0.2, 0.9, len(top)))
                bars = ax.bar(top.index, top.values, color=colors, edgecolor="black")
                ax.axhline(
                    THREAT_THRESHOLD_URS, color="red", linestyle="--",
                    alpha=0.7, linewidth=1.5, label=f"Threat threshold ({THREAT_THRESHOLD_URS})",
                )
                ax.set_title("Top Network Segments by Mean URS (Fixed Weights)", color="white")
                ax.set_ylabel("Mean URS Score (0-100)")
                ax.set_xlabel("Network / Country")
                ax.legend()
                plt.xticks(rotation=35, ha="right")
                for bar in bars:
                    ax.annotate(
                        f"{bar.get_height():.1f}",
                        xy=(bar.get_x() + bar.get_width() / 2, bar.get_height()),
                        xytext=(0, 3), textcoords="offset points",
                        ha="center", fontsize=8, color="white",
                    )
                plt.tight_layout()
                _save(fig, "geoip_threat_map.png")


# ─────────────────────────────────────────────────────────────────────────────
# CLI entry point
# ─────────────────────────────────────────────────────────────────────────────

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Agent 5 — CTI Fusion & Unified Risk Score (Contributions C2 + C3)",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument(
        "--input", required=True,
        help="Path to Agent 4 output Parquet (phase4_ueba_enriched.parquet)",
    )
    p.add_argument(
        "--max-rows", type=int, default=0,
        help="Max rows to process (0 = unlimited)",
    )
    p.add_argument(
        "--output-dir", default=str(OUTPUT_DIR),
        help="Output directory",
    )
    return p.parse_args()


def main() -> None:
    args    = parse_args()
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    logger = build_logger(out_dir)
    logger.info("=" * 65)
    logger.info("Agent 5 — CTI Fusion & Unified Risk Score  v%s", FEATURE_VERSION)
    logger.info("=" * 65)
    logger.info("Input      : %s", args.input)
    logger.info("Output dir : %s", out_dir)
    logger.info("Max rows   : %d (0=unlimited)", args.max_rows)
    logger.info("AbuseIPDB  : %s", "API key present" if ABUSEIPDB_API_KEY else "MOCK mode")
    logger.info("GeoIP      : MOCK (geoip2 not installed)")
    logger.info(
        "Libraries  : sklearn=%s | matplotlib=%s | requests=%s | psutil=%s",
        _HAS_SKLEARN, _HAS_MPL, _HAS_REQUESTS, _HAS_PSUTIL,
    )

    pf = pq.ParquetFile(args.input)
    logger.info("Input rows : %d", pf.metadata.num_rows)

    pipeline = ThreatIntelFusion(
        input_path=args.input,
        output_dir=out_dir,
        logger=logger,
        max_rows=args.max_rows,
    )

    t_start = time.time()

    pipeline.pass1_fit_and_collect(pf)
    rows_written = pipeline.pass2_enrich_and_score(pf)
    pipeline.export_results(rows_written)

    elapsed = time.time() - t_start
    logger.info("=" * 65)
    logger.info("DONE | rows=%d | elapsed=%.1fs (%.1f min)", rows_written, elapsed, elapsed / 60)
    logger.info("=" * 65)


if __name__ == "__main__":
    main()

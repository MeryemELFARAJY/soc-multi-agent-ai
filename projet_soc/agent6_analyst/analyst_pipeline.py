"""
Agent 6 — SOC Analyst LLM (v2)
================================
4 sous-modules NLP :
  ① SpaCy NER          — extraction d'entités cyber
  ② SecBERT Classifier — zero-shot classification du type d'attaque
  ③ LangChain RAG + FAISS — contextualisation MITRE ATT&CK (top-3)
  ④ Ollama LLM         — génération rapport structuré JSON (local, gratuit)

CONSTRAINTS:
  - No cloud API calls — Ollama only
  - risk_score > 0.85 AND dark_web_hit=True → severity CRITICAL minimum
  - analyst_confidence < 0.6 → requires_human_review = True
  - LLM output parsed as strict JSON (strips ```json fences)

Public API:
  pipeline = SecAnalystPipeline()
  report   = pipeline.analyze_log(log_dict)

CLI batch:
  python analyst_pipeline.py --input phase5_cti_riskscore.parquet --max-rows 20
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
import requests

try:
    import pyarrow.parquet as pq
    _HAS_PARQUET = True
except ImportError:
    _HAS_PARQUET = False

try:
    import spacy
    _HAS_SPACY = True
except ImportError:
    _HAS_SPACY = False

try:
    from transformers import pipeline as hf_pipeline
    _HAS_TRANSFORMERS = True
except ImportError:
    _HAS_TRANSFORMERS = False

try:
    from langchain_community.vectorstores import FAISS
    from langchain_community.embeddings import HuggingFaceEmbeddings
    from langchain.schema.document import Document
    _HAS_LANGCHAIN = True
except ImportError:
    _HAS_LANGCHAIN = False

# ─────────────────────────────────────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────────────────────────────────────
OUTPUT_DIR       = Path(r"c:\SOC_PROJECT\projet_soc\agent6_analyst\output")
FAISS_INDEX_PATH = OUTPUT_DIR / "mitre_faiss_index"
CTI_DIR          = Path(r"c:\SOC_PROJECT\projet_soc\agent1_ingestion\datas\Cti")

DEFAULT_MODEL          = "llama3.2:latest"
DEFAULT_OLLAMA_URL     = "http://localhost:11434"
DEFAULT_TIMEOUT        = 300
DEFAULT_SECBERT_MODEL  = "cross-encoder/nli-MiniLM2-L6-H768"
DEFAULT_EMBED_MODEL    = "all-MiniLM-L6-v2"
RAG_TOP_K              = 3

ATTACK_TAXONOMY = [
    "Brute Force", "Credential Stuffing", "RDP Exploitation",
    "SQL Injection", "XSS", "Phishing", "Spear Phishing",
    "Lateral Movement", "Privilege Escalation", "Data Exfiltration",
    "C2 Communication", "Ransomware Preparation", "Insider Threat",
    "Zero-Day Exploitation", "DDoS", "Supply Chain Attack",
]

# ─────────────────────────────────────────────────────────────────────────────
# Test data (spec sample — used in __main__ and Streamlit default)
# ─────────────────────────────────────────────────────────────────────────────
TEST_LOG: Dict[str, Any] = {
    "ip_source": "185.220.101.45",
    "ip_destination": "10.0.1.25",
    "port": 3389,
    "protocol": "TCP",
    "timestamp": "2025-03-15T02:14:33Z",
    "user_id": "admin_martinez",
    "hostname": "WORKSTATION-042",
    "risk_score": 0.92,
    "dark_web_hit": True,
    "dark_web_details": "IP found in BreachForums dump (2024-11-12), tagged as RDP scanner",
    "ueba_anomaly": True,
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
        {"timestamp": "2025-03-15T02:13:00Z", "event": "Failed RDP login"},
    ],
}

# ─────────────────────────────────────────────────────────────────────────────
# System prompt
# ─────────────────────────────────────────────────────────────────────────────
SYSTEM_PROMPT = """You are SecAnalyst-AI, a SOC cybersecurity analyst.
A security event has been pre-analyzed: SecBERT classified the attack type and RAG retrieved relevant MITRE techniques.
Your role: validate classification, confirm MITRE mapping, write threat narrative, assess severity, recommend 3 actions.

Rules:
- risk_score > 0.85 AND dark_web=true → severity CRITICAL
- analyst_confidence < 0.6 → requires_human_review = true
- Base ALL fields strictly on input data only
- Output ONLY valid JSON — no markdown, no text outside the JSON

Attack taxonomy: Brute Force, Credential Stuffing, RDP Exploitation, SQL Injection, XSS, Phishing, Spear Phishing, Lateral Movement, Privilege Escalation, Data Exfiltration, C2 Communication, Ransomware Preparation, Insider Threat, Zero-Day Exploitation, DDoS, Supply Chain Attack.

Output this exact JSON:
{
  "attack_classification": {"primary": "<type>", "secondary": null, "confidence": 0.0},
  "mitre_mapping": {"tactic": "<tactic>", "technique_id": "<TXXXx>", "technique_name": "<name>", "sub_technique": null, "kill_chain_phase": "<phase>"},
  "threat_narrative": "<2-3 sentences: what is happening, why suspicious, attacker objective>",
  "severity": "<CRITICAL|HIGH|MEDIUM|LOW|INFORMATIONAL>",
  "severity_justification": ["<reason1>", "<reason2>", "<reason3>"],
  "recommended_actions": {"immediate": "<action <5min>", "short_term": "<action <1h>", "investigative": "<action>"},
  "analyst_confidence": 0.0,
  "requires_human_review": false,
  "review_reason": null
}"""

# ─────────────────────────────────────────────────────────────────────────────
# Logging
# ─────────────────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("agent6")


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────
def _s(v, d=""): return str(v) if v not in (None, float("nan")) else d
def _i(v, d=0):
    try: return int(v) if v is not None else d
    except: return d
def _f(v, d=0.0):
    try: return float(v) if v is not None else d
    except: return d
def _b(v, d=False):
    if v is None: return d
    if isinstance(v, bool): return v
    try: return int(v) != 0
    except: return d


# ═════════════════════════════════════════════════════════════════════════════
# MODULE ① — SpaCy NER
# ═════════════════════════════════════════════════════════════════════════════
class SpacyNERExtractor:
    _IP   = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    _CVE  = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
    _HASH = re.compile(r"\b[a-fA-F0-9]{32,64}\b")
    _PROTO= re.compile(r"\b(tcp|udp|http|https|ftp|ssh|rdp|smb|dns|tls|ssl|icmp)\b", re.I)

    def __init__(self):
        self._nlp = None
        if _HAS_SPACY:
            try:
                self._nlp = spacy.load("en_core_web_sm", disable=["parser", "lemmatizer"])
                log.info("  [①] SpaCy en_core_web_sm loaded")
            except OSError:
                log.warning("  [①] SpaCy model missing — run: python -m spacy download en_core_web_sm")
        else:
            log.warning("  [①] spacy not installed — regex NER only")

    def extract(self, log_dict: dict) -> dict:
        parts = []
        for v in log_dict.values():
            if isinstance(v, str):   parts.append(v)
            elif isinstance(v, dict):parts.extend(str(x) for x in v.values() if x)
            elif isinstance(v, list):
                for item in v:
                    if isinstance(item, dict): parts.extend(str(x) for x in item.values() if x)
        text = " ".join(parts)

        result = {
            "ips":       list(set(self._IP.findall(text))),
            "cves":      list(set(self._CVE.findall(text))),
            "hashes":    list(set(self._HASH.findall(text))),
            "protocols": list(set(m.lower() for m in self._PROTO.findall(text))),
            "persons":   [],
            "orgs":      [],
        }
        if self._nlp:
            for ent in self._nlp(text[:1000]).ents:
                if ent.label_ == "PERSON": result["persons"].append(ent.text)
                elif ent.label_ == "ORG":  result["orgs"].append(ent.text)
        return {k: v for k, v in result.items() if v}


# ═════════════════════════════════════════════════════════════════════════════
# MODULE ② — SecBERT Classifier
# ═════════════════════════════════════════════════════════════════════════════
class SecBERTClassifier:
    def __init__(self, model_name: str = DEFAULT_SECBERT_MODEL):
        self._clf = None
        if _HAS_TRANSFORMERS:
            try:
                log.info("  [②] Loading SecBERT: %s …", model_name)
                self._clf = hf_pipeline(
                    "zero-shot-classification",
                    model=model_name,
                    device=-1,
                )
                log.info("  [②] SecBERT ready")
            except Exception as e:
                log.warning("  [②] SecBERT load failed: %s — using keyword fallback", e)
        else:
            log.warning("  [②] transformers not installed — keyword fallback")

    def classify(self, text: str) -> dict:
        if self._clf and text.strip():
            try:
                r = self._clf(text[:512], candidate_labels=ATTACK_TAXONOMY, multi_label=False)
                return {
                    "primary":    r["labels"][0],
                    "confidence": round(float(r["scores"][0]), 3),
                    "top3":       [(r["labels"][i], round(float(r["scores"][i]), 3)) for i in range(min(3, len(r["labels"])))],
                }
            except Exception as e:
                log.warning("  [②] SecBERT inference error: %s", e)
        return self._keyword_classify(text)

    @staticmethod
    def _keyword_classify(text: str) -> dict:
        t = text.lower()
        rules = [
            ("RDP Exploitation",      ["rdp", "remote desktop", "3389", "failed login"]),
            ("Brute Force",           ["brute", "multiple failed", "auth failure"]),
            ("Lateral Movement",      ["lateral", "smb", "pass-the-hash", "wmi", "internal scan"]),
            ("Data Exfiltration",     ["exfil", "large upload", "ftp", "s3"]),
            ("C2 Communication",      ["c2", "beacon", "callback", "reverse shell", "command and control"]),
            ("Phishing",              ["phish", "email", "attachment"]),
            ("Privilege Escalation",  ["privilege", "escalat", "sudo", "admin"]),
            ("Ransomware Preparation",["ransom", "encrypt", "shadow copy"]),
            ("DDoS",                  ["ddos", "flood", "syn flood"]),
            ("SQL Injection",         ["sql", "injection", "union select"]),
        ]
        for attack, kws in rules:
            if any(k in t for k in kws):
                return {"primary": attack, "confidence": 0.55, "top3": [(attack, 0.55)]}
        return {"primary": "Insider Threat", "confidence": 0.30, "top3": [("Insider Threat", 0.30)]}

    @staticmethod
    def build_text(log: dict) -> str:
        geo = log.get("geo_location", {})
        parts = [
            _s(log.get("siem_alert_type")),
            _s(log.get("protocol")),
            f"port {_i(log.get('port'))}",
            _s(geo.get("country") if isinstance(geo, dict) else ""),
            _s(log.get("dark_web_details")),
            f"ueba={log.get('ueba_anomaly')} score={log.get('ueba_deviation_score')}",
        ]
        return " ".join(p for p in parts if p.strip())


# ═════════════════════════════════════════════════════════════════════════════
# MODULE ③ — LangChain RAG + FAISS
# ═════════════════════════════════════════════════════════════════════════════
class MITREKnowledgeBase:
    def __init__(self, embed_model: str = DEFAULT_EMBED_MODEL, rebuild: bool = False):
        self._store = None
        self._docs: List[dict] = []

        if not _HAS_LANGCHAIN:
            log.warning("  [③] langchain/faiss not installed — RAG disabled")
            return

        if not rebuild and FAISS_INDEX_PATH.exists():
            self._load(embed_model)
        else:
            self._build(CTI_DIR, embed_model)

    def _embeddings(self, model):
        return HuggingFaceEmbeddings(
            model_name=model,
            model_kwargs={"device": "cpu"},
            encode_kwargs={"normalize_embeddings": True},
        )

    def _build(self, cti_dir: Path, embed_model: str):
        log.info("  [③] Building MITRE FAISS index from %s …", cti_dir)
        files = list(cti_dir.glob("attack-pattern--*.json")) if cti_dir.exists() else []
        if not files:
            log.warning("  [③] No STIX files found — RAG disabled")
            return

        docs = []
        for fp in files:
            try:
                data = json.loads(fp.read_text(encoding="utf-8"))
                for obj in data.get("objects", [data]):
                    if obj.get("type") != "attack-pattern":
                        continue
                    d = self._parse_stix(obj)
                    if d:
                        docs.append(d)
                        self._docs.append(d)
            except Exception:
                continue

        log.info("  [③] %d techniques loaded — creating embeddings (~1-2 min)…", len(docs))
        emb = self._embeddings(embed_model)
        lc_docs = [Document(page_content=d["content"], metadata=d) for d in docs]
        self._store = FAISS.from_documents(lc_docs, emb)
        FAISS_INDEX_PATH.mkdir(parents=True, exist_ok=True)
        self._store.save_local(str(FAISS_INDEX_PATH))
        log.info("  [③] FAISS index saved → %s", FAISS_INDEX_PATH)

    def _load(self, embed_model: str):
        try:
            log.info("  [③] Loading FAISS index from %s …", FAISS_INDEX_PATH)
            self._store = FAISS.load_local(
                str(FAISS_INDEX_PATH),
                self._embeddings(embed_model),
                allow_dangerous_deserialization=True,
            )
            log.info("  [③] FAISS index loaded")
        except Exception as e:
            log.warning("  [③] FAISS load failed: %s — rebuilding", e)
            self._store = None

    @staticmethod
    def _parse_stix(obj: dict) -> Optional[dict]:
        name  = obj.get("name", "")
        desc  = obj.get("description", "")[:300]
        phases = obj.get("kill_chain_phases", [])
        tactic = phases[0].get("phase_name", "") if phases else ""
        tid = next(
            (r.get("external_id", "") for r in obj.get("external_references", [])
             if r.get("source_name") == "mitre-attack"),
            ""
        )
        if not tid:
            return None
        return {
            "content":      f"{tid} {name}: {desc} | Tactic: {tactic}",
            "technique_id": tid,
            "name":         name,
            "tactic":       tactic.replace("-", " ").title(),
            "description":  desc[:150],
        }

    def query(self, text: str, k: int = RAG_TOP_K) -> List[dict]:
        if not text.strip():
            return []
        if self._store:
            try:
                results = self._store.similarity_search(text, k=k)
                return [
                    {
                        "technique_id": r.metadata.get("technique_id", ""),
                        "name":         r.metadata.get("name", ""),
                        "tactic":       r.metadata.get("tactic", ""),
                        "description":  r.metadata.get("description", "")[:120],
                    }
                    for r in results
                ]
            except Exception as e:
                log.warning("  [③] FAISS query error: %s", e)
        return self._keyword_fallback(text, k)

    def _keyword_fallback(self, text: str, k: int) -> List[dict]:
        if not self._docs:
            return []
        t = text.lower()
        scored = sorted(
            self._docs,
            key=lambda d: sum(1 for w in t.split() if w in d["content"].lower()),
            reverse=True,
        )
        return [{"technique_id": d["technique_id"], "name": d["name"],
                 "tactic": d["tactic"], "description": d["description"]} for d in scored[:k]]


# ═════════════════════════════════════════════════════════════════════════════
# MODULE ④ — Ollama LLM
# ═════════════════════════════════════════════════════════════════════════════
class OllamaLLM:
    def __init__(self, model: str, ollama_url: str, timeout: int):
        self.model   = model
        self.timeout = timeout
        self._url    = ollama_url.rstrip("/") + "/api/chat"
        self._calls  = 0
        self._errors = 0
        self._check(ollama_url)

    def _check(self, base_url: str):
        try:
            r = requests.get(base_url.rstrip("/") + "/api/tags", timeout=5)
            models = [m["name"] for m in r.json().get("models", [])]
            log.info("  [④] Ollama OK. Models: %s", models or "(none)")
            if not any(self.model in m for m in models):
                log.warning("  [④] '%s' not found — run: ollama pull %s", self.model, self.model)
        except Exception as e:
            log.warning("  [④] Ollama unreachable: %s — run: ollama serve", e)

    def call(self, system: str, user_content: str) -> Optional[str]:
        """Raw call — returns text response or None."""
        body = {
            "model":  self.model,
            "stream": False,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user",   "content": user_content},
            ],
            "options": {"temperature": 0.1, "num_predict": 400},
        }
        try:
            resp = requests.post(self._url, json=body, timeout=self.timeout)
            resp.raise_for_status()
            self._calls += 1
            return resp.json()["message"]["content"].strip()
        except requests.exceptions.Timeout:
            log.error("  [④] Timeout after %ds — try --model llama3.2:1b or --timeout 600", self.timeout)
            self._errors += 1
            return None
        except Exception as e:
            log.error("  [④] Ollama error: %s", e)
            self._errors += 1
            return None

    def analyze(self, compact_payload: str) -> Optional[dict]:
        """Call Ollama and parse JSON response."""
        raw = self.call(SYSTEM_PROMPT, compact_payload)
        if raw is None:
            return None
        return _parse_json(raw)

    @property
    def stats(self): return {"calls": self._calls, "errors": self._errors}


def _parse_json(text: str) -> Optional[dict]:
    """Parse JSON from LLM response, stripping ```json fences if present."""
    text = text.strip()
    # Strip ```json ... ``` or ``` ... ```
    if text.startswith("```"):
        parts = text.split("```")
        for part in parts:
            part = part.strip()
            if part.startswith("json"):
                part = part[4:].strip()
            try:
                return json.loads(part)
            except json.JSONDecodeError:
                continue
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # Try to extract the first {...} block
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if match:
            try:
                return json.loads(match.group())
            except json.JSONDecodeError:
                pass
        log.warning("JSON parse failed — raw: %s", text[:200])
        return None


# ─────────────────────────────────────────────────────────────────────────────
# Compact payload builder — ~120 tokens for Ollama
# ─────────────────────────────────────────────────────────────────────────────
def _build_compact(log: dict, secbert: dict, rag: List[dict]) -> str:
    geo = log.get("geo_location", {})
    geo_str = f"{geo.get('country','?')}/{geo.get('city','?')} ASN={geo.get('asn','?')}" \
              if isinstance(geo, dict) else str(geo)
    rag_str = "; ".join(f"{r['technique_id']} {r['name']} [{r['tactic']}]" for r in rag[:2])
    history = [h.get("event", "") for h in log.get("historical_context", [])[:3]]

    return json.dumps({
        "src":         log.get("ip_source"),
        "dst":         f"{log.get('ip_destination')}:{log.get('port')}",
        "protocol":    log.get("protocol"),
        "time":        str(log.get("timestamp", ""))[:19],
        "user":        log.get("user_id"),
        "host":        log.get("hostname"),
        "risk_score":  log.get("risk_score"),
        "dark_web":    log.get("dark_web_hit"),
        "dw_details":  log.get("dark_web_details"),
        "ueba":        f"anomaly={log.get('ueba_anomaly')} deviation={log.get('ueba_deviation_score')}",
        "alert":       log.get("siem_alert_type"),
        "geo":         geo_str,
        "bytes":       f"sent={log.get('bytes_sent')} recv={log.get('bytes_received')}",
        "conn_freq":   log.get("connection_frequency"),
        "history":     history,
        "secbert":     f"{secbert.get('primary')} (conf={secbert.get('confidence',0):.2f})",
        "rag_mitre":   rag_str,
    }, ensure_ascii=False)


# ─────────────────────────────────────────────────────────────────────────────
# Business rules enforcement
# ─────────────────────────────────────────────────────────────────────────────
def _enforce_rules(report: dict, log: dict) -> dict:
    ac   = report.get("attack_classification", {})
    conf = _f(ac.get("confidence", 0.0))
    a_conf = _f(report.get("analyst_confidence", 0.0))

    # Rule: confidence < 0.6 → human review
    if conf < 0.6 or a_conf < 0.6:
        report["requires_human_review"] = True
        if not report.get("review_reason"):
            report["review_reason"] = f"Low confidence (attack={conf:.2f}, analyst={a_conf:.2f})"

    # Rule: unknown primary → human review + use SecBERT fallback
    primary = ac.get("primary", "")
    if not primary or primary.lower() in ("unknown", "none", ""):
        report["requires_human_review"] = True
        report["review_reason"] = ((report.get("review_reason") or "") + " | Attack type undetermined").lstrip(" | ")

    # Rule: risk_score > 0.85 AND dark_web_hit → CRITICAL
    if _f(log.get("risk_score", 0)) > 0.85 and _b(log.get("dark_web_hit")):
        report["severity"] = "CRITICAL"

    # Ensure exactly 3 justifications
    j = report.get("severity_justification", [])
    while len(j) < 3: j.append("Insufficient data for additional justification")
    report["severity_justification"] = j[:3]

    return report


def _fallback_report(log: dict, secbert: dict, rag: List[dict]) -> dict:
    """Return a basic report from SecBERT + RAG when Ollama fails/times out."""
    risk = _f(log.get("risk_score", 0))
    dw   = _b(log.get("dark_web_hit"))
    if risk > 0.85 and dw:     sev = "CRITICAL"
    elif risk > 0.70:          sev = "HIGH"
    elif risk > 0.50:          sev = "MEDIUM"
    else:                      sev = "LOW"

    top_rag = rag[0] if rag else {}
    report = {
        "attack_classification": {
            "primary":    secbert.get("primary", "Unknown"),
            "secondary":  None,
            "confidence": secbert.get("confidence", 0.0),
        },
        "mitre_mapping": {
            "tactic":         top_rag.get("tactic", ""),
            "technique_id":   top_rag.get("technique_id", ""),
            "technique_name": top_rag.get("name", ""),
            "sub_technique":  None,
            "kill_chain_phase": top_rag.get("tactic", ""),
        },
        "threat_narrative": (
            f"[AUTO-GENERATED — LLM unavailable] "
            f"Source {log.get('ip_source')} triggered '{log.get('siem_alert_type')}' "
            f"with risk score {risk:.2f}. "
            f"SecBERT classified this as {secbert.get('primary')} "
            f"(confidence {secbert.get('confidence', 0):.2f})."
        ),
        "severity": sev,
        "severity_justification": [
            f"Risk score: {risk:.2f}",
            f"Dark web hit: {dw}",
            f"UEBA anomaly: {log.get('ueba_anomaly')} (deviation {log.get('ueba_deviation_score')})",
        ],
        "recommended_actions": {
            "immediate":     f"Block {log.get('ip_source')} at firewall",
            "short_term":    f"Force password reset for {log.get('user_id', 'affected user')}",
            "investigative": f"Review all {log.get('protocol','network')} sessions from {log.get('ip_source')}",
        },
        "analyst_confidence": secbert.get("confidence", 0.0),
        "requires_human_review": True,
        "review_reason": "LLM unavailable — report auto-generated from SecBERT + RAG",
    }
    return _enforce_rules(report, log)


# ═════════════════════════════════════════════════════════════════════════════
# Main pipeline class
# ═════════════════════════════════════════════════════════════════════════════
class SecAnalystPipeline:
    """
    Main Agent 6 pipeline. Supports both single-record and batch analysis.

    Usage:
        pipeline = SecAnalystPipeline()
        report   = pipeline.analyze_log(log_dict)
    """

    def __init__(
        self,
        model:         str = DEFAULT_MODEL,
        ollama_url:    str = DEFAULT_OLLAMA_URL,
        timeout:       int = DEFAULT_TIMEOUT,
        secbert_model: str = DEFAULT_SECBERT_MODEL,
        embed_model:   str = DEFAULT_EMBED_MODEL,
        rebuild_index: bool = False,
    ):
        self.model         = model
        self.ollama_url    = ollama_url
        self.timeout       = timeout
        self.secbert_model = secbert_model
        self.embed_model   = embed_model
        self.rebuild_index = rebuild_index
        self._ready        = False
        # Modules (lazy init)
        self._ner:      Optional[SpacyNERExtractor]  = None
        self._secbert:  Optional[SecBERTClassifier]  = None
        self._mitre_kb: Optional[MITREKnowledgeBase] = None
        self._llm:      Optional[OllamaLLM]          = None

    def setup(self) -> "SecAnalystPipeline":
        """Initialize all 4 NLP modules. Called automatically on first analyze_log()."""
        if self._ready:
            return self
        log.info("Initializing Agent 6 modules…")
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        self._ner      = SpacyNERExtractor()
        self._secbert  = SecBERTClassifier(self.secbert_model)
        self._mitre_kb = MITREKnowledgeBase(self.embed_model, self.rebuild_index)
        self._llm      = OllamaLLM(self.model, self.ollama_url, self.timeout)
        self._ready    = True
        log.info("All modules ready.")
        return self

    def analyze_log(self, log: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze a single enriched log record through the 4-module pipeline.
        Returns a full report dict including _meta (NER entities, SecBERT, RAG).
        """
        if not self._ready:
            self.setup()

        # ① SpaCy NER
        ner_entities = self._ner.extract(log)

        # ② SecBERT classification
        clf_text = SecBERTClassifier.build_text(log)
        secbert_result = self._secbert.classify(clf_text)

        # ③ RAG — MITRE context
        rag_query  = f"{secbert_result['primary']} {clf_text}"
        rag_context = self._mitre_kb.query(rag_query, k=RAG_TOP_K)

        # ④ Ollama LLM
        compact = _build_compact(log, secbert_result, rag_context)
        report  = self._llm.analyze(compact)

        if report is None:
            log.warning("  [④] LLM failed — using fallback report")
            report = _fallback_report(log, secbert_result, rag_context)
        else:
            report = _enforce_rules(report, log)

        # Attach metadata (available in JSONL, not sent to LLM)
        report["_meta"] = {
            "ner_entities":  ner_entities,
            "secbert":       secbert_result,
            "rag_context":   rag_context,
            "analysis_ts":   datetime.now(timezone.utc).isoformat(),
            "model":         self.model,
            "llm_available": report.get("review_reason") != "LLM unavailable — report auto-generated from SecBERT + RAG",
        }
        return report

    # ── Batch processing (CLI) ─────────────────────────────────────────────
    def run(
        self,
        input_path: Path,
        max_rows: int = 200,
        risk_threshold: float = 70.0,
        batch_delay: float = 0.0,
    ) -> dict:
        if not _HAS_PARQUET:
            log.error("pyarrow not installed — cannot read Parquet")
            return {}
        if not self._ready:
            self.setup()

        # Collect threat records
        log.info("Pass 1 — reading %s …", input_path.name)
        pf    = pq.ParquetFile(input_path)
        total = pf.metadata.num_rows
        chunks, collected, scanned = [], 0, 0
        for batch in pf.iter_batches(batch_size=100_000):
            df = batch.to_pandas()
            scanned += len(df)
            mask = (
                (df.get("is_threat", pd.Series(0, index=df.index)) == 1) |
                (df.get("urs_fixed", pd.Series(0.0, index=df.index)) >= risk_threshold)
            )
            t = df[mask].copy()
            chunks.append(t); collected += len(t)
            log.info("  %s/%s scanned | threats: %d", f"{scanned:,}", f"{total:,}", collected)
            if collected >= max_rows * 3: break

        if not chunks:
            log.error("No threat records found")
            return {}

        threats = pd.concat(chunks, ignore_index=True)
        if "urs_fixed" in threats.columns:
            threats = threats.sort_values("urs_fixed", ascending=False)
        threats = threats.head(max_rows).reset_index(drop=True)
        log.info("Pass 1 complete — %d records selected", len(threats))

        # Analyse each record
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        jsonl_path = OUTPUT_DIR / "phase6_analyst_reports.jsonl"
        rows, analysed = [], 0
        t0 = time.time()

        with open(jsonl_path, "w", encoding="utf-8") as fh:
            for idx, (_, row) in enumerate(threats.iterrows()):
                rid = f"A6-{idx+1:05d}"
                # Map Parquet columns → direct format
                geo = {"country": row.get("geo_country", ""), "asn": row.get("geo_asn", "")}
                log_dict = {
                    "ip_source":         str(row.get("source.ip", "")),
                    "ip_destination":    str(row.get("destination.ip", "")),
                    "port":              int(row.get("destination.port", 0) or 0),
                    "protocol":          str(row.get("network.protocol", "")),
                    "timestamp":         str(row.get("@timestamp", "")),
                    "user_id":           str(row.get("user.name", "") or "UNKNOWN"),
                    "hostname":          str(row.get("host.name", "") or row.get("source.ip", "")),
                    "risk_score":        round(float(row.get("urs_fixed", 0) or 0) / 100.0, 4),
                    "dark_web_hit":      bool(row.get("is_darkweb_listed", 0)),
                    "dark_web_details":  None,
                    "ueba_anomaly":      bool(float(row.get("ueba_score", 0) or 0) > 50),
                    "ueba_deviation_score": round(float(row.get("ueba_score", 0) or 0), 2),
                    "siem_alert_type":   str(row.get("event.action", "") or row.get("event.category", "")),
                    "geo_location":      geo,
                    "bytes_sent":        int(row.get("network.bytes", 0) or 0),
                    "bytes_received":    None,
                    "connection_frequency": int(row.get("spike_1h_conn_count", 0) or 0),
                    "historical_context": [],
                }
                report = self.analyze_log(log_dict)
                sev    = report.get("severity", "?")
                attack = report.get("attack_classification", {}).get("primary", "?")
                log.info("  [%s] %-9s | %s", rid, sev, attack)

                entry = {"record_id": rid, "input": log_dict, "report": report}
                fh.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
                rows.append({"record_id": rid, "severity": sev, "attack": attack,
                             "ip_source": log_dict["ip_source"], "risk_score": log_dict["risk_score"]})
                analysed += 1
                if batch_delay: time.sleep(batch_delay)

        # Save summary parquet
        if rows:
            pd.DataFrame(rows).to_parquet(
                OUTPUT_DIR / "phase6_analyst_reports.parquet", index=False, compression="snappy"
            )

        elapsed = time.time() - t0
        stats = {"analysed": analysed, "elapsed_s": round(elapsed, 1),
                 "jsonl": str(jsonl_path), "model": self.model}
        log.info("Done — %d records in %.1fs | JSONL: %s", analysed, elapsed, jsonl_path)
        return stats


# ═════════════════════════════════════════════════════════════════════════════
# SOC Copilot — interactive multi-turn dialogue
# ═════════════════════════════════════════════════════════════════════════════
class SOCCopilot:
    """Multi-turn conversational assistant grounded on a specific alert + report."""

    COPILOT_SYSTEM = (
        "You are SOC Copilot, an expert cybersecurity analyst assistant. "
        "Answer questions from the analyst concisely and in the language they use. "
        "Base ALL answers strictly on the alert data and report provided. "
        "Do not invent information not present in the data."
    )

    def __init__(
        self,
        enriched_log: Dict[str, Any],
        report: Dict[str, Any],
        model: str = DEFAULT_MODEL,
        ollama_url: str = DEFAULT_OLLAMA_URL,
        timeout: int = DEFAULT_TIMEOUT,
    ):
        self._log     = enriched_log
        self._report  = {k: v for k, v in report.items() if k != "_meta"}
        self._model   = model
        self._url     = ollama_url.rstrip("/") + "/api/chat"
        self._timeout = timeout
        self._history: List[Dict[str, str]] = []
        self._context = self._build_context()

    def _build_context(self) -> str:
        return (
            f"ALERT DATA:\n{json.dumps(self._log, indent=2, ensure_ascii=False)}\n\n"
            f"AGENT 6 REPORT:\n{json.dumps(self._report, indent=2, ensure_ascii=False)}"
        )

    def ask(self, question: str) -> str:
        self._history.append({"role": "user", "content": question})
        system_msg = f"{self.COPILOT_SYSTEM}\n\n{self._context}"
        messages   = [{"role": "system", "content": system_msg}] + self._history
        body = {
            "model":    self._model,
            "stream":   False,
            "messages": messages,
            "options":  {"temperature": 0.3, "num_predict": 250},
        }
        try:
            resp   = requests.post(self._url, json=body, timeout=self._timeout)
            resp.raise_for_status()
            answer = resp.json()["message"]["content"].strip()
        except Exception as exc:
            answer = f"[Copilot unavailable — {exc}]"
        self._history.append({"role": "assistant", "content": answer})
        return answer

    def reset_session(self):
        self._history = []


# ─────────────────────────────────────────────────────────────────────────────
# Module-level convenience API (used by dashboard)
# ─────────────────────────────────────────────────────────────────────────────
_singleton_pipeline: Optional[SecAnalystPipeline] = None


def run_agent6_analysis(enriched_log: Dict[str, Any]) -> Dict[str, Any]:
    """Analyze a single enriched log dict and return the full report."""
    global _singleton_pipeline
    if _singleton_pipeline is None:
        _singleton_pipeline = SecAnalystPipeline()
    return _singleton_pipeline.analyze_log(enriched_log)


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────
def _cli():
    p = argparse.ArgumentParser(description="Agent 6 — SOC Analyst LLM (batch Parquet mode)")
    p.add_argument("--input", required=True, help="Agent 5 Parquet path")
    p.add_argument("--max-rows",       type=int,   default=200)
    p.add_argument("--risk-threshold", type=float, default=70.0)
    p.add_argument("--model",          default=DEFAULT_MODEL)
    p.add_argument("--ollama-url",     default=DEFAULT_OLLAMA_URL)
    p.add_argument("--timeout",        type=int,   default=DEFAULT_TIMEOUT)
    p.add_argument("--secbert-model",  default=DEFAULT_SECBERT_MODEL)
    p.add_argument("--embed-model",    default=DEFAULT_EMBED_MODEL)
    p.add_argument("--rebuild-index",  action="store_true")
    p.add_argument("--batch-delay",    type=float, default=0.0)
    return p.parse_args()


# ─────────────────────────────────────────────────────────────────────────────
# __main__ — test with sample log
# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    # If --input argument given → batch mode
    if "--input" in sys.argv:
        args = _cli()
        pipeline = SecAnalystPipeline(
            model=args.model, ollama_url=args.ollama_url, timeout=args.timeout,
            secbert_model=args.secbert_model, embed_model=args.embed_model,
            rebuild_index=args.rebuild_index,
        )
        pipeline.run(
            input_path=Path(args.input),
            max_rows=args.max_rows,
            risk_threshold=args.risk_threshold,
            batch_delay=args.batch_delay,
        )
    else:
        # Single-record test with TEST_LOG
        print("=" * 60)
        print("  Agent 6 — Single record test")
        print("  Log: RDP brute-force from Russia (risk=0.92, dark_web=True)")
        print("=" * 60)

        pipeline = SecAnalystPipeline(model=DEFAULT_MODEL, timeout=DEFAULT_TIMEOUT)
        pipeline.setup()
        report = pipeline.analyze_log(TEST_LOG)

        meta = report.pop("_meta", {})
        print("\n--- REPORT ---")
        print(json.dumps(report, indent=2, ensure_ascii=False))
        print("\n--- META ---")
        print(f"SecBERT  : {meta.get('secbert', {}).get('primary')} "
              f"(conf={meta.get('secbert', {}).get('confidence', 0):.2f})")
        print(f"RAG      : {[r['technique_id'] for r in meta.get('rag_context', [])]}")
        print(f"NER IPs  : {meta.get('ner_entities', {}).get('ips', [])}")

#!/usr/bin/env python3
"""
Agent 2 — FastAPI Agentic Server
Exposes LQS scoring and anomaly detection as REST microservices.

Routes:
  GET  /health                → liveness probe
  GET  /api/v1/status         → Agent 3 polls this to know Agent 2 is done
  POST /api/v1/push           → Agent 1 sends a consolidated Parquet path → triggers pipeline
  POST /api/v1/trigger        → Agent 3 can also trigger a fresh run
  POST /api/v1/score_lqs      → Agent 1 scores a single log entry
  POST /api/v1/check_anomaly  → Agent 5 (Threat Intel) checks behavioural anomaly
"""
import sys
sys.stdout.reconfigure(encoding='utf-8', errors='replace')  # type: ignore[attr-defined]
import os
import json
import logging
from datetime import datetime
from typing import Optional

import numpy as np
from fastapi import FastAPI, HTTPException, BackgroundTasks
from pydantic import BaseModel
import uvicorn

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from preprocessing_pipeline import (
    LogQualityScorer, AnomalyDetector, PreprocessingPipeline, OUTPUT_DIR
)

# ─────────────────────────────────────────────────────────────
# Logging
# ─────────────────────────────────────────────────────────────
os.makedirs(os.path.join(BASE_DIR, "logs"), exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(
            os.path.join(BASE_DIR, "logs", "agent2_api.log"),
            mode='a', encoding='utf-8'
        ),
    ]
)
logger = logging.getLogger("Agent2-API")

# ─────────────────────────────────────────────────────────────
# App & shared singletons
# ─────────────────────────────────────────────────────────────
app = FastAPI(
    title="Agent 2 — LQS & Anomaly Detection",
    description="SOC Platform — Intelligent Log Cleaning Microservice",
    version="1.0.0",
)

scorer   = LogQualityScorer()
pipeline = PreprocessingPipeline()

_state = {
    "status":   "idle",
    "last_run": None,
}


# ─────────────────────────────────────────────────────────────
# Pydantic request models
# ─────────────────────────────────────────────────────────────
class LogEntry(BaseModel):
    """Single ECS log entry for LQS scoring."""
    source_ip:           Optional[str]   = None
    destination_ip:      Optional[str]   = None
    source_port:         Optional[int]   = None
    destination_port:    Optional[int]   = None
    timestamp:           Optional[str]   = None
    ingestion_timestamp: Optional[str]   = None
    event_action:        Optional[str]   = None
    event_category:      Optional[str]   = None
    network_transport:   Optional[str]   = None
    threat_mitre_tactic: Optional[str]   = None
    event_confidence:    Optional[float] = None
    event_risk_score:    Optional[float] = None


class AnomalyRequest(BaseModel):
    """Minimal feature vector for anomaly check (Agent 5 use case)."""
    lqs_score:        float
    source_port:      Optional[int] = None
    destination_port: Optional[int] = None


class TriggerRequest(BaseModel):
    """Path to the consolidated Parquet produced by Agent 1."""
    input_file: str
    sample:     Optional[int] = None
    # ✅ NEW: Allow Agent 1 to specify max_rows. 
    # None = use pipeline default (500k). 0 = unlimited (process all).
    max_rows:   Optional[int] = None  


# ─────────────────────────────────────────────────────────────
# Helper: map LogEntry → ECS-keyed dict
# ─────────────────────────────────────────────────────────────
def _to_ecs(entry: LogEntry) -> dict:
    return {
        'source.ip':            entry.source_ip,
        'destination.ip':       entry.destination_ip,
        'source.port':          entry.source_port,
        'destination.port':     entry.destination_port,
        '@timestamp':           entry.timestamp,
        'ingestion_timestamp':  entry.ingestion_timestamp,
        'event.action':         entry.event_action,
        'event.category':       entry.event_category,
        'network.transport':    entry.network_transport,
        'threat.mitre.tactic':  entry.threat_mitre_tactic,
        'event.confidence':     entry.event_confidence,
        'event.risk_score':     entry.event_risk_score,
    }


# ─────────────────────────────────────────────────────────────
# Background pipeline runner
# ─────────────────────────────────────────────────────────────
def _run_pipeline(input_file: str, sample: Optional[int], max_rows: Optional[int]):
    try:
        # ✅ UPDATED: Pass max_rows only if explicitly provided in the API request
        kwargs = {"input_path": input_file, "sample": sample}
        if max_rows is not None:
            kwargs["max_rows"] = max_rows
            
        pipeline.run(**kwargs)
        _state['status'] = 'success'
    except Exception as exc:
        logger.error("Background pipeline failed: %s", exc)
        _state['status'] = 'error'


# ─────────────────────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────────────────────
@app.get("/health")
def health():
    return {"status": "ok", "agent": "agent2", "timestamp": datetime.now().isoformat()}


@app.get("/api/v1/status")
def get_status():
    """
    Agent 3 polls this endpoint to know when Agent 2 has finished.
    Returns the content of agent2_status.json if it exists.
    """
    manifest_path = os.path.join(OUTPUT_DIR, "agent2_status.json")
    if os.path.exists(manifest_path):
        with open(manifest_path, 'r', encoding='utf-8') as fh:
            return json.load(fh)
    return {"status": _state["status"], "last_run": _state["last_run"],
            "message": "No pipeline run completed yet."}


@app.post("/api/v1/score_lqs")
def score_lqs(log: LogEntry):
    """
    Agent 1 calls this to get the LQS score for a single log in real-time.
    Returns detailed component breakdown.
    """
    row    = _to_ecs(log)
    result = scorer.score_single(row)
    result['quality']             = ('high' if result['lqs_score'] >= 0.7
                                     else 'medium' if result['lqs_score'] >= 0.3
                                     else 'low')
    result['discard_recommended'] = result['lqs_score'] < 0.3
    return result


@app.post("/api/v1/push")
async def push(trigger: TriggerRequest, bg: BackgroundTasks):
    """
    Agent 1 notifies Agent 2 that a new consolidated Parquet is ready.
    Launches the full preprocessing pipeline in background.
    """
    if not os.path.exists(trigger.input_file):
        raise HTTPException(404, detail=f"File not found: {trigger.input_file}")
    if _state['status'] == 'running':
        return {"status": "busy", "message": "Pipeline already running — try again later."}

    _state['status']   = 'running'
    _state['last_run'] = datetime.now().isoformat()
    
    # ✅ UPDATED: Pass max_rows to the background task
    bg.add_task(_run_pipeline, trigger.input_file, trigger.sample, trigger.max_rows)

    return {
        "status":      "accepted",
        "input_file":  trigger.input_file,
        "max_rows":    trigger.max_rows,  # Echo back the setting
        "trigger_time": _state['last_run'],
    }


@app.post("/api/v1/trigger")
async def trigger(trigger: TriggerRequest, bg: BackgroundTasks):
    """
    Agent 3 calls this to request a fresh analysis pass (same as /push).
    """
    return await push(trigger, bg)


@app.post("/api/v1/check_anomaly")
def check_anomaly(req: AnomalyRequest):
    """
    Agent 5 (Threat Intel) calls this to check whether a behaviour is anomalous,
    using the Isolation Forest and Autoencoder trained during the last pipeline run.
    """
    features = np.array([[
        req.lqs_score,
        req.source_port      or 0,
        req.destination_port or 0,
    ]], dtype=np.float32)

    # Scale using fitted scaler (may not be fitted yet on first call)
    if not pipeline.detector._fitted:
        return {
            "warning":         "Models not yet trained — run the pipeline first via /api/v1/push",
            "lqs_score":       req.lqs_score,
            "if_anomaly":      None,
            "ae_anomaly_score": None,
            "ae_anomaly":      None,
            "overall_anomaly": None,
        }

    try:
        scaled = pipeline.detector.scaler.transform(features)
    except Exception:
        raise HTTPException(500, "Scaler not fitted. Run /api/v1/push first.")

    result = pipeline.detector.predict_single(scaled)
    return {
        "lqs_score":        req.lqs_score,
        "if_anomaly":       result['if_anomaly'],
        "ae_anomaly_score": result['ae_score'],
        "ae_anomaly":       result['ae_anomaly'],
        "overall_anomaly":  any(
            v for v in [result['if_anomaly'], result['ae_anomaly']] if v is not None
        ),
        "models_trained":   pipeline.detector.autoencoder is not None,
    }


# ─────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    port = int(os.getenv("AGENT2_PORT", "8002"))
    logger.info("Agent 2 API starting on port %d", port)
    logger.info("Agent 1 URL : %s", os.getenv("AGENT1_URL", "http://agent1:8001"))
    logger.info("Agent 3 URL : %s", os.getenv("AGENT3_URL", "http://agent3:8003"))
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="info") 
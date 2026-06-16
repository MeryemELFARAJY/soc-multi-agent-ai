"""
Convert soc_enriched_logs.parquet -> NDJSON for agent1_ingestion/datas/SIEM/
ElasticParser reads nested ECS JSON: source.ip, destination.ip, network.protocol, etc.
"""
import json
import os
import sys
import pyarrow.parquet as pq
import pandas as pd
import numpy as np

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC  = os.path.join(BASE, "data_generator", "output", "soc_enriched_logs.parquet")
DST  = os.path.join(BASE, "agent1_ingestion", "datas", "SIEM", "synthetic_soc_logs.json")

os.makedirs(os.path.dirname(DST), exist_ok=True)

print(f"Reading: {SRC}")
pf = pq.ParquetFile(SRC)
total = pf.metadata.num_rows
print(f"Total rows: {total:,}")

written = 0
chunk = 0
with open(DST, "w", encoding="utf-8") as fout:
    for batch in pf.iter_batches(batch_size=50_000):
        chunk += 1
        df = batch.to_pandas()

        for _, row in df.iterrows():
            def _v(col, default=None):
                val = row.get(col, default)
                if val is None or (isinstance(val, float) and np.isnan(val)):
                    return default
                return val

            # Build nested ECS record
            record = {
                "@timestamp": str(_v("@timestamp", "2026-05-14T00:00:00Z")),
                "source": {
                    "ip":   str(_v("source.ip", "0.0.0.0")),
                    "port": int(_v("source.port", 0) or 0),
                },
                "destination": {
                    "ip":   str(_v("destination.ip", "0.0.0.0")),
                    "port": int(_v("destination.port", 0) or 0),
                },
                "network": {
                    "protocol": str(_v("network.protocol", "unknown") or "unknown"),
                    "bytes":    int(_v("network.bytes", 0) or 0),
                    "packets":  int(_v("network.packets", 0) or 0),
                    "direction": str(_v("network.direction", "unknown") or "unknown"),
                },
                "event": {
                    "category": str(_v("event.category", "network") or "network"),
                    "action":   str(_v("event.action", "connection") or "connection"),
                    "severity": int(_v("event.severity", 50) or 50),
                    "outcome":  str(_v("event.outcome", "unknown") or "unknown"),
                    "risk_score": float(_v("event.risk_score", 0.0) or 0.0),
                },
                "user": {
                    "name":   str(_v("user.name", "") or ""),
                    "id":     str(_v("user.id", "") or ""),
                    "domain": str(_v("user.domain", "") or ""),
                },
                "host": {
                    "name":    str(_v("host.name", "") or ""),
                    "ip":      str(_v("host.ip", "") or ""),
                    "os": {"name": str(_v("host.os.name", "") or "")},
                },
                "process": {
                    "name":         str(_v("process.name", "") or ""),
                    "pid":          int(_v("process.pid", 0) or 0),
                    "command_line": str(_v("process.command_line", "") or ""),
                },
                "threat": {
                    "indicator": {
                        "type":  str(_v("threat.indicator.type", "") or ""),
                        "value": str(_v("threat.indicator.value", "") or ""),
                    },
                    "mitre": {
                        "tactic":       str(_v("threat.mitre.tactic", "") or ""),
                        "technique":    str(_v("threat.mitre.technique", "") or ""),
                        "technique_id": str(_v("threat.mitre.technique_id", "") or ""),
                    },
                    "confidence": float(_v("threat.confidence", 0.0) or 0.0),
                },
                "file": {
                    "name": str(_v("file.name", "") or ""),
                    "size": int(_v("file.size", 0) or 0),
                },
                "source_original": {
                    "tool":     str(_v("source_original.tool", "synthetic") or "synthetic"),
                    "format":   str(_v("source_original.format", "json") or "json"),
                    "filename": str(_v("source_original.filename", "") or ""),
                },
            }

            fout.write(json.dumps(record, default=str) + "\n")
            written += 1

        pct = written / total * 100
        size_mb = os.path.getsize(DST) / 1e6 if os.path.exists(DST) else 0
        print(f"  Chunk {chunk:03d} | {written:,}/{total:,} ({pct:.0f}%) | {size_mb:.0f} MB written")

print(f"\nDone: {written:,} rows -> {DST}")
print(f"File size: {os.path.getsize(DST)/1e6:.1f} MB")

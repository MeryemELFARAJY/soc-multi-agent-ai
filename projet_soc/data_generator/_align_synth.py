import pyarrow as pa, pyarrow.parquet as pq, pandas as pd, os
SYNTH  = r"C:\SOC_PROJECT\projet_soc\data_generator\output\soc_enriched_logs.parquet"
OUT    = r"C:\SOC_PROJECT\projet_soc\data_generator\output\synth_a2_aligned.parquet"
AGENT2_COLS = [
    "@timestamp","ae_anomaly_score","destination.domain","destination.ip","destination.port",
    "event.action","event.category","event.outcome","event.risk_score","event.severity",
    "file.hash.md5","file.hash.sha256","file.name","file.size","host.ip","host.name",
    "host.os.name","if_anomaly","ingestion_timestamp","log_id","lqs_below_threshold",
    "lqs_score","network.bytes","network.direction","network.packets","network.protocol",
    "process.command_line","process.name","process.pid","source.domain","source.ip",
    "source.port","source_original.filename","source_original.format","source_original.raw_log",
    "source_original.tool","threat.confidence","threat.indicator.type","threat.indicator.value",
    "threat.mitre.tactic","threat.mitre.technique","threat.mitre.technique_id",
    "user.domain","user.id","user.name","validation_errors","validation_passed",
]
df = pq.read_table(SYNTH).to_pandas()
for c in AGENT2_COLS:
    if c not in df.columns: df[c] = None
df = df[AGENT2_COLS]
pq.write_table(pa.Table.from_pandas(df, preserve_index=False), OUT, compression="snappy")
print(f"Aligned: {len(df):,} rows -> {OUT}")

"""
Prepares the merged dataset for Agent 4:
  1. Aligns synthetic parquet to Agent 2 schema
  2. Runs Agent 3 on synthetic data (500k rows)
  3. Concatenates real Agent 3 output + synthetic Agent 3 output
  4. Saves merged parquet ready for Agent 4
"""
import os, sys, time, subprocess
import pyarrow as pa
import pyarrow.parquet as pq
import pandas as pd

PYTHON        = r"c:\SOC_PROJECT\projet_soc\Scripts\python.exe"
SYNTH_RAW     = r"c:\SOC_PROJECT\projet_soc\data_generator\output\soc_enriched_logs.parquet"
SYNTH_A2_COMPAT = r"c:\SOC_PROJECT\projet_soc\data_generator\output\synth_agent2_compat.parquet"
SYNTH_A3_OUT  = r"c:\SOC_PROJECT\projet_soc\data_generator\output\synth_agent3_features.parquet"
REAL_A3_OUT   = r"c:\SOC_PROJECT\projet_soc\agent3_features\output\phase3_features_ml_ready.parquet"
MERGED_A3_OUT = r"c:\SOC_PROJECT\projet_soc\data_generator\output\merged_agent3_ready.parquet"
AGENT3_SCRIPT = r"c:\SOC_PROJECT\projet_soc\agent3_features\feature_engineer.py"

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


def step1_align_synthetic():
    print("\n[STEP 1] Aligning synthetic to Agent 2 schema ...")
    df = pq.read_table(SYNTH_RAW).to_pandas()
    print(f"  Loaded {len(df):,} synthetic rows")

    # Keep only Agent 2 columns, add missing ones as None
    for col in AGENT2_COLS:
        if col not in df.columns:
            df[col] = None
    df = df[AGENT2_COLS]

    table = pa.Table.from_pandas(df, preserve_index=False)
    pq.write_table(table, SYNTH_A2_COMPAT, compression="snappy", row_group_size=100_000)
    size_mb = os.path.getsize(SYNTH_A2_COMPAT) / 1e6
    print(f"  Saved: {SYNTH_A2_COMPAT} ({size_mb:.1f} MB)")


def step2_run_agent3():
    print("\n[STEP 2] Running Agent 3 on synthetic data ...")
    cmd = [
        PYTHON, AGENT3_SCRIPT,
        "--input",   SYNTH_A2_COMPAT,
        "--output",  SYNTH_A3_OUT,
        "--pickle",  r"c:\SOC_PROJECT\projet_soc\data_generator\output\synth_transformers.pkl",
        "--doc",     r"c:\SOC_PROJECT\projet_soc\data_generator\output\synth_features.md",
        "--max-rows", "0",
    ]
    print(f"  CMD: {' '.join(cmd)}")
    t0 = time.time()
    result = subprocess.run(cmd, capture_output=True, text=True)
    elapsed = time.time() - t0
    print(result.stdout[-2000:] if result.stdout else "")
    if result.returncode != 0:
        print("[ERROR]", result.stderr[-1000:])
        sys.exit(1)
    print(f"  Agent 3 done in {elapsed:.0f}s")


def step3_merge_agent3_outputs():
    print("\n[STEP 3] Merging real + synthetic Agent 3 outputs ...")
    pf_real  = pq.ParquetFile(REAL_A3_OUT)
    pf_synth = pq.ParquetFile(SYNTH_A3_OUT)

    real_rows  = pf_real.metadata.num_rows
    synth_rows = pf_synth.metadata.num_rows
    print(f"  Real:  {real_rows:,} rows")
    print(f"  Synth: {synth_rows:,} rows")

    # Read real schema upfront
    real_schema = pf_real.schema_arrow
    writer = pq.ParquetWriter(MERGED_A3_OUT, real_schema, compression="snappy")
    total = 0

    for batch in pf_real.iter_batches(batch_size=200_000):
        writer.write_table(batch.cast(real_schema))
        total += len(batch)
        print(f"  Real chunk: {total:,} rows written")

    for batch in pf_synth.iter_batches(batch_size=200_000):
        df = batch.to_pandas()
        for col in real_schema.names:
            if col not in df.columns:
                df[col] = None
        df = df[real_schema.names]
        try:
            tbl = pa.Table.from_pandas(df, schema=real_schema,
                                        preserve_index=False, safe=False)
            writer.write_table(tbl)
            total += len(df)
            print(f"  Synth chunk: {total:,} rows written")
        except Exception as e:
            print(f"  [WARN] Batch cast error: {e}")

    writer.close()

    size_mb = os.path.getsize(MERGED_A3_OUT) / 1e6
    print(f"\n  Merged output: {MERGED_A3_OUT}")
    print(f"  Total rows: {total:,} | Size: {size_mb:.0f} MB")
    return total


if __name__ == "__main__":
    t_start = time.time()
    step1_align_synthetic()
    step2_run_agent3()
    total = step3_merge_agent3_outputs()
    print(f"\n[DONE] Pipeline preparation complete in {(time.time()-t_start)/60:.1f} min")
    print(f"\nRun Agent 4 on merged data:")
    print(f"  {PYTHON} c:\\SOC_PROJECT\\projet_soc\\agent4_ueba\\context_enricher.py")
    print(f"  --input {MERGED_A3_OUT} --max-rows 0")

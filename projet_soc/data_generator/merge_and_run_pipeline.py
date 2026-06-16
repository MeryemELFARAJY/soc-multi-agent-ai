"""
Merge synthetic logs with real CICIDS2017 data, then run Agents 2->3->4.
"""
import os, sys, time, subprocess
import pyarrow as pa
import pyarrow.parquet as pq
import pandas as pd
import numpy as np

REAL_DATA   = r"c:\SOC_PROJECT\projet_soc\agent3_features\output\phase3_features_ml_ready.parquet"
SYNTH_DATA  = r"c:\SOC_PROJECT\projet_soc\data_generator\output\soc_enriched_logs.parquet"
MERGED_OUT  = r"c:\SOC_PROJECT\projet_soc\data_generator\output\merged_soc_logs.parquet"
PYTHON      = r"c:\SOC_PROJECT\projet_soc\Scripts\python.exe"
AGENT3_SCRIPT = r"c:\SOC_PROJECT\projet_soc\agent3_features\feature_engineer.py"
AGENT4_SCRIPT = r"c:\SOC_PROJECT\projet_soc\agent4_ueba\context_enricher.py"

def load_synth():
    print("[MERGE] Loading synthetic data...")
    pf = pq.ParquetFile(SYNTH_DATA)
    df = pf.read().to_pandas()
    print(f"  Synthetic: {len(df):,} rows, {df.columns.tolist()[:5]}...")
    return df

def load_real_sample(max_rows=500_000):
    """Load a sample of real data to check column overlap."""
    print("[MERGE] Loading real data sample for schema check...")
    pf = pq.ParquetFile(REAL_DATA)
    df = next(pf.iter_batches(batch_size=max_rows)).to_pandas()
    print(f"  Real sample: {len(df):,} rows")
    return df

def align_and_merge():
    df_synth = load_synth()
    df_real_sample = load_real_sample(200_000)

    # Columns in real but not synthetic -> fill with NaN
    missing_in_synth = set(df_real_sample.columns) - set(df_synth.columns)
    print(f"[MERGE] Adding {len(missing_in_synth)} columns to synthetic (fill NaN):")
    for col in sorted(missing_in_synth):
        print(f"  + {col}")
        df_synth[col] = None

    # Columns in synthetic but not real -> drop them
    extra_in_synth = set(df_synth.columns) - set(df_real_sample.columns)
    if extra_in_synth:
        print(f"[MERGE] Dropping {len(extra_in_synth)} extra synth columns: {extra_in_synth}")
        df_synth = df_synth.drop(columns=list(extra_in_synth))

    # Write synthetic portion as a standalone parquet (compatible schema)
    synth_path = r"c:\SOC_PROJECT\projet_soc\data_generator\output\synth_aligned.parquet"
    table = pa.Table.from_pandas(df_synth, preserve_index=False)
    pq.write_table(table, synth_path, compression="snappy")
    print(f"[MERGE] Aligned synthetic saved: {synth_path}")

    # Merge by writing both files into one using ParquetWriter
    print("[MERGE] Merging real + synthetic into one parquet...")
    pf_real = pq.ParquetFile(REAL_DATA)
    pf_synth = pq.ParquetFile(synth_path)

    writer = None
    total = 0

    # Write real data first
    for batch in pf_real.iter_batches(batch_size=200_000):
        df_chunk = batch.to_pandas()
        tbl = pa.Table.from_pandas(df_chunk, preserve_index=False)
        if writer is None:
            writer = pq.ParquetWriter(MERGED_OUT, tbl.schema, compression="snappy")
        writer.write_table(tbl)
        total += len(df_chunk)

    # Write synthetic data
    for batch in pf_synth.iter_batches(batch_size=200_000):
        df_chunk = batch.to_pandas()
        # Cast to match schema
        for col in writer.schema_arrow.names:
            if col not in df_chunk.columns:
                df_chunk[col] = None
        df_chunk = df_chunk[writer.schema_arrow.names]
        try:
            tbl = pa.Table.from_pandas(df_chunk, schema=writer.schema_arrow, preserve_index=False, safe=False)
            writer.write_table(tbl)
            total += len(df_chunk)
        except Exception as e:
            print(f"  [WARN] Schema cast error, skipping batch: {e}")

    if writer:
        writer.close()

    size_mb = os.path.getsize(MERGED_OUT) / 1e6
    print(f"[MERGE] Done: {total:,} rows -> {MERGED_OUT} ({size_mb:.0f} MB)")
    return total

if __name__ == "__main__":
    t0 = time.time()
    total = align_and_merge()
    print(f"\n[MERGE] Total elapsed: {time.time()-t0:.1f}s")
    print(f"\nNext steps:")
    print(f"  Agent 3: {PYTHON} {AGENT3_SCRIPT} --input {MERGED_OUT} --max-rows 0")
    print(f"  Agent 4: {PYTHON} {AGENT4_SCRIPT} --input <agent3_output> --max-rows 0")

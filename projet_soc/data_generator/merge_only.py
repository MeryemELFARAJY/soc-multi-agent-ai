"""Run only step 3: merge real Agent 3 output + synthetic Agent 3 output."""
import pyarrow as pa
import pyarrow.parquet as pq
import pandas as pd
import os

REAL_A3_OUT   = r"c:\SOC_PROJECT\projet_soc\agent3_features\output\phase3_features_ml_ready.parquet"
SYNTH_A3_OUT  = r"c:\SOC_PROJECT\projet_soc\data_generator\output\synth_agent3_features.parquet"
MERGED_A3_OUT = r"c:\SOC_PROJECT\projet_soc\data_generator\output\merged_agent3_ready.parquet"

pf_real  = pq.ParquetFile(REAL_A3_OUT)
pf_synth = pq.ParquetFile(SYNTH_A3_OUT)
real_schema = pf_real.schema_arrow

print(f"Real:  {pf_real.metadata.num_rows:,} rows")
print(f"Synth: {pf_synth.metadata.num_rows:,} rows")

writer = pq.ParquetWriter(MERGED_A3_OUT, real_schema, compression="snappy")
total = 0

for batch in pf_real.iter_batches(batch_size=200_000):
    tbl = pa.Table.from_batches([batch])
    writer.write_table(tbl)
    total += len(tbl)
    print(f"  Real: {total:,}")

for batch in pf_synth.iter_batches(batch_size=200_000):
    df = batch.to_pandas()
    # Align columns and force-cast to match real schema
    arrays = []
    for i, field in enumerate(real_schema):
        col = field.name
        if col not in df.columns:
            arr = pa.array([None] * len(df), type=field.type)
        else:
            try:
                arr = pa.array(df[col].tolist(), type=field.type)
            except Exception:
                # If cast fails, fill with nulls
                arr = pa.array([None] * len(df), type=field.type)
        arrays.append(arr)
    tbl = pa.table(dict(zip(real_schema.names, arrays)))
    writer.write_table(tbl)
    total += len(tbl)
    print(f"  Synth: {total:,}")

writer.close()
size_mb = os.path.getsize(MERGED_A3_OUT) / 1e6
print(f"\nMerged: {total:,} rows | {size_mb:.0f} MB -> {MERGED_A3_OUT}")

"""Quick smoke test for Agent 6 Pass 1 (no Ollama needed)."""
import sys, json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[2]))

import pandas as pd
import pyarrow.parquet as pq
from projet_soc.agent6_analyst.analyst_pipeline import HistoricalContextBuilder, InputRecordBuilder

input_path = Path(r"c:\SOC_PROJECT\projet_soc\agent5_cti\output\phase5_cti_riskscore.parquet")
pf = pq.ParquetFile(input_path)
batch = next(pf.iter_batches(batch_size=5000))
df = batch.to_pandas()

mask = (
    (df.get("is_threat", pd.Series(0, index=df.index)) == 1) |
    (df.get("urs_fixed", pd.Series(0.0, index=df.index)) >= 70)
)
threats = df[mask]
print(f"Batch size : {len(df):,} | Threats found : {len(threats)}")

ctx = HistoricalContextBuilder()
ctx.build(threats.head(100))
builder = InputRecordBuilder(ctx)
sample = builder.build(threats.iloc[0])

print("\nSample input record (first threat):")
print(json.dumps(sample, indent=2, default=str)[:1200])
print("\n[OK] Pass 1 smoke test passed")

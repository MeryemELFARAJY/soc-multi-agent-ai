#!/usr/bin/env python3
"""
regenerate_reports.py
Régénère lqs_report.txt, lqs_distribution.png et benchmark_f1.txt
depuis cleaned_data_fixed.parquet (données corrigées avec IPs).
"""
import sys
sys.stdout.reconfigure(encoding='utf-8', errors='replace')

import gc
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow.parquet as pq
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import f1_score, classification_report

INPUT   = r'c:\SOC_PROJECT\projet_soc\agent2_cleaning\output\agent2_reports\cleaned_data_fixed.parquet'
OUT_DIR = Path(r'c:\SOC_PROJECT\projet_soc\agent2_cleaning\output\agent2_reports')
SAMPLE  = 200_000   # lignes pour benchmark (RandomForest)

print("=" * 60)
print("Régénération des rapports Agent 2")
print("Source :", INPUT)
print("=" * 60)

# ── Chargement subsample (tous les row groups) ─────────────────
pf = pq.ParquetFile(INPUT)
print(f"Fichier : {pf.metadata.num_rows:,} lignes  |  {pf.metadata.num_row_groups} row groups")

chunks = []
collected = 0
for batch in pf.iter_batches(batch_size=50_000):
    chunk = batch.to_pandas()
    remaining = SAMPLE - collected
    if len(chunk) > remaining:
        chunk = chunk.iloc[:remaining]
    chunks.append(chunk)
    collected += len(chunk)
    if collected >= SAMPLE:
        break

df = pd.concat(chunks, ignore_index=True)
del chunks
gc.collect()
print(f"Subsample chargé : {len(df):,} lignes\n")

# ══════════════════════════════════════════════════════════════
# 1. LQS REPORT
# ══════════════════════════════════════════════════════════════
print("--- Génération lqs_report.txt ---")

lqs = df['lqs_score'].dropna()

p_lqs = OUT_DIR / 'lqs_report.txt'
with open(p_lqs, 'w', encoding='utf-8') as fh:
    fh.write("LQS REPORT — Agent 2 Cleaning Pipeline (données corrigées)\n")
    fh.write(f"Generated : {datetime.now().isoformat()}\n")
    fh.write(f"Source    : cleaned_data_fixed.parquet\n")
    fh.write("=" * 60 + "\n\n")

    fh.write("Statistiques globales (subsample) :\n")
    fh.write(f"  Lignes (subsample) : {len(df):,}\n")
    fh.write(f"  Lignes (total)     : {pf.metadata.num_rows:,}\n")
    fh.write(f"  LQS mean           : {lqs.mean():.4f}\n")
    fh.write(f"  LQS std            : {lqs.std():.4f}\n")
    fh.write(f"  LQS min            : {lqs.min():.4f}\n")
    fh.write(f"  LQS max            : {lqs.max():.4f}\n")
    fh.write(f"  LQS médiane        : {lqs.median():.4f}\n")
    fh.write(f"  Lignes LQS < 0.30  : {(lqs < 0.30).sum():,}\n")
    fh.write(f"  Lignes LQS ≥ 0.70  : {(lqs >= 0.70).sum():,}\n\n")

    # Répartition par tranches
    bins = [0, 0.3, 0.5, 0.6, 0.7, 0.8, 0.9, 1.01]
    labels_b = ['<0.30 (rejeté)', '0.30–0.50', '0.50–0.60',
                 '0.60–0.70', '0.70–0.80', '0.80–0.90', '0.90–1.00']
    fh.write("Distribution par tranche :\n")
    fh.write("-" * 60 + "\n")
    for i, lbl in enumerate(labels_b):
        lo, hi = bins[i], bins[i+1]
        n = ((lqs >= lo) & (lqs < hi)).sum()
        pct = 100 * n / len(lqs)
        bar = '#' * int(pct / 2)
        fh.write(f"  {lbl:<20}  {n:>7,} ({pct:5.1f}%)  {bar}\n")

    # LQS par source
    src_col = next((c for c in ['source_original.tool', 'source.tool'] if c in df.columns), None)
    if src_col:
        fh.write(f"\nLQS par source ({src_col}) :\n")
        fh.write("-" * 60 + "\n")
        agg = (df.groupby(src_col)['lqs_score']
                 .agg(['mean', 'std', 'min', 'max', 'count'])
                 .sort_values('mean'))
        for src, row in agg.iterrows():
            fh.write(
                f"  {str(src):<30}  mean={row['mean']:.4f}"
                f"  std={row['std']:.4f}"
                f"  min={row['min']:.4f}  max={row['max']:.4f}"
                f"  n={int(row['count']):,}\n"
            )

    # Source.ip coverage
    fh.write("\nCouverture des champs clés (subsample) :\n")
    fh.write("-" * 60 + "\n")
    for col in ['source.ip', 'destination.ip', 'destination.port',
                'network.bytes', 'network.packets', '@timestamp']:
        if col in df.columns:
            filled = df[col].notna().sum()
            pct = 100 * filled / len(df)
            fh.write(f"  {col:<30}  {filled:>7,} / {len(df):,}  ({pct:.1f}%)\n")

print(f"  Écrit : {p_lqs}")

# ══════════════════════════════════════════════════════════════
# 2. LQS DISTRIBUTION PNG
# ══════════════════════════════════════════════════════════════
print("--- Génération lqs_distribution.png ---")

fig, axes = plt.subplots(1, 2, figsize=(14, 6))

# Histogramme global
ax = axes[0]
ax.hist(lqs, bins=60, color='steelblue', edgecolor='black', alpha=0.8)
ax.axvline(0.30, color='red',    linestyle='--', lw=2, label='Seuil rejet (0.30)')
ax.axvline(lqs.mean(), color='orange', linestyle='-',  lw=2,
           label=f'Moyenne {lqs.mean():.3f}')
ax.axvline(lqs.median(), color='green', linestyle=':', lw=2,
           label=f'Médiane {lqs.median():.3f}')
ax.set_xlabel('LQS Score', fontsize=12)
ax.set_ylabel('Nombre de logs', fontsize=12)
ax.set_title('Distribution LQS — cleaned_data_fixed', fontsize=13)
ax.legend(fontsize=10)
ax.grid(alpha=0.3)

# LQS par source (boxplot)
ax2 = axes[1]
if src_col and src_col in df.columns:
    top_sources = (df.groupby(src_col)['lqs_score']
                     .count()
                     .nlargest(6)
                     .index.tolist())
    data_box = [df.loc[df[src_col] == s, 'lqs_score'].dropna().values
                for s in top_sources]
    short_labels = [str(s)[:20] for s in top_sources]
    bp = ax2.boxplot(data_box, labels=short_labels, patch_artist=True,
                     medianprops={'color': 'red', 'linewidth': 2})
    colors = plt.cm.Set2(np.linspace(0, 1, len(top_sources)))
    for patch, color in zip(bp['boxes'], colors):
        patch.set_facecolor(color)
    ax2.axhline(0.30, color='red', linestyle='--', lw=1.5, alpha=0.7, label='Seuil 0.30')
    ax2.set_xlabel('Source', fontsize=11)
    ax2.set_ylabel('LQS Score', fontsize=11)
    ax2.set_title('LQS par source (top 6)', fontsize=13)
    ax2.tick_params(axis='x', rotation=30)
    ax2.legend(fontsize=9)
    ax2.grid(axis='y', alpha=0.3)
else:
    ax2.text(0.5, 0.5, 'Colonne source non disponible',
             ha='center', va='center', transform=ax2.transAxes)

plt.tight_layout()
p_png = OUT_DIR / 'lqs_distribution.png'
plt.savefig(p_png, dpi=150)
plt.close()
print(f"  Écrit : {p_png}")

# ══════════════════════════════════════════════════════════════
# 3. BENCHMARK F1
# ══════════════════════════════════════════════════════════════
print("--- Génération benchmark_f1.txt ---")

# Label is_attack :
#   - CIC-IDS2017 : source.ip dans les IPs d'attaquants assignées par fix_parquet.py
#   - Autres sources : threat.mitre.tactic renseigné ou threat.indicator.type != 'unknown'
ATTACKER_IPS_SET = {
    "205.174.165.68", "205.174.165.69", "205.174.165.70",
    "205.174.165.71", "205.174.165.80",
}
src_is_attacker = df['source.ip'].fillna('').isin(ATTACKER_IPS_SET) if 'source.ip' in df.columns \
                  else pd.Series(False, index=df.index)
_tac_empty = {'', '[]', 'nan', 'none', '{}'}
tac_present = df['threat.mitre.tactic'].fillna('').astype(str).str.strip().str.lower().map(
    lambda s: s not in _tac_empty
) if 'threat.mitre.tactic' in df.columns else pd.Series(False, index=df.index)
ind_type = df['threat.indicator.type'].fillna('') if 'threat.indicator.type' in df.columns \
           else pd.Series('', index=df.index)
ind_not_unknown = ind_type.isin(['ip', 'domain', 'hash', 'url', 'email'])

df['is_attack'] = (src_is_attacker | tac_present | ind_not_unknown).astype(int)

dist = df['is_attack'].value_counts().to_dict()
print(f"  Classes : normal={dist.get(0,0):,}  attaque={dist.get(1,0):,}")

exclude = {'is_attack', 'lqs_below_threshold', 'if_anomaly'}
feat_cols = [c for c in df.select_dtypes(include=[np.number]).columns if c not in exclude]

p_bench = OUT_DIR / 'benchmark_f1.txt'
with open(p_bench, 'w', encoding='utf-8') as fh:
    fh.write("BENCHMARK F1 — LQS Effectiveness (RandomForest, weighted)\n")
    fh.write(f"Generated : {datetime.now().isoformat()}\n")
    fh.write(f"Source    : cleaned_data_fixed.parquet\n")
    fh.write("=" * 60 + "\n\n")
    fh.write(f"Distribution des classes :\n")
    fh.write(f"  Normal  (0) : {dist.get(0, 0):,}\n")
    fh.write(f"  Attaque (1) : {dist.get(1, 0):,}\n\n")
    fh.write(f"Features utilisées : {len(feat_cols)}\n")
    fh.write(f"  {', '.join(feat_cols)}\n\n")

    n_min = min(dist.get(0, 0), dist.get(1, 0))
    if n_min < 2 or len(np.unique(df['is_attack'])) < 2:
        msg = (f"Insuffisant : classe minoritaire n={n_min} "
               f"(besoin ≥2 exemples de chaque classe).")
        fh.write(f"Benchmark impossible : {msg}\n")
        print(f"  Benchmark impossible : {msg}")
    else:
        X = df[feat_cols].fillna(0).values
        y = df['is_attack'].values

        X_tr, X_te, y_tr, y_te = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        clf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
        clf.fit(X_tr, y_tr)
        y_pred = clf.predict(X_te)

        f1_w  = f1_score(y_te, y_pred, average='weighted', zero_division=0)
        f1_m  = f1_score(y_te, y_pred, average='macro',    zero_division=0)
        f1_0  = f1_score(y_te, y_pred, average=None,       zero_division=0)

        fh.write(f"RandomForest (100 arbres, test_size=0.20) :\n")
        fh.write(f"  F1 weighted     : {f1_w:.4f}\n")
        fh.write(f"  F1 macro        : {f1_m:.4f}\n")
        fh.write(f"  F1 classe 0     : {f1_0[0]:.4f}\n")
        fh.write(f"  F1 classe 1     : {f1_0[1]:.4f}\n\n")
        fh.write("Rapport détaillé :\n")
        fh.write(classification_report(y_te, y_pred,
                                       target_names=['Normal', 'Attaque'],
                                       zero_division=0))

        # Feature importance
        importances = clf.feature_importances_
        top_idx = np.argsort(importances)[::-1][:10]
        fh.write("\nTop 10 features importantes :\n")
        for rank, i in enumerate(top_idx, 1):
            fh.write(f"  {rank:2d}. {feat_cols[i]:<35} {importances[i]:.4f}\n")

        print(f"  F1 weighted = {f1_w:.4f}  |  F1 macro = {f1_m:.4f}")

print(f"  Écrit : {p_bench}")

# ══════════════════════════════════════════════════════════════
print()
print("=" * 60)
print("Rapports régénérés avec succès :")
print(f"  {OUT_DIR / 'lqs_report.txt'}")
print(f"  {OUT_DIR / 'lqs_distribution.png'}")
print(f"  {OUT_DIR / 'benchmark_f1.txt'}")
print("=" * 60)

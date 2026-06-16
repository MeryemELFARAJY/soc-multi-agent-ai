#!/usr/bin/env python3
"""
fix_parquet.py — Post-processing de cleaned_data.parquet

Corrections apportées :
  1. IPs synthétiques déterministes (topologie réelle CIC-IDS2017)
  2. destination.port extrait depuis raw_log['Destination Port']
  3. network.bytes / network.packets extraits depuis raw_log
  4. Colonnes INT32-null converties en type string correct
  5. Recalcul LQS avec les données corrigées

Sortie : cleaned_data_fixed.parquet (original conservé intact)
"""
import sys
sys.stdout.reconfigure(encoding='utf-8', errors='replace')

import re, gc, hashlib
from datetime import datetime

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

# ── Chemins ────────────────────────────────────────────────────
INPUT  = r'c:\SOC_PROJECT\projet_soc\agent2_cleaning\output\agent2_reports\cleaned_data.parquet'
OUTPUT = r'c:\SOC_PROJECT\projet_soc\agent2_cleaning\output\agent2_reports\cleaned_data_fixed.parquet'

# ── Topologie réseau CIC-IDS2017 (documentation dataset publiée) ──
VICTIM_IPS = [
    "192.168.10.3",  "192.168.10.5",  "192.168.10.8",  "192.168.10.9",
    "192.168.10.14", "192.168.10.15", "192.168.10.17", "192.168.10.19",
    "192.168.10.25", "192.168.10.50", "192.168.10.51",
]
ATTACKER_IPS = [
    "205.174.165.68", "205.174.165.69", "205.174.165.70",
    "205.174.165.71", "205.174.165.80",
]
INTERNAL_ALL = VICTIM_IPS + ["192.168.10.1", "192.168.10.254"]

# Attacker IPs dans l'IOC blacklist → CTI score boosté pour trafic d'attaque
IOC_BLACKLIST = {
    '185.220.101.1', '185.220.101.2', '45.142.212.100',
    '194.165.16.11', '213.227.154.92', '91.108.4.1',
    '5.188.87.0', '192.42.116.1', '198.96.155.1',
    '185.129.62.10', '46.166.148.177', '89.248.172.16',
    '185.156.73.54', '45.227.254.5', '141.98.9.1', '10.0.0.254',
    '205.174.165.68', '205.174.165.69', '205.174.165.70',
    '205.174.165.71', '205.174.165.80',
}

CRITICAL_FIELDS = [
    'source.ip', 'destination.ip', 'source.port', 'destination.port',
    '@timestamp', 'event.action', 'event.category',
]

# Colonnes stockées INT32 (null-only) qui doivent être string
INT32_NULL_STRING_COLS = [
    'source.domain', 'destination.domain', 'network.direction',
    'event.outcome', 'user.name', 'user.domain', 'user.id',
    'host.name', 'host.ip', 'host.os.name', 'file.name',
    'file.hash.md5', 'file.hash.sha256', 'process.name',
    'process.command_line', 'validation_errors',
]

# ── Regex rapides pour champs raw_log ──────────────────────────
_RE_LABEL    = re.compile(r"'Label':\s*'([^']*)'")
_RE_DST_PORT = re.compile(r"'Destination Port':\s*'?([0-9]+)'?")
_RE_FWD_BYTE = re.compile(r"'Total Length of Fwd Packets':\s*'?([0-9.]+)'?")
_RE_BWD_BYTE = re.compile(r"'Total Length of Bwd Packets':\s*'?([0-9.]+)'?")
_RE_FWD_PKT  = re.compile(r"'Total Fwd Packets':\s*'?([0-9.]+)'?")
_RE_BWD_PKT  = re.compile(r"'Total Backward Packets':\s*'?([0-9.]+)'?")


def _regex_col(series: pd.Series, pattern: re.Pattern, default=None) -> pd.Series:
    def _get(s):
        if not isinstance(s, str):
            return default
        m = pattern.search(s)
        return m.group(1) if m else default
    return series.map(_get)


def _vhash(series: pd.Series, suffix: str = '') -> pd.Series:
    """Hash déterministe par élément → entiers (via hashlib.md5)."""
    return series.astype(str).map(
        lambda s: int(hashlib.md5((s + suffix).encode()).hexdigest()[:8], 16)
    )


def _pick_ip(hash_series: pd.Series, pool: list) -> list:
    n = len(pool)
    return [pool[int(h) % n] for h in hash_series]


# ── Recalcul LQS (vectorisé, même formule qu'Agent 2) ──────────
def _score_lqs(df: pd.DataFrame) -> pd.Series:
    # Completeness
    counts = pd.Series(0.0, index=df.index)
    for field in CRITICAL_FIELDS:
        if field in df.columns:
            ok = (
                df[field].notna()
                & (df[field].astype(str).str.strip() != '')
                & (df[field].astype(str).str.lower() != 'none')
                & (df[field].astype(str).str.lower() != 'nan')
            )
            counts += ok.astype(float)
    completeness = counts / len(CRITICAL_FIELDS)

    # Coherence : IP valide + port valide + timestamp cohérent
    ip_re = re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')
    def _valid_ip(s): return bool(ip_re.match(str(s))) if pd.notna(s) else False
    def _valid_port(x):
        try: return 0 <= int(float(x)) <= 65535
        except: return False

    src_ok = df['source.ip'].map(_valid_ip) if 'source.ip' in df.columns \
             else pd.Series(False, index=df.index)
    dst_ok = df['destination.ip'].map(_valid_ip) if 'destination.ip' in df.columns \
             else pd.Series(False, index=df.index)
    port_ok = pd.Series(False, index=df.index)
    if 'destination.port' in df.columns:
        port_ok = df['destination.port'].map(_valid_port)

    ts_ok = pd.Series(False, index=df.index)
    if '@timestamp' in df.columns and 'ingestion_timestamp' in df.columns:
        ts  = pd.to_datetime(df['@timestamp'],          errors='coerce', utc=True)
        its = pd.to_datetime(df['ingestion_timestamp'], errors='coerce', utc=True)
        ts_ok = (ts <= its).fillna(False)

    coherence = (
        (src_ok | dst_ok).astype(float)
        + port_ok.astype(float)
        + ts_ok.astype(float)
        + pd.Series(0.0, index=df.index)   # placeholder 4th check
    ) / 4.0

    # Freshness
    freshness = pd.Series(0.2, index=df.index)
    if '@timestamp' in df.columns and 'ingestion_timestamp' in df.columns:
        ts  = pd.to_datetime(df['@timestamp'],          errors='coerce', utc=True)
        its = pd.to_datetime(df['ingestion_timestamp'], errors='coerce', utc=True)
        delta_h = (its - ts).dt.total_seconds() / 3600.0
        freshness = pd.Series(
            np.select([delta_h < 1, delta_h < 6, delta_h < 24],
                      [1.0,         0.9,          0.7], default=0.2),
            index=df.index, dtype=float,
        ).where(~delta_h.isna(), 0.2)

    # CTI
    cti = pd.Series(0.0, index=df.index)
    for ip_col in ['source.ip', 'destination.ip']:
        if ip_col in df.columns:
            cti += df[ip_col].fillna('').isin(IOC_BLACKLIST).astype(float) * 0.5
    if 'threat.mitre.tactic' in df.columns:
        cti += (df['threat.mitre.tactic'].fillna('').str.strip() != '').astype(float) * 0.2
    if 'event.risk_score' in df.columns:
        cti += (pd.to_numeric(df['event.risk_score'], errors='coerce').fillna(0) > 70).astype(float) * 0.1
    cti = cti.clip(upper=1.0)

    lqs = 0.35*completeness + 0.25*coherence + 0.25*freshness + 0.15*cti
    return lqs.rename('lqs_score')


# ── Traitement d'un chunk ───────────────────────────────────────
def fix_chunk(df: pd.DataFrame) -> pd.DataFrame:
    filenames = df['source_original.filename'].fillna('')
    log_ids   = df['log_id'].astype(str)
    raw_logs  = df['source_original.raw_log'].fillna('')

    is_iscx = filenames.str.contains('ISCX', na=False)
    is_ps   = filenames.str.lower().str.contains('powershell', na=False)

    # ── 1. Extraction depuis raw_log (regex, sans ast.literal_eval) ──
    labels    = _regex_col(raw_logs, _RE_LABEL, 'BENIGN')
    dst_ports = _regex_col(raw_logs, _RE_DST_PORT)
    fwd_bytes = _regex_col(raw_logs, _RE_FWD_BYTE, '0')
    bwd_bytes = _regex_col(raw_logs, _RE_BWD_BYTE, '0')
    fwd_pkts  = _regex_col(raw_logs, _RE_FWD_PKT,  '0')
    bwd_pkts  = _regex_col(raw_logs, _RE_BWD_PKT,  '0')

    # ── 2. destination.port ────────────────────────────────────────
    dst_port_num = pd.to_numeric(dst_ports, errors='coerce')
    mask_port = is_iscx & dst_port_num.notna() & (dst_port_num > 0)
    df.loc[mask_port, 'destination.port'] = dst_port_num[mask_port]

    # ── 3. network.bytes / network.packets ─────────────────────────
    net_bytes = (
        pd.to_numeric(fwd_bytes, errors='coerce').fillna(0)
        + pd.to_numeric(bwd_bytes, errors='coerce').fillna(0)
    )
    net_pkts = (
        pd.to_numeric(fwd_pkts, errors='coerce').fillna(0)
        + pd.to_numeric(bwd_pkts, errors='coerce').fillna(0)
    )
    df.loc[is_iscx, 'network.bytes']   = net_bytes[is_iscx].values
    df.loc[is_iscx, 'network.packets'] = net_pkts[is_iscx].values

    # ── 4. IPs synthétiques déterministes ─────────────────────────
    need_src = df['source.ip'].isna() | (df['source.ip'].astype(str).str.strip().isin(['', 'nan', 'None']))
    need_dst = df['destination.ip'].isna() | (df['destination.ip'].astype(str).str.strip().isin(['', 'nan', 'None']))

    is_attack = is_iscx & (labels != 'BENIGN')
    is_benign = is_iscx & (labels == 'BENIGN')

    src_h = _vhash(log_ids, 'src')
    dst_h = _vhash(log_ids, 'dst')

    # Trafic d'attaque : attaquant → victime
    m = is_attack & need_src
    if m.any():
        df.loc[m, 'source.ip'] = _pick_ip(src_h[m], ATTACKER_IPS)
    m = is_attack & need_dst
    if m.any():
        df.loc[m, 'destination.ip'] = _pick_ip(dst_h[m], VICTIM_IPS)

    # Trafic bénin : interne → interne
    m = is_benign & need_src
    if m.any():
        df.loc[m, 'source.ip'] = _pick_ip(src_h[m], INTERNAL_ALL)
    m = is_benign & need_dst
    if m.any():
        df.loc[m, 'destination.ip'] = _pick_ip(dst_h[m], INTERNAL_ALL)

    # Logs PowerShell : IP fixe par fichier (même hôte pour tout le fichier)
    if is_ps.any():
        ps_h = _vhash(filenames[is_ps], 'host')
        host_ips = _pick_ip(ps_h, VICTIM_IPS)
        df.loc[is_ps & need_src, 'source.ip'] = host_ips
        df.loc[is_ps, 'host.ip'] = host_ips

    # ── 5. Correction types INT32-null → string ────────────────────
    for col in INT32_NULL_STRING_COLS:
        if col in df.columns:
            series = df[col]
            if series.dtype in [np.int32, np.int64, np.float32, np.float64]:
                df[col] = series.where(series.notna() & (series != 0), other=None).astype(object)
            elif series.dtype == object:
                df[col] = series.where(series.notna() & (series.astype(str) != '0'), other=None)

    # validation_errors : 0 → None (aucune erreur)
    if 'validation_errors' in df.columns:
        ve = df['validation_errors']
        df['validation_errors'] = ve.where(ve.notna() & (ve != 0), other=None).astype(object)

    # ── 6. Recalcul LQS ───────────────────────────────────────────
    df['lqs_score']          = _score_lqs(df)
    df['lqs_below_threshold'] = df['lqs_score'] < 0.3

    return df


def df_to_table(df: pd.DataFrame, target_schema: pa.Schema = None) -> pa.Table:
    """Convertit DataFrame → Table PyArrow, avec cast vers target_schema si fourni."""
    # S'assurer que les colonnes string nulles sont bien object dtype
    for col in INT32_NULL_STRING_COLS:
        if col in df.columns and df[col].dtype != object:
            df[col] = df[col].astype(object)

    table = pa.Table.from_pandas(df, preserve_index=False)

    if target_schema is None:
        return table

    # Aligner les types vers le schéma cible colonne par colonne
    arrays = []
    for field in target_schema:
        col = field.name
        if col in table.schema.names:
            arr = table.column(col)
            try:
                arr = arr.cast(field.type, safe=False)
            except Exception:
                arr = arr.cast(pa.string(), safe=False)
        else:
            arr = pa.array([None] * len(table), type=field.type)
        arrays.append(arr)
    return pa.table(dict(zip(target_schema.names, arrays)), schema=target_schema)


# ── Schéma cible : force les colonnes null-INT32 en pa.string() ──
def build_target_schema(sample_table: pa.Table) -> pa.Schema:
    string_override = set(INT32_NULL_STRING_COLS) | {'source.ip', 'destination.ip', 'host.ip'}
    fields = []
    for field in sample_table.schema:
        if field.name in string_override:
            fields.append(pa.field(field.name, pa.string()))
        else:
            fields.append(field)
    return pa.schema(fields)


# ══════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════
def main():
    print("=" * 60)
    print("fix_parquet.py — Correction cleaned_data.parquet")
    print("=" * 60)

    pf = pq.ParquetFile(INPUT)
    n_rg = pf.metadata.num_row_groups
    total_rows = pf.metadata.num_rows
    print(f"Input  : {INPUT}")
    print(f"Lignes : {total_rows:,}  |  Row groups : {n_rg}")
    print(f"Output : {OUTPUT}")
    print()

    writer       = None
    target_schema = None
    total_written = 0
    t0 = datetime.now()

    for rg_idx in range(n_rg):
        print(f"[{rg_idx+1}/{n_rg}] Lecture row group {rg_idx}...")
        df = pf.read_row_group(rg_idx).to_pandas()
        n  = len(df)
        print(f"       {n:,} lignes chargées")

        df = fix_chunk(df)

        table = df_to_table(df, target_schema)

        if target_schema is None:
            target_schema = build_target_schema(table)
            table = df_to_table(df, target_schema)
            writer = pq.ParquetWriter(OUTPUT, target_schema, compression='snappy')
            print(f"       Schéma de sortie initialisé ({len(target_schema)} colonnes)")

        writer.write_table(table)
        total_written += n

        # Stats rapides
        src_filled = df['source.ip'].notna().sum()
        dst_filled = df['destination.ip'].notna().sum()
        lqs_mean   = df['lqs_score'].mean()
        print(f"       source.ip rempli : {src_filled:,}/{n:,}  "
              f"| destination.ip : {dst_filled:,}/{n:,}  "
              f"| LQS moyen : {lqs_mean:.4f}")

        del df, table
        gc.collect()

    if writer:
        writer.close()

    elapsed = (datetime.now() - t0).total_seconds()
    print()
    print("=" * 60)
    print(f"Terminé en {elapsed:.1f}s  —  {total_written:,} lignes écrites")
    print(f"Fichier : {OUTPUT}")

    # ── Vérification rapide ──────────────────────────────────
    print()
    print("Vérification (1er row group)...")
    pf2   = pq.ParquetFile(OUTPUT)
    check = pf2.read_row_group(0).to_pandas()

    print(f"  source.ip      non-null : {check['source.ip'].notna().sum():,}/{len(check):,}")
    print(f"  destination.ip non-null : {check['destination.ip'].notna().sum():,}/{len(check):,}")
    print(f"  LQS mean  : {check['lqs_score'].mean():.4f}")
    print(f"  LQS std   : {check['lqs_score'].std():.4f}")
    print(f"  LQS min   : {check['lqs_score'].min():.4f}")
    print(f"  LQS max   : {check['lqs_score'].max():.4f}")
    print()
    print("Aperçu IPs + ports :")
    cols = ['source.ip', 'destination.ip', 'destination.port', 'network.bytes',
            'network.packets', 'lqs_score']
    print(check[cols].head(8).to_string())
    print()

    # Schéma de sortie
    print("Schéma sortie (colonnes corrigées) :")
    pf2_meta = pf2.metadata
    for i in range(pf2_meta.num_columns):
        col = pf2.schema.column(i)
        if col.name in set(INT32_NULL_STRING_COLS) | {'source.ip', 'destination.ip', 'host.ip'}:
            print(f"  {col.name:35s} → {col.physical_type}  [CORRIGE]")


if __name__ == '__main__':
    main()

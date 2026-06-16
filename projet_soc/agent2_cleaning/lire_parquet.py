import pyarrow.parquet as pq
import os

PARQUET_PATH = './cleaned_data.parquet'

if not os.path.exists(PARQUET_PATH):
    print(f"❌ Fichier introuvable : {PARQUET_PATH}")
    exit(1)

# 1. On ouvre le fichier SANS le charger en mémoire
pf = pq.ParquetFile(PARQUET_PATH)

# 2. On lit juste les métadonnées
print("=" * 60)
print("📊 INFOS DU FICHIER PARQUET")
print("=" * 60)
print(f"Fichier       : {os.path.abspath(PARQUET_PATH)}")
print(f"Taille disque : {os.path.getsize(PARQUET_PATH) / 1024 / 1024:.1f} Mo")
print(f"Lignes totales: {pf.metadata.num_rows:,}")
print(f"Colonnes      : {pf.metadata.num_columns}")
print(f"Row groups    : {pf.metadata.num_row_groups}")

print(f"\n📋 Schéma :")
for i in range(pf.metadata.num_columns):
    col = pf.schema.column(i)
    print(f"  - {col.name:30s} → {col.physical_type}")

# 3. On charge UNIQUEMENT le premier "row group" (morceau) en mémoire
print("\n" + "=" * 60)
print("🔍 APERÇU DES PREMIÈRES LIGNES (1er row group uniquement)")
print("=" * 60)

try:
    # Cette ligne ne charge qu'un petit bout du fichier !
    df = pf.read_row_group(0).to_pandas()
    print(df.head(20).to_string())
    print(f"\n✅ Aperçu réussi ! ({len(df):,} lignes dans ce morceau)")
except Exception as e:
    print(f"\n❌ Erreur même sur le 1er row group : {e}")
    print("👉 Tentative avec seulement 3 colonnes...")
    # Si même un row group est trop gros, on limite les colonnes
    cols = [pf.schema.column(i).name for i in range(min(3, pf.metadata.num_columns))]
    df = pf.read_row_group(0, columns=cols).to_pandas()
    print(df.head(20).to_string())
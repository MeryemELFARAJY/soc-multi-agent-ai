"""
compact_parquet.py — Consolidation des micro-fichiers Parquet (Macro-Batch a la lecture)

PROBLEME RESOLU
===============
L'Agent 1 ecrit un fichier Parquet toutes les 50 000 lignes (micro-batch) pour proteger la RAM.
Sur 3,8 M de logs, cela produit 77 fichiers. A l'echelle (millions de logs/jour), ce "Small File
Problem" ralentit drastiquement la lecture par l'Agent 2 et les entrainements ML.
Ce script consolide ces micro-fichiers en un seul macro-fichier par jour.

PLANIFICATION AUTOMATIQUE
=========================

  Linux / macOS (Cron) — tous les jours a 02h00 :
    Editer le crontab avec : crontab -e
    Ajouter la ligne suivante (adapter les chemins) :
      0 2 * * * /chemin/vers/venv/bin/python /chemin/vers/agent1_ingestion/compact_parquet.py \
          --source output/agent1_parsed_kafka \
          --dest output/agent1_consolidated \
          >> /chemin/vers/agent1_ingestion/logs/compact_parquet.log 2>&1

  Windows (Task Scheduler via PowerShell) — tous les jours a 02h00 :
    $action = New-ScheduledTaskAction `
        -Execute "C:\\SOC_PROJECT\\projet_soc\\venv\\Scripts\\python.exe" `
        -Argument "C:\\SOC_PROJECT\\projet_soc\\agent1_ingestion\\compact_parquet.py --source output\\agent1_parsed_kafka --dest output\\agent1_consolidated" `
        -WorkingDirectory "C:\\SOC_PROJECT\\projet_soc\\agent1_ingestion"
    $trigger = New-ScheduledTaskTrigger -Daily -At 02:00
    Register-ScheduledTask -TaskName "SOC_CompactParquet" -Action $action -Trigger $trigger -RunLevel Highest

  Windows (Task Scheduler via schtasks.exe) :
    schtasks /Create /TN "SOC_CompactParquet" ^
        /TR "\"C:\\SOC_PROJECT\\projet_soc\\venv\\Scripts\\python.exe\" \"C:\\SOC_PROJECT\\projet_soc\\agent1_ingestion\\compact_parquet.py\" --source output\\agent1_parsed_kafka --dest output\\agent1_consolidated" ^
        /SC DAILY /ST 02:00 /RU SYSTEM /F

UTILISATION MANUELLE
====================
  # Mode production (ne traite que les jours passes)
  python compact_parquet.py

  # Mode force (traite aussi le jour en cours — tests uniquement)
  python compact_parquet.py --force

  # Mode dry-run (simule sans ecrire ni supprimer)
  python compact_parquet.py --dry-run

  # Chemins personnalises
  python compact_parquet.py --source output/agent1_parsed_kafka --dest output/agent1_consolidated
"""

import argparse
import logging
import os
import re
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import pyarrow as pa
import pyarrow.parquet as pq

# ── Fix encodage Windows (OBLIGATOIRE) ────────────────────────────────────────
# Sur Windows, la console utilise cp1252 par defaut et crash sur les caracteres
# UTF-8 (boites, fleches, accents). On force UTF-8 sur stdout et stderr.
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass  # Python < 3.7 ou flux non reconfigurable — on continue sans crash

# ── Constantes ────────────────────────────────────────────────────────────────

# Nom du fichier verrou qui empeche deux executions simultanees
LOCK_FILENAME = ".compact.lock"

# Regex stricte correspondant UNIQUEMENT au format genere par kafka_to_parquet.py :
# logs_YYYYMMDD_HHMMSS_ID.parquet   (ex: logs_20260507_160623_1.parquet)
FILENAME_REGEX = re.compile(r"^logs_(\d{8})_\d{6}_\d+\.parquet$")

# Parametres d'ecriture du fichier consolide
COMPRESSION    = "snappy"       # Meilleur compromis vitesse/taille pour Parquet
ROW_GROUP_SIZE = 100_000        # 100k lignes par row-group (optimal pour les lectures ML)


# ── Configuration du logging ──────────────────────────────────────────────────

def _setup_logging(log_dir: Path) -> logging.Logger:
    """
    Configure le logger avec deux handlers :
      - StreamHandler : sortie console en temps reel
      - FileHandler   : fichier de log persistent (UTF-8)
    """
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / "compact_parquet.log"

    fmt = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    logging.basicConfig(
        level=logging.INFO,
        format=fmt,
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler(str(log_path), encoding="utf-8", mode="a"),
        ],
    )
    return logging.getLogger("compact_parquet")


# ── Gestionnaire de verrou fichier ────────────────────────────────────────────

class LockFile:
    """
    Context manager qui cree un fichier .lock au debut et le supprime a la fin.

    Si le .lock existe deja au demarrage, leve LockAlreadyHeld sans rien modifier.
    Cela evite que deux executions du Cron se chevauchent et corrompent les donnees.

    Le fichier .lock contient le PID et l'horodatage pour faciliter le diagnostic
    en cas de crash (le .lock ne serait alors pas supprime automatiquement).
    """

    class LockAlreadyHeld(RuntimeError):
        """Levee quand le fichier .lock existe deja au demarrage."""
        pass

    def __init__(self, lock_path: Path, logger: logging.Logger, dry_run: bool = False):
        self.lock_path = lock_path
        self.logger    = logger
        self.dry_run   = dry_run  # En dry-run, on ne cree pas le .lock reel

    def __enter__(self) -> "LockFile":
        if self.dry_run:
            self.logger.info(f"[DRY-RUN] Verrou simule (aucun fichier cree) : {self.lock_path}")
            return self

        if self.lock_path.exists():
            # Lire le contenu pour aider au diagnostic
            try:
                existing = self.lock_path.read_text(encoding="utf-8").strip()
            except Exception:
                existing = "(contenu illisible)"
            raise LockFile.LockAlreadyHeld(
                f"Le fichier .lock existe deja : {self.lock_path}\n"
                f"Contenu : {existing}\n"
                "Un compactage est peut-etre en cours. "
                "Si le processus precedent a crash, supprimez le .lock manuellement."
            )

        # Creation du .lock avec PID et timestamp pour le diagnostic
        content = (
            f"pid={os.getpid()}\n"
            f"started={datetime.now(timezone.utc).isoformat()}\n"
        )
        self.lock_path.write_text(content, encoding="utf-8")
        self.logger.info(f"Verrou acquis : {self.lock_path} (pid={os.getpid()})")
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        # Suppression du .lock dans tous les cas (succes ou exception)
        if not self.dry_run:
            try:
                if self.lock_path.exists():
                    self.lock_path.unlink()
                    self.logger.info(f"Verrou libere : {self.lock_path}")
            except Exception as e:
                # Ne pas masquer l'exception originale — on logue juste l'avertissement
                self.logger.warning(f"Impossible de supprimer le verrou : {e}")
        return False  # On ne supprime pas les exceptions — le caller les gere


# ── Decouverte et groupement des fichiers ─────────────────────────────────────

def discover_and_group(source_dir: Path) -> Dict[str, List[Path]]:
    """
    Scanne source_dir et groupe les fichiers Parquet par date (YYYYMMDD).

    Seuls les fichiers correspondant EXACTEMENT au regex sont traites.
    Les autres (.gitkeep, fichiers .tmp, anciens formats) sont silencieusement ignores.

    Retourne un dict ordonne par date : { "20260507": [Path, ...], "20260508": [...] }
    Les fichiers de chaque groupe sont tries par nom (ordre chronologique de creation).
    """
    groups: Dict[str, List[Path]] = {}

    for entry in source_dir.iterdir():
        # On ne traite que les fichiers .parquet (pas les dossiers, .gitkeep, etc.)
        if not entry.is_file() or entry.suffix != ".parquet":
            continue

        match = FILENAME_REGEX.match(entry.name)
        if not match:
            # Format de nom non reconnu — on ignore sans bruit
            continue

        date_key = match.group(1)  # Extrait "YYYYMMDD" depuis le nom du fichier

        if date_key not in groups:
            groups[date_key] = []
        groups[date_key].append(entry)

    # Tri final : par date croissante, et par nom de fichier au sein de chaque groupe
    return {
        k: sorted(groups[k], key=lambda p: p.name)
        for k in sorted(groups)
    }


def _total_size_mb(paths: List[Path]) -> float:
    """Calcule la taille totale sur disque d'une liste de fichiers (en MB)."""
    total_bytes = sum(p.stat().st_size for p in paths if p.exists())
    return round(total_bytes / (1024 * 1024), 2)


# ── Lecture robuste d'un fichier Parquet ──────────────────────────────────────

def _read_parquet_safe(path: Path, logger: logging.Logger) -> Optional[pa.Table]:
    """
    Tente de lire un fichier Parquet avec PyArrow.

    En cas d'echec (fichier corrompu, tronque, permissions), logue l'erreur
    et retourne None — le script continue avec les autres fichiers du groupe
    plutot que de tout annuler.
    """
    try:
        return pq.read_table(str(path))
    except Exception as exc:
        logger.error(
            f"  Fichier ignore (corrompu ou illisible) : {path.name} "
            f"({type(exc).__name__}: {exc})"
        )
        return None


# ── Verification d'integrite du fichier consolide ─────────────────────────────

def _verify_output(output_path: Path, logger: logging.Logger) -> bool:
    """
    Verifie qu'un fichier Parquet nouvellement ecrit est valide et lisible.

    Deux niveaux de verification :
      1. Lecture des metadonnees (rapide, sans charger les donnees en RAM)
         -> Verifie que le footer Parquet est intact et que row_count > 0
      2. Lecture des 3 premieres lignes (verifie que les donnees sont decodables)
         -> Detecte les corruptions de colonnes que les metadonnees ne voient pas

    Retourne True si les deux verifications passent, False sinon.
    """
    try:
        # --- Niveau 1 : metadonnees ---
        meta = pq.read_metadata(str(output_path))
        if meta.num_rows == 0:
            logger.error(f"  Verification echouee : {output_path.name} contient 0 lignes")
            return False

        # --- Niveau 2 : echantillon de donnees ---
        pf = pq.ParquetFile(str(output_path))
        first_batch = next(pf.iter_batches(batch_size=3))
        if len(first_batch) == 0:
            logger.error(f"  Verification echouee : impossible de lire les donnees de {output_path.name}")
            return False

        size_mb = output_path.stat().st_size / (1024 * 1024)
        logger.info(
            f"  Verification OK : {output_path.name} | "
            f"{meta.num_rows:,} lignes | "
            f"{meta.num_row_groups} row-groups | "
            f"{size_mb:.1f} MB"
        )
        return True

    except Exception as exc:
        logger.error(
            f"  Verification echouee pour {output_path.name} : "
            f"{type(exc).__name__}: {exc}"
        )
        return False


# ── Compactage d'un groupe de fichiers (un jour) ──────────────────────────────

def compact_date_group(
    date_key: str,
    source_files: List[Path],
    dest_dir: Path,
    logger: logging.Logger,
    dry_run: bool = False,
) -> Tuple[bool, int, int]:
    """
    Consolide tous les micro-fichiers d'une meme date en un seul macro-fichier.

    Pipeline :
      1. Lecture individuelle de chaque fichier source (robuste : ignore les corrompus)
      2. Concatenation PyArrow (sans Pandas, econome en RAM)
      3. Ecriture atomique via un fichier .tmp (evite les corruptions en cas de crash)
      4. Verification d'integrite (metadonnees + echantillon)
      5. Suppression des fichiers sources UNIQUEMENT si toutes les etapes precedentes reussissent

    GARANTIE DE ROLLBACK :
      Si une des etapes 2-4 echoue, AUCUN fichier source n'est supprime.
      Les donnees originales sont toujours preservees en cas d'erreur.

    Retourne : (success: bool, rows_written: int, files_deleted: int)
    """
    output_filename = f"logs_{date_key}.parquet"
    output_path     = dest_dir / output_filename
    size_mb         = _total_size_mb(source_files)

    logger.info(
        f"[{date_key}] Compactage de {len(source_files)} fichiers -> "
        f"{output_filename} (taille source totale : {size_mb} MB)"
    )

    # ── Mode dry-run : simulation sans I/O ───────────────────────────────────
    if dry_run:
        simulated_rows = 0
        for path in source_files:
            try:
                # Lecture des metadonnees seules (tres rapide, pas de lecture de donnees)
                simulated_rows += pq.read_metadata(str(path)).num_rows
            except Exception:
                pass  # Fichier corrompu — on compte 0 pour lui en dry-run
        logger.info(
            f"  [DRY-RUN] Simule : {simulated_rows:,} lignes | "
            f"{len(source_files)} fichiers source seraient supprimes apres succes"
        )
        return True, simulated_rows, 0

    # ── Etape 1 : Lecture de chaque fichier source ────────────────────────────
    tables: List[pa.Table] = []
    skipped_count = 0

    for path in source_files:
        table = _read_parquet_safe(path, logger)
        if table is not None:
            tables.append(table)
        else:
            skipped_count += 1

    # Si tous les fichiers du groupe sont illisibles, il n'y a rien a ecrire
    if not tables:
        logger.error(
            f"[{date_key}] Groupe annule : aucun fichier lisible "
            f"({skipped_count} fichier(s) corrompu(s))"
        )
        return False, 0, 0

    if skipped_count > 0:
        logger.warning(
            f"[{date_key}] {skipped_count} fichier(s) corrompu(s) ignore(s) "
            f"sur {len(source_files)} — le fichier consolide sera incomplet"
        )

    # ── Etape 2 : Concatenation PyArrow (sans Pandas) ─────────────────────────
    # pa.concat_tables() travaille directement sur les buffers Arrow sans copie.
    # Tous les fichiers venant du meme ParquetWriter (meme schema ECS), on ne
    # force pas la promotion de schema (evite une passe supplementaire en memoire).
    try:
        combined = pa.concat_tables(tables)
    except Exception as exc:
        logger.error(
            f"[{date_key}] Echec de la concatenation PyArrow : "
            f"{type(exc).__name__}: {exc}"
        )
        # Pas de fichier ecrit -> pas de rollback necessaire
        return False, 0, 0
    finally:
        # Liberation explicite des tables intermediaires pour alleger la RAM
        del tables

    rows_written = combined.num_rows
    logger.info(
        f"  Concatenation OK : {rows_written:,} lignes | "
        f"{combined.num_columns} colonnes"
    )

    # ── Etape 3 : Ecriture atomique via fichier temporaire ────────────────────
    # On ecrit dans un .tmp d'abord. Si l'ecriture est interrompue (crash, disque
    # plein), le fichier final n'est jamais cree et les sources restent intactes.
    output_path_tmp = output_path.with_suffix(".parquet.tmp")

    try:
        pq.write_table(
            combined,
            str(output_path_tmp),
            compression=COMPRESSION,
            row_group_size=ROW_GROUP_SIZE,
        )
    except Exception as exc:
        logger.error(
            f"[{date_key}] Echec d'ecriture du fichier consolide : "
            f"{type(exc).__name__}: {exc}"
        )
        # Rollback : supprimer le .tmp partiel pour eviter de laisser un fichier brise
        if output_path_tmp.exists():
            try:
                output_path_tmp.unlink()
                logger.info(f"  Rollback : fichier .tmp partiel supprime ({output_path_tmp.name})")
            except Exception:
                pass
        # IMPORTANT : les fichiers sources ne sont PAS supprimes
        return False, 0, 0
    finally:
        del combined  # Liberation de la memoire (plusieurs centaines de MB potentiels)

    # ── Etape 4 : Verification d'integrite avant de valider ───────────────────
    if not _verify_output(output_path_tmp, logger):
        # Le fichier produit est invalide : on annule proprement
        try:
            output_path_tmp.unlink()
            logger.info(f"  Rollback : {output_path_tmp.name} supprime (verification echouee)")
        except Exception:
            pass
        # Les fichiers sources sont preserves
        return False, 0, 0

    # ── Promotion atomique : .tmp -> fichier definitif ─────────────────────────
    # Path.replace() est atomique sur la plupart des systemes de fichiers.
    # Si un fichier consolide existait deja (re-execution), il est ecrase proprement.
    try:
        output_path_tmp.replace(output_path)
        logger.info(f"  Fichier consolide valide : {output_path.name}")
    except Exception as exc:
        logger.error(
            f"[{date_key}] Echec de la promotion .tmp -> .parquet : "
            f"{type(exc).__name__}: {exc}"
        )
        return False, 0, 0

    # ── Etape 5 : Suppression des fichiers sources (uniquement apres succes) ───
    # REGLE D'OR : on ne supprime que les fichiers qui correspondent au regex
    # (double verification de securite — evite de supprimer des fichiers inconnus).
    deleted_count = 0
    for path in source_files:
        if not FILENAME_REGEX.match(path.name):
            # Ne devrait jamais arriver, mais on ne prend pas de risque
            logger.warning(f"  Fichier ignore pour suppression (nom non conforme) : {path.name}")
            continue
        try:
            path.unlink()
            deleted_count += 1
        except Exception as exc:
            # La suppression echoue (permissions ?) — ce n'est pas critique :
            # le fichier consolide est valide et sera relu correctement.
            logger.warning(f"  Impossible de supprimer {path.name} : {exc}")

    logger.info(
        f"[{date_key}] Succes : {rows_written:,} lignes ecrites | "
        f"{deleted_count}/{len(source_files)} fichiers sources supprimes"
    )

    return True, rows_written, deleted_count


# ── Boucle principale ─────────────────────────────────────────────────────────

def run(
    source_dir: Path,
    dest_dir: Path,
    force: bool,
    dry_run: bool,
    logger: logging.Logger,
) -> None:
    """
    Orchestre le compactage de tous les groupes de dates eligibles.

    Parametres :
      force   : si True, traite aussi la date du jour (risque d'ecriture concurrente)
      dry_run : si True, simule sans aucune modification du disque
    """
    today = date.today().strftime("%Y%m%d")

    # Validation du dossier source
    if not source_dir.exists():
        logger.error(f"Dossier source introuvable : {source_dir}")
        sys.exit(1)

    # Creation du dossier de destination si necessaire (sauf en dry-run)
    if not dry_run:
        dest_dir.mkdir(parents=True, exist_ok=True)

    # ── Decouverte et filtrage des groupes ────────────────────────────────────
    all_groups = discover_and_group(source_dir)

    if not all_groups:
        logger.info("Aucun fichier Parquet a compacter dans le dossier source.")
        return

    # Exclusion de la date du jour par defaut (l'Agent 1 pourrait y ecrire en ce moment)
    if not force and today in all_groups:
        logger.info(
            f"Date du jour ({today}) exclue du compactage "
            "(fichiers peut-etre en cours d'ecriture par l'Agent 1). "
            "Utilisez --force pour forcer le traitement."
        )
        del all_groups[today]

    if not all_groups:
        logger.info("Aucun groupe de dates passe a traiter (seulement la date du jour disponible).")
        return

    logger.info(
        f"Groupes eligibles : {list(all_groups.keys())} "
        f"({'simulation' if dry_run else 'production'})"
    )

    # ── Acquisition du verrou et traitement ───────────────────────────────────
    lock_path = dest_dir / LOCK_FILENAME
    stats = {
        "groups_success": 0,
        "groups_failed":  0,
        "total_rows":     0,
        "total_deleted":  0,
    }

    try:
        with LockFile(lock_path, logger, dry_run=dry_run):
            for date_key, files in all_groups.items():
                ok, rows, deleted = compact_date_group(
                    date_key=date_key,
                    source_files=files,
                    dest_dir=dest_dir,
                    logger=logger,
                    dry_run=dry_run,
                )
                if ok:
                    stats["groups_success"] += 1
                    stats["total_rows"]     += rows
                    stats["total_deleted"]  += deleted
                else:
                    stats["groups_failed"] += 1

    except LockFile.LockAlreadyHeld as exc:
        # Un autre processus tourne deja — on s'arrete proprement sans modifier quoi que ce soit
        logger.warning(f"Compactage annule (verrou actif) :\n{exc}")
        sys.exit(2)

    # ── Rapport final ─────────────────────────────────────────────────────────
    mode_label = "[DRY-RUN] " if dry_run else ""
    logger.info("=" * 60)
    logger.info(f"{mode_label}RAPPORT DE COMPACTAGE")
    logger.info(f"  Groupes traites avec succes : {stats['groups_success']}")
    logger.info(f"  Groupes en echec            : {stats['groups_failed']}")
    logger.info(f"  Total lignes consolidees    : {stats['total_rows']:,}")
    logger.info(f"  Fichiers sources supprimes  : {stats['total_deleted']}")
    if dry_run:
        logger.info("  Aucune modification reelle effectuee (mode dry-run)")
    logger.info("=" * 60)

    # Code de retour non-zero si au moins un groupe a echoue (utile pour le Cron)
    if stats["groups_failed"] > 0:
        sys.exit(1)


# ── Interface en ligne de commande ────────────────────────────────────────────

def _parse_args() -> argparse.Namespace:
    """Definit et parse les arguments CLI."""
    # Chemins par defaut relatifs au repertoire du script
    script_dir = Path(__file__).parent

    ap = argparse.ArgumentParser(
        description=(
            "Consolide les micro-fichiers Parquet de l'Agent 1 "
            "en macro-fichiers journaliers (un fichier par jour)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
exemples :
  python compact_parquet.py                         # production (jours passes)
  python compact_parquet.py --force                 # inclut le jour en cours
  python compact_parquet.py --dry-run               # simulation sans modification
  python compact_parquet.py --source /chemin/autre  # dossier source personnalise
        """,
    )
    ap.add_argument(
        "--source",
        type=Path,
        default=script_dir / "output" / "agent1_parsed_kafka",
        metavar="DIR",
        help="Dossier source contenant les micro-fichiers (default: output/agent1_parsed_kafka)",
    )
    ap.add_argument(
        "--dest",
        type=Path,
        default=script_dir / "output" / "agent1_consolidated",
        metavar="DIR",
        help="Dossier de sortie pour les macro-fichiers (default: output/agent1_consolidated)",
    )
    ap.add_argument(
        "--force",
        action="store_true",
        help=(
            "Traiter aussi les fichiers de la date du jour. "
            "ATTENTION : risque de conflit si l'Agent 1 ecrit en meme temps."
        ),
    )
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="Simuler le compactage sans ecrire ni supprimer aucun fichier.",
    )
    return ap.parse_args()


# ── Point d'entree ────────────────────────────────────────────────────────────

if __name__ == "__main__":
    args   = _parse_args()
    logger = _setup_logging(Path(__file__).parent / "logs")

    logger.info("=" * 60)
    logger.info("COMPACT PARQUET - Demarrage")
    logger.info(f"  Source  : {args.source.resolve()}")
    logger.info(f"  Dest    : {args.dest.resolve()}")
    logger.info(f"  Force   : {args.force}")
    logger.info(f"  Dry-run : {args.dry_run}")
    logger.info("=" * 60)

    run(
        source_dir=args.source.resolve(),
        dest_dir=args.dest.resolve(),
        force=args.force,
        dry_run=args.dry_run,
        logger=logger,
    )

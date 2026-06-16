"""
kafka_to_parquet.py — Exporteur Kafka → Parquet + Rapport de Conformité ECS (Phase 2)

Consomme soc.parsed.ecs (et soc.parsing.errors pour le comptage).
  - Accumule les records ECS avec Pandas-compatible via ParquetWriter
  - Flush vers Parquet Snappy toutes les FLUSH_EVERY lignes (ou à l'arrêt)
  - Sortie : output/agent1_parsed_kafka/  (n'écrase pas agent1_parsed/)
  - Génère ecs_compliance_report.txt à la fin
"""

import argparse
import os
import sys
import json
import logging
from collections import Counter
from datetime import datetime, timezone
from typing import Dict, List, Tuple

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from kafka import KafkaConsumer
from kafka.errors import NoBrokersAvailable
from utils.parquet_writer import ParquetWriter, ECS_SCHEMA

# ── Logging ───────────────────────────────────────────────────
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')
log_dir = os.path.join(BASE_DIR, "logs")
os.makedirs(log_dir, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(os.path.join(log_dir, "kafka_to_parquet.log"), mode="a"),
    ],
)
logger = logging.getLogger("kafka_to_parquet")

# ── Configuration ─────────────────────────────────────────────
BOOTSTRAP_SERVERS = "localhost:9092"
ECS_TOPIC    = "soc.parsed.ecs"
ERROR_TOPIC  = "soc.parsing.errors"
GROUP_ID     = "soc-parquet-exporter"

OUTPUT_DIR   = os.path.join(BASE_DIR, "output", "agent1_parsed_kafka")
FLUSH_EVERY  = 50_000  # 1 fichier Parquet par 50 000 lignes (évite des milliers de petits fichiers)
IDLE_TIMEOUT = 30      # Secondes sans message avant arrêt automatique (consumer_timeout_ms)

# Ensemble des champs du schéma ECS (pour le calcul de conformité)
ECS_REQUIRED_FIELDS = {f.name for f in ECS_SCHEMA if not f.nullable}
ECS_ALL_FIELDS      = {f.name for f in ECS_SCHEMA}


# ── Métriques en streaming (sans garder tous les records en mémoire) ──

class StreamingMetrics:
    """Accumule les métriques ECS sans stocker tous les records en RAM."""

    def __init__(self):
        self.total_ecs         = 0
        self.validation_passed = 0
        self.mitre_counter     = Counter()
        self.source_counter    = Counter()
        self.error_count       = 0

    def ingest(self, record: Dict) -> None:
        self.total_ecs += 1

        if record.get("validation_passed", False):
            self.validation_passed += 1

        # Extraction des MITRE tactics (liste ou chaîne sérialisée)
        threat = record.get("threat", {})
        if isinstance(threat, dict):
            mitre = threat.get("mitre", {})
            if isinstance(mitre, dict):
                tactics = mitre.get("tactic", [])
                if isinstance(tactics, list):
                    self.mitre_counter.update(t for t in tactics if t)
                elif isinstance(tactics, str) and tactics:
                    # Format sérialisé : "['Initial Access', 'Execution']"
                    cleaned = tactics.strip("[]").replace("'", "").replace('"', "")
                    self.mitre_counter.update(
                        t.strip() for t in cleaned.split(",") if t.strip()
                    )

        # Comptage par source
        tool = record.get("source_original", {})
        if isinstance(tool, dict):
            self.source_counter[tool.get("tool", "unknown")] += 1

    def compliance_rate(self) -> float:
        if self.total_ecs == 0:
            return 0.0
        return round(self.validation_passed / self.total_ecs * 100, 2)

    def top_tactics(self, n: int = 5) -> List[Tuple[str, int]]:
        return self.mitre_counter.most_common(n)


# ── Rapport de conformité ─────────────────────────────────────

def generate_compliance_report(metrics: StreamingMetrics, output_dir: str) -> str:
    report_path = os.path.join(output_dir, "ecs_compliance_report.txt")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

    top_tactics = metrics.top_tactics(5)

    lines = [
        "=" * 65,
        "  RAPPORT DE CONFORMITÉ ECS — SOC PIPELINE KAFKA (Phase 2)",
        f"  Généré le : {now}",
        "=" * 65,
        "",
        "┌─ MÉTRIQUES GLOBALES ──────────────────────────────────────",
        f"│  Total logs ingérés via Kafka           : {metrics.total_ecs:>10,}",
        f"│  Logs avec validation_passed = True     : {metrics.validation_passed:>10,}",
        f"│  Taux de conformité ECS                 : {metrics.compliance_rate():>9.2f}%",
        f"│  (Schéma de référence : parquet_writer.py — {len(ECS_ALL_FIELDS)} champs)",
        f"│  Erreurs de parsing (soc.parsing.errors): {metrics.error_count:>10,}",
        "└───────────────────────────────────────────────────────────",
        "",
        "┌─ TOP 5 DES MITRE ATT&CK TACTICS DÉTECTÉES ───────────────",
    ]

    if top_tactics:
        for rank, (tactic, count) in enumerate(top_tactics, 1):
            pct = count / max(metrics.total_ecs, 1) * 100
            lines.append(f"│  {rank}. {tactic:<38} {count:>6,}  ({pct:.1f}%)")
    else:
        lines.append("│  Aucune tactic MITRE détectée.")

    lines.append("└───────────────────────────────────────────────────────────")

    if metrics.source_counter:
        lines += [
            "",
            "┌─ RÉPARTITION PAR SOURCE ──────────────────────────────────",
        ]
        for source, count in sorted(metrics.source_counter.items(),
                                    key=lambda x: -x[1]):
            pct = count / max(metrics.total_ecs, 1) * 100
            lines.append(f"│  {source:<38} {count:>6,}  ({pct:.1f}%)")
        lines.append("└───────────────────────────────────────────────────────────")

    lines += [
        "",
        f"  Schéma ECS : {len(ECS_ALL_FIELDS)} champs | Requis : {len(ECS_REQUIRED_FIELDS)}",
        f"  Sortie Parquet : {output_dir}",
        "",
        "=" * 65,
        "  FIN DU RAPPORT",
        "=" * 65,
    ]

    report_text = "\n".join(lines)

    with open(report_path, "w", encoding="utf-8") as f:
        f.write(report_text)

    logger.info(f"Rapport sauvegarde : {report_path}")
    return report_path


# ── Reset des offsets ─────────────────────────────────────────

def _reset_consumer_offsets(consumer: KafkaConsumer) -> None:
    """
    Rembobine tous les offsets du consumer group au début (offset 0).
    Nécessite un poll() préalable pour déclencher l'assignation des partitions.
    """
    consumer.poll(timeout_ms=3000)
    partitions = consumer.assignment()
    if partitions:
        consumer.seek_to_beginning(*partitions)
        logger.info(f"[RESET] Offsets remis à 0 sur {len(partitions)} partition(s) : {partitions}")
    else:
        logger.warning("[RESET] Aucune partition assignée — le topic est peut-être vide.")


# ── Boucle principale ─────────────────────────────────────────

def run_exporter(reset: bool = False, max_records: int = 0) -> None:
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    logger.info("=" * 60)
    logger.info("KAFKA -> PARQUET EXPORTER — Demarrage")
    logger.info(f"  Topics    : {ECS_TOPIC}, {ERROR_TOPIC}")
    logger.info(f"  Sortie    : {OUTPUT_DIR}")
    logger.info(f"  Flush     : toutes les {FLUSH_EVERY:,} lignes")
    if max_records:
        logger.info(f"  Limite    : {max_records:,} records max")
    logger.info(f"  Idle stop : après {IDLE_TIMEOUT}s sans message")
    logger.info("=" * 60)

    writer = ParquetWriter(
        output_path=OUTPUT_DIR,
        compression="snappy",
        row_group_size=FLUSH_EVERY,
    )

    metrics = StreamingMetrics()

    try:
        consumer = KafkaConsumer(
            ECS_TOPIC,
            ERROR_TOPIC,
            bootstrap_servers=BOOTSTRAP_SERVERS,
            api_version=(2, 6, 0),          # Fix "Invalid file descriptor: -1" sur Python 3.12+
            group_id=GROUP_ID,
            auto_offset_reset="earliest",
            enable_auto_commit=False,
            value_deserializer=lambda v: json.loads(v.decode("utf-8")),
            key_deserializer=lambda k: k.decode("utf-8") if k else "unknown",
            consumer_timeout_ms=IDLE_TIMEOUT * 1000,
            max_poll_records=500,
            session_timeout_ms=45000,
            heartbeat_interval_ms=10000,
        )
    except NoBrokersAvailable:
        logger.error(
            f"Impossible de se connecter à Kafka ({BOOTSTRAP_SERVERS}). "
            "Vérifiez que le cluster est démarré."
        )
        raise

    if reset:
        logger.info("[RESET] Rembobinage des offsets demandé.")
        _reset_consumer_offsets(consumer)

    records_since_flush = 0

    try:
        for msg in consumer:
            try:
                # ── Comptage des erreurs ──────────────────────────
                if msg.topic == ERROR_TOPIC:
                    metrics.error_count += 1
                    consumer.commit()
                    continue

                # ── Traitement du record ECS ──────────────────────
                ecs_record = msg.value
                if not isinstance(ecs_record, dict):
                    logger.warning(f"Record non-dict ignoré : {type(ecs_record)}")
                    consumer.commit()
                    continue

                writer.add_record(ecs_record)
                metrics.ingest(ecs_record)
                records_since_flush += 1

                # ── Limite max_records ────────────────────────────
                if max_records and metrics.total_ecs >= max_records:
                    logger.info(f"Limite de {max_records:,} records atteinte — arrêt.")
                    consumer.commit()
                    break

                # ── Flush périodique ──────────────────────────────
                if records_since_flush >= FLUSH_EVERY:
                    filepath = writer.flush()
                    if filepath:
                        logger.info(
                            f"Parquet flush -> {os.path.basename(filepath)} "
                            f"| Total ECS : {metrics.total_ecs:,}"
                        )
                    records_since_flush = 0

                consumer.commit()

            except Exception as e:
                logger.error(
                    f"Erreur traitement [topic={msg.topic} offset={msg.offset}]: "
                    f"{type(e).__name__}: {e}"
                )
                try:
                    consumer.commit()
                except Exception:
                    pass

    except StopIteration:
        logger.info(
            f"Flux épuisé après {IDLE_TIMEOUT}s d'inactivité. "
            f"Total ECS reçus : {metrics.total_ecs:,}"
        )
    except KeyboardInterrupt:
        logger.info(f"Arrêt manuel. Total ECS reçus : {metrics.total_ecs:,}")
    except Exception as fatal:
        logger.critical(f"Erreur fatale : {fatal}", exc_info=True)
    finally:
        # ── Flush final ───────────────────────────────────────────
        filepath = writer.flush()
        if filepath:
            logger.info(f"Flush final -> {os.path.basename(filepath)}")

        writer.close()

        try:
            consumer.close()
        except Exception:
            pass

        # ── Rapport de conformité ─────────────────────────────────
        generate_compliance_report(metrics, OUTPUT_DIR)

        writer_stats = writer.get_statistics()
        logger.info("=" * 60)
        logger.info("EXPORT TERMINÉ")
        logger.info(f"  Fichiers Parquet créés : {writer_stats['files_created']}")
        logger.info(f"  Records écrits         : {writer_stats['total_records_written']:,}")
        logger.info(f"  Compression            : {writer_stats['compression']}")
        logger.info(f"  Répertoire sortie      : {writer_stats['output_path']}")
        logger.info("=" * 60)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(
        description="SOC Kafka -> Parquet Exporter — Consumer soc.parsed.ecs"
    )
    ap.add_argument(
        "--reset",
        action="store_true",
        help="Remet les offsets du consumer group a zero avant de consommer "
             "(utile apres suppression des fichiers Parquet).",
    )
    ap.add_argument(
        "--max-records",
        type=int,
        default=0,
        metavar="N",
        help="Stoppe apres N records ECS traites (0 = illimite).",
    )
    args = ap.parse_args()
    run_exporter(reset=args.reset, max_records=args.max_records)

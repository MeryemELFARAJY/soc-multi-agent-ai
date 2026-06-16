"""
kafka_raw_producer.py — Producteur Kafka brut (Phase 2 - SOC Pipeline)

Scanne datas/, lit chaque fichier via les utilitaires existants et publie
chaque enregistrement brut dans le topic soc.raw.logs.
Clé Kafka = nom de la source (ex: "dark_web") pour le partitionnement.
"""

import os
import sys
import json
import logging
from pathlib import Path
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from kafka import KafkaProducer
from kafka.errors import KafkaError, NoBrokersAvailable
from utils.file_discovery import FileDiscovery, FileReader

# ── Logging ───────────────────────────────────────────────────
log_dir = os.path.join(BASE_DIR, "logs")
os.makedirs(log_dir, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(os.path.join(log_dir, "kafka_producer.log"), mode="a"),
    ],
)
logger = logging.getLogger("kafka_raw_producer")

# ── Configuration ─────────────────────────────────────────────
BOOTSTRAP_SERVERS = "localhost:9092"
RAW_TOPIC = "soc.raw.logs"
DATA_DIR = os.path.join(BASE_DIR, "datas")

# Mapping nom de répertoire -> clé source Kafka (identique à main_agent.py)
DIR_TO_SOURCE_KEY = {
    "dark_web":   "dark_web",
    "breach_db":  "breach_db",
    "cti":        "cti",
    "siem":       "siem",
    "edr-ids":    "edr_ids",
    "edr_ids":    "edr_ids",
    "edr - ids":  "edr_ids",
    "logrhythm":  "logrhythm",
}


def _normalize_dir_name(raw_dir: str) -> str:
    """Normalise le nom de répertoire vers une clé source lisible."""
    return raw_dir.lower().strip().replace(" ", "_").replace("-", "_")


def _get_source_key(dir_name: str) -> str:
    normalized = dir_name.lower().strip()
    key = DIR_TO_SOURCE_KEY.get(normalized)
    if not key:
        key = DIR_TO_SOURCE_KEY.get(_normalize_dir_name(normalized), normalized)
    return key


def _delivery_report(record_metadata):
    """Callback appelé après confirmation du broker."""
    logger.debug(
        f"Livré -> topic={record_metadata.topic} "
        f"partition={record_metadata.partition} "
        f"offset={record_metadata.offset}"
    )


def _build_producer() -> KafkaProducer:
    return KafkaProducer(
        bootstrap_servers=BOOTSTRAP_SERVERS,
        api_version=(2, 6, 0),          # Fix "Invalid file descriptor: -1" sur Python 3.12+
        value_serializer=lambda v: json.dumps(v, default=str, ensure_ascii=False).encode("utf-8"),
        key_serializer=lambda k: k.encode("utf-8") if isinstance(k, str) else k,
        acks="all",
        retries=5,
        retry_backoff_ms=200,
        linger_ms=10,
        batch_size=32768,
        max_request_size=2097152,
        compression_type="gzip",
        request_timeout_ms=30000,
    )


def run_producer() -> dict:
    stats = {
        "total_sent": 0,
        "total_errors": 0,
        "files_processed": 0,
        "sources": {},
        "started_at": datetime.utcnow().isoformat() + "Z",
    }

    logger.info("=" * 60)
    logger.info("KAFKA RAW PRODUCER — Publication des logs bruts")
    logger.info(f"Topic cible : {RAW_TOPIC}")
    logger.info(f"Répertoire source : {DATA_DIR}")
    logger.info("=" * 60)

    try:
        producer = _build_producer()
    except NoBrokersAvailable:
        logger.error(
            f"Impossible de se connecter à Kafka ({BOOTSTRAP_SERVERS}). "
            "Assurez-vous que Kafka est démarré avec start_kafka.ps1"
        )
        raise

    try:
        discovery = FileDiscovery(base_path=DATA_DIR)
        all_files = discovery.discover_all()
        reader = FileReader()

        if not all_files:
            logger.warning(f"Aucun fichier trouvé dans {DATA_DIR}")
            return stats

        logger.info(f"Répertoires découverts : {list(all_files.keys())}")

        for dir_name, files in all_files.items():
            source_key = _get_source_key(dir_name)
            stats["sources"].setdefault(source_key, {"sent": 0, "errors": 0, "files": 0})
            logger.info(f"Source [{source_key}] — {len(files)} fichier(s)")

            for file_info in files:
                file_sent = 0
                file_errors = 0

                try:
                    for raw_record in reader.read_file(file_info):
                        try:
                            future = producer.send(
                                RAW_TOPIC,
                                key=source_key,
                                value=raw_record,
                                headers=[
                                    ("source_file",   file_info.path.name.encode("utf-8")),
                                    ("source_format", file_info.extension.encode("utf-8")),
                                    ("source_dir",    dir_name.encode("utf-8")),
                                    ("source_key",    source_key.encode("utf-8")),
                                ],
                            )
                            future.add_callback(_delivery_report)
                            file_sent += 1

                        except KafkaError as ke:
                            file_errors += 1
                            logger.error(f"  KafkaError [{file_info.path.name}]: {ke}")
                        except Exception as e:
                            file_errors += 1
                            logger.error(f"  Erreur sérialisation [{file_info.path.name}]: {e}")

                    # Flush périodique pour éviter backpressure
                    producer.flush(timeout=15)

                except Exception as e:
                    logger.error(f"  Erreur lecture fichier [{file_info.path.name}]: {e}")
                    file_errors += 1

                stats["sources"][source_key]["sent"] += file_sent
                stats["sources"][source_key]["errors"] += file_errors
                stats["sources"][source_key]["files"] += 1
                stats["total_sent"] += file_sent
                stats["total_errors"] += file_errors
                stats["files_processed"] += 1

                logger.info(
                    f"  [{source_key}] {file_info.path.name} -> "
                    f"{file_sent} envoyés, {file_errors} erreurs"
                )

        # Flush final — garantit que tous les messages sont livrés
        producer.flush(timeout=60)
        logger.info("Flush final terminé.")

    finally:
        producer.close()

    stats["finished_at"] = datetime.utcnow().isoformat() + "Z"
    logger.info("=" * 60)
    logger.info(f"TERMINÉ — {stats['total_sent']:,} messages envoyés dans {RAW_TOPIC}")
    logger.info(f"Erreurs : {stats['total_errors']}")
    logger.info(f"Détail par source : {stats['sources']}")
    logger.info("=" * 60)
    return stats


if __name__ == "__main__":
    run_producer()

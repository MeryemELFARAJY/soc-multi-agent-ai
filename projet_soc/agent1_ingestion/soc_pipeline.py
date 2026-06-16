"""
soc_pipeline.py — Pipeline ECS Event-Driven (Phase 2 - SOC Pipeline)

Consommateur Kafka (soc.raw.logs) → Parsers ECS → soc.parsed.ecs
  - Lit les messages bruts depuis soc.raw.logs
  - Sélectionne le parser existant via la clé Kafka (source)
  - Applique la même chaîne de traitement que BaseParser.parse_file() :
      parse_record() → timestamp → validation → source_original → enrichissement → dedup
  - Publie le record ECS dans soc.parsed.ecs
  - En cas d'erreur : publie dans soc.parsing.errors (sans crasher)
"""

import argparse
import os
import sys
import json
import logging
from datetime import datetime, timezone
from typing import Dict, Optional, Tuple

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from kafka import KafkaConsumer, KafkaProducer
from kafka.errors import NoBrokersAvailable

from parsers.darkweb_parser import DarkWebParser
from parsers.breach_parser import BreachParser
from parsers.cti_parser import CTIParser
from parsers.splunk_parser import SplunkParser
from parsers.qradar_parser import QRadarParser
from parsers.sentinel_parser import SentinelParser
from parsers.elastic_parser import ElasticParser
from parsers.logrhythm_parser import LogRhythmParser
from parsers.edr_ids_parser import EDRIDSParser

from enrichers.threat_enricher import threat_enricher
from utils.deduplication import LogDeduplicator
from validators.ip_validator import ip_validator
from validators.port_validator import port_validator
from validators.protocol_validator import protocol_validator
from validators.timestamp_normalizer import timestamp_normalizer

# ── Logging ───────────────────────────────────────────────────
log_dir = os.path.join(BASE_DIR, "logs")
os.makedirs(log_dir, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(os.path.join(log_dir, "soc_pipeline.log"), mode="a"),
    ],
)
logger = logging.getLogger("soc_pipeline")

# ── Configuration ─────────────────────────────────────────────
BOOTSTRAP_SERVERS = "localhost:9092"
RAW_TOPIC    = "soc.raw.logs"
ECS_TOPIC    = "soc.parsed.ecs"
ERROR_TOPIC  = "soc.parsing.errors"
GROUP_ID     = "soc-pipeline-parsers"
MAX_POLL_RECORDS = 25   # Réduit pour éviter le CommitFailedError (rebalance)

# Mapping source_key → classe parser (identique à main_agent.py + sources supplémentaires)
PARSER_CLASS_MAP = {
    "dark_web":  DarkWebParser,
    "breach_db": BreachParser,
    "cti":       CTIParser,
    "splunk":    SplunkParser,
    "qradar":    QRadarParser,
    "sentinel":  SentinelParser,
    "siem":      ElasticParser,
    "elastic":   ElasticParser,
    "logrhythm": LogRhythmParser,
    "edr_ids":   EDRIDSParser,
}

# Déduplicateur partagé sur toutes les sources
_shared_deduplicator = LogDeduplicator(seen_cache_size=500000)

# Champs timestamp à tester (même ordre que BaseParser)
TIMESTAMP_FIELDS = ["@timestamp", "timestamp", "time", "date", "datetime"]


# ── Utilitaires internes ──────────────────────────────────────

def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _normalize_timestamp(ecs: Dict) -> str:
    """Normalise le @timestamp via timestamp_normalizer (même logique que BaseParser)."""
    for field in TIMESTAMP_FIELDS:
        value = ecs.get(field)
        if not value and isinstance(ecs.get("source"), dict):
            value = ecs["source"].get(field)
        if value:
            normalized, _ = timestamp_normalizer.normalize(value)
            if normalized:
                return normalized
    return _utcnow_iso()


def _validate_network_fields(ecs: Dict) -> Tuple[Dict, bool, list]:
    """Valide IPs, ports, protocole — reproduit fidèlement BaseParser._validate_fields()."""
    errors = []

    for parent in ("source", "destination"):
        nested = ecs.get(parent)
        if not isinstance(nested, dict):
            continue

        raw_ip = nested.get("ip")
        if raw_ip is not None:
            res = ip_validator.validate(raw_ip)
            if res.is_valid:
                nested["ip"] = res.normalized_value
            else:
                nested["ip"] = None
                errors.append(f"IP invalide ({parent}.ip): {raw_ip}")

        raw_port = nested.get("port")
        if raw_port is not None:
            res = port_validator.validate(raw_port)
            nested["port"] = res.normalized_value if res.is_valid else None

    network = ecs.get("network")
    if isinstance(network, dict):
        raw_proto = network.get("protocol")
        if raw_proto is not None:
            res = protocol_validator.validate(raw_proto)
            network["protocol"] = res.normalized_value if res.is_valid else "unknown"

    is_valid = len(errors) == 0
    ecs["validation_errors"] = "; ".join(errors) if errors else None
    return ecs, is_valid, errors


def _add_source_metadata(
    ecs: Dict,
    source_key: str,
    source_file: str,
    source_format: str,
    raw_value: object,
) -> Dict:
    """Ajoute source_original — reproduit BaseParser._add_source_metadata() sans DiscoveredFile."""
    if "source_original" not in ecs:
        ecs["source_original"] = {}

    raw_log = ecs.pop("_raw", None)
    if raw_log is None and raw_value is not None:
        raw_log = raw_value

    ecs["source_original"].update({
        "tool":     source_key,
        "format":   source_format.lstrip("."),
        "filename": source_file,
        "raw_log":  str(raw_log)[:10000] if raw_log is not None else None,
    })
    return ecs


def _enrich_and_dedup(ecs: Dict, is_valid: bool) -> Tuple[Dict, bool]:
    """Threat enrichment + déduplication + log_id + timestamps finaux."""
    ecs = threat_enricher.enrich(ecs)

    is_dup, log_id = _shared_deduplicator.is_duplicate(ecs)
    ecs["log_id"] = log_id
    ecs["ingestion_timestamp"] = _utcnow_iso()
    ecs["validation_passed"] = is_valid

    return ecs, is_dup


def _process_message(
    raw_record: dict,
    source_key: str,
    source_file: str,
    source_format: str,
    parsers: Dict,
) -> Tuple[Optional[Dict], bool]:
    """
    Applique le pipeline complet sur un enregistrement brut.
    Retourne (ecs_record, is_duplicate).
    Lève une exception si le parsing échoue.
    """
    parser = parsers.get(source_key) or parsers.get("siem")
    if parser is None:
        raise ValueError(f"Aucun parser disponible pour la source '{source_key}'")

    # 1. Parsing ECS (méthode abstraite de chaque parser)
    ecs = parser.parse_record(raw_record)
    if not ecs:
        raise ValueError("parse_record() a retourné un résultat vide")

    # 2. Normalisation timestamp
    ecs["@timestamp"] = _normalize_timestamp(ecs)

    # 3. Validation IPs / ports / protocole
    ecs, is_valid, _ = _validate_network_fields(ecs)

    # 4. Métadonnées source_original
    ecs = _add_source_metadata(ecs, source_key, source_file, source_format, raw_record)

    # 5. Enrichissement MITRE + déduplication
    ecs, is_dup = _enrich_and_dedup(ecs, is_valid)

    return ecs, is_dup


# ── Kafka builders ────────────────────────────────────────────

def _build_consumer() -> KafkaConsumer:
    return KafkaConsumer(
        RAW_TOPIC,
        bootstrap_servers=BOOTSTRAP_SERVERS,
        group_id=GROUP_ID,
        auto_offset_reset="earliest",
        enable_auto_commit=False,   # commit manuel après traitement
        value_deserializer=lambda v: json.loads(v.decode("utf-8")),
        key_deserializer=lambda k: k.decode("utf-8") if k else "unknown",
        max_poll_records=MAX_POLL_RECORDS,
        max_poll_interval_ms=900000,    # 15 min — évite rebalance si parsing lent
        session_timeout_ms=45000,
        heartbeat_interval_ms=10000,
        fetch_max_wait_ms=500,
        request_timeout_ms=60000,
    )


def _build_producer() -> KafkaProducer:
    return KafkaProducer(
        bootstrap_servers=BOOTSTRAP_SERVERS,
        value_serializer=lambda v: json.dumps(v, default=str, ensure_ascii=False).encode("utf-8"),
        key_serializer=lambda k: k.encode("utf-8") if isinstance(k, str) else k,
        acks="all",
        retries=5,
        retry_backoff_ms=300,
        linger_ms=5,
        batch_size=32768,
        max_request_size=2097152,
        compression_type="gzip",
    )


def _instantiate_parsers() -> Dict:
    """Crée une instance par source — réutilisée pour tous les messages de cette source."""
    return {
        source: cls(
            source_name=source,
            deduplicator=_shared_deduplicator,
            strict_mode=False,
        )
        for source, cls in PARSER_CLASS_MAP.items()
    }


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

def run_pipeline(reset: bool = False) -> None:
    logger.info("=" * 60)
    logger.info("SOC PIPELINE ECS — Démarrage")
    logger.info(f"  Source   : {RAW_TOPIC}")
    logger.info(f"  Sortie   : {ECS_TOPIC}")
    logger.info(f"  Erreurs  : {ERROR_TOPIC}")
    logger.info(f"  Group ID : {GROUP_ID}")
    logger.info("=" * 60)

    parsers = _instantiate_parsers()
    logger.info(f"Parsers instanciés : {list(parsers.keys())}")

    try:
        consumer = _build_consumer()
        producer = _build_producer()
    except NoBrokersAvailable:
        logger.error(
            f"Impossible de se connecter à Kafka ({BOOTSTRAP_SERVERS}). "
            "Vérifiez que le cluster est démarré (start_kafka.ps1)."
        )
        raise

    if reset:
        logger.info("[RESET] Rembobinage des offsets demandé.")
        _reset_consumer_offsets(consumer)

    stats = {
        "processed": 0,
        "published": 0,
        "duplicates": 0,
        "errors": 0,
        "started_at": _utcnow_iso(),
    }

    try:
        for msg in consumer:
            source_key = "unknown"
            try:
                # ── Extraction des métadonnées Kafka ──────────────
                source_key = msg.key or "unknown"
                headers = {k: v.decode("utf-8") for k, v in (msg.headers or [])}
                source_file   = headers.get("source_file",   "unknown.json")
                source_format = headers.get("source_format", ".json")
                raw_record    = msg.value

                # ── Pipeline de parsing ECS ────────────────────────
                ecs_record, is_dup = _process_message(
                    raw_record, source_key, source_file, source_format, parsers
                )

                if is_dup:
                    stats["duplicates"] += 1
                    consumer.commit()
                    continue

                # ── Publication dans soc.parsed.ecs ───────────────
                producer.send(
                    ECS_TOPIC,
                    key=source_key,
                    value=ecs_record,
                    headers=[
                        ("source_key", source_key.encode("utf-8")),
                        ("log_id",     ecs_record.get("log_id", "").encode("utf-8")),
                    ],
                )

                stats["processed"] += 1
                stats["published"] += 1

            except Exception as e:
                stats["errors"] += 1
                logger.error(
                    f"Erreur traitement [topic={msg.topic} offset={msg.offset} "
                    f"source={source_key}]: {type(e).__name__}: {e}"
                )
                try:
                    producer.send(
                        ERROR_TOPIC,
                        key=source_key,
                        value={
                            "error":       str(e),
                            "error_type":  type(e).__name__,
                            "source_key":  source_key,
                            "topic":       msg.topic,
                            "partition":   msg.partition,
                            "offset":      msg.offset,
                            "raw_preview": str(msg.value)[:2000],
                            "timestamp":   _utcnow_iso(),
                        },
                    )
                except Exception as e2:
                    logger.error(f"  Impossible de publier dans {ERROR_TOPIC}: {e2}")

            finally:
                try:
                    consumer.commit()
                except Exception as ce:
                    logger.warning(f"Commit Kafka échoué : {ce}")

            # Log périodique
            total = stats["processed"] + stats["errors"]
            if total > 0 and total % 500 == 0:
                logger.info(
                    f"Progression — Publiés: {stats['published']:,} | "
                    f"Dupliqués: {stats['duplicates']:,} | "
                    f"Erreurs: {stats['errors']:,}"
                )

    except KeyboardInterrupt:
        logger.info("Arrêt demandé (KeyboardInterrupt).")
    except Exception as fatal:
        logger.critical(f"Erreur fatale dans la boucle principale: {fatal}", exc_info=True)
    finally:
        try:
            producer.flush(timeout=30)
            producer.close()
        except Exception:
            pass
        try:
            consumer.close()
        except Exception:
            pass

        stats["finished_at"] = _utcnow_iso()
        logger.info("=" * 60)
        logger.info("SOC PIPELINE — Terminé")
        logger.info(f"  Publiés ECS   : {stats['published']:,}")
        logger.info(f"  Dupliqués     : {stats['duplicates']:,}")
        logger.info(f"  Erreurs       : {stats['errors']:,}")
        logger.info("=" * 60)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(
        description="SOC Pipeline ECS — Consumer soc.raw.logs -> soc.parsed.ecs"
    )
    ap.add_argument(
        "--reset",
        action="store_true",
        help="Remet les offsets du consumer group a zero avant de consommer "
             "(utile apres suppression des fichiers Parquet).",
    )
    args = ap.parse_args()
    run_pipeline(reset=args.reset) 
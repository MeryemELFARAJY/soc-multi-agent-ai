#!/usr/bin/env bash
# =============================================================
# start_kafka.sh — Lance Kafka KRaft et crée les topics SOC
# Usage : bash start_kafka.sh
# Prérequis : Docker et Docker Compose installés
# =============================================================

set -euo pipefail

CONTAINER="soc-kafka-kraft"
BOOTSTRAP="localhost:9092"
KAFKA_BIN="/opt/kafka/bin"
MAX_RETRIES=24
RETRY_DELAY=5

echo ""
echo "======================================================"
echo "  SOC Kafka KRaft — Démarrage du cluster"
echo "======================================================"
echo ""

# ── 1. Lancer Docker Compose ──────────────────────────────────
echo "[1/3] Démarrage de Kafka via Docker Compose..."
docker compose up -d

# ── 2. Attendre que Kafka soit prêt ──────────────────────────
echo "[2/3] Attente que Kafka soit opérationnel..."
retries=0
ready=0

while [ $retries -lt $MAX_RETRIES ]; do
    if docker exec "$CONTAINER" "$KAFKA_BIN/kafka-broker-api-versions.sh" \
        --bootstrap-server "$BOOTSTRAP" > /dev/null 2>&1; then
        ready=1
        break
    fi
    retries=$((retries + 1))
    echo "   Tentative $retries/$MAX_RETRIES — Kafka pas encore prêt, attente ${RETRY_DELAY}s..."
    sleep $RETRY_DELAY
done

if [ $ready -eq 0 ]; then
    echo "ERREUR : Kafka n'a pas démarré après $((MAX_RETRIES * RETRY_DELAY)) secondes."
    exit 1
fi
echo "   Kafka opérationnel !"

# ── 3. Créer les topics SOC ───────────────────────────────────
echo "[3/3] Création des topics SOC..."

create_topic() {
    local name=$1
    local partitions=$2
    local description=$3
    echo "   Création : $name ($partitions partitions) — $description"
    docker exec "$CONTAINER" "$KAFKA_BIN/kafka-topics.sh" \
        --create \
        --bootstrap-server "$BOOTSTRAP" \
        --topic "$name" \
        --partitions "$partitions" \
        --replication-factor 1 \
        --if-not-exists 2>/dev/null && echo "   OK : $name" || echo "   AVERTISSEMENT : $name (peut-être déjà existant)"
}

create_topic "soc.raw.logs"       6 "Données brutes par source"
create_topic "soc.parsed.ecs"     6 "Données normalisées ECS"
create_topic "soc.parsing.errors" 3 "Erreurs de parsing"

# ── Vérification finale ───────────────────────────────────────
echo ""
echo "Topics créés :"
docker exec "$CONTAINER" "$KAFKA_BIN/kafka-topics.sh" --list --bootstrap-server "$BOOTSTRAP"

echo ""
echo "======================================================"
echo "  Kafka KRaft prêt ! Bootstrap : $BOOTSTRAP"
echo "  Lancez dans l'ordre :"
echo "    1. python kafka_raw_producer.py   (publie les logs bruts)"
echo "    2. python soc_pipeline.py          (parse -> ECS)"
echo "    3. python kafka_to_parquet.py      (ECS -> Parquet)"
echo "======================================================"
echo ""

$CONTAINER = "soc-kafka-kraft"
$BOOTSTRAP = "localhost:9092"
$BIN = "/opt/kafka/bin"

Write-Host ""
Write-Host "=== RESET COMPLET DU PIPELINE SOC ==="
Write-Host ""

# ── 1. Verifier que Kafka tourne ──────────────────────────────
Write-Host "[1/4] Verification de Kafka..."
docker exec $CONTAINER "$BIN/kafka-broker-api-versions.sh" --bootstrap-server $BOOTSTRAP 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Host "ERREUR : Kafka n'est pas demarre. Lancez .\start_kafka.ps1 d'abord."
    exit 1
}
Write-Host "OK - Kafka operationnel."

# ── 2. Supprimer les topics ───────────────────────────────────
Write-Host ""
Write-Host "[2/4] Suppression des topics..."
docker exec $CONTAINER "$BIN/kafka-topics.sh" --delete --bootstrap-server $BOOTSTRAP --topic "soc.raw.logs" 2>$null | Out-Null
docker exec $CONTAINER "$BIN/kafka-topics.sh" --delete --bootstrap-server $BOOTSTRAP --topic "soc.parsed.ecs" 2>$null | Out-Null
docker exec $CONTAINER "$BIN/kafka-topics.sh" --delete --bootstrap-server $BOOTSTRAP --topic "soc.parsing.errors" 2>$null | Out-Null
Write-Host "OK - Topics supprimes."

Write-Host "Attente 5s (propagation de la suppression)..."
Start-Sleep -Seconds 5

# ── 3. Recreer les topics ─────────────────────────────────────
Write-Host ""
Write-Host "[3/4] Recreation des topics..."
docker exec $CONTAINER "$BIN/kafka-topics.sh" --create --bootstrap-server $BOOTSTRAP --topic "soc.raw.logs" --partitions 6 --replication-factor 1
docker exec $CONTAINER "$BIN/kafka-topics.sh" --create --bootstrap-server $BOOTSTRAP --topic "soc.parsed.ecs" --partitions 6 --replication-factor 1
docker exec $CONTAINER "$BIN/kafka-topics.sh" --create --bootstrap-server $BOOTSTRAP --topic "soc.parsing.errors" --partitions 3 --replication-factor 1

Write-Host ""
Write-Host "Topics existants apres recreation :"
docker exec $CONTAINER "$BIN/kafka-topics.sh" --list --bootstrap-server $BOOTSTRAP

# ── 4. Supprimer les fichiers Parquet produits ─────────────────
Write-Host ""
Write-Host "[4/4] Suppression des fichiers Parquet et du rapport..."
$parquetDir = "output\agent1_parsed_kafka"
if (Test-Path $parquetDir) {
    Remove-Item -Path "$parquetDir\*" -Recurse -Force
    Write-Host "OK - $parquetDir vide."
} else {
    New-Item -ItemType Directory -Path $parquetDir | Out-Null
    Write-Host "OK - $parquetDir cree."
}

# ── Resume ────────────────────────────────────────────────────
Write-Host ""
Write-Host "==================================="
Write-Host "RESET TERMINE. Lancez maintenant :"
Write-Host ""
Write-Host "  Terminal 1 : python kafka_raw_producer.py"
Write-Host "  Terminal 2 : python soc_pipeline.py"
Write-Host "  Terminal 3 : python kafka_to_parquet.py"
Write-Host ""
Write-Host "  (ou sequentiellement dans un seul terminal)"
Write-Host "==================================="
Write-Host ""

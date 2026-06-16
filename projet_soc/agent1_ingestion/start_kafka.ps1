$CONTAINER = "soc-kafka-kraft"
$BOOTSTRAP = "localhost:9092"
$BIN = "/opt/kafka/bin"
$MAX = 24

Write-Host "Demarrage de Kafka via Docker Compose..."
docker compose up -d
if ($LASTEXITCODE -ne 0) {
    Write-Host "ERREUR : docker compose up a echoue."
    exit 1
}

Write-Host "Attente que Kafka soit operationnel..."
$ready = $false
$i = 0
while ($i -lt $MAX) {
    docker exec $CONTAINER "$BIN/kafka-broker-api-versions.sh" --bootstrap-server $BOOTSTRAP 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
        $ready = $true
        break
    }
    $i = $i + 1
    Write-Host "Tentative $i/$MAX - attente 5s..."
    Start-Sleep -Seconds 5
}

if (-not $ready) {
    Write-Host "ERREUR : Kafka n'a pas demarre apres $($MAX * 5) secondes."
    exit 1
}
Write-Host "Kafka operationnel !"

Write-Host "Creation du topic soc.raw.logs..."
docker exec $CONTAINER "$BIN/kafka-topics.sh" --create --bootstrap-server $BOOTSTRAP --topic "soc.raw.logs" --partitions 6 --replication-factor 1 --if-not-exists
Write-Host "Creation du topic soc.parsed.ecs..."
docker exec $CONTAINER "$BIN/kafka-topics.sh" --create --bootstrap-server $BOOTSTRAP --topic "soc.parsed.ecs" --partitions 6 --replication-factor 1 --if-not-exists
Write-Host "Creation du topic soc.parsing.errors..."
docker exec $CONTAINER "$BIN/kafka-topics.sh" --create --bootstrap-server $BOOTSTRAP --topic "soc.parsing.errors" --partitions 3 --replication-factor 1 --if-not-exists

Write-Host ""
Write-Host "Topics crees :"
docker exec $CONTAINER "$BIN/kafka-topics.sh" --list --bootstrap-server $BOOTSTRAP

Write-Host ""
Write-Host "Kafka KRaft pret ! Bootstrap : $BOOTSTRAP"
Write-Host "Lancez dans l'ordre :"
Write-Host "  1. python kafka_raw_producer.py"
Write-Host "  2. python soc_pipeline.py"
Write-Host "  3. python kafka_to_parquet.py"

# ─────────────────────────────────────────────────────────────
# Agent 1 — Data Ingestion & ECS Parsing
# SOC Platform
# ─────────────────────────────────────────────────────────────
FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -r socuser && useradd -r -g socuser -m -d /home/socuser socuser

WORKDIR /app

# Install dependencies first (layer cached unless requirements.txt changes)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code (.dockerignore excludes venv/, output/, logs/, *.parquet)
COPY . .

RUN mkdir -p /app/output/agent1_consolidated /app/output/agent1_parsed /app/logs \
    && chown -R socuser:socuser /app

USER socuser

EXPOSE 8001

ENV KAFKA_BOOTSTRAP_SERVERS=kafka:9092
ENV AGENT2_URL=http://agent2:8002
ENV AGENT1_PORT=8001

CMD ["python", "main_agent1.py"]

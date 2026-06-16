# ─────────────────────────────────────────────────────────────
# Agent 3 — Normalisation & Feature Engineering
# SOC Platform
# ─────────────────────────────────────────────────────────────
FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -r socuser && useradd -r -g socuser -m -d /home/socuser socuser

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p /app/output /app/logs \
    && chown -R socuser:socuser /app

USER socuser

ENV AGENT2_OUTPUT=/app/data_input
ENV AGENT3_PORT=8003

CMD ["python", "feature_engineer.py"]

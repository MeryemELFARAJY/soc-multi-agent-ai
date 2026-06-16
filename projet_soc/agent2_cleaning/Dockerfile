# ─────────────────────────────────────────────────────────────
# Agent 2 — Intelligent Cleaning ML/DL & LQS
# SOC Platform — Contribution C1
# ─────────────────────────────────────────────────────────────
FROM python:3.11-slim

# System dependencies for numpy/scikit-learn/tensorflow
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        libgomp1 \
    && rm -rf /var/lib/apt/lists/*

# Non-root user (SOC best practice — least privilege)
RUN groupadd -r socuser && useradd -r -g socuser -m -d /home/socuser socuser

WORKDIR /app

# Install Python dependencies before copying code (layer cache)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY preprocessing_pipeline.py api_server.py ./

# Directories written at runtime; owned by non-root user
RUN mkdir -p /app/output/agent2_reports /app/logs \
    && chown -R socuser:socuser /app

USER socuser

EXPOSE 8002

# Runtime environment (overridable via docker-compose or -e flag)
ENV AGENT1_URL=http://agent1:8001
ENV AGENT3_URL=http://agent3:8003
ENV AGENT2_PORT=8002
ENV DRIFT_THRESHOLD=0.30

CMD ["uvicorn", "api_server:app", "--host", "0.0.0.0", "--port", "8002", "--log-level", "info"]

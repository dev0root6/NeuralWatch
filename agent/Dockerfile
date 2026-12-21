# NeuralWatch agent. Used by deploy/docker-compose.yml (real Wazuh) and
# lab/docker-compose.yml (MiniSIEM). Config comes from environment variables
# only: agent/.env and other secrets are excluded from the image by
# .dockerignore and passed at run time instead.
FROM python:3.12-slim

ARG NEURALWATCH_VERSION=dev
LABEL org.opencontainers.image.title="neuralwatch-agent" \
      org.opencontainers.image.description="NeuralWatch: AI triage and gated response for Wazuh" \
      org.opencontainers.image.version="${NEURALWATCH_VERSION}"

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 NEURALWATCH_VERSION=${NEURALWATCH_VERSION}
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
# Strip CR in case the repo was cloned on Windows with autocrlf.
RUN sed -i 's/\r$//' /app/docker-entrypoint.sh && chmod 755 /app/docker-entrypoint.sh \
    && mkdir -p /data

# Run from /data so the SQLite DB and the poller/scheduler checkpoints land
# on the volume, and so no stray .env is ever picked up.
WORKDIR /data
ENV DB_PATH=/data/neuralwatch.db
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 \
  CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/api/control',timeout=4)"
ENTRYPOINT ["/app/docker-entrypoint.sh"]
CMD ["uvicorn", "--app-dir", "/app", "main:app", "--host", "0.0.0.0", "--port", "8000"]

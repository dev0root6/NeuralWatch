# One-shot builder for the fine-tuned NeuralWatch triage model.
# Runs scripts/setup_model.sh (Hugging Face download -> GGUF -> quantize ->
# `ollama create`) inside a container, against the Ollama service in
# deploy/docker-compose.yml, so the host needs nothing but Docker.
#
#   cd deploy && docker compose run --rm model-setup
ARG OLLAMA_IMAGE=ollama/ollama:latest
FROM ${OLLAMA_IMAGE}

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       python3 python3-venv python3-pip git cmake build-essential ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY setup_model.sh /opt/setup_model.sh
RUN sed -i 's/\r$//' /opt/setup_model.sh && chmod 755 /opt/setup_model.sh

# Everything the script downloads or builds lives on the /work volume, so a
# re-run skips straight to the steps that haven't finished.
ENV WORKDIR=/work OLLAMA_HOST=ollama:11434
ENTRYPOINT ["/bin/bash", "/opt/setup_model.sh"]

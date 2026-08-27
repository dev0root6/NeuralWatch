#!/usr/bin/env bash
#
# setup_model.sh — pulls dev0root6/neuralwatch-triage-3b from Hugging Face,
# converts to GGUF, quantizes, and loads it into local Ollama.
#
# Run this on the box that will actually serve inference (your 8GB local box).
#
# Usage:
#   chmod +x setup_model.sh
#   ./setup_model.sh
#
# Optional overrides:
#   HF_REPO=dev0root6/neuralwatch-triage-3b QUANT=Q4_K_M ./setup_model.sh

set -euo pipefail

HF_REPO="${HF_REPO:-dev0root6/neuralwatch-triage-3b}"
QUANT="${QUANT:-Q4_K_M}"
WORKDIR="${WORKDIR:-$HOME/Projects/neuralwatch-model}"
MODEL_NAME="${MODEL_NAME:-neuralwatch-triage}"
TEMPERATURE="${TEMPERATURE:-0.3}"

echo "== NeuralWatch model setup =="
echo "HF repo:     $HF_REPO"
echo "Quant:       $QUANT"
echo "Workdir:     $WORKDIR"
echo "Ollama name: $MODEL_NAME"
echo

mkdir -p "$WORKDIR"
cd "$WORKDIR"

# 1. Check dependencies
command -v python3 >/dev/null || { echo "python3 not found, install it first"; exit 1; }
command -v git >/dev/null || { echo "git not found, install it first"; exit 1; }
command -v ollama >/dev/null || {
  echo "ollama not found. Install it first: https://ollama.com/download"
  exit 1
}

# 2. Set up a venv so this doesn't pollute system python
if [ ! -d "$WORKDIR/venv" ]; then
  echo "-- Creating venv"
  python3 -m venv "$WORKDIR/venv"
fi
source "$WORKDIR/venv/bin/activate"

pip install -q --upgrade pip setuptools wheel
pip install --resume-retries 20 --default-timeout 100 huggingface_hub

# 3. Download merged model from Hugging Face
if [ ! -d "$WORKDIR/merged_model" ]; then
  echo "-- Downloading $HF_REPO from Hugging Face"
  python3 -c "
from huggingface_hub import snapshot_download
snapshot_download('$HF_REPO', local_dir='$WORKDIR/merged_model')
"
else
  echo "-- merged_model already present, skipping download"
fi

# 4. Clone llama.cpp for GGUF conversion + quantization
if [ ! -d "$WORKDIR/llama.cpp" ]; then
  echo "-- Cloning llama.cpp"
  git clone --depth 1 https://github.com/ggerganov/llama.cpp "$WORKDIR/llama.cpp"
fi

cd "$WORKDIR/llama.cpp"
pip install --resume-retries 20 --default-timeout 100 "numpy>=1.26.4" "torch>=2.0.0" sentencepiece transformers gguf protobuf --extra-index-url https://download.pytorch.org/whl/cpu

# 5. Convert HF model -> GGUF (f16)
GGUF_F16="$WORKDIR/${MODEL_NAME}-f16.gguf"
if [ ! -f "$GGUF_F16" ]; then
  echo "-- Converting to GGUF (f16)"
  python3 convert_hf_to_gguf.py "$WORKDIR/merged_model" \
    --outfile "$GGUF_F16" \
    --outtype f16
else
  echo "-- GGUF f16 already exists, skipping conversion"
fi

# 6. Build llama-quantize if not already built
if [ ! -f "$WORKDIR/llama.cpp/llama-quantize" ]; then
  echo "-- Building llama.cpp (for llama-quantize binary)"
  cmake -B build -DCMAKE_BUILD_TYPE=Release >/dev/null
  cmake --build build --config Release -j"$(nproc)" --target llama-quantize
  cp build/bin/llama-quantize "$WORKDIR/llama.cpp/llama-quantize" 2>/dev/null || \
    cp build/llama-quantize "$WORKDIR/llama.cpp/llama-quantize"
fi

# 7. Quantize
GGUF_QUANT="$WORKDIR/${MODEL_NAME}-${QUANT}.gguf"
if [ ! -f "$GGUF_QUANT" ]; then
  echo "-- Quantizing to $QUANT"
  "$WORKDIR/llama.cpp/llama-quantize" "$GGUF_F16" "$GGUF_QUANT" "$QUANT"
else
  echo "-- Quantized GGUF already exists, skipping"
fi

# 8. Write Ollama Modelfile
MODELFILE="$WORKDIR/Modelfile"
cat > "$MODELFILE" <<EOF
FROM $GGUF_QUANT

TEMPLATE """{{ .Prompt }}"""

PARAMETER temperature $TEMPERATURE
PARAMETER num_ctx 2048
EOF

echo "-- Wrote Modelfile to $MODELFILE"

# 9. Load into Ollama
echo "-- Creating Ollama model: $MODEL_NAME"
ollama create "$MODEL_NAME" -f "$MODELFILE"

echo
echo "== Done =="
echo "Test it with:"
echo "  ollama run $MODEL_NAME"
echo
echo "Or hit the API directly:"
echo "  curl http://localhost:11434/api/generate -d '{\"model\": \"$MODEL_NAME\", \"prompt\": \"...\", \"format\": \"json\", \"stream\": false}'"

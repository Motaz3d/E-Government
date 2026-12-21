#!/usr/bin/env bash
# Download a small local model (Qwen3-1.7B Instruct, GGUF Q4_K_M) for the AI assistant.
set -euo pipefail

DEST="${1:-models}"
URL="${EGOV_AI_GGUF_URL:-https://huggingface.co/Qwen/Qwen3-1.7B-GGUF/resolve/main/qwen3-1.7b-instruct-q4_k_m.gguf}"
FILE="$DEST/qwen3-1.7b-instruct-q4_k_m.gguf"

mkdir -p "$DEST"
if [ -f "$FILE" ]; then
  echo "already present: $FILE"
  exit 0
fi

echo "Downloading $URL"
curl -L --progress-bar -o "$FILE" "$URL"
echo "Done: $FILE"
echo ""
echo "Run the sidecar (OpenAI-compatible, port 8080):"
echo "  llama-server -m $FILE --host 127.0.0.1 --port 8080"
echo ""
echo "Or with Ollama instead:"
echo "  ollama pull qwen3:1.7b && ollama run qwen3:1.7b"

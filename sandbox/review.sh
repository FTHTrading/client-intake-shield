#!/usr/bin/env sh
set -eu

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <path-to-untrusted-repo>" >&2
  exit 1
fi

REPO_PATH=$(CDPATH= cd -- "$1" && pwd)
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

echo "[1/2] Running zero-execution static pre-flight scan on $REPO_PATH..."
node "$SCRIPT_DIR/../src/scan-repo.mjs" "$REPO_PATH"

echo "[2/2] Launching offline read-only sandbox container..."
docker build -t client-intake-sandbox "$SCRIPT_DIR" >/dev/null
docker run --rm -it \
  --network none \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --memory 512m \
  --cpus 1 \
  -v "$REPO_PATH:/workspace:ro" \
  client-intake-sandbox

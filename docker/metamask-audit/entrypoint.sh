#!/usr/bin/env bash
set -euo pipefail

# Extract official MetaMask zip into fast local container filesystem (zero WSL 9p latency)
if [ -f /opt/metamask.zip ] && [ ! -d /tmp/mm-ext ]; then
  python3 -c 'import zipfile; zipfile.ZipFile("/opt/metamask.zip").extractall("/tmp/mm-ext")'
fi

rm -f /tmp/.X99-lock
Xvfb :99 -screen 0 1280x900x24 -ac >/tmp/xvfb.log 2>&1 &
XVFB_PID=$!
trap 'kill $XVFB_PID 2>/dev/null || true' EXIT
sleep 1

export DISPLAY=:99
exec node /opt/metamask-audit/drive-metamask.mjs --ext-path /tmp/mm-ext "$@"

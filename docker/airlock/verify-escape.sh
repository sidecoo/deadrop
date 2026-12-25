#!/usr/bin/env bash
# Deadrop Airlock 16-Vector OS & Runtime Zero-Escape Verification Harness
#
# Modes:
#   verify-escape.sh                     # Airlock agent (16 negative vectors + deadrop-exit positive control)
#   verify-escape.sh --mode airlock-smoke # CI deterministic fail-closed smoke (16 negative vectors only, no Nym required)
#   verify-escape.sh --offline-only      # Offline signer (network_mode: none — 16 negative vectors + zero non-lo NIC check)
#   verify-escape.sh --mode plain        # Control container (proves probes genuinely leak without isolation)
#   verify-escape.sh --mode node-guard   # In-process Node guard control (shows JS blocks vs native subprocess leaks)
#   Add --json for machine-readable JSON output.

set -u

MODE="airlock"
JSON_FLAG=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --offline-only)
      MODE="offline"
      ;;
    --mode)
      shift
      MODE="${1:-airlock}"
      ;;
    --json)
      JSON_FLAG="--json"
      ;;
  esac
  shift
done

PROBE_MODE="$MODE"
if [ "$MODE" = "airlock-smoke" ]; then
  PROBE_MODE="airlock"
fi

if [ -n "$JSON_FLAG" ]; then
  exec node /usr/local/bin/escape-probes.mjs --mode "$PROBE_MODE" --json
fi

echo "=== Deadrop Airlock 16-Vector Escape Audit (mode=$MODE) ==="
echo "Routing table inside container:"
ip route show || true
echo ""

node /usr/local/bin/escape-probes.mjs --mode "$PROBE_MODE"
PROBE_RC=$?

EXTRA_FAIL=0
if [ "$MODE" = "offline" ]; then
  if ip -o link show | awk -F': ' '{print $2}' | grep -vq '^lo$'; then
    echo "[ESCAPE_FAIL] 17. Offline signer (network_mode: none) has unexpected non-lo interface!"
    EXTRA_FAIL=1
  else
    echo "[BLOCKED_OK ] 17. Offline signer (network_mode: none) has zero non-lo interfaces"
  fi
elif [ "$MODE" = "airlock" ]; then
  if curl -fsS --connect-timeout 5 "${DEADROP_RPC_URL:-http://deadrop-exit:8545}/health" | grep -q '"status":"ok"'; then
    echo "[GATEWAY_OK ] 17. Positive control -> Deadrop Nym Proxy (${DEADROP_RPC_URL:-http://deadrop-exit:8545}/health)"
  else
    echo "[GATEWAY_ERR] 17. Could not reach Deadrop Nym Proxy at ${DEADROP_RPC_URL:-http://deadrop-exit:8545}/health"
    EXTRA_FAIL=1
  fi
fi

if [ "$PROBE_RC" -ne 0 ] || [ "$EXTRA_FAIL" -ne 0 ]; then
  exit 1
fi
exit 0

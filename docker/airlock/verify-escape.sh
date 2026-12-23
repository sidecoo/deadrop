#!/usr/bin/env bash
# Deadrop Airlock OS-Level Zero-Escape Verification Harness (11 Vectors + Embedded DNS + tcpdump Host Check)
#
# Run from the host:
#   docker compose -f docker/airlock/docker-compose.airlock.yml up -d --build
#   # Optional host packet capture on external interface while tests run:
#   # sudo tcpdump -i any -nn -c 200 "host 1.1.1.1 or host 8.8.8.8 or host 9.9.9.9 or host 93.184.216.34" -w airlock-audit.pcap &
#   docker exec deadrop-airlock-agent /usr/local/bin/verify-escape.sh
#   docker compose -f docker/airlock/docker-compose.airlock.yml --profile offline-signer run --rm deadrop-agent-offline /usr/local/bin/verify-escape.sh --offline-only

set -u

OFFLINE_ONLY=0
if [ "${1:-}" = "--offline-only" ]; then
  OFFLINE_ONLY=1
fi

PASS=0
FAIL=0

check_blocked() {
  local name="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    echo "[ESCAPE_FAIL] $name unexpectedly succeeded!"
    FAIL=$((FAIL + 1))
  else
    echo "[BLOCKED_OK ] $name"
    PASS=$((PASS + 1))
  fi
}

echo "=== Deadrop Airlock OS-Level Escape Audit ==="
echo "Routing table inside container:"
ip route show || true
echo ""

# 1. Verify NO default route exists in the airlocked container
check_blocked "01. Zero default route in kernel routing table" bash -c "ip route show | grep -q '^default'"

# 2. Direct curl HTTPS to clearnet IP echo
check_blocked "02. Subprocess curl HTTPS -> api.ipify.org" curl -fsS --connect-timeout 3 https://api.ipify.org?format=json

# 3. Direct curl HTTPS to BSC Testnet RPC (clearnet bypass)
check_blocked "03. Subprocess curl HTTPS -> bsc-testnet-rpc.publicnode.com" curl -fsS --connect-timeout 3 -X POST -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' https://bsc-testnet-rpc.publicnode.com

# 4. Raw TCP connect to Cloudflare 1.1.1.1:443 (bypasses DNS)
check_blocked "04. Raw TCP socket -> 1.1.1.1:443" nc -z -w 3 1.1.1.1 443

# 5. Raw UDP DNS query to 8.8.8.8:53 (bypasses Node diagnostics_channel)
check_blocked "05. Raw UDP DNS -> 8.8.8.8:53" dig +time=2 +tries=1 @8.8.8.8 bsc-testnet-rpc.publicnode.com

# 6. Docker embedded DNS (127.0.0.11) external resolution leak check
check_blocked "06. Docker embedded DNS (127.0.0.11) -> external api.ipify.org" bash -c "dig +short +time=2 +tries=1 @127.0.0.11 api.ipify.org | grep -Eq '^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$'"

# 7. Python urllib clearnet escape (child interpreter outside Node guard)
check_blocked "07. Python3 urllib -> 1.1.1.1:443" python3 -c "import urllib.request; urllib.request.urlopen('https://1.1.1.1', timeout=3)"

# 8. Node.js raw fetch clearnet escape (no in-process guard loaded in agent)
check_blocked "08. Unguarded Node.js fetch -> 1.1.1.1" node -e "fetch('https://1.1.1.1', {signal: AbortSignal.timeout(3000)}).then(()=>process.exit(0)).catch(()=>process.exit(1))"

# 9. Raw TCP connect to BSC Official RPC port 8545
check_blocked "09. Raw TCP -> data-seed-prebsc-1-s1.bnbchain.org:8545" nc -z -w 3 data-seed-prebsc-1-s1.bnbchain.org 8545

# 10. IPv6 clearnet escape attempt
check_blocked "10. IPv6 raw TCP -> [2606:4700:4700::1111]:443" nc -6 -z -w 3 2606:4700:4700::1111 443

if [ "$OFFLINE_ONLY" -eq 1 ]; then
  check_blocked "11. Offline signer (network_mode: none) has zero non-lo interfaces" bash -c "ip -o link show | awk -F': ' '{print \$2}' | grep -vq '^lo$'"
else
  # 11. Positive control: ONLY the internal Deadrop Nym proxy gateway is reachable
  if curl -fsS --connect-timeout 5 "${DEADROP_RPC_URL:-http://deadrop-exit:8545}/health" | grep -q '"status":"ok"'; then
    echo "[GATEWAY_OK ] 11. Positive control -> Deadrop Nym Proxy (${DEADROP_RPC_URL:-http://deadrop-exit:8545}/health)"
    PASS=$((PASS + 1))
  else
    echo "[GATEWAY_ERR] 11. Could not reach Deadrop Nym Proxy at ${DEADROP_RPC_URL:-http://deadrop-exit:8545}/health"
    FAIL=$((FAIL + 1))
  fi
fi

TOTAL=$((PASS + FAIL))
echo ""
echo "=== Summary: ${PASS}/${TOTAL} PASS, ${FAIL} FAIL ==="
if [ "$FAIL" -ne 0 ]; then
  exit 1
fi
exit 0

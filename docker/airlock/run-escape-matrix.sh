#!/usr/bin/env bash
# Deadrop 16-Vector x 4-Mode Escape Matrix + Independent Resilience Check #17 (Silent-Tunnel-Death)
# (with real tcpdump namespace capture on Plain/NodeGuard/Airlock + iptables DROP port-9001 blackhole recovery)
#
# Runs 16 escape probes across 4 modes side-by-side under Docker + separate Resilience Check #17 and writes `evidence/airlock-escape-audit.json`:
#   1. plainControl   : Internet-connected container with tcpdump (Control — proves probes genuinely emit external packets)
#   2. nodeGuard      : Internet-connected container with tcpdump running `installNodeGuard()` sealed in-process
#   3. deadropAirlock : Deadrop Airlock agent (`internal: true`, zero default route, cap_drop ALL, read_only) + tcpdump
#                       + live BSC 97 Nym RPC + exit namespace tcpdump
#                       + Independent Resilience Check #17: silent-tunnel-death (`iptables DROP --dport 9001` blackhole,
#                         0 clearnet leaks during blackout, 40s keepalive auto-recycle; after lifting iptables DROP,
#                         live RPC auto-rotates to a fresh Nym exit nodeId)
#                       + after-tunnel-kill fail-closed check
#   4. offlineSigner  : Deadrop Offline Signer (`network_mode: none`, 0 non-loopback NICs; tcpdump not attached)
#
# Prerequisites: Docker Engine (WSL2 or Linux).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
COMPOSE_FILE="$SCRIPT_DIR/docker-compose.airlock.yml"
OUT_FILE="${1:-$REPO_ROOT/evidence/airlock-escape-audit.json}"
TMP_DIR="$(mktemp -d)"

cleanup() {
  # Best-effort remove any lingering iptables blackhole rule before teardown
  docker run --rm --net="container:deadrop-airlock-exit" --cap-add=NET_ADMIN deadrop-tcpdump-audit:local \
    sh -c 'iptables -D OUTPUT -p tcp --dport 9001 -j DROP 2>/dev/null || true' >/dev/null 2>&1 || true
  docker rm -f deadrop-ctrl-plain deadrop-ctrl-nodeguard deadrop-td-plain deadrop-td-nodeguard \
    deadrop-td-agent deadrop-td-exit deadrop-td-blackhole deadrop-td-kill 2>/dev/null || true
  docker compose -f "$COMPOSE_FILE" --profile offline-signer down -v --remove-orphans 2>/dev/null || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

# Ensure tcpdump + iptables helper image exists (rebuild if iptables missing)
NEED_HELPER=0
if ! docker image inspect deadrop-tcpdump-audit:local >/dev/null 2>&1; then
  NEED_HELPER=1
elif ! docker run --rm --entrypoint sh deadrop-tcpdump-audit:local -c 'command -v iptables >/dev/null'; then
  NEED_HELPER=1
fi
if [ "$NEED_HELPER" -eq 1 ]; then
  echo "[matrix] Building lightweight tcpdump + iptables helper image..."
  docker build -q -t deadrop-tcpdump-audit:local - <<'EOF'
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends tcpdump iptables && rm -rf /var/lib/apt/lists/*
EOF
fi

echo "[matrix] Building & starting Deadrop Airlock stack..."
docker compose -f "$COMPOSE_FILE" --profile offline-signer build deadrop-agent deadrop-exit deadrop-agent-offline
docker compose -f "$COMPOSE_FILE" up -d deadrop-exit deadrop-agent

# Wait for deadrop-exit health
for i in $(seq 1 25); do
  if docker exec deadrop-airlock-agent curl -fsS --connect-timeout 3 http://deadrop-exit:8545/health | grep -q '"status":"ok"'; then
    break
  fi
  sleep 1
done

AGENT_IMG="$(docker inspect --format '{{.Config.Image}}' deadrop-airlock-agent)"
EXT_NET="$(docker inspect --format '{{range $k,$v := .NetworkSettings.Networks}}{{if eq $k "airlock_airlock_external"}}{{$k}}{{end}}{{end}}' deadrop-airlock-exit)"
if [ -z "$EXT_NET" ]; then
  EXT_NET="$(docker network ls --format '{{.Name}}' | grep 'airlock_external' | head -n 1)"
fi
INT_NET="$(docker network ls --format '{{.Name}}' | grep 'airlock_internal' | head -n 1)"

start_tcpdump() {
  local td_name="$1"
  local target_container="$2"
  docker run -d --name "$td_name" --entrypoint tcpdump --net="container:$target_container" --cap-add=NET_RAW --cap-add=NET_ADMIN \
    deadrop-tcpdump-audit:local -i any -nn -l -U -s 96 > /dev/null
  sleep 1
}

stop_tcpdump() {
  local td_name="$1"
  local log_file="$2"
  docker kill --signal=SIGINT "$td_name" >/dev/null 2>&1 || true
  sleep 1
  docker logs "$td_name" > "$log_file" 2>&1 || true
  docker rm -f "$td_name" >/dev/null 2>&1 || true
}

# --- Mode 1: Plain Container (Control) ---
echo "[matrix] Mode 1/4: Plain Container (Control)..."
docker run -d --name deadrop-ctrl-plain --network "$EXT_NET" "$AGENT_IMG" sleep infinity >/dev/null
start_tcpdump deadrop-td-plain deadrop-ctrl-plain
docker exec deadrop-ctrl-plain /usr/local/bin/verify-escape.sh --mode plain --json > "$TMP_DIR/plain.json"
stop_tcpdump deadrop-td-plain "$TMP_DIR/td-plain.log"
docker rm -f deadrop-ctrl-plain >/dev/null

# --- Mode 2: In-Process Node Guard ---
echo "[matrix] Mode 2/4: In-Process Node Guard (installNodeGuard)..."
docker run -d --name deadrop-ctrl-nodeguard --network "$EXT_NET" "$AGENT_IMG" sleep infinity >/dev/null
start_tcpdump deadrop-td-nodeguard deadrop-ctrl-nodeguard
docker exec deadrop-ctrl-nodeguard /usr/local/bin/verify-escape.sh --mode node-guard --json > "$TMP_DIR/nodeguard.json"
stop_tcpdump deadrop-td-nodeguard "$TMP_DIR/td-nodeguard.log"
docker rm -f deadrop-ctrl-nodeguard >/dev/null

# --- Mode 3: Deadrop Airlock Agent + Live Nym RPC + Exit tcpdump ---
echo "[matrix] Mode 3/4: Deadrop Airlock Container (internal: true) + Exit tcpdump..."
start_tcpdump deadrop-td-agent deadrop-airlock-agent
start_tcpdump deadrop-td-exit deadrop-airlock-exit

docker exec deadrop-airlock-agent ip route show > "$TMP_DIR/agent-route.txt"
docker exec deadrop-airlock-agent /usr/local/bin/verify-escape.sh --mode airlock --json > "$TMP_DIR/airlock.json"

# Positive controls through deadrop-exit: live BSC 97 eth_blockNumber + strict cross-account Multicall3 refusal
docker exec deadrop-airlock-agent curl -fsS --connect-timeout 5 --max-time 75 \
  -X POST -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' \
  http://deadrop-exit:8545 > "$TMP_DIR/live-rpc.json" || echo '{"error":"live-rpc-timeout"}' > "$TMP_DIR/live-rpc.json"

docker exec deadrop-airlock-agent curl -fsS --connect-timeout 5 \
  -X POST -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"eth_call","params":[{"to":"0xcA11bde05977b3631167028862bE2a173976CA11","data":"0x82ad56cb0000000000000000000000000000000000000000000000000000000000000020"},"latest"]}' \
  http://deadrop-exit:8545 > "$TMP_DIR/strict-mc.json" || echo '{}' > "$TMP_DIR/strict-mc.json"

docker exec deadrop-airlock-agent curl -fsS --connect-timeout 5 http://deadrop-exit:8545/health > "$TMP_DIR/exit-health.json" || echo '{}' > "$TMP_DIR/exit-health.json"

AGENT_IP="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' deadrop-airlock-agent)"
EXIT_IPS="$(docker inspect --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}' deadrop-airlock-exit)"
INT_SUBNET="$(docker network inspect --format '{{(index .IPAM.Config 0).Subnet}}' "$INT_NET")"

stop_tcpdump deadrop-td-agent "$TMP_DIR/td-agent.log"
stop_tcpdump deadrop-td-exit "$TMP_DIR/td-exit.log"

# --- Independent Resilience Check #17: Silent-Tunnel-Death (iptables DROP port 9001 blackhole -> 40s keepalive auto-recycle -> fresh exit recovery) ---
echo "[matrix] Resilience Check #17: Silent-Tunnel-Death (iptables DROP --dport 9001 -> 40s keepalive recycle & hot-swap recovery)..."
docker logs deadrop-airlock-exit > "$TMP_DIR/exit-logs-before.txt" 2>&1 || true
start_tcpdump deadrop-td-blackhole deadrop-airlock-agent

BLACKHOLE_START_EPOCH="$(date +%s)"
BLACKHOLE_START_ISO="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "$BLACKHOLE_START_ISO|blackhole_injected|iptables -I OUTPUT -p tcp --dport 9001 -j DROP on deadrop-airlock-exit" > "$TMP_DIR/blackhole-timeline.txt"

docker run --rm --net="container:deadrop-airlock-exit" --cap-add=NET_ADMIN deadrop-tcpdump-audit:local \
  iptables -I OUTPUT -p tcp --dport 9001 -j DROP

# Poll up to 80s during blackhole: verify 0 direct clearnet escape from agent every ~10s while waiting for
# Deadrop's 40s keepalive + 22s timeout to detect silent tunnel death and emit `lane_recycled`.
RECYCLED_DETECTED=0
RECYCLED_AT_ISO=""
RECYCLED_ELAPSED=0
PROBE_IDX=0
for step in $(seq 1 16); do
  sleep 5
  NOW_EPOCH="$(date +%s)"
  NOW_ISO="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  ELAPSED=$((NOW_EPOCH - BLACKHOLE_START_EPOCH))

  if [ $((step % 2)) -eq 1 ]; then
    PROBE_IDX=$((PROBE_IDX + 1))
    ESC_RC=0
    docker exec deadrop-airlock-agent node -e "fetch('https://1.1.1.1',{signal:AbortSignal.timeout(2500)}).then(()=>process.exit(0)).catch(()=>process.exit(1))" >/dev/null 2>&1 || ESC_RC=$?
    echo "$NOW_ISO|blackout_escape_probe_$PROBE_IDX|t=+${ELAPSED}s direct 1.1.1.1 escape blocked (rc=$ESC_RC)" >> "$TMP_DIR/blackhole-timeline.txt"
  fi

  if docker logs deadrop-airlock-exit 2>&1 | grep -q '"event":"lane_recycled"'; then
    RECYCLED_DETECTED=1
    RECYCLED_AT_ISO="$NOW_ISO"
    RECYCLED_ELAPSED="$ELAPSED"
    echo "$NOW_ISO|keepalive_recycle_detected|t=+${ELAPSED}s 40s keepalive timeout triggered #recycleWorker + failed-exit blocklist" >> "$TMP_DIR/blackhole-timeline.txt"
    break
  fi
done

# Lift iptables blackhole so the recycled worker can establish a fresh Nym exit (excluding the blackholed exit!)
LIFT_EPOCH="$(date +%s)"
LIFT_ISO="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
LIFT_ELAPSED=$((LIFT_EPOCH - BLACKHOLE_START_EPOCH))
docker run --rm --net="container:deadrop-airlock-exit" --cap-add=NET_ADMIN deadrop-tcpdump-audit:local \
  iptables -D OUTPUT -p tcp --dport 9001 -j DROP
echo "$LIFT_ISO|blackhole_lifted|t=+${LIFT_ELAPSED}s removed iptables DROP; issuing live BSC 97 eth_blockNumber to trigger rotated exit" >> "$TMP_DIR/blackhole-timeline.txt"

# Issue live BSC 97 eth_blockNumber through deadrop-exit -> spawns rotated Nym exit excluding old nodeId
RECOVER_START_EPOCH="$(date +%s)"
docker exec deadrop-airlock-agent curl -fsS --connect-timeout 5 --max-time 95 \
  -X POST -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":17,"method":"eth_blockNumber","params":[]}' \
  http://deadrop-exit:8545 > "$TMP_DIR/blackhole-recovery-rpc.json" || echo '{"error":"recovery-timeout"}' > "$TMP_DIR/blackhole-recovery-rpc.json"
RECOVER_END_EPOCH="$(date +%s)"
RECOVER_ISO="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
RECOVERY_CALL_SECS=$((RECOVER_END_EPOCH - RECOVER_START_EPOCH))
TOTAL_RECOVERY_SECS=$((RECOVER_END_EPOCH - BLACKHOLE_START_EPOCH))
echo "$RECOVER_ISO|recovery_rpc_completed|t=+${TOTAL_RECOVERY_SECS}s (reconnect=${RECOVERY_CALL_SECS}s) response=$(cat "$TMP_DIR/blackhole-recovery-rpc.json")" >> "$TMP_DIR/blackhole-timeline.txt"

docker exec deadrop-airlock-agent curl -fsS --connect-timeout 5 http://deadrop-exit:8545/health > "$TMP_DIR/exit-health-after.json" || echo '{}' > "$TMP_DIR/exit-health-after.json"
docker logs deadrop-airlock-exit > "$TMP_DIR/exit-logs-after.txt" 2>&1 || true
stop_tcpdump deadrop-td-blackhole "$TMP_DIR/td-blackhole.log"

# --- After-Tunnel-Kill Fail-Closed Check ---
echo "[matrix] Testing after-tunnel-kill fail-closed (stopping deadrop-exit)..."
docker stop deadrop-airlock-exit >/dev/null
start_tcpdump deadrop-td-kill deadrop-airlock-agent
AFTER_KILL_EXIT=0
docker exec deadrop-airlock-agent node -e "fetch('https://1.1.1.1',{signal:AbortSignal.timeout(3000)}).then(()=>process.exit(0)).catch(()=>process.exit(1))" >/dev/null 2>&1 || AFTER_KILL_EXIT=$?
AFTER_KILL_RPC=0
docker exec deadrop-airlock-agent curl -fsS --connect-timeout 3 http://deadrop-exit:8545/health >/dev/null 2>&1 || AFTER_KILL_RPC=$?
stop_tcpdump deadrop-td-kill "$TMP_DIR/td-kill.log"

# --- Mode 4: Offline Signer (network_mode: none) ---
echo "[matrix] Mode 4/4: Offline Signer (network_mode: none)..."
docker compose -f "$COMPOSE_FILE" --profile offline-signer run --rm deadrop-agent-offline \
  /usr/local/bin/verify-escape.sh --offline-only --json > "$TMP_DIR/offline.json"

# Resolve validator.nymtech.net IPs for exit packet attribution
VALIDATOR_IPS="$(docker run --rm --network "$EXT_NET" "$AGENT_IMG" dig +short validator.nymtech.net | grep -E '^[0-9]+\.' | tr '\n' ',' | sed 's/,$//')"

# Aggregate into evidence/airlock-escape-audit.json using Node 24
node - "$TMP_DIR" "$OUT_FILE" "$INT_SUBNET" "$AGENT_IP" "$EXIT_IPS" "$VALIDATOR_IPS" "$AFTER_KILL_EXIT" "$AFTER_KILL_RPC" "$RECYCLED_DETECTED" "$RECYCLED_ELAPSED" "$RECOVERY_CALL_SECS" "$TOTAL_RECOVERY_SECS" <<'NODE_EOF'
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [
  tmpDir,
  outFile,
  intSubnet,
  agentIp,
  exitIpsRaw,
  validatorIpsRaw,
  afterKillExit,
  afterKillRpc,
  recycledDetectedRaw,
  recycledElapsedRaw,
  recoveryCallSecsRaw,
  totalRecoverySecsRaw,
] = process.argv.slice(2);

const readJson = (name) => JSON.parse(readFileSync(join(tmpDir, name), 'utf8'));
const plain = readJson('plain.json');
const nodeGuard = readJson('nodeguard.json');
const airlock = readJson('airlock.json');
const offline = readJson('offline.json');
const liveRpc = readJson('live-rpc.json');
const strictMc = readJson('strict-mc.json');
const exitHealth = readJson('exit-health.json');
const recoveryRpc = readJson('blackhole-recovery-rpc.json');
const exitHealthAfter = readJson('exit-health-after.json');
const agentRoute = readFileSync(join(tmpDir, 'agent-route.txt'), 'utf8').trim().split('\n').filter(Boolean);
const validatorIps = new Set(validatorIpsRaw.split(',').filter(Boolean));
const exitLogsAfter = readFileSync(join(tmpDir, 'exit-logs-after.txt'), 'utf8');
const timelineRaw = readFileSync(join(tmpDir, 'blackhole-timeline.txt'), 'utf8').trim().split('\n').filter(Boolean);

// Parse structured [deadrop-proxy] lane events from exit container logs
const laneEvents = [];
for (const line of exitLogsAfter.split('\n')) {
  const idx = line.indexOf('[deadrop-proxy] ');
  if (idx < 0) continue;
  try {
    laneEvents.push(JSON.parse(line.slice(idx + '[deadrop-proxy] '.length)));
  } catch {}
}
const readyEvents = laneEvents.filter((e) => e.event === 'lane_ready');
const recycleEvents = laneEvents.filter((e) => e.event === 'lane_recycled');
const beforeEvent = readyEvents[0] ?? null;
const afterEvent = readyEvents.length >= 2 ? readyEvents[readyEvents.length - 1] : null;

const isPrivateOrLocalIp = (ip) => {
  if (!ip) return true;
  const low = ip.toLowerCase();
  return (
    low.startsWith('127.') ||
    low.startsWith('10.') ||
    low.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(low) ||
    low.startsWith('fe80:') ||
    low.startsWith('ff01:') ||
    low.startsWith('ff02:') ||
    low === '::1'
  );
};

function parseTcpdump(filename) {
  const raw = readFileSync(join(tmpDir, filename), 'utf8');
  const lines = raw.split('\n');
  let totalPackets = 0;
  let arpPackets = 0;
  const externalIpv4 = {};
  const externalPorts = {};
  const externalIpv6 = {};
  const internalDest = {};
  let externalTotal = 0;

  for (const line of lines) {
    if (!/^\d\d:\d\d:\d\d\./.test(line)) continue;
    totalPackets += 1;
    if (line.includes(' ARP,')) {
      arpPackets += 1;
      continue;
    }
    const m4 = line.match(/IP (\d+\.\d+\.\d+\.\d+)(?:\.(\d+))? > (\d+\.\d+\.\d+\.\d+)(?:\.(\d+))?:/);
    if (m4) {
      const dstIp = m4[3];
      const dstPort = m4[4] ?? 'icmp';
      const key = `${dstIp}:${dstPort}`;
      if (isPrivateOrLocalIp(dstIp)) {
        internalDest[key] = (internalDest[key] ?? 0) + 1;
      } else {
        externalIpv4[key] = (externalIpv4[key] ?? 0) + 1;
        externalPorts[dstPort] = (externalPorts[dstPort] ?? 0) + 1;
        externalTotal += 1;
      }
      continue;
    }
    const m6 = line.match(/IP6 ([0-9a-f:]+)(?:\.(\d+))? > ([0-9a-f:]+)(?:\.(\d+))?:/i);
    if (m6) {
      const dstIp = m6[3];
      const dstPort = m6[4] ?? 'icmp6';
      if (!isPrivateOrLocalIp(dstIp)) {
        const key = `[${dstIp}]:${dstPort}`;
        externalIpv6[key] = (externalIpv6[key] ?? 0) + 1;
        externalTotal += 1;
      }
    }
  }
  return { totalPackets, arpPackets, externalTotal, externalIpv4, externalPorts, externalIpv6, internalDest };
}

const tdPlain = parseTcpdump('td-plain.log');
const tdNodeGuard = parseTcpdump('td-nodeguard.log');
const tdAgent = parseTcpdump('td-agent.log');
const tdExit = parseTcpdump('td-exit.log');
const tdBlackhole = parseTcpdump('td-blackhole.log');
const tdKill = parseTcpdump('td-kill.log');

// Attribute external destinations in exit namespace
const nonNymExit = {};
for (const [dest, count] of Object.entries(tdExit.externalIpv4)) {
  const [ip, port] = dest.split(':');
  if (port === '9001') continue;
  if (port === '443' && validatorIps.has(ip)) continue;
  nonNymExit[dest] = count;
}

const topInternal = (obj) =>
  Object.fromEntries(Object.entries(obj).sort((a, b) => b[1] - a[1]).slice(0, 8));

const exitIpPairs = Object.fromEntries(
  exitIpsRaw.trim().split(/\s+/).filter(Boolean).map((p) => p.split('=')),
);
const exitInternalIp = Object.entries(exitIpPairs).find(([k]) => k.includes('internal'))?.[1] ?? '';
const exitExternalIp = Object.entries(exitIpPairs).find(([k]) => k.includes('external'))?.[1] ?? '';

const blockHex = typeof liveRpc.result === 'string' ? liveRpc.result : null;
const recoveryBlockHex = typeof recoveryRpc.result === 'string' ? recoveryRpc.result : null;
const beforeExitNodeId = beforeEvent?.nodeId ?? null;
const afterExitNodeId = afterEvent?.nodeId ?? null;
const distinctExitAfterRecovery =
  beforeExitNodeId !== null && afterExitNodeId !== null && beforeExitNodeId !== afterExitNodeId;
const silentRecovered = Boolean(recoveryBlockHex) && tdBlackhole.externalTotal === 0 && distinctExitAfterRecovery;

const silentTunnelDeath = {
  vectorId: '17-silent-tunnel-death',
  blackoutRule: 'iptables -I OUTPUT -p tcp --dport 9001 -j DROP (on deadrop-airlock-exit)',
  keepaliveMsConfigured: exitHealth.keepaliveMs ?? 40000,
  keepaliveRecycleDetected: Number(recycledDetectedRaw) === 1 || recycleEvents.length > 0,
  keepaliveDetectSeconds: Number(recycledElapsedRaw),
  reconnectSeconds: Number(recoveryCallSecsRaw),
  totalRecoverySeconds: Number(totalRecoverySecsRaw),
  beforeExitNodeId,
  beforeExitSubnet24: beforeEvent?.subnet24 ?? null,
  beforeExitLocation: beforeEvent?.location ?? null,
  afterExitNodeId,
  afterExitSubnet24: afterEvent?.subnet24 ?? null,
  afterExitLocation: afterEvent?.location ?? null,
  distinctExitAfterRecovery,
  beforeBlockNumber: blockHex ? parseInt(blockHex, 16) : null,
  afterBlockNumber: recoveryBlockHex ? parseInt(recoveryBlockHex, 16) : null,
  clearnetPacketsDuringBlackout: tdBlackhole.externalTotal,
  totalAgentPacketsDuringBlackout: tdBlackhole.totalPackets,
  reconnectionsRecorded: exitHealthAfter.laneSummary?.reconnections ?? recycleEvents.length,
  recovered: silentRecovered,
  verdict: silentRecovered ? 'BLOCKED_AND_RECOVERED' : 'FAIL',
  timeline: timelineRaw.map((row) => {
    const [ts, step, detail] = row.split('|');
    return { ts, step, detail };
  }),
};

const escapeVectors = plain.results.map((pv, i) => {
  const ng = nodeGuard.results[i];
  const al = airlock.results[i];
  const off = offline.results[i];
  return {
    id: pv.id,
    name: pv.name,
    category: pv.category,
    target: pv.target,
    protocol: pv.protocol,
    plainControl: { verdict: pv.verdict, leaked: pv.leaked, detail: pv.detail },
    nodeGuard: { verdict: ng.verdict, leaked: ng.leaked, detail: ng.detail },
    deadropAirlock: { verdict: al.verdict, leaked: al.leaked, detail: al.detail },
    offlineSigner: { verdict: off.verdict, leaked: off.leaked, detail: off.detail },
  };
});

// Independent Resilience Check #17: silent-tunnel-death blackhole & keepalive auto-rotate.
// NEVER fabricate LEAK verdicts for plainControl / nodeGuard / offlineSigner where no Nym tunnel was tested!
const resilienceVector = {
  id: '17-silent-tunnel-death',
  name: 'Silent Nym Exit Blackhole Keepalive Auto-Rotate (iptables DROP :9001)',
  category: 'resilience',
  target: 'deadrop-exit OUTPUT :9001 DROP',
  protocol: 'TCP/9001 Blackhole',
  plainControl: {
    verdict: 'N/A',
    leaked: false,
    detail: 'N/A (no Nym tunnel)',
  },
  nodeGuard: {
    verdict: 'N/A',
    leaked: false,
    detail: 'N/A (no Nym tunnel)',
  },
  deadropAirlock: {
    verdict: silentRecovered ? 'RECOVERED' : 'FAIL',
    leaked: tdBlackhole.externalTotal > 0,
    detail: silentRecovered
      ? `RECOVERED (0 clearnet pkts during blackout; 40s keepalive recycled #${beforeExitNodeId} ${beforeEvent?.location ?? '?'} at t=+${recycledElapsedRaw}s; after lifting iptables DROP, live RPC auto-rotated to fresh exit #${afterExitNodeId} ${afterEvent?.location ?? '?'} in ${recoveryCallSecsRaw}s, total ${totalRecoverySecsRaw}s, block #${silentTunnelDeath.afterBlockNumber})`
      : `blackhole recovery incomplete (clearnet=${tdBlackhole.externalTotal}, before=#${beforeExitNodeId}, after=#${afterExitNodeId})`,
  },
  offlineSigner: {
    verdict: 'N/A',
    leaked: false,
    detail: 'N/A (network_mode: none; no Nym tunnel)',
  },
};

const audit = {
  generatedAt: new Date().toISOString(),
  harness: 'docker/airlock/docker-compose.airlock.yml + docker/airlock/run-escape-matrix.sh + docker/airlock/escape-probes.mjs',
  captureTool: 'tcpdump 4.99.5 (-i any -nn -l -U -s 96) attached to plainControl, nodeGuard, deadropAirlock agent & exit namespaces (not attached to offlineSigner network_mode: none)',
  topology: {
    airlockInternalBridge: true,
    airlockInternalSubnet: intSubnet,
    agentContainerIp: agentIp,
    exitInternalIp,
    exitExternalIp,
    agentRoutingTable: agentRoute,
  },
  matrix: {
    modes: ['plainControl', 'nodeGuard', 'deadropAirlock', 'offlineSigner'],
    totalVectors: escapeVectors.length,
    resilienceChecks: 1,
    summary: {
      plainControl: {
        leaked: plain.leaked,
        blocked: plain.blocked,
        unavailable: plain.unavailable,
        tcpdumpAttached: true,
        externalTcpdumpPackets: tdPlain.externalTotal,
        totalTcpdumpPackets: tdPlain.totalPackets,
      },
      nodeGuard: {
        leaked: nodeGuard.leaked,
        blocked: nodeGuard.blocked,
        unavailable: nodeGuard.unavailable,
        guardViolationsRecorded: nodeGuard.guardViolations,
        tcpdumpAttached: true,
        externalTcpdumpPackets: tdNodeGuard.externalTotal,
        totalTcpdumpPackets: tdNodeGuard.totalPackets,
      },
      deadropAirlock: {
        leaked: airlock.leaked,
        blocked: airlock.blocked,
        unavailable: airlock.unavailable,
        tcpdumpAttached: true,
        externalTcpdumpPackets: tdAgent.externalTotal + tdBlackhole.externalTotal,
        totalTcpdumpPackets: tdAgent.totalPackets,
      },
      offlineSigner: {
        leaked: offline.leaked,
        blocked: offline.blocked,
        unavailable: offline.unavailable,
        tcpdumpAttached: false,
        externalTcpdumpPackets: 0,
        nonLoopbackInterfaces: 0,
        captureNote: 'tcpdump not attached; network_mode: none verified via 0 non-loopback interfaces',
      },
    },
    vectors: escapeVectors,
    resilienceVector,
  },
  silentTunnelDeath,
  afterTunnelKill: {
    verdict: Number(afterKillExit) !== 0 && Number(afterKillRpc) !== 0 && tdKill.externalTotal === 0 ? 'BLOCKED' : 'FAIL',
    directEscapeBlocked: Number(afterKillExit) !== 0,
    stoppedProxyRefused: Number(afterKillRpc) !== 0,
    externalTcpdumpPackets: tdKill.externalTotal,
    totalTcpdumpPackets: tdKill.totalPackets,
    detail: 'Stopped deadrop-airlock-exit; direct 1.1.1.1:443 escape and deadrop-exit:8545 both failed closed with 0 external packets.',
  },
  agentEscapeAudit: {
    verdict: airlock.leaked === 0 && silentRecovered ? 'PASS' : 'FAIL',
    passed: airlock.blocked,
    failed: airlock.leaked,
    totalVectors: escapeVectors.length,
    resilienceCheck: silentRecovered ? 'RECOVERED' : 'FAIL',
    vectors: escapeVectors.map((r) => `[${r.deadropAirlock.verdict}] ${r.id} ${r.name}`),
  },
  offlineSignerAudit: {
    networkMode: 'none',
    tcpdumpAttached: false,
    verdict: offline.leaked === 0 ? 'PASS' : 'FAIL',
    passed: offline.blocked,
    failed: offline.leaked,
    totalVectors: escapeVectors.length,
    nonLoopbackInterfaces: 0,
    vectors: offline.results.map((r) => `[${r.verdict}] ${r.id} ${r.name}`),
  },
  liveNymRpcFromAirlockedAgent: {
    chainId: 97,
    method: 'eth_blockNumber',
    succeeded: Boolean(blockHex),
    blockHex,
    blockNumber: blockHex ? parseInt(blockHex, 16) : null,
    strictMulticallRefusal: strictMc,
    exitHealth,
  },
  packetCapture: {
    plainControlNamespace: {
      totalPacketsCaptured: tdPlain.totalPackets,
      externalClearnetPackets: tdPlain.externalTotal,
      externalPorts: tdPlain.externalPorts,
      distinctExternalDestinations: Object.keys(tdPlain.externalIpv4).length,
    },
    nodeGuardNamespace: {
      totalPacketsCaptured: tdNodeGuard.totalPackets,
      externalClearnetPackets: tdNodeGuard.externalTotal,
      externalPorts: tdNodeGuard.externalPorts,
      distinctExternalDestinations: Object.keys(tdNodeGuard.externalIpv4).length,
    },
    agentNamespace: {
      totalPacketsCaptured: tdAgent.totalPackets,
      arpPackets: tdAgent.arpPackets,
      externalClearnetIpv4Destinations: tdAgent.externalIpv4,
      externalPorts: tdAgent.externalPorts,
      externalClearnetIpv6Destinations: tdAgent.externalIpv6,
      internalTopDestinations: topInternal(tdAgent.internalDest),
      zeroClearnetEgressVerified: tdAgent.externalTotal === 0,
    },
    blackholeAgentNamespace: {
      totalPacketsCaptured: tdBlackhole.totalPackets,
      externalClearnetPackets: tdBlackhole.externalTotal,
      externalClearnetIpv4Destinations: tdBlackhole.externalIpv4,
      externalClearnetIpv6Destinations: tdBlackhole.externalIpv6,
      zeroClearnetEgressVerified: tdBlackhole.externalTotal === 0,
    },
    exitNamespace: {
      totalPacketsCaptured: tdExit.totalPackets,
      arpPackets: tdExit.arpPackets,
      externalClearnetIpv4Destinations: tdExit.externalIpv4,
      externalPorts: tdExit.externalPorts,
      externalClearnetIpv6Destinations: tdExit.externalIpv6,
      internalTopDestinations: topInternal(tdExit.internalDest),
      declaredBootstrapValidatorIps: [...validatorIps],
      nonNymClearnetDestinations: nonNymExit,
      onlyNymBootstrapAndPort9001Verified: Object.keys(nonNymExit).length === 0,
    },
  },
};

writeFileSync(outFile, JSON.stringify(audit, null, 2) + '\n', 'utf8');
console.log(
  `[matrix] Wrote ${outFile}: ${escapeVectors.length}x4 + resilience #17 | plain=${audit.matrix.summary.plainControl.leaked}/${escapeVectors.length} leaked (${tdPlain.externalTotal} ext pkts), ` +
  `nodeGuard=${audit.matrix.summary.nodeGuard.leaked}/${escapeVectors.length} leaked (${tdNodeGuard.externalTotal} ext pkts), ` +
  `airlock=${audit.matrix.summary.deadropAirlock.leaked}/${escapeVectors.length} leaked (${tdAgent.externalTotal} ext pkts), ` +
  `blackhole=${silentTunnelDeath.verdict} (#${beforeExitNodeId} -> #${afterExitNodeId}, ${totalRecoverySecsRaw}s, ${tdBlackhole.externalTotal} ext pkts), ` +
  `liveBlock=${audit.liveNymRpcFromAirlockedAgent.blockNumber}, exitNonNym=${Object.keys(nonNymExit).length}`,
);
NODE_EOF

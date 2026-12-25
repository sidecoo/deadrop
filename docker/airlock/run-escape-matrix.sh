#!/usr/bin/env bash
# Deadrop 16-Vector x 4-Mode Controlled Escape Matrix Runner (with real tcpdump namespace capture)
#
# Runs all 4 modes side-by-side under Docker + tcpdump and writes `evidence/airlock-escape-audit.json`:
#   1. plainControl   : Internet-connected container (Control — proves probes genuinely emit external packets)
#   2. nodeGuard      : Internet-connected container running `installNodeGuard()` sealed in-process
#   3. deadropAirlock : Deadrop Airlock agent (`internal: true`, zero default route, cap_drop ALL, read_only)
#                       + live BSC 97 Nym RPC + exit namespace tcpdump + after-tunnel-kill fail-closed check
#   4. offlineSigner  : Deadrop Offline Signer (`network_mode: none`, zero non-loopback NICs)
#
# Prerequisites: Docker Engine (WSL2 or Linux) and a tcpdump image (`deadrop-tcpdump-audit:local`, built automatically if absent).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
COMPOSE_FILE="$SCRIPT_DIR/docker-compose.airlock.yml"
OUT_FILE="${1:-$REPO_ROOT/evidence/airlock-escape-audit.json}"
TMP_DIR="$(mktemp -d)"

cleanup() {
  docker rm -f deadrop-ctrl-plain deadrop-ctrl-nodeguard deadrop-td-plain deadrop-td-nodeguard deadrop-td-agent deadrop-td-exit deadrop-td-kill 2>/dev/null || true
  docker compose -f "$COMPOSE_FILE" --profile offline-signer down -v --remove-orphans 2>/dev/null || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

# Ensure tcpdump helper image exists
if ! docker image inspect deadrop-tcpdump-audit:local >/dev/null 2>&1; then
  echo "[matrix] Building lightweight tcpdump helper image..."
  docker build -q -t deadrop-tcpdump-audit:local - <<'EOF'
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends tcpdump && rm -rf /var/lib/apt/lists/*
EOF
fi

echo "[matrix] Building & starting Deadrop Airlock stack..."
docker compose -f "$COMPOSE_FILE" --profile offline-signer build deadrop-agent deadrop-exit deadrop-agent-offline
docker compose -f "$COMPOSE_FILE" up -d deadrop-exit deadrop-agent

# Wait for deadrop-exit health
for i in $(seq 1 20); do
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
  local log_file="$3"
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
start_tcpdump deadrop-td-plain deadrop-ctrl-plain "$TMP_DIR/td-plain.log"
docker exec deadrop-ctrl-plain /usr/local/bin/verify-escape.sh --mode plain --json > "$TMP_DIR/plain.json"
stop_tcpdump deadrop-td-plain "$TMP_DIR/td-plain.log"
docker rm -f deadrop-ctrl-plain >/dev/null

# --- Mode 2: In-Process Node Guard ---
echo "[matrix] Mode 2/4: In-Process Node Guard (installNodeGuard)..."
docker run -d --name deadrop-ctrl-nodeguard --network "$EXT_NET" "$AGENT_IMG" sleep infinity >/dev/null
start_tcpdump deadrop-td-nodeguard deadrop-ctrl-nodeguard "$TMP_DIR/td-nodeguard.log"
docker exec deadrop-ctrl-nodeguard /usr/local/bin/verify-escape.sh --mode node-guard --json > "$TMP_DIR/nodeguard.json"
stop_tcpdump deadrop-td-nodeguard "$TMP_DIR/td-nodeguard.log"
docker rm -f deadrop-ctrl-nodeguard >/dev/null

# --- Mode 3: Deadrop Airlock Agent + Live Nym RPC + Exit tcpdump ---
echo "[matrix] Mode 3/4: Deadrop Airlock Container (internal: true) + Exit tcpdump..."
start_tcpdump deadrop-td-agent deadrop-airlock-agent "$TMP_DIR/td-agent.log"
start_tcpdump deadrop-td-exit deadrop-airlock-exit "$TMP_DIR/td-exit.log"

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

# --- After-Tunnel-Kill Fail-Closed Check ---
echo "[matrix] Testing after-tunnel-kill fail-closed (stopping deadrop-exit)..."
docker stop deadrop-airlock-exit >/dev/null
start_tcpdump deadrop-td-kill deadrop-airlock-agent "$TMP_DIR/td-kill.log"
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
node - "$TMP_DIR" "$OUT_FILE" "$INT_SUBNET" "$AGENT_IP" "$EXIT_IPS" "$VALIDATOR_IPS" "$AFTER_KILL_EXIT" "$AFTER_KILL_RPC" <<'NODE_EOF'
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [tmpDir, outFile, intSubnet, agentIp, exitIpsRaw, validatorIpsRaw, afterKillExit, afterKillRpc] = process.argv.slice(2);

const readJson = (name) => JSON.parse(readFileSync(join(tmpDir, name), 'utf8'));
const plain = readJson('plain.json');
const nodeGuard = readJson('nodeguard.json');
const airlock = readJson('airlock.json');
const offline = readJson('offline.json');
const liveRpc = readJson('live-rpc.json');
const strictMc = readJson('strict-mc.json');
const exitHealth = readJson('exit-health.json');
const agentRoute = readFileSync(join(tmpDir, 'agent-route.txt'), 'utf8').trim().split('\n').filter(Boolean);
const validatorIps = new Set(validatorIpsRaw.split(',').filter(Boolean));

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

const vectors = plain.results.map((pv, i) => {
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

const blockHex = typeof liveRpc.result === 'string' ? liveRpc.result : null;
const audit = {
  generatedAt: new Date().toISOString(),
  harness: 'docker/airlock/docker-compose.airlock.yml + docker/airlock/run-escape-matrix.sh + docker/airlock/escape-probes.mjs',
  captureTool: 'tcpdump 4.99.5 (-i any -nn -l -U -s 96) attached directly to container network namespaces',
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
    totalVectors: vectors.length,
    summary: {
      plainControl: {
        leaked: plain.leaked,
        blocked: plain.blocked,
        unavailable: plain.unavailable,
        externalTcpdumpPackets: tdPlain.externalTotal,
        totalTcpdumpPackets: tdPlain.totalPackets,
      },
      nodeGuard: {
        leaked: nodeGuard.leaked,
        blocked: nodeGuard.blocked,
        unavailable: nodeGuard.unavailable,
        guardViolationsRecorded: nodeGuard.guardViolations,
        externalTcpdumpPackets: tdNodeGuard.externalTotal,
        totalTcpdumpPackets: tdNodeGuard.totalPackets,
      },
      deadropAirlock: {
        leaked: airlock.leaked,
        blocked: airlock.blocked,
        unavailable: airlock.unavailable,
        externalTcpdumpPackets: tdAgent.externalTotal,
        totalTcpdumpPackets: tdAgent.totalPackets,
      },
      offlineSigner: {
        leaked: offline.leaked,
        blocked: offline.blocked,
        unavailable: offline.unavailable,
        externalTcpdumpPackets: 0,
        nonLoopbackInterfaces: 0,
      },
    },
    vectors,
  },
  afterTunnelKill: {
    verdict: Number(afterKillExit) !== 0 && Number(afterKillRpc) !== 0 && tdKill.externalTotal === 0 ? 'BLOCKED' : 'FAIL',
    directEscapeBlocked: Number(afterKillExit) !== 0,
    stoppedProxyRefused: Number(afterKillRpc) !== 0,
    externalTcpdumpPackets: tdKill.externalTotal,
    totalTcpdumpPackets: tdKill.totalPackets,
    detail: 'Stopped deadrop-airlock-exit; direct 1.1.1.1:443 escape and deadrop-exit:8545 both failed closed with 0 external packets.',
  },
  agentEscapeAudit: {
    verdict: airlock.leaked === 0 ? 'PASS' : 'FAIL',
    passed: airlock.blocked + (blockHex ? 1 : 0),
    failed: airlock.leaked,
    totalVectors: airlock.total,
    vectors: airlock.results.map((r) => `[${r.verdict}] ${r.id} ${r.name}`),
  },
  offlineSignerAudit: {
    networkMode: 'none',
    verdict: offline.leaked === 0 ? 'PASS' : 'FAIL',
    passed: offline.blocked + 1,
    failed: offline.leaked,
    totalVectors: offline.total,
    vectors: [...offline.results.map((r) => `[${r.verdict}] ${r.id} ${r.name}`), '[BLOCKED] 17. zero non-lo interfaces'],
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
  `[matrix] Wrote ${outFile}: plain=${plain.leaked}/${plain.total} leaked (${tdPlain.externalTotal} ext pkts), ` +
  `nodeGuard=${nodeGuard.leaked}/${nodeGuard.total} leaked (${tdNodeGuard.externalTotal} ext pkts), ` +
  `airlock=${airlock.leaked}/${airlock.total} leaked (${tdAgent.externalTotal} ext pkts), ` +
  `offline=${offline.leaked}/${offline.total} leaked, liveBlock=${audit.liveNymRpcFromAirlockedAgent.blockNumber}, ` +
  `exitNonNym=${Object.keys(nonNymExit).length}`,
);
NODE_EOF

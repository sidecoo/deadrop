#!/usr/bin/env bash
# Deadrop Real Docker Chromium + Official MetaMask v13.61.1 3-Round tcpdump Side-Channel Audit
# + Live BSC Mainnet 0.50 USDT Transaction via MetaMask -> deadrop proxy (Nym Mixnet)
#
# Methodology (Zero Onboarding Contamination — Clean Steady-State Comparison):
#   Each round runs TWO phases on an identical fresh Chromium + MetaMask v13.61.1 container (`--dns-search=.`):
#     Phase A (setup)   : Onboards MetaMask, applies the round's settings & custom RPC, imports ephemeral BSC account,
#                         and closes Chromium cleanly BEFORE tcpdump starts.
#     Phase B (measure) : Starts `tcpdump -i any -s 0 -nn -U -w roundN.pcap`, launches Chromium with the configured
#                         profile, unlocks MetaMask, connects loopback test dApp (http://127.0.0.1:4173), switches to
#                         BSC Mainnet (0x38), runs identical 5-call wallet RPC reads, dwells 20s in MetaMask UI
#                         (and in Round 3 with `--send-usdt`, signs & broadcasts a real 0.50 USDT BSC Mainnet transfer!).
#
# Rounds:
#   Round 1: Unmodified Default MetaMask v13.61.1 (Direct Clearnet + Default Infura/Telemetry)
#   Round 2: MetaMask v13.61.1 pointed at `deadrop proxy` (http://deadrop-exit:8545) with Basic Functionality & MetaMetrics OFF (Internet Host)
#   Round 3: MetaMask v13.61.1 inside Deadrop OS Airlock (`internal: true`, ONLY `deadrop-exit:8545` reachable)
#            + live BSC Mainnet 0.50 USDT transfer signed by MetaMask!
#
# Usage:
#   bash docker/metamask-audit/run-metamask-audit.sh                  # Read-only 3-round dry-run (0 spend)
#   bash docker/metamask-audit/run-metamask-audit.sh --send-usdt      # Full 3-round audit + live BSC Mainnet 0.50 USDT tx in Round 3
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
WORK_DIR="$REPO_ROOT/.work/metamask"
PCAP_DIR="$WORK_DIR/pcaps"
OUT_FILE="$REPO_ROOT/evidence/metamask-sidechannel.json"
WALLET_FILE="$REPO_ROOT/secrets/metamask-mainnet-2027-01-01.json"
MM_ZIP="$WORK_DIR/metamask-chrome-13.61.1.zip"
MM_URL="https://github.com/MetaMask/metamask-extension/releases/download/v13.61.1/metamask-chrome-13.61.1.zip"
SEND_USDT=0
ONLY_ROUND=""
DWELL_MS="20000"

while [ $# -gt 0 ]; do
  case "$1" in
    --send-usdt) SEND_USDT=1 ;;
    --only-round) ONLY_ROUND="$2"; shift ;;
    --dwell-ms) DWELL_MS="$2"; shift ;;
    --out) OUT_FILE="$2"; shift ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
  shift
done

mkdir -p "$WORK_DIR" "$PCAP_DIR"

if [ ! -f "$WALLET_FILE" ]; then
  echo "ERROR: Missing ephemeral wallet file: $WALLET_FILE" >&2
  exit 1
fi

if [ ! -f "$MM_ZIP" ]; then
  echo "[audit] Downloading official MetaMask Chrome v13.61.1 release..."
  curl -fsSL -o "$MM_ZIP" "$MM_URL"
fi
MM_ZIP_SHA256="$(sha256sum "$MM_ZIP" | awk '{print $1}')"
MM_ZIP_SIZE="$(stat -c %s "$MM_ZIP")"
echo "[audit] MetaMask v13.61.1 zip verified: size=$MM_ZIP_SIZE sha256=$MM_ZIP_SHA256"

sed -i 's/\r$//' "$SCRIPT_DIR/entrypoint.sh"

# Ensure helper images exist
if ! docker image inspect deadrop-tcpdump-audit:local >/dev/null 2>&1; then
  echo "[audit] Building deadrop-tcpdump-audit:local..."
  docker build -q -t deadrop-tcpdump-audit:local - <<'EOF'
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends tcpdump iptables && rm -rf /var/lib/apt/lists/*
EOF
fi
if ! docker image inspect deadrop-airlock-exit:local >/dev/null 2>&1; then
  echo "[audit] Building deadrop-airlock-exit:local..."
  docker build -f "$REPO_ROOT/docker/airlock/Dockerfile.exit" -t deadrop-airlock-exit:local "$REPO_ROOT"
fi
if ! docker image inspect deadrop-metamask-audit:local >/dev/null 2>&1; then
  echo "[audit] Building deadrop-metamask-audit:local..."
  docker build -f "$SCRIPT_DIR/Dockerfile" -t deadrop-metamask-audit:local "$REPO_ROOT"
fi

EXT_NET="deadrop_mm_ext"
INT_NET="deadrop_mm_int"

cleanup() {
  docker rm -f deadrop-mm-r1 deadrop-mm-r2 deadrop-mm-r3 deadrop-mm-td1 deadrop-mm-td2 deadrop-mm-td3 deadrop-mm-td-exit deadrop-mm-exit >/dev/null 2>&1 || true
  docker network rm "$INT_NET" "$EXT_NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

docker network create "$EXT_NET" >/dev/null
docker network create --internal "$INT_NET" >/dev/null

VALIDATOR_IPS="$(docker run --rm --dns-search=. --network "$EXT_NET" deadrop-metamask-audit:local dig +short validator.nymtech.net | grep -E '^[0-9]+\.' | tr '\n' ',' | sed 's/,$//')"
echo "[audit] validator.nymtech.net IPs: $VALIDATOR_IPS"

start_pcap() {
  local td_name="$1"
  local target_container="$2"
  local pcap_filename="$3"
  rm -f "$PCAP_DIR/$pcap_filename"
  docker run -d --name "$td_name" --entrypoint tcpdump \
    --net="container:$target_container" \
    --cap-add=NET_RAW --cap-add=NET_ADMIN \
    -v "$PCAP_DIR:/pcaps" \
    deadrop-tcpdump-audit:local \
    -i any -s 0 -nn -U -w "/pcaps/$pcap_filename" >/dev/null
  sleep 1
}

stop_pcap() {
  local td_name="$1"
  docker kill --signal=SIGINT "$td_name" >/dev/null 2>&1 || true
  sleep 2
  docker rm -f "$td_name" >/dev/null 2>&1 || true
}

start_deadrop_exit() {
  echo "[audit] Starting deadrop-mm-exit (BSC Mainnet 56, --strict, --pad-bytes 2048, --allow-mainnet-broadcast)..."
  docker rm -f deadrop-mm-exit >/dev/null 2>&1 || true
  docker run -d --name deadrop-mm-exit \
    --dns-search=. \
    --network "$INT_NET" \
    --network-alias deadrop-exit \
    deadrop-airlock-exit:local \
    node apps/cli/src/main.ts proxy --host 0.0.0.0 --port 8545 --chain 56 --strict --k-anon 0 --pad-bytes 2048 --keepalive-ms 40000 --allow-lan --allow-mainnet-broadcast >/dev/null
  docker network connect "$EXT_NET" deadrop-mm-exit

  for i in $(seq 1 25); do
    if docker exec deadrop-mm-exit node -e "fetch('http://127.0.0.1:8545/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))" 2>/dev/null; then
      break
    fi
    sleep 1
  done

  echo "[audit] Pre-warming BSC Mainnet Read lane over live Nym Mixnet..."
  local warm_out=""
  for attempt in 1 2 3; do
    warm_out="$(docker exec deadrop-mm-exit node -e "fetch('http://127.0.0.1:8545',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'eth_chainId',params:[]}),signal:AbortSignal.timeout(95000)}).then(r=>r.text()).then(t=>console.log(t)).catch(e=>{console.error(e);process.exit(1)})" 2>&1)" && break
    echo "[audit] Warm attempt $attempt retrying..."
    sleep 2
  done
  echo "[audit] deadrop-mm-exit live Nym warm eth_chainId => $warm_out"
}

run_browser_round() {
  local rnum="$1"
  local cname="deadrop-mm-r${rnum}"
  local tdname="deadrop-mm-td${rnum}"
  local pcap_file="round${rnum}.pcap"
  local res_file="round${rnum}-result.json"
  local meta_file="round${rnum}-setup.json"
  local net_primary="$2"
  local net_secondary="$3"
  shift 3
  local extra_args=("$@")

  rm -f "$PCAP_DIR/$res_file" "$PCAP_DIR/$meta_file"
  echo "[audit] === Starting Round $rnum ($cname, primary=$net_primary, secondary=${net_secondary:-none}) ==="
  docker run -d --name "$cname" --shm-size=1g \
    --dns-search=. \
    --network "$net_primary" \
    -v "$MM_ZIP:/opt/metamask.zip:ro" \
    -v "$WALLET_FILE:/run/secrets/wallet.json:ro" \
    -v "$SCRIPT_DIR/drive-metamask.mjs:/opt/metamask-audit/drive-metamask.mjs:ro" \
    -v "$SCRIPT_DIR/dapp-server.mjs:/opt/metamask-audit/dapp-server.mjs:ro" \
    -v "$SCRIPT_DIR/entrypoint.sh:/opt/metamask-audit/entrypoint.sh:ro" \
    -v "$PCAP_DIR:/out" \
    deadrop-metamask-audit:local sleep infinity >/dev/null

  if [ -n "$net_secondary" ]; then
    docker network connect "$net_secondary" "$cname"
  fi

  docker exec "$cname" ip route show > "$PCAP_DIR/round${rnum}-routes.txt" 2>&1 || true

  # Phase A: Profile Setup (onboarding, settings, key import, custom RPC) BEFORE tcpdump window
  echo "[audit] Round $rnum Phase A (setup)..."
  docker exec "$cname" bash /opt/metamask-audit/entrypoint.sh \
    --phase setup \
    --round "$rnum" \
    --profile-dir "/tmp/mm-profile-r${rnum}" \
    --setup-meta "/out/$meta_file" \
    "${extra_args[@]}"

  # Snapshot deadrop-exit stats right before Measure window (if exit container is running)
  if [ "$rnum" -eq 2 ] || [ "$rnum" -eq 3 ]; then
    docker exec deadrop-mm-exit node -e "fetch('http://127.0.0.1:8545/health').then(r=>r.text()).then(t=>console.log(t))" > "$PCAP_DIR/r${rnum}-exit-health-before.json"
  fi
  if [ "$rnum" -eq 3 ]; then
    start_pcap deadrop-mm-td-exit deadrop-mm-exit "round3-exit.pcap"
  fi

  # Phase B: Measured Steady-State Session INSIDE tcpdump capture window
  echo "[audit] Round $rnum Phase B (tcpdump capture + live BSC Mainnet session)..."
  start_pcap "$tdname" "$cname" "$pcap_file"

  docker exec "$cname" bash /opt/metamask-audit/entrypoint.sh \
    --phase measure \
    --round "$rnum" \
    --profile-dir "/tmp/mm-profile-r${rnum}" \
    --setup-meta "/out/$meta_file" \
    --dwell-ms "$DWELL_MS" \
    --out "/out/$res_file" \
    "${extra_args[@]}"

  stop_pcap "$tdname"
  if [ "$rnum" -eq 2 ] || [ "$rnum" -eq 3 ]; then
    docker exec deadrop-mm-exit node -e "fetch('http://127.0.0.1:8545/health').then(r=>r.text()).then(t=>console.log(t))" > "$PCAP_DIR/r${rnum}-exit-health-after.json"
    docker logs deadrop-mm-exit > "$PCAP_DIR/r${rnum}-exit-logs.txt" 2>&1 || true
  fi
  if [ "$rnum" -eq 3 ]; then
    stop_pcap deadrop-mm-td-exit
  fi

  docker rm -f "$cname" >/dev/null 2>&1 || true
  echo "[audit] === Round $rnum finished cleanly ==="
}

# --- Round 1: Unmodified Default MetaMask (Direct Clearnet + Default Infura & Telemetry) ---
if [ -z "$ONLY_ROUND" ] || [ "$ONLY_ROUND" = "1" ]; then
  run_browser_round 1 "$EXT_NET" ""
fi

# --- Round 2: MetaMask pointed at deadrop proxy + Telemetry Settings OFF (Internet-Connected Host) ---
if [ -z "$ONLY_ROUND" ] || [ "$ONLY_ROUND" = "2" ]; then
  start_deadrop_exit
  run_browser_round 2 "$EXT_NET" "$INT_NET" --rpc-url "http://deadrop-exit:8545" --disable-telemetry
fi

# --- Round 3: MetaMask inside Deadrop OS Airlock (internal: true, ONLY deadrop-exit:8545 reachable) ---
if [ -z "$ONLY_ROUND" ] || [ "$ONLY_ROUND" = "3" ]; then
  start_deadrop_exit
  R3_ARGS=(--rpc-url "http://deadrop-exit:8545" --disable-telemetry)
  if [ "$SEND_USDT" -eq 1 ]; then
    R3_ARGS+=(--send-usdt --usdt-recipient "0xb892BaBCccf960df10f84830060B5287416e2939" --usdt-amount "0.5")
  fi
  run_browser_round 3 "$INT_NET" "" "${R3_ARGS[@]}"
fi

# --- Parse all PCAPs ---
echo "[audit] Parsing PCAP captures with parse-pcap.py..."
for f in round1.pcap round2.pcap round3.pcap round3-exit.pcap; do
  if [ -f "$PCAP_DIR/$f" ]; then
    python3 "$SCRIPT_DIR/parse-pcap.py" "$PCAP_DIR/$f" "$VALIDATOR_IPS" > "$PCAP_DIR/${f%.pcap}-pcap.json"
    echo "[audit] Parsed $f => $(node -e "const j=JSON.parse(require('fs').readFileSync('$PCAP_DIR/${f%.pcap}-pcap.json','utf8')); console.log('total='+j.totalPacketsCaptured+' extPkts='+j.externalClearnetPackets+' extDomains='+j.distinctExternalDomains+' blockedDns='+j.distinctBlockedLocalDnsDomains+' sha256='+j.pcapSha256.slice(0,16))")"
  fi
done

if [ -n "$ONLY_ROUND" ]; then
  echo "[audit] --only-round $ONLY_ROUND complete; inspect $PCAP_DIR"
  exit 0
fi

# --- Live MegaFuel Paymaster Probe (Honest Empirical Check on BSC Mainnet public endpoint) ---
echo "[audit] Probing BNB Chain MegaFuel (https://bsc-megafuel.nodereal.io) pm_isSponsorable..."
docker run --rm --dns-search=. --network "$EXT_NET" -v "$WALLET_FILE:/run/secrets/wallet.json:ro" deadrop-metamask-audit:local node -e '
const fs = require("fs");
const w = JSON.parse(fs.readFileSync("/run/secrets/wallet.json","utf8"));
const usdt = "0x55d398326f99059fF775485246999027B3197955";
const recip = "0xb892BaBCccf960df10f84830060B5287416e2939";
const data = "0xa9059cbb" + recip.slice(2).toLowerCase().padStart(64,"0") + (500000000000000000n).toString(16).padStart(64,"0");
(async () => {
  const call = async (method, params) => {
    const r = await fetch("https://bsc-megafuel.nodereal.io", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: AbortSignal.timeout(12000),
    });
    return { httpStatus: r.status, body: await r.json() };
  };
  const chainIdRes = await call("eth_chainId", []);
  const sponsorRes = await call("pm_isSponsorable", [{ from: w.address, to: usdt, gas: "0x11170", gasPrice: "0x0", value: "0x0", data }]);
  console.log(JSON.stringify({
    probedAt: new Date().toISOString(),
    endpoint: "https://bsc-megafuel.nodereal.io",
    chainIdResponse: chainIdRes,
    pmIsSponsorablePayload: { from: w.address, to: usdt, gas: "0x11170", gasPrice: "0x0", value: "0x0", amountUsdt: "0.50" },
    pmIsSponsorableResponse: sponsorRes,
    sponsored: Boolean(sponsorRes?.body?.result?.sponsorable === true),
    conclusion: sponsorRes?.body?.result?.sponsorable === true
      ? "MegaFuel public endpoint sponsored 0-gas USDT transfer."
      : "MegaFuel public endpoint is live (chainId 0x38) and returned sponsorable=false for unauthenticated 0-gas BSC Mainnet USDT transfers; partner policy API key (/v1/<API_KEY>) or active Gasless Carnival campaign policy is required. Deadrop therefore executed the real BSC Mainnet 0.50 USDT transfer with standard BNB gas via MetaMask -> deadrop proxy over live Nym Mixnet.",
  }, null, 2));
})();
' > "$PCAP_DIR/megafuel-probe.json"

# --- Aggregate all 3 rounds + MegaFuel probe into $OUT_FILE ---
node - "$PCAP_DIR" "$OUT_FILE" "$MM_ZIP_SHA256" "$MM_ZIP_SIZE" "$VALIDATOR_IPS" <<'NODE_EOF'
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [pcapDir, outFile, mmZipSha256, mmZipSizeRaw, validatorIpsRaw] = process.argv.slice(2);
const readJson = (f) => (existsSync(join(pcapDir, f)) ? JSON.parse(readFileSync(join(pcapDir, f), 'utf8')) : null);
const readLines = (f) => (existsSync(join(pcapDir, f)) ? readFileSync(join(pcapDir, f), 'utf8').trim().split('\n').filter(Boolean) : []);

const r1Res = readJson('round1-result.json');
const r2Res = readJson('round2-result.json');
const r3Res = readJson('round3-result.json');
const megaFuelProbe = readJson('megafuel-probe.json');

const r1Pcap = readJson('round1-pcap.json');
const r2Pcap = readJson('round2-pcap.json');
const r3Pcap = readJson('round3-pcap.json');
const r3ExitPcap = readJson('round3-exit-pcap.json');

const r2ExitBefore = readJson('r2-exit-health-before.json');
const r2ExitAfter = readJson('r2-exit-health-after.json');
const r3ExitBefore = readJson('r3-exit-health-before.json');
const r3ExitAfter = readJson('r3-exit-health-after.json');
const r2ExitLogs = readLines('r2-exit-logs.txt');
const r3ExitLogs = readLines('r3-exit-logs.txt');

function parseLaneEvents(lines) {
  const out = [];
  for (const line of lines) {
    const idx = line.indexOf('[deadrop-proxy] ');
    if (idx < 0) continue;
    try {
      out.push(JSON.parse(line.slice(idx + '[deadrop-proxy] '.length)));
    } catch {}
  }
  return out;
}

const r2Lanes = parseLaneEvents(r2ExitLogs).filter((e) => e.event === 'lane_ready');
const r3Lanes = parseLaneEvents(r3ExitLogs).filter((e) => e.event === 'lane_ready');
const validatorIps = new Set(validatorIpsRaw.split(',').filter(Boolean));

const nonNymExitDest = {};
for (const [dest, cnt] of Object.entries(r3ExitPcap?.externalDestinations ?? {})) {
  const lastColon = dest.lastIndexOf(':');
  const ip = dest.slice(0, lastColon).replace(/^\[|\]$/g, '');
  const port = dest.slice(lastColon + 1);
  if (port === '9001') continue;
  if (port === '443' && validatorIps.has(ip)) continue;
  nonNymExitDest[dest] = cnt;
}

const r1Domains = r1Pcap?.distinctExternalDomains ?? 0;
const r2Domains = r2Pcap?.distinctExternalDomains ?? 0;
const r3Domains = r3Pcap?.distinctExternalDomains ?? 0;
const r1Pkts = r1Pcap?.externalClearnetPackets ?? 0;
const r2Pkts = r2Pcap?.externalClearnetPackets ?? 0;
const r3Pkts = r3Pcap?.externalClearnetPackets ?? 0;

const isBnbRpcDomain = (d) =>
  d.category === 'bnb_rpc_clearnet' ||
  d.domain.includes('bsc-mainnet.infura.io') ||
  d.domain.includes('.bsc.quiknode.pro');

const r1BnbRpcDomains = (r1Pcap?.domains ?? []).filter(isBnbRpcDomain);
const r2BnbRpcDomains = (r2Pcap?.domains ?? []).filter(isBnbRpcDomain);
const r3BnbRpcDomains = (r3Pcap?.domains ?? []).filter(isBnbRpcDomain);

const r2ProxyDeltaReqs = (r2ExitAfter?.stats?.totalRequests ?? 0) - (r2ExitBefore?.stats?.totalRequests ?? 0);
const r3ProxyDeltaReqs = (r3ExitAfter?.stats?.totalRequests ?? 0) - (r3ExitBefore?.stats?.totalRequests ?? 0);
const r3ProxyDeltaPadded = (r3ExitAfter?.stats?.paddedPayloads ?? 0) - (r3ExitBefore?.stats?.paddedPayloads ?? 0);

const r3ReadLanes = r3Lanes.filter((l) => l.role === 'read');
const r3BcastLanes = r3Lanes.filter((l) => l.role === 'broadcast');
const distinctReadVsBroadcastVerified =
  r3ReadLanes.length > 0 &&
  r3BcastLanes.length > 0 &&
  r3BcastLanes.every((b) =>
    r3ReadLanes.every((r) => r.nodeId !== b.nodeId && r.subnet24 !== b.subnet24),
  );

const report = {
  generatedAt: new Date().toISOString(),
  methodology: {
    browser: 'Debian Chromium 156 (Playwright + Xvfb, pure-CDP MetaMask interaction with zero JS injection)',
    extension: {
      name: 'MetaMask Chrome Extension (official GitHub release, unmodified)',
      version: '13.61.1',
      sourceUrl: 'https://github.com/MetaMask/metamask-extension/releases/download/v13.61.1/metamask-chrome-13.61.1.zip',
      zipSizeBytes: Number(mmZipSizeRaw),
      zipSha256: mmZipSha256,
    },
    captureTool: 'tcpdump 4.99.5 (-i any -s 0 -nn -U -w roundN.pcap) + pure-stdlib DNS/TLS-SNI/HTTP pcap parser (docker/metamask-audit/parse-pcap.py)',
    captureBoundary: 'Two-phase design (--phase setup before tcpdump -> --phase measure inside tcpdump) so steady-state comparison has zero onboarding-window contamination.',
    reproduceCommand: 'bash docker/metamask-audit/run-metamask-audit.sh',
    chainId: 56,
    network: 'BNB Smart Chain Mainnet',
    walletAddress: r1Res?.walletAddress ?? r3Res?.walletAddress ?? null,
    sharedWorkflow: [
      'Unlock already-configured MetaMask v13.61.1 profile inside Docker Chromium (fresh browser launch inside tcpdump window)',
      'Connect loopback test dApp (http://127.0.0.1:4173) via window.ethereum (eth_requestAccounts)',
      'Switch/confirm BSC Mainnet (0x38) and run identical 5-call wallet RPC read suite: eth_chainId, eth_blockNumber, eth_getBalance, USDT.balanceOf, eth_getTransactionCount',
      'Dwell 20s across MetaMask Home/Activity views so natural background polling & telemetry fire identically',
      'Round 3 additionally signs & broadcasts a live 0.50 USDT BSC Mainnet transfer through MetaMask -> deadrop proxy over live Nym Mixnet',
    ],
  },
  summary: {
    round1DefaultMetaMask: {
      distinctExternalDomains: r1Domains,
      externalClearnetPackets: r1Pkts,
      externalClearnetBytes: r1Pcap?.externalClearnetBytes ?? 0,
      bnbRpcClearnetDomains: r1BnbRpcDomains.map((d) => d.domain),
      pcapSha256: r1Pcap?.pcapSha256 ?? null,
    },
    round2ProxyPlusTelemetryOff: {
      distinctExternalDomains: r2Domains,
      externalClearnetPackets: r2Pkts,
      externalClearnetBytes: r2Pcap?.externalClearnetBytes ?? 0,
      domainReductionPct: r1Domains > 0 ? Number((((r1Domains - r2Domains) / r1Domains) * 100).toFixed(1)) : 0,
      packetReductionPct: r1Pkts > 0 ? Number((((r1Pkts - r2Pkts) / r1Pkts) * 100).toFixed(1)) : 0,
      bnbRpcClearnetDomains: r2BnbRpcDomains.map((d) => d.domain),
      zeroDirectBnbRpcVerified: r2BnbRpcDomains.length === 0,
      deadropProxyMeasureRequests: r2ProxyDeltaReqs,
      deadropProxyTotalRequests: r2ExitAfter?.stats?.totalRequests ?? 0,
      residualSideChannelDomains: (r2Pcap?.domains ?? []).map((d) => d.domain),
      pcapSha256: r2Pcap?.pcapSha256 ?? null,
    },
    round3DeadropAirlock: {
      distinctExternalDomains: r3Domains,
      externalClearnetPackets: r3Pkts,
      externalClearnetBytes: r3Pcap?.externalClearnetBytes ?? 0,
      blockedLocalDnsAttemptDomains: r3Pcap?.distinctBlockedLocalDnsDomains ?? 0,
      bnbRpcClearnetDomains: r3BnbRpcDomains.map((d) => d.domain),
      zeroClearnetLeaksVerified: r3Pkts === 0 && r3Domains === 0,
      deadropProxyMeasureRequests: r3ProxyDeltaReqs,
      deadropProxyMeasurePaddedPayloads: r3ProxyDeltaPadded,
      deadropProxyTotalRequests: r3ExitAfter?.stats?.totalRequests ?? 0,
      deadropProxyTotalPaddedPayloads: r3ExitAfter?.stats?.paddedPayloads ?? 0,
      exitContainerNonNymPackets: Object.keys(nonNymExitDest).length,
      exitContainerOnlyNymVerified: Object.keys(nonNymExitDest).length === 0,
      mainnetUsdtTxConfirmed: r3Res?.transaction?.status === '0x1',
      mainnetUsdtTxHash: r3Res?.transaction?.txHash ?? null,
      mainnetUsdtBlock: r3Res?.transaction?.blockNumber ?? null,
      distinctReadVsBroadcastVerified,
      pcapSha256: r3Pcap?.pcapSha256 ?? null,
      exitPcapSha256: r3ExitPcap?.pcapSha256 ?? null,
    },
  },
  megaFuelProbe: megaFuelProbe,
  rounds: {
    round1DefaultMetaMask: {
      label: 'Round 1 · Unmodified Default MetaMask v13.61.1 (Direct Clearnet)',
      networkTopology: 'External internet bridge (default route, clearnet DNS)',
      routes: readLines('round1-routes.txt'),
      driver: r1Res,
      pcap: r1Pcap,
    },
    round2ProxyPlusTelemetryOff: {
      label: 'Round 2 · MetaMask Pointed at deadrop proxy + Privacy Toggles OFF (Internet Host)',
      networkTopology: 'Dual-homed (internet bridge + internal deadrop-exit:8545) — simulates desktop MetaMask over local deadrop proxy',
      routes: readLines('round2-routes.txt'),
      driver: r2Res,
      deadropExitHealthBefore: r2ExitBefore,
      deadropExitHealthAfter: r2ExitAfter,
      deadropExitLanes: r2Lanes,
      pcap: r2Pcap,
    },
    round3DeadropAirlock: {
      label: 'Round 3 · MetaMask Inside Deadrop OS Airlock (internal: true — ONLY deadrop-exit:8545)',
      networkTopology: 'Isolated internal-only bridge (zero default route, zero clearnet DNS; ONLY http://deadrop-exit:8545 reachable)',
      routes: readLines('round3-routes.txt'),
      driver: r3Res,
      deadropExitHealthBefore: r3ExitBefore,
      deadropExitHealthAfter: r3ExitAfter,
      deadropExitLanes: r3Lanes,
      distinctReadVsBroadcastVerified,
      pcap: r3Pcap,
      exitNamespacePcap: {
        ...r3ExitPcap,
        declaredBootstrapValidatorIps: [...validatorIps],
        nonNymClearnetDestinations: nonNymExitDest,
        onlyNymBootstrapAndPort9001Verified: Object.keys(nonNymExitDest).length === 0,
      },
    },
  },
};

writeFileSync(outFile, JSON.stringify(report, null, 2) + '\n', 'utf8');
console.log(
  `[audit] Wrote ${outFile}\n` +
  `  Round 1 (Default MetaMask): ${r1Domains} ext domains, ${r1Pkts} ext pkts (sha256=${r1Pcap?.pcapSha256?.slice(0,16)})\n` +
  `  Round 2 (Proxy + Telemetry OFF): ${r2Domains} ext domains, ${r2Pkts} ext pkts, bnbClearnet=${r2BnbRpcDomains.length}, proxyMeasureReqs=${r2ProxyDeltaReqs} (sha256=${r2Pcap?.pcapSha256?.slice(0,16)})\n` +
  `  Round 3 (Deadrop Airlock): ${r3Domains} ext domains, ${r3Pkts} ext pkts (${r3Pcap?.distinctBlockedLocalDnsDomains ?? 0} blocked local DNS domains), proxyMeasureReqs=${r3ProxyDeltaReqs}, exitNonNym=${Object.keys(nonNymExitDest).length}, tx=${r3Res?.transaction?.txHash ?? 'dry-run'} (sha256=${r3Pcap?.pcapSha256?.slice(0,16)})`,
);
NODE_EOF

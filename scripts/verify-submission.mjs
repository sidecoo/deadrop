#!/usr/bin/env node
/**
 * Deadrop Zero-Dependency Submission Verification Script (v6)
 *
 * Requires ONLY Node.js >= 22 (zero `npm install`, zero external packages).
 * Independently verifies:
 *   1. Cryptographic SHA-256 integrity of EVERY registered evidence & report artifact against `evidence/checksums.json`
 *      (mutating even 1 byte in any evidence file fails verification)
 *   2. Cross-file metric & evidence consistency across README.md, THREAT-MODEL.md, visibility.json, evidence.json,
 *      docs/ROUTING-REPORT.md, docs/JUDGING-MAP.md, and apps/web/src/data/captures.ts (zero stale 7-vector/11/11/10,515)
 *   3. Structural proof checks: BEP-736 0x71 PQ 3-country isolation, BSC Mainnet (56) 5-dimension dual-context proof,
 *      opBNB Mainnet (204) dual-context + BSC Mainnet (56) ERC-8004 #426304 proof, 4-lane Dual-Account BSC Mainnet USDT
 *      proof (4 countries: US/UA/FI/NL), 16x4 Airlock Escape Matrix + independent Resilience Check #17 `iptables DROP :9001`
 *      blackhole recovery, and official `@bnb-chain/mcp` + `deadrop wrap` over Nym logs
 *   4. Live deployment HTTP security headers, strict `wss://*:9001` CSP, and zero-redirect HTTP 200 on `/tunnel-frame`
 *   5. All 13 on-chain transaction receipts (`status === 0x1`) across BSC Mainnet (56), opBNB Mainnet (204), BSC Testnet (97), and opBNB Testnet (5611)
 *   6. All 3 Sourcify `exact_match` contract verifications
 *
 * Usage:
 *   node scripts/verify-submission.mjs
 *   node scripts/verify-submission.mjs --offline     # Verify local evidence, SHA-256 & cross-file consistency only
 *   node scripts/verify-submission.mjs --url https://deadrop.sidecoo.com
 */
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..');

const argv = process.argv.slice(2);
const offline = argv.includes('--offline');
const urlIdx = argv.indexOf('--url');
const liveUrl = (urlIdx >= 0 && argv[urlIdx + 1] ? argv[urlIdx + 1] : 'https://deadrop.sidecoo.com').replace(/\/$/, '');

const RPC_BY_CHAIN = {
  56: ['https://bsc-dataseed.bnbchain.org', 'https://bsc-rpc.publicnode.com'],
  97: ['https://data-seed-prebsc-1-s1.bnbchain.org:8545', 'https://97.rpc.thirdweb.com', 'https://bsc-testnet-rpc.publicnode.com'],
  204: ['https://opbnb-mainnet-rpc.bnbchain.org', 'https://opbnb-rpc.publicnode.com'],
  5611: ['https://opbnb-testnet-rpc.bnbchain.org', 'https://opbnb-testnet-rpc.publicnode.com'],
};

const EXPECTED_DEMO_VIDEO_ID = 'vtpEr9_wi90';
const STALE_DEMO_VIDEO_IDS = ['JQ-FSk4iGnQ', 'm35TuQCFzs4'];
const MAINNET_TX_HASH = '0x28c36676088957b47310e9712d0033ea2f9d3374e7e25d2649a7168c7089db90';
const OPBNB_MAINNET_TX_HASH = '0xc87749497873de5e38b41a017e32475dcef9a944aec97b5a9d033670e2085ff6';
const ERC8004_MAINNET_TX_HASH = '0xdff11bc0a1b632a8c7daa87353431e74c7148d433f019d3c98c5dc58005b5557';
const DUAL_USDT_A_TX_HASH = '0x5316c3323d66269c8002c8f97d2da9feddd35f204c1eab7f94a43c27aa0e75fb';
const DUAL_USDT_B_TX_HASH = '0x18f0702469f5f96b5f2aa22b5cac093ce9f648ad4dd7dbe53e59d032be32c1b4';
const METAMASK_AIRLOCK_USDT_TX_HASH = '0x95a5c14f14fdbd54337ee83e570c5b65c12a0f38ce26b718cc7cd01c282ac6dd';

const ONCHAIN_TXS = [
  { chainId: 56, label: 'BSC 56 Mainnet · MetaMask v13.61.1 Airlock 0.50 USDT', hash: METAMASK_AIRLOCK_USDT_TX_HASH, block: 142767134 },
  { chainId: 204, label: 'opBNB 204 Mainnet · dual-context self-transfer', hash: OPBNB_MAINNET_TX_HASH, block: 222366622 },
  { chainId: 56, label: 'BSC 56 Mainnet · ERC-8004 AgentIdentity #426304', hash: ERC8004_MAINNET_TX_HASH, block: 142534169 },
  { chainId: 56, label: 'BSC 56 Mainnet · 4-Lane Dual-Account USDT Leg A', hash: DUAL_USDT_A_TX_HASH, block: 142534666 },
  { chainId: 56, label: 'BSC 56 Mainnet · 4-Lane Dual-Account USDT Leg B', hash: DUAL_USDT_B_TX_HASH, block: 142534794 },
  { chainId: 56, label: 'BSC 56 Mainnet · dual-context self-transfer', hash: MAINNET_TX_HASH, block: 141472498 },
  { chainId: 97, label: 'BSC 97 · deploy DeadropPQAttestor (0x71)', hash: '0x68e7e558d53cdf44f62595cbff1e789651c1198540f28c0be81fe0dd170b6326', block: 150177614 },
  { chainId: 97, label: 'BSC 97 · attestPostQuantum (ML-DSA-65)', hash: '0xdf0588a34c99b5fae7f81b79d4de0e37d2616c5973280b0282741c16b847d916', block: 150177754 },
  { chainId: 97, label: 'BSC 97 · deploy DeadropEnvelope', hash: '0x3365a228c74c072e0eef89e4ede34a30353bc8e10b561bb3c9b5a2bbbdec2538', block: 149403869 },
  { chainId: 97, label: 'BSC 97 · recordAttestation', hash: '0xdbc179ffe4be8d4522fa303e4cdff9576e8de0592c5dc7e2ba0e1a85fb2c71a0', block: 149404418 },
  { chainId: 97, label: 'BSC 97 · dispatch', hash: '0xce0d62c3ff1f084ab0efae67f1d60afcc7cb4ad463b44a248885f455a424401e', block: 149404439 },
  { chainId: 5611, label: 'opBNB 5611 · deploy DeadropEnvelope', hash: '0x1feb1b705fa42b022b374826186ae645a4159e1ab2be95b985b3ec3031a7f2aa', block: 235529563 },
  { chainId: 5611, label: 'opBNB 5611 · recordAttestation', hash: '0x892f5b86b1c4b741f40fd838fc96a642cbbae85b29da2cdc21135788313ab01b', block: 235530598 },
  { chainId: 5611, label: 'opBNB 5611 · dispatch', hash: '0x04753aa3a4b5ba454a9866e652b3e338208d2918ee05ef1270d670517566fd71', block: 235530623 },
];

const SOURCIFY_CONTRACTS = [
  { chainId: 97, name: 'DeadropPQAttestor (BEP-736 0x71)', address: '0x6Eea3a2a9922c2FeA4E4eb3743Cd1Baf826346De' },
  { chainId: 97, name: 'DeadropEnvelope (BSC 97)', address: '0x2Fb0fEB00C8B9cC8B65fb794fDb464dF4A764B21' },
  { chainId: 5611, name: 'DeadropEnvelope (opBNB 5611)', address: '0xD67Efa74d1e3713230c37b77A4AaC78E9be3836B' },
];

const results = [];
const record = (group, name, ok, detail) => {
  results.push({ group, name, ok, detail });
  const tag = ok ? 'PASS' : 'FAIL';
  console.log(`[${tag}] [${group}] ${name} — ${detail}`);
};

const sha256File = (relPath) => {
  const full = resolve(repoRoot, relPath);
  const raw = readFileSync(full);
  return createHash('sha256').update(raw).digest('hex');
};

async function rpcCall(chainId, method, params) {
  const urls = RPC_BY_CHAIN[chainId] ?? [];
  let lastErr = 'no rpc';
  for (const url of urls) {
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
        signal: AbortSignal.timeout(12_000),
      });
      if (!res.ok) {
        lastErr = `HTTP ${res.status}`;
        continue;
      }
      const j = await res.json();
      if (j.error) {
        lastErr = j.error.message ?? JSON.stringify(j.error);
        continue;
      }
      if (j.result === null && method === 'eth_getTransactionReceipt') {
        lastErr = 'pruned/null receipt';
        continue;
      }
      return j.result;
    } catch (e) {
      lastErr = e instanceof Error ? e.message : String(e);
    }
  }
  throw new Error(lastErr);
}

console.log(`=== Deadrop Independent Submission Verification (${offline ? 'OFFLINE' : 'LIVE + LOCAL'}) ===\n`);

// 1. Real Cryptographic SHA-256 Verification against evidence/checksums.json (1-byte tamper -> FAIL)
const checksumsPath = resolve(repoRoot, 'evidence/checksums.json');
if (!existsSync(checksumsPath)) {
  record('sha256', 'evidence/checksums.json', false, 'manifest missing');
} else {
  try {
    const manifest = JSON.parse(readFileSync(checksumsPath, 'utf8'));
    const entries = Object.entries(manifest.files ?? {});
    if (entries.length < 5) {
      record('sha256', 'evidence/checksums.json', false, `too few registered files (${entries.length})`);
    } else {
      for (const [rel, expectedHash] of entries) {
        const full = resolve(repoRoot, rel);
        if (!existsSync(full)) {
          record('sha256', rel, false, 'file missing');
          continue;
        }
        const actualHash = sha256File(rel);
        const match = actualHash === expectedHash;
        record(
          'sha256',
          rel,
          match,
          match
            ? `verified sha256=${actualHash.slice(0, 16)}…`
            : `MISMATCH expected=${String(expectedHash).slice(0, 16)}… actual=${actualHash.slice(0, 16)}…`,
        );
      }
    }
  } catch (e) {
    record('sha256', 'evidence/checksums.json', false, String(e));
  }
}

// 2. Cross-File Metric & Evidence Consistency Checks
try {
  const readme = readFileSync(resolve(repoRoot, 'README.md'), 'utf8');
  const threat = readFileSync(resolve(repoRoot, 'THREAT-MODEL.md'), 'utf8');
  const routing = readFileSync(resolve(repoRoot, 'docs/ROUTING-REPORT.md'), 'utf8');
  const judging = readFileSync(resolve(repoRoot, 'docs/JUDGING-MAP.md'), 'utf8');
  const vis = readFileSync(resolve(repoRoot, 'visibility.json'), 'utf8');
  const evRaw = readFileSync(resolve(repoRoot, 'evidence.json'), 'utf8');
  const evJson = JSON.parse(evRaw);
  const captures = readFileSync(resolve(repoRoot, 'apps/web/src/data/captures.ts'), 'utf8');
  const airlock = JSON.parse(readFileSync(resolve(repoRoot, 'evidence/airlock-escape-audit.json'), 'utf8'));

  // 2a. Zero stale figures in active docs & indices
  const activeDocs = [
    ['README.md', readme],
    ['THREAT-MODEL.md', threat],
    ['docs/ROUTING-REPORT.md', routing],
    ['docs/JUDGING-MAP.md', judging],
    ['visibility.json', vis],
    ['evidence.json', evRaw],
    ['apps/web/src/data/captures.ts', captures],
  ];
  const staleHits = [];
  for (const [name, txt] of activeDocs) {
    if (/\b7-vector/i.test(txt)) staleHits.push(`${name}:7-vector`);
    if (/\b11\/11\b/.test(txt)) staleHits.push(`${name}:11/11`);
    if (/10,515/.test(txt)) staleHits.push(`${name}:10,515`);
    if (/totalOnChainTxs:\s*[89]\b/.test(txt)) staleHits.push(`${name}:totalOnChainTxs:stale`);
    if (/\b16\s*\/\s*17\b/.test(txt)) staleHits.push(`${name}:16/17`);
    if (/\b8\s*\/\s*17\b/.test(txt)) staleHits.push(`${name}:8/17`);
    if (/\b0\s*\/\s*17\b/.test(txt)) staleHits.push(`${name}:0/17`);
    if (/\b17\s*\/\s*17\b/.test(txt)) staleHits.push(`${name}:17/17`);
    if (/solv(ing|es)\s+#?7548/i.test(txt)) staleHits.push(`${name}:solving-#7548`);
  }
  record(
    'consistency',
    'Zero stale metrics across docs & indices',
    staleHits.length === 0,
    staleHits.length === 0 ? '0 stale hits (7-vector / 11/11 / 10,515 / 16/17 / 8/17 / totalOnChainTxs:8|9 / solving-#7548)' : `STALE: ${staleHits.join(', ')}`,
  );

  // 2a-bis. Demo video ID consistency across README, HeaderBar, App footer, and web UI test
  const videoTargets = [
    ['README.md', readme],
    ['apps/web/src/components/HeaderBar.tsx', readFileSync(resolve(repoRoot, 'apps/web/src/components/HeaderBar.tsx'), 'utf8')],
    ['apps/web/src/App.tsx', readFileSync(resolve(repoRoot, 'apps/web/src/App.tsx'), 'utf8')],
    ['apps/web/test/app-render.test.tsx', readFileSync(resolve(repoRoot, 'apps/web/test/app-render.test.tsx'), 'utf8')],
  ];
  const videoMismatches = [];
  for (const [name, txt] of videoTargets) {
    if (!txt.includes(EXPECTED_DEMO_VIDEO_ID)) videoMismatches.push(`${name}:missing-${EXPECTED_DEMO_VIDEO_ID}`);
    for (const staleId of STALE_DEMO_VIDEO_IDS) {
      if (name !== 'apps/web/test/app-render.test.tsx' && txt.includes(staleId)) {
        videoMismatches.push(`${name}:stale-${staleId}`);
      }
    }
  }
  record(
    'consistency',
    `Demo video ID (${EXPECTED_DEMO_VIDEO_ID}) synchronized across README & Web Console`,
    videoMismatches.length === 0,
    videoMismatches.length === 0 ? `all 4 surfaces pinned to https://youtu.be/${EXPECTED_DEMO_VIDEO_ID}` : `MISMATCH: ${videoMismatches.join(', ')}`,
  );

  // 2b. On-chain tx count (14) and all 6 Mainnet tx hashes synchronized across ALL surfaces
  const evTxCount = evJson.filter((item) => item.kind === 'tx').length;
  const capturesTxMatch = captures.match(/totalOnChainTxs:\s*(\d+)/);
  const capturesTxCount = capturesTxMatch ? Number(capturesTxMatch[1]) : -1;
  const requiredMainnetHashes = [
    METAMASK_AIRLOCK_USDT_TX_HASH,
    MAINNET_TX_HASH,
    OPBNB_MAINNET_TX_HASH,
    ERC8004_MAINNET_TX_HASH,
    DUAL_USDT_A_TX_HASH,
    DUAL_USDT_B_TX_HASH,
  ];
  const mainnetSynced = requiredMainnetHashes.every(
    (h) =>
      evRaw.includes(h) &&
      captures.includes(h) &&
      routing.includes(h) &&
      judging.includes(h) &&
      readme.includes(h),
  );
  const okTxSync = evTxCount === ONCHAIN_TXS.length && capturesTxCount === ONCHAIN_TXS.length && mainnetSynced;
  record(
    'consistency',
    'Cross-file tx count & 6 Mainnet proofs sync',
    okTxSync,
    `evidence.json=${evTxCount} txs, captures.ts=${capturesTxCount} txs, expected=${ONCHAIN_TXS.length}, all6MainnetHashesInAll5Docs=${mainnetSynced}`,
  );

  // 2c. Airlock 16-vector escape matrix & Resilience Check #17 synced to evidence.json
  const matrixVectors = airlock.matrix?.totalVectors ?? 0;
  const airlockEntry = evJson.find((e) => e.ref === 'evidence/airlock-escape-audit.json');
  const okAirlockSync =
    matrixVectors === 16 &&
    Boolean(airlockEntry?.what?.includes('15/16')) &&
    Boolean(airlockEntry?.what?.includes('7/16')) &&
    Boolean(airlockEntry?.what?.includes('0/16')) &&
    Boolean(airlockEntry?.what?.includes(String(airlock.liveNymRpcFromAirlockedAgent?.blockNumber ?? '')));
  record(
    'consistency',
    'Airlock 16x4 matrix + Resilience #17 synced to evidence.json',
    okAirlockSync,
    `matrixVectors=${matrixVectors}, block=${airlock.liveNymRpcFromAirlockedAgent?.blockNumber ?? '?'}`,
  );
} catch (e) {
  record('consistency', 'Cross-file consistency checks', false, String(e));
}

// 3. Structural Proof Validations (PQ, Mainnet 56, 16x4 Airlock + Resilience Check #17, Wrap & Official MCP)
try {
  const pq = JSON.parse(readFileSync(resolve(repoRoot, 'evidence/live-pq-attest-bsc97.json'), 'utf8'));
  const exits = [
    pq.isolationProof?.readExit?.location,
    pq.deployTx?.exit?.location,
    pq.pqAttestTx?.exit?.location,
  ].filter(Boolean);
  const okPq =
    pq.orchestratorGuardViolations === 0 &&
    pq.zeroClearnetRpcVerified === true &&
    pq.deployTx?.bypassVerdict === 'PASS' &&
    pq.pqAttestTx?.bypassVerdict === 'PASS' &&
    new Set(exits).size === 3;
  record(
    'evidence',
    'BEP-736 0x71 PQ 3-country isolation',
    okPq,
    `exits=${exits.join('/')} orchestratorViolations=${pq.orchestratorGuardViolations} zeroClearnetRpc=${pq.zeroClearnetRpcVerified}`,
  );
} catch (e) {
  record('evidence', 'BEP-736 0x71 PQ 3-country isolation', false, String(e));
}

try {
  const mp = JSON.parse(readFileSync(resolve(repoRoot, 'evidence/mainnet-proof.json'), 'utf8'));
  const iso = mp.fiveDimensionIsolation ?? {};
  const okMp =
    mp.chainId === 56 &&
    mp.txHash === MAINNET_TX_HASH &&
    mp.status === '0x1' &&
    mp.zeroDirectBypassVerified === true &&
    iso.distinctDohOperators === true &&
    iso.distinctRpcOperators === true &&
    iso.distinctExitSubnet24 === true &&
    iso.distinctExitNodeId === true &&
    iso.coverTrafficOn === true;
  record(
    'evidence',
    'BSC Mainnet (56) 5-dimension dual-context proof',
    okMp,
    `tx=${mp.txHash.slice(0, 14)}… block=${mp.blockNumber} read=#${mp.readContext?.exit?.nodeId} bcast=#${mp.broadcastContext?.exit?.nodeId}`,
  );
} catch (e) {
  record('evidence', 'BSC Mainnet (56) 5-dimension dual-context proof', false, String(e));
}

try {
  const mc = JSON.parse(readFileSync(resolve(repoRoot, 'evidence/mainnet-v6-multichain-and-8004.json'), 'utf8'));
  const leg1 = mc.legs?.opbnbMainnet204;
  const leg2 = mc.legs?.bscMainnet56Erc8004;
  const okLeg1 =
    leg1?.chainId === 204 &&
    leg1?.txHash === OPBNB_MAINNET_TX_HASH &&
    leg1?.status === '0x1' &&
    leg1?.isolation?.exactTwoLanesVerified === true &&
    leg1?.isolation?.extraGlobalLaneSpawned === false &&
    leg1?.isolation?.readLane?.exit?.subnet24 !== leg1?.isolation?.broadcastLane?.exit?.subnet24 &&
    leg1?.isolation?.readLane?.exit?.nodeId !== leg1?.isolation?.broadcastLane?.exit?.nodeId &&
    leg1?.isolation?.stats?.paddedPayloads === leg1?.isolation?.stats?.totalRequests;
  const okLeg2 =
    leg2?.chainId === 56 &&
    leg2?.txHash === ERC8004_MAINNET_TX_HASH &&
    leg2?.agentId === '426304' &&
    leg2?.status === '0x1' &&
    leg2?.isolation?.exactTwoLanesVerified === true &&
    leg2?.isolation?.extraGlobalLaneSpawned === false &&
    leg2?.isolation?.readLane?.exit?.subnet24 !== leg2?.isolation?.broadcastLane?.exit?.subnet24 &&
    leg2?.isolation?.readLane?.exit?.nodeId !== leg2?.isolation?.broadcastLane?.exit?.nodeId &&
    leg2?.isolation?.stats?.paddedPayloads === leg2?.isolation?.stats?.totalRequests;
  const opbnbReadLoc = leg1?.isolation?.readLane?.exit?.location ?? leg1?.isolation?.readLane?.exit?.hostname ?? '?';
  const opbnbBcastLoc =
    leg1?.isolation?.broadcastLane?.exit?.location ??
    (leg1?.isolation?.broadcastLane?.exit?.hostname ? `${leg1.isolation.broadcastLane.exit.hostname} (dir location unset)` : '?');
  const ercReadLoc = leg2?.isolation?.readLane?.exit?.location ?? leg2?.isolation?.readLane?.exit?.hostname ?? '?';
  const ercBcastLoc = leg2?.isolation?.broadcastLane?.exit?.location ?? leg2?.isolation?.broadcastLane?.exit?.hostname ?? '?';
  record(
    'evidence',
    'opBNB Mainnet (204) & BSC Mainnet (56) ERC-8004 #426304 proof',
    Boolean(okLeg1 && okLeg2),
    `opBNB204=${leg1?.blockNumber} (${opbnbReadLoc} #${leg1?.isolation?.readLane?.exit?.nodeId} != #${leg1?.isolation?.broadcastLane?.exit?.nodeId} ${opbnbBcastLoc}) · ERC-8004=#${leg2?.agentId} (${ercReadLoc} #${leg2?.isolation?.readLane?.exit?.nodeId} != ${ercBcastLoc} #${leg2?.isolation?.broadcastLane?.exit?.nodeId})`,
  );
} catch (e) {
  record('evidence', 'opBNB Mainnet (204) & BSC Mainnet (56) ERC-8004 #426304 proof', false, String(e));
}

try {
  const dual = JSON.parse(readFileSync(resolve(repoRoot, 'evidence/wallet-mainnet-session.json'), 'utf8'));
  const lanes = Array.isArray(dual.lanes) ? dual.lanes : [];
  const txs = Array.isArray(dual.transactions) ? dual.transactions : [];
  const uniqNodeIds = new Set(lanes.map((l) => l.exit?.nodeId).filter(Boolean));
  const uniqSubnets = new Set(lanes.map((l) => l.exit?.subnet24).filter(Boolean));
  const uniqCountries = new Set(lanes.map((l) => l.exit?.location).filter(Boolean));
  const okDual =
    dual.chainId === 56 &&
    dual.exactFourLanesVerified === true &&
    dual.distinctExitsVerified === true &&
    dual.totalDistinctExits === 4 &&
    dual.extraGlobalLaneSpawned === false &&
    lanes.length === 4 &&
    uniqNodeIds.size === 4 &&
    uniqSubnets.size === 4 &&
    uniqCountries.size === 4 &&
    txs.length === 2 &&
    txs[0]?.txHash === DUAL_USDT_A_TX_HASH &&
    txs[0]?.status === '0x1' &&
    txs[1]?.txHash === DUAL_USDT_B_TX_HASH &&
    txs[1]?.status === '0x1' &&
    dual.stats?.paddedPayloads === dual.stats?.totalRequests;
  record(
    'evidence',
    '4-Lane Dual-Account BSC Mainnet (56) USDT proof (US/UA/FI/NL)',
    okDual,
    `4 lanes (${[...uniqCountries].join('/')}), nodes=${[...uniqNodeIds].join('/')}, padded=${dual.stats?.paddedPayloads}/${dual.stats?.totalRequests}`,
  );
} catch (e) {
  record('evidence', '4-Lane Dual-Account BSC Mainnet (56) USDT proof (US/UA/FI/NL)', false, String(e));
}

try {
  const airlock = JSON.parse(readFileSync(resolve(repoRoot, 'evidence/airlock-escape-audit.json'), 'utf8'));
  const m = airlock.matrix;
  const rv = m?.resilienceVector;
  const s = airlock.silentTunnelDeath;
  const plainLeaks = m?.summary?.plainControl?.leaked ?? 0;
  const nodeGuardLeaks = m?.summary?.nodeGuard?.leaked ?? 0;
  const airlockLeaks = m?.summary?.deadropAirlock?.leaked ?? -1;
  const offlineLeaks = m?.summary?.offlineSigner?.leaked ?? -1;
  const zeroAgentClearnet = airlock.packetCapture?.agentNamespace?.zeroClearnetEgressVerified === true;
  const okMatrix =
    Array.isArray(m?.vectors) &&
    m.vectors.length === 16 &&
    m.totalVectors === 16 &&
    plainLeaks === 15 &&
    nodeGuardLeaks === 7 &&
    airlockLeaks === 0 &&
    offlineLeaks === 0 &&
    zeroAgentClearnet;
  record(
    'airlock',
    `${m?.vectors?.length ?? 0}-Vector x 4-Mode Escape Matrix`,
    okMatrix,
    `plain=${plainLeaks}/${m?.vectors?.length ?? 0} leaked, nodeGuard=${nodeGuardLeaks}/${m?.vectors?.length ?? 0} leaked, airlock=${airlockLeaks}/${m?.vectors?.length ?? 0}, offline=${offlineLeaks}/${m?.vectors?.length ?? 0}`,
  );

  const okBlackhole =
    Boolean(s) &&
    Boolean(rv) &&
    rv.plainControl?.verdict === 'N/A' &&
    rv.nodeGuard?.verdict === 'N/A' &&
    rv.offlineSigner?.verdict === 'N/A' &&
    rv.deadropAirlock?.verdict === 'RECOVERED' &&
    s.recovered === true &&
    s.keepaliveRecycleDetected === true &&
    s.clearnetPacketsDuringBlackout === 0 &&
    s.distinctExitAfterRecovery === true &&
    s.beforeExitNodeId !== s.afterExitNodeId &&
    Boolean(s.afterBlockNumber);
  record(
    'airlock',
    'Resilience Check #17 Silent-Tunnel-Death (iptables DROP :9001)',
    okBlackhole,
    `plain=${rv?.plainControl?.verdict ?? '?'} nodeGuard=${rv?.nodeGuard?.verdict ?? '?'} airlock=${rv?.deadropAirlock?.verdict ?? '?'} #${s?.beforeExitNodeId ?? '?'} (${s?.beforeExitLocation ?? '?'}) -> #${s?.afterExitNodeId ?? '?'} (${s?.afterExitLocation ?? '?'}) · ${s?.totalRecoverySeconds ?? '?'}s · ${s?.clearnetPacketsDuringBlackout ?? '?'} clearnet pkts`,
  );
} catch (e) {
  record('airlock', 'Airlock 16x4 & Resilience Check #17', false, String(e));
}

for (const [label, rel] of [
  ['deadrop wrap unmodified viem proof', 'evidence/deadrop-wrap-viem.json'],
  ['Official @bnb-chain/mcp over Nym proof', 'evidence/official-bnb-mcp-over-nym.json'],
]) {
  try {
    const j = JSON.parse(readFileSync(resolve(repoRoot, rel), 'utf8'));
    const ok = j.zeroDirectClearnetVerified === true;
    record('evidence', label, ok, `zeroDirectClearnetVerified=${j.zeroDirectClearnetVerified}`);
  } catch (e) {
    record('evidence', label, false, String(e));
  }
}

try {
  const mm = JSON.parse(readFileSync(resolve(repoRoot, 'evidence/metamask-sidechannel.json'), 'utf8'));
  const r1 = mm.summary?.round1DefaultMetaMask;
  const r2 = mm.summary?.round2ProxyPlusTelemetryOff;
  const r3 = mm.summary?.round3DeadropAirlock;
  const mf = mm.megaFuelProbe;
  const okMm =
    mm.methodology?.extension?.version === '13.61.1' &&
    Boolean(mm.methodology?.extension?.zipSha256) &&
    (r1?.distinctExternalDomains ?? 0) > 0 &&
    (r1?.externalClearnetPackets ?? 0) > 0 &&
    Array.isArray(r1?.bnbRpcClearnetDomains) &&
    r1.bnbRpcClearnetDomains.length > 0 &&
    r2?.zeroDirectBnbRpcVerified === true &&
    (r2?.deadropProxyMeasureRequests ?? 0) > 0 &&
    (r2?.externalClearnetPackets ?? Infinity) < (r1?.externalClearnetPackets ?? 0) &&
    r3?.zeroClearnetLeaksVerified === true &&
    r3?.distinctExternalDomains === 0 &&
    r3?.externalClearnetPackets === 0 &&
    r3?.exitContainerOnlyNymVerified === true &&
    r3?.exitContainerNonNymPackets === 0 &&
    r3?.mainnetUsdtTxConfirmed === true &&
    r3?.mainnetUsdtTxHash === METAMASK_AIRLOCK_USDT_TX_HASH &&
    r3?.distinctReadVsBroadcastVerified === true &&
    Boolean(r1?.pcapSha256 && r2?.pcapSha256 && r3?.pcapSha256 && r3?.exitPcapSha256) &&
    mf?.endpoint === 'https://bsc-megafuel.nodereal.io';
  record(
    'metamask',
    '3-Round Docker Chromium + MetaMask v13.61.1 tcpdump + BSC 56 0.50 USDT + MegaFuel Probe',
    okMm,
    `R1=${r1?.distinctExternalDomains}d/${r1?.externalClearnetPackets}pkts -> R2=${r2?.distinctExternalDomains}d/${r2?.externalClearnetPackets}pkts (0 BNB clearnet) -> R3=${r3?.distinctExternalDomains}d/${r3?.externalClearnetPackets}pkts (tx=${String(r3?.mainnetUsdtTxHash ?? '').slice(0, 14)}…, block=#${r3?.mainnetUsdtBlock}, exitNonNym=${r3?.exitContainerNonNymPackets}, MegaFuel sponsorable=${mf?.sponsored})`,
  );
} catch (e) {
  record('metamask', '3-Round Docker Chromium + MetaMask v13.61.1 tcpdump', false, String(e));
}

try {
  const rel20 = JSON.parse(readFileSync(resolve(repoRoot, 'evidence/dual-lane-reliability-20.json'), 'utf8'));
  const okRel20 =
    rel20.totalRuns >= 20 &&
    rel20.succeeded >= 19 &&
    rel20.zeroDirectRpcLeaksAllRuns === true &&
    rel20.zeroConsoleErrorsAllRuns === true &&
    Array.isArray(rel20.runs) &&
    rel20.runs.length === rel20.totalRuns;
  record(
    'evidence',
    '20-Run Live Browser Dual-Lane Reliability Proof (@deadrop/exit-hotswap)',
    okRel20,
    `${rel20.succeeded}/${rel20.totalRuns} (${rel20.successRatePct}%) · retried=${rel20.recoveredViaMultiExitRetry} · median=${rel20.medianWallMs}ms · ${rel20.distinctNodeIdsObserved} nodes / ${(rel20.distinctCountriesObserved ?? []).length} countries · leaks=0`,
  );
} catch (e) {
  record('evidence', '20-Run Live Browser Dual-Lane Reliability Proof (@deadrop/exit-hotswap)', false, String(e));
}

if (!offline) {
  // 4. Live Web Console CSP, Security Headers & Zero-Redirect /tunnel-frame
  try {
    const res = await fetch(liveUrl, { signal: AbortSignal.timeout(12_000) });
    const csp = res.headers.get('content-security-policy') ?? '';
    const dnsPrefetch = res.headers.get('x-dns-prefetch-control') ?? '';
    const refPolicy = res.headers.get('referrer-policy') ?? '';
    const html = await res.text();
    const okCsp =
      res.status === 200 &&
      csp.includes("connect-src 'self' https://validator.nymtech.net wss://*:9001") &&
      dnsPrefetch.toLowerCase() === 'off' &&
      refPolicy.toLowerCase() === 'no-referrer' &&
      !html.includes('fonts.googleapis.com') &&
      !html.includes('cdn.jsdelivr.net');
    record(
      'live-web',
      `${liveUrl} HTTP + CSP`,
      okCsp,
      `HTTP ${res.status} · CSP wss://*:9001=${csp.includes('wss://*:9001')} · X-DNS-Prefetch-Control=${dnsPrefetch}`,
    );

    // Check extensionless `/tunnel-frame` with redirect: 'manual' to guarantee HTTP 200 with ZERO 308 redirects!
    const frameRes = await fetch(`${liveUrl}/tunnel-frame`, {
      redirect: 'manual',
      signal: AbortSignal.timeout(12_000),
    });
    const frameCsp = frameRes.headers.get('content-security-policy') ?? '';
    const okFrame = frameRes.status === 200 && frameCsp.includes('wss://*:9001') && frameCsp.includes("frame-ancestors 'self'");
    record(
      'live-web',
      `${liveUrl}/tunnel-frame (0 redirects)`,
      okFrame,
      `HTTP ${frameRes.status} · frame-ancestors 'self'=${frameCsp.includes("frame-ancestors 'self'")}`,
    );
  } catch (e) {
    record('live-web', `${liveUrl} HTTP + CSP`, false, e instanceof Error ? e.message : String(e));
  }

  // 5. All 13 On-Chain Transaction Receipts (BSC Mainnet 56 + opBNB Mainnet 204 + BSC 97 + opBNB 5611)
  await Promise.all(
    ONCHAIN_TXS.map(async (tx) => {
      try {
        const rcpt = await rpcCall(tx.chainId, 'eth_getTransactionReceipt', [tx.hash]);
        const blockNum = rcpt?.blockNumber ? parseInt(rcpt.blockNumber, 16) : null;
        const ok = rcpt?.status === '0x1' && (tx.block == null || blockNum === tx.block);
        record('on-chain', tx.label, ok, `status=${rcpt?.status ?? 'null'} block=${blockNum ?? 'null'}`);
      } catch (e) {
        record('on-chain', tx.label, false, e instanceof Error ? e.message : String(e));
      }
    }),
  );

  // 6. All 3 Sourcify exact_match Verifications
  await Promise.all(
    SOURCIFY_CONTRACTS.map(async (c) => {
      const url = `https://sourcify.dev/server/v2/contract/${c.chainId}/${c.address}`;
      try {
        const res = await fetch(url, { signal: AbortSignal.timeout(12_000) });
        const j = res.ok ? await res.json() : null;
        const ok = res.ok && (j?.match === 'exact_match' || j?.runtimeMatch === 'exact_match');
        record('sourcify', c.name, ok, `match=${j?.match ?? res.status} matchId=${j?.matchId ?? '-'}`);
      } catch (e) {
        record('sourcify', c.name, false, e instanceof Error ? e.message : String(e));
      }
    }),
  );
}

const passed = results.filter((r) => r.ok).length;
const failed = results.length - passed;
console.log(`\n=== Summary: ${passed}/${results.length} PASSED, ${failed} FAILED ===`);
process.exit(failed === 0 ? 0 : 1);

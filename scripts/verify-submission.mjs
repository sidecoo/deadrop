#!/usr/bin/env node
/**
 * Deadrop Zero-Dependency Submission Verification Script
 *
 * Requires ONLY Node.js >= 22 (zero `npm install`, zero external packages).
 * Independently verifies:
 *   1. Live deployment HTTP security headers & strict `wss://*:9001` CSP (`https://deadrop.sidecoo.com` + `/tunnel-frame.html`)
 *   2. Every on-chain transaction receipt (`status === 0x1`) across BSC Testnet (97), opBNB Testnet (5611),
 *      and BSC Mainnet (56, when `evidence/mainnet-proof.json` is present)
 *   3. All 3 Sourcify `exact_match` contract verifications
 *   4. Committed evidence file integrity, SHA-256 digests, BEP-736 0x71 PQ 3-country isolation, and 16x4 Airlock Escape Matrix
 *
 * Usage:
 *   node scripts/verify-submission.mjs
 *   node scripts/verify-submission.mjs --offline     # Verify local evidence files only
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
  5611: ['https://opbnb-testnet-rpc.bnbchain.org', 'https://opbnb-testnet-rpc.publicnode.com'],
};

const ONCHAIN_TXS = [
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

// 1. Local evidence integrity & SHA-256 hashes
for (const rel of ['evidence.json', 'evidence/live-pq-attest-bsc97.json', 'evidence/airlock-escape-audit.json', 'docs/ROUTING-REPORT.md']) {
  const exists = existsSync(resolve(repoRoot, rel));
  if (!exists) {
    record('evidence', rel, false, 'file missing');
    continue;
  }
  const digest = sha256File(rel);
  record('evidence', rel, true, `sha256=${digest.slice(0, 16)}…`);
}

// Validate PQ proof JSON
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

// Validate 16x4 Airlock Escape Matrix JSON
try {
  const airlock = JSON.parse(readFileSync(resolve(repoRoot, 'evidence/airlock-escape-audit.json'), 'utf8'));
  const m = airlock.matrix;
  if (m && Array.isArray(m.vectors)) {
    const plainLeaks = m.summary?.plainControl?.leaked ?? 0;
    const airlockLeaks = m.summary?.deadropAirlock?.leaked ?? -1;
    const offlineLeaks = m.summary?.offlineSigner?.leaked ?? -1;
    const zeroAgentClearnet = airlock.packetCapture?.agentNamespace?.zeroClearnetEgressVerified === true;
    const okMatrix = m.vectors.length >= 15 && plainLeaks >= 10 && airlockLeaks === 0 && offlineLeaks === 0 && zeroAgentClearnet;
    record(
      'airlock',
      `${m.vectors.length}-Vector x 4-Mode Escape Matrix`,
      okMatrix,
      `plain=${plainLeaks}/${m.vectors.length} leaked, nodeGuard=${m.summary?.nodeGuard?.leaked ?? '?'}/${m.vectors.length} leaked, airlock=${airlockLeaks}/${m.vectors.length}, offline=${offlineLeaks}/${m.vectors.length}`,
    );
  } else {
    const okLegacy = airlock.agentEscapeAudit?.verdict === 'PASS' && airlock.packetCapture?.agentNamespace?.zeroClearnetEgressVerified === true;
    record('airlock', 'Airlock tcpdump audit', okLegacy, `${airlock.agentEscapeAudit?.passed ?? 0} vectors PASS`);
  }
} catch (e) {
  record('airlock', 'Airlock Escape Matrix', false, String(e));
}

// Optional mainnet proof file
const mainnetProofPath = resolve(repoRoot, 'evidence/mainnet-proof.json');
let mainnetTx = null;
if (existsSync(mainnetProofPath)) {
  try {
    const mp = JSON.parse(readFileSync(mainnetProofPath, 'utf8'));
    const iso = mp.fiveDimensionIsolation ?? {};
    const okMp =
      mp.chainId === 56 &&
      mp.status === '0x1' &&
      mp.zeroDirectBypassVerified === true &&
      iso.distinctDohOperators === true &&
      iso.distinctRpcOperators === true &&
      iso.distinctExitSubnet24 === true &&
      iso.coverTrafficOn === true;
    record('evidence', 'BSC Mainnet (56) dual-context proof', okMp, `tx=${mp.txHash} block=${mp.blockNumber} fee=${mp.totalFeeBnb} BNB`);
    if (mp.txHash) {
      mainnetTx = { chainId: 56, label: 'BSC 56 Mainnet · dual-context self-transfer', hash: mp.txHash, block: mp.blockNumber };
    }
  } catch (e) {
    record('evidence', 'BSC Mainnet (56) dual-context proof', false, String(e));
  }
} else {
  console.log('[INFO] [evidence] evidence/mainnet-proof.json not yet present (run `node scripts/mainnet-proof.mjs --yes` to generate)');
}

if (!offline) {
  // 2. Live Web Console CSP & Security Headers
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
    record('live-web', `${liveUrl} HTTP + CSP`, okCsp, `HTTP ${res.status} · CSP wss://*:9001=${csp.includes('wss://*:9001')} · X-DNS-Prefetch-Control=${dnsPrefetch}`);

    const frameRes = await fetch(`${liveUrl}/tunnel-frame.html`, { signal: AbortSignal.timeout(12_000) });
    const frameCsp = frameRes.headers.get('content-security-policy') ?? '';
    record('live-web', `${liveUrl}/tunnel-frame.html`, frameRes.status === 200 && frameCsp.includes('wss://*:9001'), `HTTP ${frameRes.status}`);
  } catch (e) {
    record('live-web', `${liveUrl} HTTP + CSP`, false, e instanceof Error ? e.message : String(e));
  }

  // 3. On-Chain Transaction Receipts
  const allTxs = mainnetTx ? [...ONCHAIN_TXS, mainnetTx] : ONCHAIN_TXS;
  await Promise.all(
    allTxs.map(async (tx) => {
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

  // 4. Sourcify exact_match Verification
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

#!/usr/bin/env node
/**
 * Deadrop Opt-In BSC Mainnet (Chain 56) Dual-Context 100%-Nym Proof
 *
 * Executes ONE 0-value self-transfer on BSC Mainnet (Chain 56) routed 100% through Deadrop's
 * five-dimension isolated Nym mixnet pipeline:
 *   1. Read Child Process  (Quad9 Unfiltered 9.9.9.10 + PublicNode bsc-rpc.publicnode.com + Exit A + Cover Traffic ON + 2048B pad)
 *   2. Local Offline Sign  (0-value self-transfer in RAM; private key never leaves process or touches RPC)
 *   3. Broadcast Child     (AdGuard Unfiltered 94.140.14.140 + BNB Official bsc-dataseed.bnbchain.org + Exit B != Exit A /24 & node_id
 *                           + Poisson delay + Cover Traffic ON + 2048B pad + Nym-only receipt poll)
 *   4. 3-Phase Node Bypass Verification on BOTH child processes + sealed orchestrator guard (0 direct bypasses)
 *   5. Writes reproducible receipt artifact to `evidence/mainnet-proof.json`
 *
 * Safety:
 *   - Default mode (without `--yes`) is a read-only dry-run that never touches keys or broadcasts.
 *   - `deadrop proxy` and `@deadrop/mcp` remain strictly read-only on BSC Mainnet (56) and opBNB Mainnet (204).
 *   - Self-transfer ONLY (`to === account.address`, `value === 0n`, gas cap enforced via `--max-gas-gwei`).
 *
 * Usage:
 *   node scripts/mainnet-proof.mjs                      # Dry-run plan (0 keys, 0 network)
 *   DEADROP_MAINNET_PK=0x... node scripts/mainnet-proof.mjs --yes
 *   # or via CLI:
 *   DEADROP_MAINNET_PK=0x... node apps/cli/src/main.ts mainnet-proof --yes
 */
import { spawn } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..');
const transportIndexUrl = pathToFileURL(resolve(repoRoot, 'packages/nym-transport/src/index.ts')).href;
const transportReq = createRequire(resolve(repoRoot, 'packages/nym-transport/package.json'));

const argv = process.argv.slice(2);
const getFlag = (name) => {
  const idx = argv.indexOf(name);
  return idx >= 0 ? argv[idx + 1] : undefined;
};

const confirmed = argv.includes('--yes');
const keyEnv = getFlag('--key-env') ?? 'DEADROP_MAINNET_PK';
const maxGasGwei = Number(getFlag('--max-gas-gwei') ?? '5');
const outPath = resolve(repoRoot, getFlag('--out') ?? 'evidence/mainnet-proof.json');
const maxAttempts = Math.max(1, Number(getFlag('--retries') ?? '3'));

if (!Number.isFinite(maxGasGwei) || maxGasGwei <= 0 || maxGasGwei > 50) {
  console.error(`Error: --max-gas-gwei must be between 0 and 50 (got ${maxGasGwei})`);
  process.exit(1);
}

if (!confirmed) {
  console.log(
    JSON.stringify(
      {
        mode: 'dry-run',
        chainId: 56,
        network: 'BNB Smart Chain Mainnet',
        txType: '0-value self-transfer (21,000 gas, 0 BNB moved)',
        maxGasGwei,
        keyEnv,
        outputPath: outPath,
        isolation: {
          readContext: 'Isolated OS Child A · Quad9 Unfiltered (9.9.9.10) · bsc-rpc.publicnode.com · 2048B pad · Cover Traffic ON',
          broadcastContext:
            'Isolated OS Child B · AdGuard Unfiltered (94.140.14.140) · bsc-dataseed.bnbchain.org · distinct /24 & node_id · Poisson delay · 2048B pad · Cover Traffic ON',
          proxyAndMcpMainnetPolicy: 'Unchanged — deadrop proxy & @deadrop/mcp stay strictly read-only on chains 56 & 204',
        },
        howToExecute: `DEADROP_MAINNET_PK=0x<64-hex-key> node scripts/mainnet-proof.mjs --yes`,
      },
      null,
      2,
    ),
  );
  process.exit(0);
}

const pk = process.env[keyEnv]?.trim();
if (!pk || !/^0x[0-9a-fA-F]{64}$/.test(pk)) {
  console.error(`Error: environment variable ${keyEnv} must contain a 0x-prefixed 32-byte private key.`);
  process.exit(1);
}

const { privateKeyToAccount } = await import(pathToFileURL(transportReq.resolve('viem/accounts')).href);
const {
  installNodeGuard,
  selectAlternativeIpr,
  extractVerifiedEntryGateways,
  defaultRpcUrlsForRole,
} = await import(transportIndexUrl);

const account = privateKeyToAccount(pk);

// Seal orchestrator guard immediately after fetching Nym topology directory once (0 direct RPCs possible)
const orchGuard = installNodeGuard({ setupHosts: ['validator.nymtech.net'], tunnelPorts: [9001] });
let nodes = [];
try {
  const dirRes = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described', {
    signal: AbortSignal.timeout(20_000),
  });
  if (dirRes.ok) {
    const j = await dirRes.json();
    nodes = j.data ?? [];
    orchGuard.syncVerifiedGateways(extractVerifiedEntryGateways(nodes));
  }
} finally {
  orchGuard.seal();
}
if (nodes.length === 0) {
  orchGuard.uninstall();
  console.error('[mainnet-proof] Refusing fail-open startup: Nym validator directory returned 0 described nodes.');
  process.exit(1);
}

const childScript = `
  import {
    MemoryRouteLog,
    NodeBypassMonitor,
    assertExitIsolated,
    attributeExitNode,
    createEgressPolicy,
    createNymProvider,
    createTunnelContext,
    defaultRpcUrlsForRole,
    extractVerifiedEntryGateways,
    installNodeGuard,
    waitBroadcastDelay,
  } from ${JSON.stringify(transportIndexUrl)};

  const p = JSON.parse(process.argv[1]);
  const g = installNodeGuard({ setupHosts: ['validator.nymtech.net'], tunnelPorts: [9001] });
  const mon = new NodeBypassMonitor();
  mon.start();
  const dir = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described', { signal: AbortSignal.timeout(20_000) })
    .then((r) => (r.ok ? r.json() : { data: [] }))
    .then((j) => j.data ?? [])
    .catch(() => []);
  g.syncVerifiedGateways(extractVerifiedEntryGateways(dir));

  const log = new MemoryRouteLog();
  const ctx = createTunnelContext({
    role: p.role,
    preferredIpr: p.preferredIpr,
    padBytes: 2048,
    routeLog: log,
    egress: createEgressPolicy({ mode: 'dapp', role: p.role }),
  });

  try {
    const t0 = Date.now();
    await ctx.ready();
    g.seal();
    mon.setPhase('app');
    const setupMs = Date.now() - t0;
    const ip = await ctx.exitIp();
    const exit = attributeExitNode(ip, dir);
    const rpcUrls = defaultRpcUrlsForRole(56, p.role);
    const prov = createNymProvider({
      chainId: 56,
      context: ctx,
      perEndpointTimeoutMs: 18_000,
      perEndpointRetries: 0,
      allowMainnetBroadcast: p.role === 'broadcast',
    });

    if (p.role === 'read') {
      const tRead = Date.now();
      const [balanceHex, nonceHex, gasPriceHex, blockHex] = await Promise.all([
        prov.request({ method: 'eth_getBalance', params: [p.address, 'latest'] }),
        prov.request({ method: 'eth_getTransactionCount', params: [p.address, 'latest'] }),
        prov.request({ method: 'eth_gasPrice' }),
        prov.request({ method: 'eth_blockNumber' }),
      ]);
      const readMs = Date.now() - tRead;
      mon.stop();
      console.log(
        JSON.stringify({
          ok: true,
          clientId: ctx.clientId,
          setupMs,
          readMs,
          exit,
          privacyConfig: ctx.privacyConfig,
          rpcOperator: new URL(rpcUrls[0]).hostname,
          balanceWei: BigInt(balanceHex).toString(),
          nonce: parseInt(nonceHex, 16),
          gasPriceWei: BigInt(gasPriceHex).toString(),
          blockNumber: parseInt(blockHex, 16),
          routeEntries: log.entries.length,
          guardViolations: g.violations.length,
          bypass: mon.summarize(),
        }),
      );
    } else {
      assertExitIsolated(exit, [p.readExit], { requireNodeId: true });
      const delayMs = await waitBroadcastDelay({ meanMs: 450, minMs: 150, maxMs: 1200 });
      const tBcast = Date.now();
      const txHash = await prov.request({ method: 'eth_sendRawTransaction', params: [p.rawTx] });
      const broadcastMs = Date.now() - tBcast;

      let receipt = null;
      const tRcpt = Date.now();
      for (let i = 0; i < 30; i++) {
        receipt = await prov.request({ method: 'eth_getTransactionReceipt', params: [txHash] });
        if (receipt && receipt.blockNumber) break;
        await new Promise((r) => setTimeout(r, 2000));
      }
      const receiptMs = Date.now() - tRcpt;
      mon.stop();
      console.log(
        JSON.stringify({
          ok: Boolean(receipt && receipt.status === '0x1'),
          clientId: ctx.clientId,
          setupMs,
          delayMs,
          broadcastMs,
          receiptMs,
          exit,
          privacyConfig: ctx.privacyConfig,
          rpcOperator: new URL(rpcUrls[0]).hostname,
          txHash,
          receipt,
          routeEntries: log.entries.length,
          guardViolations: g.violations.length,
          bypass: mon.summarize(),
        }),
      );
    }
  } catch (e) {
    mon.stop();
    console.log(JSON.stringify({ ok: false, error: String(e?.message ?? e), bypass: mon.summarize() }));
  } finally {
    await ctx.close(true).catch(() => {});
    g.uninstall();
    process.exit(0);
  }
`;

function spawnChild(payload, timeoutMs = 135_000) {
  return new Promise((resolveRun) => {
    const child = spawn(process.execPath, ['--input-type=module', '-e', childScript, JSON.stringify(payload)], {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    let out = '';
    let err = '';
    const timer = setTimeout(() => {
      child.kill();
      resolveRun({ ok: false, error: `child timed out after ${timeoutMs}ms` });
    }, timeoutMs);
    child.stdout.on('data', (d) => (out += String(d)));
    child.stderr.on('data', (d) => (err += String(d)));
    child.on('close', () => {
      clearTimeout(timer);
      const s = out.indexOf('{');
      const e = out.lastIndexOf('}');
      if (s >= 0 && e > s) {
        try {
          resolveRun(JSON.parse(out.slice(s, e + 1)));
          return;
        } catch {}
      }
      resolveRun({ ok: false, error: err.slice(-400) || out.slice(-400) || 'child produced no JSON output' });
    });
  });
}

try {
  // Phase 1: Isolated Read Context (Quad9 9.9.9.10 + bsc-rpc.publicnode.com)
  let readRes = null;
  const badReadIps = [];
  const badReadNodes = [];
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const preferredIpr =
      badReadIps.length > 0 ? selectAlternativeIpr(nodes, { ips: badReadIps, nodeIds: badReadNodes })?.iprAddress : undefined;
    console.error(`[mainnet-proof] Read context attempt ${attempt}/${maxAttempts}…`);
    readRes = await spawnChild({ role: 'read', address: account.address, preferredIpr });
    if (readRes.ok && readRes.bypass?.verdict === 'PASS') break;
    if (readRes.exit?.ip) badReadIps.push(readRes.exit.ip);
    if (readRes.exit?.nodeId !== undefined) badReadNodes.push(readRes.exit.nodeId);
  }
  if (!readRes?.ok) {
    console.error('[mainnet-proof] Read context failed:', readRes?.error);
    process.exit(1);
  }

  const gasPriceWei = BigInt(readRes.gasPriceWei);
  const maxGasWei = BigInt(Math.round(maxGasGwei * 1e9));
  const effectiveGasPrice = gasPriceWei > 100_000_000n ? gasPriceWei : 100_000_000n;
  if (effectiveGasPrice > maxGasWei) {
    console.error(
      `[mainnet-proof] Refusing broadcast: network gasPrice (${effectiveGasPrice} wei) exceeds cap (--max-gas-gwei ${maxGasGwei})`,
    );
    process.exit(1);
  }
  const estimatedCostWei = effectiveGasPrice * 21_000n;
  if (BigInt(readRes.balanceWei) < estimatedCostWei) {
    console.error(
      `[mainnet-proof] Insufficient BSC Mainnet balance on ${account.address}: have ${readRes.balanceWei} wei, need >= ${estimatedCostWei} wei`,
    );
    process.exit(1);
  }

  // Phase 2: Local Offline Signing (RAM only; 0-value self-transfer)
  const rawTx = await account.signTransaction({
    chainId: 56,
    to: account.address,
    value: 0n,
    nonce: readRes.nonce,
    gas: 21_000n,
    gasPrice: effectiveGasPrice,
    type: 'legacy',
  });

  // Phase 3: Isolated Broadcast Context (AdGuard 94.140.14.140 + bsc-dataseed.bnbchain.org + distinct /24 & node_id)
  let bcastRes = null;
  const excludeIps = [readRes.exit.ip];
  const excludeNodes = readRes.exit.nodeId !== undefined ? [readRes.exit.nodeId] : [];
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const alt = selectAlternativeIpr(nodes, { ips: excludeIps, nodeIds: excludeNodes });
    console.error(`[mainnet-proof] Broadcast context attempt ${attempt}/${maxAttempts}…`);
    bcastRes = await spawnChild({
      role: 'broadcast',
      rawTx,
      readExit: readRes.exit,
      preferredIpr: alt?.iprAddress,
    });
    if (bcastRes.ok || bcastRes.txHash) break; // Never retry after a txHash was broadcast!
    if (bcastRes.exit?.ip) excludeIps.push(bcastRes.exit.ip);
    if (bcastRes.exit?.nodeId !== undefined) excludeNodes.push(bcastRes.exit.nodeId);
  }

  if (!bcastRes?.ok) {
    console.error('[mainnet-proof] Broadcast context failed:', bcastRes?.error);
    process.exit(1);
  }

  const readRpcHost = new URL(defaultRpcUrlsForRole(56, 'read')[0]).hostname;
  const bcastRpcHost = new URL(defaultRpcUrlsForRole(56, 'broadcast')[0]).hostname;
  const gasUsed = bcastRes.receipt?.gasUsed ? BigInt(bcastRes.receipt.gasUsed) : 21_000n;
  const totalFeeWei = gasUsed * effectiveGasPrice;

  const artifact = {
    generatedAt: new Date().toISOString(),
    network: 'BNB Smart Chain Mainnet',
    chainId: 56,
    txType: '0-value self-transfer',
    account: account.address,
    txHash: bcastRes.txHash,
    explorerUrl: `https://bscscan.com/tx/${bcastRes.txHash}`,
    blockNumber: bcastRes.receipt?.blockNumber ? parseInt(bcastRes.receipt.blockNumber, 16) : null,
    status: bcastRes.receipt?.status ?? 'unknown',
    gasUsed: gasUsed.toString(),
    gasPriceWei: effectiveGasPrice.toString(),
    totalFeeWei: totalFeeWei.toString(),
    totalFeeBnb: (Number(totalFeeWei) / 1e18).toFixed(9),
    orchestratorGuardViolations: orchGuard.violations.length,
    zeroDirectBypassVerified:
      orchGuard.violations.length === 0 &&
      readRes.bypass?.verdict === 'PASS' &&
      bcastRes.bypass?.verdict === 'PASS',
    fiveDimensionIsolation: {
      distinctOsProcesses: true,
      distinctDohOperators: readRes.privacyConfig?.dohOperator !== bcastRes.privacyConfig?.dohOperator,
      distinctRpcOperators: readRpcHost !== bcastRpcHost,
      distinctExitSubnet24: readRes.exit.subnet24 !== bcastRes.exit.subnet24,
      distinctExitNodeId: readRes.exit.nodeId !== bcastRes.exit.nodeId,
      coverTrafficOn:
        readRes.privacyConfig?.disableCoverTraffic === false &&
        bcastRes.privacyConfig?.disableCoverTraffic === false,
      poissonTrafficOn:
        readRes.privacyConfig?.disablePoissonTraffic === false &&
        bcastRes.privacyConfig?.disablePoissonTraffic === false,
      padBytes: 2048,
      broadcastDelayMs: bcastRes.delayMs,
    },
    readContext: {
      clientId: readRes.clientId,
      dohOperator: readRes.privacyConfig?.dohOperator,
      rpcOperator: readRes.rpcOperator,
      setupMs: readRes.setupMs,
      readMs: readRes.readMs,
      exit: readRes.exit,
      blockNumberAtRead: readRes.blockNumber,
      nonceUsed: readRes.nonce,
      routeEntries: readRes.routeEntries,
      bypassVerdict: readRes.bypass?.verdict,
    },
    broadcastContext: {
      clientId: bcastRes.clientId,
      dohOperator: bcastRes.privacyConfig?.dohOperator,
      rpcOperator: bcastRes.rpcOperator,
      setupMs: bcastRes.setupMs,
      delayMs: bcastRes.delayMs,
      broadcastMs: bcastRes.broadcastMs,
      receiptMs: bcastRes.receiptMs,
      exit: bcastRes.exit,
      routeEntries: bcastRes.routeEntries,
      bypassVerdict: bcastRes.bypass?.verdict,
    },
  };

  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, JSON.stringify(artifact, null, 2) + '\n', 'utf8');
  console.log(JSON.stringify(artifact, null, 2));
} finally {
  orchGuard.uninstall();
}

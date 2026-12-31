#!/usr/bin/env node
/**
 * Deadrop v6 Dual-Mainnet & ERC-8004 Agent Identity Proof Script
 *
 * Prepares and (only with explicit `--execute --allow-mainnet-broadcast`) executes TWO 100%-Nym
 * dual-context mainnet transactions through Deadrop's isolated local proxy (`startDeadropProxy`):
 *
 *   Leg 1 — opBNB Mainnet (Chain 204) Dual-Context Self-Transfer (gas < $0.001)
 *     - Read Lane:      Quad9 Unfiltered (9.9.9.10) · opbnb-mainnet-rpc.bnbchain.org · Nym Exit #1 · 2048B pad
 *     - Offline Sign:   0-value self-transfer (21,000 gas, RAM only)
 *     - Broadcast Lane: AdGuard Unfiltered (94.140.14.140) · opbnb-rpc.publicnode.com · Nym Exit #2 (≠ Exit #1) · 2048B pad
 *     - Output:         Verifiable JSON evidence + https://opbnbscan.com/tx/<hash>
 *
 *   Leg 2 — BSC Mainnet (Chain 56) Official ERC-8004 IdentityRegistry Registration (gas < $0.15)
 *     - Registry:       0x8004A169FB4a3325136EB29fA0ceB6D2e539a432 (AgentIdentity v2.0.0, ERC-1967)
 *     - Call:           register(string agentURI) [0xf2c298be] with self-contained EIP-8004 registration-v1 data URI
 *     - Read Lane:      Quad9 Unfiltered (9.9.9.10) · bsc-rpc.publicnode.com · Nym Exit #3 · 2048B pad
 *     - Offline Sign:   ERC-8004 register(string) tx (RAM only)
 *     - Broadcast Lane: AdGuard Unfiltered (94.140.14.140) · bsc-dataseed.bnbchain.org · Nym Exit #4 (≠ Exit #3) · 2048B pad
 *     - Output:         Minted ERC-8004 agentId + https://bscscan.com/tx/<hash>
 *
 * Hard Safety & Operational Guarantees:
 *   - Default mode is `--dry-run` (zero private keys read, zero mainnet broadcasts).
 *   - Live broadcast requires BOTH `--execute` AND `--allow-mainnet-broadcast`.
 *   - Write-Ahead Log (WAL) persisted to disk BEFORE calling `eth_sendRawTransaction` with pre-computed `keccak256(rawTx)`.
 *   - On rerun, inspects prior WAL/artifact and polls receipt first so a confirmed leg is never double-broadcast.
 *   - On broadcast timeout or `already known`, continues polling receipt on the Broadcast lane (pinned by pre-computed txHash).
 *   - Enforces `assertExitIsolated(broadcastExit, [readExit], { requireNodeId: true })` and strict 2048B padding on every leg.
 *   - Never prints, logs, or writes private keys anywhere.
 *
 * Usage:
 *   node scripts/mainnet-v6-multichain-and-8004.mjs --dry-run
 *   node scripts/mainnet-v6-multichain-and-8004.mjs --dry-run --offline
 *   DEADROP_MAINNET_PK=0x... node scripts/mainnet-v6-multichain-and-8004.mjs --execute --allow-mainnet-broadcast
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..');
const transportReq = createRequire(resolve(repoRoot, 'packages/nym-transport/package.json'));
const proxyUrlMod = pathToFileURL(resolve(repoRoot, 'apps/cli/src/proxy.ts')).href;
const transportUrlMod = pathToFileURL(resolve(repoRoot, 'packages/nym-transport/src/index.ts')).href;

const CHAIN_OPBNB_MAINNET = 204;
const CHAIN_BSC_MAINNET = 56;
const ERC8004_IDENTITY_REGISTRY = '0x8004A169FB4a3325136EB29fA0ceB6D2e539a432';
const ERC8004_REGISTERED_TOPIC0 = '0xca52e62c367d81bb2e328eb795f7c7ba24afb478408a26c0e201d155c449bc4a';
const ERC721_TRANSFER_TOPIC0 = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const ZERO_TOPIC = '0x0000000000000000000000000000000000000000000000000000000000000000';

// Public EOA used strictly for read-only eth_call / eth_estimateGas simulation during --dry-run (no private key)
const DEFAULT_DRY_RUN_SIM_FROM = '0x1996DF38B51d2976e6D10Eb0cB92b6C6a6426C45';

const argv = process.argv.slice(2);
const getFlag = (name) => {
  const i = argv.indexOf(name);
  return i >= 0 ? argv[i + 1] : undefined;
};

const hasExecute = argv.includes('--execute');
const hasAllowBroadcast = argv.includes('--allow-mainnet-broadcast');
const explicitDryRun = argv.includes('--dry-run');
const offlineDryRun = argv.includes('--offline');
const legFilter = (getFlag('--leg') ?? 'both').toLowerCase();
const defaultKeyEnv = getFlag('--key-env') ?? 'DEADROP_MAINNET_PK';
const opbnbKeyEnv = getFlag('--opbnb-key-env') ?? defaultKeyEnv;
const bscKeyEnv = getFlag('--bsc-key-env') ?? defaultKeyEnv;
const simFrom = getFlag('--from') ?? DEFAULT_DRY_RUN_SIM_FROM;
const maxOpbnbGasGwei = Number(getFlag('--max-opbnb-gas-gwei') ?? '0.1');
const maxBscGasGwei = Number(getFlag('--max-bsc-gas-gwei') ?? '1');
const maxBscFeeBnb = Number(getFlag('--max-bsc-fee-bnb') ?? '0.00025');
const bnbUsdEstimate = Number(getFlag('--bnb-usd') ?? '600');
const outRel = getFlag('--out') ?? 'evidence/mainnet-v6-multichain-and-8004.json';
const walRel = getFlag('--wal') ?? 'evidence/.wal-mainnet-v6-multichain-and-8004.json';
const outPath = resolve(repoRoot, outRel);
const walPath = resolve(repoRoot, walRel);

if (!['both', 'opbnb', 'erc8004'].includes(legFilter)) {
  console.error(`Error: --leg must be one of both|opbnb|erc8004 (got ${legFilter})`);
  process.exit(1);
}
if (!/^0x[0-9a-fA-F]{40}$/.test(simFrom)) {
  console.error(`Error: --from must be a valid 0x address (got ${simFrom})`);
  process.exit(1);
}
if (!Number.isFinite(maxOpbnbGasGwei) || maxOpbnbGasGwei <= 0 || maxOpbnbGasGwei > 5) {
  console.error(`Error: --max-opbnb-gas-gwei must be in (0, 5] (got ${maxOpbnbGasGwei})`);
  process.exit(1);
}
if (!Number.isFinite(maxBscGasGwei) || maxBscGasGwei <= 0 || maxBscGasGwei > 10) {
  console.error(`Error: --max-bsc-gas-gwei must be in (0, 10] (got ${maxBscGasGwei})`);
  process.exit(1);
}
if (!Number.isFinite(maxBscFeeBnb) || maxBscFeeBnb <= 0 || maxBscFeeBnb > 0.01) {
  console.error(`Error: --max-bsc-fee-bnb must be in (0, 0.01] (got ${maxBscFeeBnb})`);
  process.exit(1);
}

// Fail-closed dual-flag safety gate
if (explicitDryRun && (hasExecute || hasAllowBroadcast)) {
  console.error('Error: --dry-run cannot be combined with --execute or --allow-mainnet-broadcast.');
  process.exit(1);
}
if (hasExecute !== hasAllowBroadcast) {
  console.error(
    'Error: live mainnet broadcast requires BOTH `--execute` AND `--allow-mainnet-broadcast`. Omit both for `--dry-run`.',
  );
  process.exit(1);
}
const executeLive = hasExecute && hasAllowBroadcast;

const { decodeFunctionResult, encodeFunctionData, keccak256, parseAbi } = await import(
  pathToFileURL(transportReq.resolve('viem')).href
);
const { privateKeyToAccount } = await import(pathToFileURL(transportReq.resolve('viem/accounts')).href);
const { ROLE_RPC_URLS, assertExitIsolated } = await import(transportUrlMod);

const ERC8004_ABI = parseAbi([
  'function name() view returns (string)',
  'function symbol() view returns (string)',
  'function getVersion() view returns (string)',
  'function register(string agentURI) returns (uint256 agentId)',
  'function ownerOf(uint256 tokenId) view returns (address)',
  'function tokenURI(uint256 tokenId) view returns (string)',
  'event Registered(uint256 indexed agentId, string agentURI, address indexed owner)',
  'event Transfer(address indexed from, address indexed to, uint256 indexed tokenId)',
]);

const DEADROP_AGENT_CARD = {
  type: 'https://eips.ethereum.org/EIPS/eip-8004#registration-v1',
  name: 'Deadrop',
  description:
    'Per-account and dual-context Nym mixnet privacy for BNB Chain and opBNB wallets, apps, and agents (5-dim Read!=Broadcast isolation, 2048B pad, Poisson anti-TRAP, CSP /tunnel-frame, deadrop wrap, 16x4 airlock).',
  external_url: 'https://deadrop.sidecoo.com',
  services: [
    { name: 'web', endpoint: 'https://deadrop.sidecoo.com' },
    { name: 'mcp', endpoint: 'https://github.com/sidecoo/deadrop' },
  ],
  x402Support: false,
  active: true,
};

const agentURI =
  getFlag('--agent-uri') ??
  `data:application/json;base64,${Buffer.from(JSON.stringify(DEADROP_AGENT_CARD), 'utf8').toString('base64')}`;

const registerCalldata = encodeFunctionData({
  abi: ERC8004_ABI,
  functionName: 'register',
  args: [agentURI],
});

function formatBnb(wei) {
  return (Number(wei) / 1e18).toFixed(10).replace(/0+$/, '').replace(/\.$/, '.0');
}

function formatUsd(wei) {
  const usd = (Number(wei) / 1e18) * bnbUsdEstimate;
  return `$${usd < 0.0001 ? '<0.0001' : usd.toFixed(4)}`;
}

async function directReadOnlyRpc(urls, method, params = []) {
  let lastErr = 'no RPC URL configured';
  for (const url of urls) {
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
        signal: AbortSignal.timeout(12_000),
      });
      if (!res.ok) {
        lastErr = `${url} HTTP ${res.status}`;
        continue;
      }
      const j = await res.json();
      if (j.error) {
        lastErr = `${url} RPC error (${j.error.code}): ${j.error.message}`;
        continue;
      }
      return { url, result: j.result };
    } catch (e) {
      lastErr = `${url} ${e instanceof Error ? e.message : String(e)}`;
    }
  }
  throw new Error(lastErr);
}

function assertDisjointRoleRpcs(chainId) {
  const readUrls = ROLE_RPC_URLS.read[chainId] ?? [];
  const broadcastUrls = ROLE_RPC_URLS.broadcast[chainId] ?? [];
  const readHosts = new Set(readUrls.map((u) => new URL(u).hostname));
  const broadcastHosts = new Set(broadcastUrls.map((u) => new URL(u).hostname));
  if (readHosts.size === 0 || broadcastHosts.size === 0) {
    throw new Error(`Chain ${chainId} missing Read or Broadcast RPC URLs`);
  }
  for (const h of broadcastHosts) {
    if (readHosts.has(h)) {
      throw new Error(`Chain ${chainId} shares RPC host ${h} across Read and Broadcast`);
    }
  }
  return { readUrls, broadcastUrls, readHosts: [...readHosts], broadcastHosts: [...broadcastHosts] };
}

const opbnbRpcs = assertDisjointRoleRpcs(CHAIN_OPBNB_MAINNET);
const bscRpcs = assertDisjointRoleRpcs(CHAIN_BSC_MAINNET);

// =============================================================================
// DRY-RUN MODE (Default: zero private keys, zero broadcasts, live read-only sim)
// =============================================================================
if (!executeLive) {
  const plan = {
    mode: offlineDryRun ? 'dry-run-offline' : 'dry-run-live-simulation',
    broadcastExecuted: false,
    safetyGate: 'Requires BOTH --execute AND --allow-mainnet-broadcast to sign or broadcast',
    selectedLegs: legFilter,
    walPath: walRel,
    outputPath: outRel,
    leg1_opbnbMainnet204: {
      chainId: CHAIN_OPBNB_MAINNET,
      network: 'opBNB Mainnet',
      action: '0-value self-transfer over dual-context Nym proxy (Read != Broadcast exits, requireNodeId: true, 2048B pad)',
      readDoh: 'Quad9 Unfiltered (9.9.9.10)',
      broadcastDoh: 'AdGuard Unfiltered (94.140.14.140)',
      disjointReadRpcs: opbnbRpcs.readUrls,
      disjointBroadcastRpcs: opbnbRpcs.broadcastUrls,
      maxGasGweiCap: maxOpbnbGasGwei,
      explorerTemplate: 'https://opbnbscan.com/tx/<txHash>',
      simulation: null,
    },
    leg2_bscMainnet56Erc8004: {
      chainId: CHAIN_BSC_MAINNET,
      network: 'BNB Smart Chain Mainnet',
      action: 'ERC-8004 IdentityRegistry.register(string agentURI) over dual-context Nym proxy (Read != Broadcast exits, requireNodeId: true, 2048B pad)',
      registryAddress: ERC8004_IDENTITY_REGISTRY,
      functionSignature: 'register(string agentURI) returns (uint256 agentId)',
      calldataSelector: registerCalldata.slice(0, 10),
      calldataBytes: (registerCalldata.length - 2) / 2,
      agentUriBytes: Buffer.byteLength(agentURI, 'utf8'),
      agentCardPreview: DEADROP_AGENT_CARD,
      readDoh: 'Quad9 Unfiltered (9.9.9.10)',
      broadcastDoh: 'AdGuard Unfiltered (94.140.14.140)',
      disjointReadRpcs: bscRpcs.readUrls,
      disjointBroadcastRpcs: bscRpcs.broadcastUrls,
      maxGasGweiCap: maxBscGasGwei,
      maxFeeBnbCap: maxBscFeeBnb,
      explorerTemplate: 'https://bscscan.com/tx/<txHash>',
      simulation: null,
    },
    executeCommand:
      'DEADROP_MAINNET_PK=0x<64-hex> node scripts/mainnet-v6-multichain-and-8004.mjs --execute --allow-mainnet-broadcast',
  };

  if (!offlineDryRun) {
    // Leg 1 read-only simulation on opBNB Mainnet (204)
    if (legFilter === 'both' || legFilter === 'opbnb') {
      const [readChain, bcastChain, blockRes, gasPriceRes, estGasRes] = await Promise.all([
        directReadOnlyRpc(opbnbRpcs.readUrls, 'eth_chainId'),
        directReadOnlyRpc(opbnbRpcs.broadcastUrls, 'eth_chainId'),
        directReadOnlyRpc(opbnbRpcs.readUrls, 'eth_blockNumber'),
        directReadOnlyRpc(opbnbRpcs.readUrls, 'eth_gasPrice'),
        directReadOnlyRpc(opbnbRpcs.readUrls, 'eth_estimateGas', [{ from: simFrom, to: simFrom, value: '0x0' }]),
      ]);
      const readCid = Number(BigInt(readChain.result));
      const bcastCid = Number(BigInt(bcastChain.result));
      if (readCid !== CHAIN_OPBNB_MAINNET || bcastCid !== CHAIN_OPBNB_MAINNET) {
        throw new Error(`opBNB 204 chainId mismatch: read=${readCid}, broadcast=${bcastCid}`);
      }
      const gasPriceWei = BigInt(gasPriceRes.result);
      const estGas = BigInt(estGasRes.result);
      const l2FeeWei = gasPriceWei * estGas;
      plan.leg1_opbnbMainnet204.simulation = {
        ok: true,
        simAccount: simFrom,
        readRpcVerified: { url: readChain.url, chainId: readCid },
        broadcastRpcVerified: { url: bcastChain.url, chainId: bcastCid },
        blockNumber: parseInt(blockRes.result, 16),
        gasPriceWei: gasPriceWei.toString(),
        gasPriceGwei: (Number(gasPriceWei) / 1e9).toFixed(6),
        estimatedGas: estGas.toString(),
        estimatedL2FeeBnb: formatBnb(l2FeeWei),
        estimatedL2FeeUsd: formatUsd(l2FeeWei),
        withinGasCap: gasPriceWei <= BigInt(Math.round(maxOpbnbGasGwei * 1e9)),
      };
    }

    // Leg 2 read-only simulation on BSC Mainnet (56) ERC-8004 IdentityRegistry
    if (legFilter === 'both' || legFilter === 'erc8004') {
      const nameData = encodeFunctionData({ abi: ERC8004_ABI, functionName: 'name' });
      const symData = encodeFunctionData({ abi: ERC8004_ABI, functionName: 'symbol' });
      const verData = encodeFunctionData({ abi: ERC8004_ABI, functionName: 'getVersion' });

      const [readChain, bcastChain, blockRes, gasPriceRes, nameRaw, symRaw, verRaw, simCallRes, estGasRes] =
        await Promise.all([
          directReadOnlyRpc(bscRpcs.readUrls, 'eth_chainId'),
          directReadOnlyRpc(bscRpcs.broadcastUrls, 'eth_chainId'),
          directReadOnlyRpc(bscRpcs.readUrls, 'eth_blockNumber'),
          directReadOnlyRpc(bscRpcs.readUrls, 'eth_gasPrice'),
          directReadOnlyRpc(bscRpcs.readUrls, 'eth_call', [{ to: ERC8004_IDENTITY_REGISTRY, data: nameData }, 'latest']),
          directReadOnlyRpc(bscRpcs.readUrls, 'eth_call', [{ to: ERC8004_IDENTITY_REGISTRY, data: symData }, 'latest']),
          directReadOnlyRpc(bscRpcs.readUrls, 'eth_call', [{ to: ERC8004_IDENTITY_REGISTRY, data: verData }, 'latest']),
          directReadOnlyRpc(bscRpcs.readUrls, 'eth_call', [
            { from: simFrom, to: ERC8004_IDENTITY_REGISTRY, data: registerCalldata },
            'latest',
          ]),
          directReadOnlyRpc(bscRpcs.readUrls, 'eth_estimateGas', [
            { from: simFrom, to: ERC8004_IDENTITY_REGISTRY, data: registerCalldata },
          ]),
        ]);

      const readCid = Number(BigInt(readChain.result));
      const bcastCid = Number(BigInt(bcastChain.result));
      if (readCid !== CHAIN_BSC_MAINNET || bcastCid !== CHAIN_BSC_MAINNET) {
        throw new Error(`BSC 56 chainId mismatch: read=${readCid}, broadcast=${bcastCid}`);
      }
      const regName = decodeFunctionResult({ abi: ERC8004_ABI, functionName: 'name', data: nameRaw.result });
      const regSymbol = decodeFunctionResult({ abi: ERC8004_ABI, functionName: 'symbol', data: symRaw.result });
      const regVersion = decodeFunctionResult({ abi: ERC8004_ABI, functionName: 'getVersion', data: verRaw.result });
      const simulatedAgentId = decodeFunctionResult({
        abi: ERC8004_ABI,
        functionName: 'register',
        data: simCallRes.result,
      });

      const gasPriceWei = BigInt(gasPriceRes.result);
      const estGas = BigInt(estGasRes.result);
      const gasLimitWithHeadroom = (estGas * 120n) / 100n;
      const estFeeWei = gasPriceWei * estGas;
      const maxFeeWei = BigInt(Math.round(maxBscFeeBnb * 1e18));
      plan.leg2_bscMainnet56Erc8004.simulation = {
        ok: true,
        simAccount: simFrom,
        readRpcVerified: { url: readChain.url, chainId: readCid },
        broadcastRpcVerified: { url: bcastChain.url, chainId: bcastCid },
        blockNumber: parseInt(blockRes.result, 16),
        registryMetadata: { name: regName, symbol: regSymbol, version: regVersion },
        simulatedNextAgentId: simulatedAgentId.toString(),
        gasPriceWei: gasPriceWei.toString(),
        gasPriceGwei: (Number(gasPriceWei) / 1e9).toFixed(6),
        estimatedGas: estGas.toString(),
        recommendedGasLimit: gasLimitWithHeadroom.toString(),
        estimatedFeeBnb: formatBnb(estFeeWei),
        estimatedFeeUsd: formatUsd(estFeeWei),
        withinGasCap: gasPriceWei <= BigInt(Math.round(maxBscGasGwei * 1e9)),
        withinFeeCap: estFeeWei <= maxFeeWei,
      };
    }
  }

  console.log(JSON.stringify(plan, null, 2));
  process.exit(0);
}

// =============================================================================
// LIVE EXECUTION MODE (`--execute --allow-mainnet-broadcast` ONLY)
// =============================================================================
function loadSignerFromEnv(envName) {
  const raw = process.env[envName]?.trim();
  if (!raw || !/^0x[0-9a-fA-F]{64}$/.test(raw)) {
    throw new Error(`Environment variable ${envName} must contain a valid 0x-prefixed 32-byte private key.`);
  }
  return privateKeyToAccount(raw);
}

const opbnbSigner = legFilter === 'both' || legFilter === 'opbnb' ? loadSignerFromEnv(opbnbKeyEnv) : null;
const bscSigner = legFilter === 'both' || legFilter === 'erc8004' ? loadSignerFromEnv(bscKeyEnv) : null;

const { startDeadropProxy } = await import(proxyUrlMod);

function loadJsonFile(filePath) {
  if (!existsSync(filePath)) return null;
  try {
    return JSON.parse(readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

function writeJsonFile(filePath, data) {
  mkdirSync(dirname(filePath), { recursive: true });
  writeFileSync(filePath, JSON.stringify(data, null, 2) + '\n', 'utf8');
}

const priorWal = loadJsonFile(walPath);
const priorOut = loadJsonFile(outPath);

const state = {
  generatedAt: new Date().toISOString(),
  status: 'initializing',
  protocol: 'deadrop-v6-multichain-and-erc8004',
  padBytes: 2048,
  requireNodeId: true,
  legs: {
    opbnbMainnet204: priorOut?.legs?.opbnbMainnet204 ?? priorWal?.legs?.opbnbMainnet204 ?? null,
    bscMainnet56Erc8004: priorOut?.legs?.bscMainnet56Erc8004 ?? priorWal?.legs?.bscMainnet56Erc8004 ?? null,
  },
};

function persistWalAndOutput(statusLabel) {
  state.generatedAt = new Date().toISOString();
  state.status = statusLabel;
  writeJsonFile(walPath, state);
  writeJsonFile(outPath, state);
}

async function proxyRpc(proxyUrl, method, params = [], accountHint) {
  const headers = { 'content-type': 'application/json' };
  if (accountHint) headers['x-deadrop-account'] = accountHint;
  const res = await fetch(proxyUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify({ jsonrpc: '2.0', id: Date.now(), method, params }),
  });
  const j = await res.json();
  if (j.error) throw new Error(`${method} error (${j.error.code}): ${j.error.message}`);
  return j.result;
}

async function pollReceiptResilient(proxyUrl, txHash, accountHint, maxPolls = 40) {
  let lastPollError = null;
  for (let i = 0; i < maxPolls; i++) {
    try {
      const rcpt = await proxyRpc(proxyUrl, 'eth_getTransactionReceipt', [txHash], accountHint);
      if (rcpt && rcpt.blockNumber) return { receipt: rcpt, lastPollError };
    } catch (e) {
      lastPollError = e instanceof Error ? e.message : String(e);
    }
    await new Promise((r) => setTimeout(r, 2000));
  }
  return { receipt: null, lastPollError };
}

function verifyTwoLaneIsolation(proxy, senderAddress, chainId) {
  const lanes = proxy.lanes();
  const senderLow = senderAddress.toLowerCase();
  const readLane = lanes.find((l) => l.role === 'read' && l.pinnedAccount === senderLow) ?? null;
  const bcastLane = lanes.find((l) => l.role === 'broadcast' && l.pinnedAccount === senderLow) ?? null;
  const hasGlobalLane = lanes.some((l) => l.laneId === 'read:global');

  let isolated = false;
  if (readLane?.exit && bcastLane?.exit && !hasGlobalLane) {
    try {
      assertExitIsolated(bcastLane.exit, [readLane.exit], { requireNodeId: true });
      isolated =
        readLane.dohOperator !== bcastLane.dohOperator &&
        readLane.rpcOperator !== bcastLane.rpcOperator;
    } catch {
      isolated = false;
    }
  }

  return {
    chainId,
    exactTwoLanesVerified: lanes.length === 2 && Boolean(readLane?.exit && bcastLane?.exit) && !hasGlobalLane && isolated,
    extraGlobalLaneSpawned: hasGlobalLane,
    readLane: readLane
      ? {
          laneId: readLane.laneId,
          dohOperator: readLane.dohOperator,
          rpcOperator: readLane.rpcOperator,
          exit: readLane.exit,
          requestsServed: readLane.requestsServed,
        }
      : null,
    broadcastLane: bcastLane
      ? {
          laneId: bcastLane.laneId,
          dohOperator: bcastLane.dohOperator,
          rpcOperator: bcastLane.rpcOperator,
          exit: bcastLane.exit,
          requestsServed: bcastLane.requestsServed,
        }
      : null,
    stats: proxy.stats(),
  };
}

function extractMintedAgentIdFromReceipt(receipt) {
  const logs = Array.isArray(receipt?.logs) ? receipt.logs : [];
  for (const log of logs) {
    if (String(log.address ?? '').toLowerCase() !== ERC8004_IDENTITY_REGISTRY.toLowerCase()) continue;
    const topics = Array.isArray(log.topics) ? log.topics : [];
    // Primary: Registered(uint256 indexed agentId, string agentURI, address indexed owner)
    if (String(topics[0] ?? '').toLowerCase() === ERC8004_REGISTERED_TOPIC0 && typeof topics[1] === 'string') {
      return BigInt(topics[1]).toString();
    }
  }
  for (const log of logs) {
    if (String(log.address ?? '').toLowerCase() !== ERC8004_IDENTITY_REGISTRY.toLowerCase()) continue;
    const topics = Array.isArray(log.topics) ? log.topics : [];
    // Fallback: ERC-721 Transfer(address(0), owner, uint256 indexed tokenId)
    if (
      String(topics[0] ?? '').toLowerCase() === ERC721_TRANSFER_TOPIC0 &&
      String(topics[1] ?? '').toLowerCase() === ZERO_TOPIC &&
      typeof topics[3] === 'string'
    ) {
      return BigInt(topics[3]).toString();
    }
  }
  return null;
}

async function runLeg1OpbnbMainnet(signer) {
  const proxy = await startDeadropProxy({
    host: '127.0.0.1',
    port: 0,
    chainId: CHAIN_OPBNB_MAINNET,
    strict: true,
    allowMainnetBroadcast: true,
    kAnon: 0,
    padBytes: 2048,
  });

  try {
    const prior = state.legs.opbnbMainnet204;
    if (prior?.txHash && prior.from?.toLowerCase() === signer.address.toLowerCase()) {
      const check = await pollReceiptResilient(proxy.url, prior.txHash, signer.address, 2);
      if (check.receipt && check.receipt.status === '0x1') {
        state.legs.opbnbMainnet204 = {
          ...prior,
          blockNumber: parseInt(check.receipt.blockNumber, 16),
          gasUsed: BigInt(check.receipt.gasUsed).toString(),
          status: check.receipt.status,
          reusedFromWal: true,
        };
        persistWalAndOutput('leg1-reused-from-wal');
        return state.legs.opbnbMainnet204;
      }
    }

    const [balHex, nonceHex, gasPriceHex, blockHex] = await Promise.all([
      proxyRpc(proxy.url, 'eth_getBalance', [signer.address, 'latest'], signer.address),
      proxyRpc(proxy.url, 'eth_getTransactionCount', [signer.address, 'pending'], signer.address),
      proxyRpc(proxy.url, 'eth_gasPrice', [], signer.address),
      proxyRpc(proxy.url, 'eth_blockNumber', [], signer.address),
    ]);

    const gasPriceWei = BigInt(gasPriceHex);
    const maxGasWei = BigInt(Math.round(maxOpbnbGasGwei * 1e9));
    const effectiveGasPrice = gasPriceWei > 1_000_000n ? gasPriceWei : 1_000_000n;
    if (effectiveGasPrice > maxGasWei) {
      throw new Error(`[opBNB 204] gasPrice ${effectiveGasPrice} wei exceeds cap ${maxGasWei} wei`);
    }
    const minRequiredWei = effectiveGasPrice * 21_000n + 10_000_000_000_000n; // L2 gas + L1 data fee safety margin
    if (BigInt(balHex) < minRequiredWei) {
      throw new Error(`[opBNB 204] insufficient BNB balance on ${signer.address}: have ${balHex}, need >= ${minRequiredWei}`);
    }

    const nonce = parseInt(nonceHex, 16);
    const rawTx = await signer.signTransaction({
      chainId: CHAIN_OPBNB_MAINNET,
      to: signer.address,
      value: 0n,
      nonce,
      gas: 21_000n,
      gasPrice: effectiveGasPrice,
      type: 'legacy',
    });

    const precomputedTxHash = keccak256(rawTx);
    const record = {
      leg: 'opbnb-mainnet-204-self-transfer',
      chainId: CHAIN_OPBNB_MAINNET,
      network: 'opBNB Mainnet',
      from: signer.address,
      to: signer.address,
      valueWei: '0',
      nonce,
      blockNumberAtRead: parseInt(blockHex, 16),
      gasPriceWei: effectiveGasPrice.toString(),
      txHash: precomputedTxHash,
      explorerUrl: `https://opbnbscan.com/tx/${precomputedTxHash}`,
      bscscanUrl: `https://opbnb.bscscan.com/tx/${precomputedTxHash}`,
      blockNumber: null,
      gasUsed: null,
      status: 'wal-persisted-pre-broadcast',
      broadcastWarning: null,
      isolation: null,
    };
    state.legs.opbnbMainnet204 = record;
    persistWalAndOutput('leg1-wal-persisted');

    const broadcastResilient = async () => {
      let lastErr = null;
      for (let attempt = 1; attempt <= 3; attempt++) {
        try {
          const returnedHash = await proxyRpc(proxy.url, 'eth_sendRawTransaction', [rawTx], signer.address);
          if (typeof returnedHash === 'string' && /^0x[0-9a-fA-F]{64}$/.test(returnedHash)) {
            record.txHash = returnedHash;
            record.explorerUrl = `https://opbnbscan.com/tx/${returnedHash}`;
            record.bscscanUrl = `https://opbnb.bscscan.com/tx/${returnedHash}`;
          }
          record.broadcastWarning = null;
          record.status = 'broadcasted-polling-receipt';
          persistWalAndOutput('leg1-broadcasted');
          return;
        } catch (e) {
          const msg = e instanceof Error ? e.message : String(e);
          lastErr = msg;
          record.broadcastWarning = `attempt ${attempt}: ${msg}`;
          record.status = 'broadcast-warning-polling-receipt';
          persistWalAndOutput(`leg1-broadcast-warning-${attempt}`);
          if (/already known|nonce too low/i.test(msg)) return;
          const quick = await pollReceiptResilient(proxy.url, record.txHash, signer.address, 2);
          if (quick.receipt && quick.receipt.status === '0x1') return;
        }
      }
      if (lastErr) record.broadcastWarning = lastErr;
    };
    await broadcastResilient();

    const { receipt, lastPollError } = await pollReceiptResilient(proxy.url, record.txHash, signer.address, 35);
    record.isolation = verifyTwoLaneIsolation(proxy, signer.address, CHAIN_OPBNB_MAINNET);
    if (!receipt || receipt.status !== '0x1') {
      record.status = receipt ? receipt.status : 'unconfirmed';
      if (lastPollError) record.pollWarning = lastPollError;
      persistWalAndOutput('leg1-failed');
      throw new Error(
        `[opBNB 204] tx ${record.txHash} did not confirm (status=${record.status}, broadcast=${record.broadcastWarning ?? 'ok'}, poll=${lastPollError ?? 'none'})`,
      );
    }

    const gasUsed = BigInt(receipt.gasUsed);
    const l2FeeWei = gasUsed * effectiveGasPrice;
    record.blockNumber = parseInt(receipt.blockNumber, 16);
    record.gasUsed = gasUsed.toString();
    record.l2FeeWei = l2FeeWei.toString();
    record.l2FeeBnb = formatBnb(l2FeeWei);
    record.status = receipt.status;

    if (!record.isolation.exactTwoLanesVerified) {
      persistWalAndOutput('leg1-isolation-failed');
      throw new Error('[opBNB 204] strict 2-lane Read != Broadcast isolation verification failed');
    }

    persistWalAndOutput('leg1-confirmed');
    return record;
  } finally {
    await proxy.close();
  }
}

async function runLeg2BscErc8004(signer) {
  const proxy = await startDeadropProxy({
    host: '127.0.0.1',
    port: 0,
    chainId: CHAIN_BSC_MAINNET,
    strict: true,
    allowMainnetBroadcast: true,
    kAnon: 0,
    padBytes: 2048,
  });

  try {
    const prior = state.legs.bscMainnet56Erc8004;
    if (prior?.txHash && prior.from?.toLowerCase() === signer.address.toLowerCase()) {
      const check = await pollReceiptResilient(proxy.url, prior.txHash, signer.address, 2);
      if (check.receipt && check.receipt.status === '0x1') {
        const mintedId = extractMintedAgentIdFromReceipt(check.receipt) ?? prior.agentId ?? null;
        state.legs.bscMainnet56Erc8004 = {
          ...prior,
          agentId: mintedId,
          blockNumber: parseInt(check.receipt.blockNumber, 16),
          gasUsed: BigInt(check.receipt.gasUsed).toString(),
          status: check.receipt.status,
          reusedFromWal: true,
        };
        persistWalAndOutput('leg2-reused-from-wal');
        return state.legs.bscMainnet56Erc8004;
      }
    }

    const [balHex, nonceHex, gasPriceHex, blockHex, simCallHex, estGasHex] = await Promise.all([
      proxyRpc(proxy.url, 'eth_getBalance', [signer.address, 'latest'], signer.address),
      proxyRpc(proxy.url, 'eth_getTransactionCount', [signer.address, 'pending'], signer.address),
      proxyRpc(proxy.url, 'eth_gasPrice', [], signer.address),
      proxyRpc(proxy.url, 'eth_blockNumber', [], signer.address),
      proxyRpc(
        proxy.url,
        'eth_call',
        [{ from: signer.address, to: ERC8004_IDENTITY_REGISTRY, data: registerCalldata }, 'latest'],
        signer.address,
      ),
      proxyRpc(
        proxy.url,
        'eth_estimateGas',
        [{ from: signer.address, to: ERC8004_IDENTITY_REGISTRY, data: registerCalldata }],
        signer.address,
      ),
    ]);

    const simulatedAgentId = decodeFunctionResult({
      abi: ERC8004_ABI,
      functionName: 'register',
      data: simCallHex,
    }).toString();

    const gasPriceWei = BigInt(gasPriceHex);
    const maxGasWei = BigInt(Math.round(maxBscGasGwei * 1e9));
    const effectiveGasPrice = gasPriceWei > 50_000_000n ? gasPriceWei : 50_000_000n;
    if (effectiveGasPrice > maxGasWei) {
      throw new Error(`[BSC 56 ERC-8004] gasPrice ${effectiveGasPrice} wei exceeds cap ${maxGasWei} wei`);
    }

    const estGas = BigInt(estGasHex);
    const gasLimit = estGas + estGas / 5n; // +20% headroom
    if (gasLimit > 1_500_000n) {
      throw new Error(`[BSC 56 ERC-8004] estimated gas limit ${gasLimit} unexpectedly high (> 1,500,000)`);
    }
    const worstCaseFeeWei = gasLimit * effectiveGasPrice;
    const maxFeeWei = BigInt(Math.round(maxBscFeeBnb * 1e18));
    if (worstCaseFeeWei > maxFeeWei) {
      throw new Error(
        `[BSC 56 ERC-8004] worst-case fee ${formatBnb(worstCaseFeeWei)} BNB exceeds cap ${maxBscFeeBnb} BNB`,
      );
    }
    if (BigInt(balHex) < worstCaseFeeWei) {
      throw new Error(
        `[BSC 56 ERC-8004] insufficient BSC BNB balance on ${signer.address}: have ${balHex}, need >= ${worstCaseFeeWei}`,
      );
    }

    const nonce = parseInt(nonceHex, 16);
    const rawTx = await signer.signTransaction({
      chainId: CHAIN_BSC_MAINNET,
      to: ERC8004_IDENTITY_REGISTRY,
      data: registerCalldata,
      value: 0n,
      nonce,
      gas: gasLimit,
      gasPrice: effectiveGasPrice,
      type: 'legacy',
    });

    const precomputedTxHash = keccak256(rawTx);
    const record = {
      leg: 'bsc-mainnet-56-erc8004-register',
      chainId: CHAIN_BSC_MAINNET,
      network: 'BNB Smart Chain Mainnet',
      registryAddress: ERC8004_IDENTITY_REGISTRY,
      registryExplorerUrl: `https://bscscan.com/address/${ERC8004_IDENTITY_REGISTRY}`,
      from: signer.address,
      nonce,
      blockNumberAtRead: parseInt(blockHex, 16),
      simulatedAgentId,
      agentId: null,
      agentURI,
      calldataSelector: registerCalldata.slice(0, 10),
      gasLimit: gasLimit.toString(),
      gasPriceWei: effectiveGasPrice.toString(),
      txHash: precomputedTxHash,
      explorerUrl: `https://bscscan.com/tx/${precomputedTxHash}`,
      blockNumber: null,
      gasUsed: null,
      status: 'wal-persisted-pre-broadcast',
      broadcastWarning: null,
      isolation: null,
    };
    state.legs.bscMainnet56Erc8004 = record;
    persistWalAndOutput('leg2-wal-persisted');

    const broadcastResilient = async () => {
      let lastErr = null;
      for (let attempt = 1; attempt <= 3; attempt++) {
        try {
          const returnedHash = await proxyRpc(proxy.url, 'eth_sendRawTransaction', [rawTx], signer.address);
          if (typeof returnedHash === 'string' && /^0x[0-9a-fA-F]{64}$/.test(returnedHash)) {
            record.txHash = returnedHash;
            record.explorerUrl = `https://bscscan.com/tx/${returnedHash}`;
          }
          record.broadcastWarning = null;
          record.status = 'broadcasted-polling-receipt';
          persistWalAndOutput('leg2-broadcasted');
          return;
        } catch (e) {
          const msg = e instanceof Error ? e.message : String(e);
          lastErr = msg;
          record.broadcastWarning = `attempt ${attempt}: ${msg}`;
          record.status = 'broadcast-warning-polling-receipt';
          persistWalAndOutput(`leg2-broadcast-warning-${attempt}`);
          if (/already known|nonce too low/i.test(msg)) return;
          const quick = await pollReceiptResilient(proxy.url, record.txHash, signer.address, 2);
          if (quick.receipt && quick.receipt.status === '0x1') return;
        }
      }
      if (lastErr) record.broadcastWarning = lastErr;
    };
    await broadcastResilient();

    const { receipt, lastPollError } = await pollReceiptResilient(proxy.url, record.txHash, signer.address, 40);
    record.isolation = verifyTwoLaneIsolation(proxy, signer.address, CHAIN_BSC_MAINNET);
    if (!receipt || receipt.status !== '0x1') {
      record.status = receipt ? receipt.status : 'unconfirmed';
      if (lastPollError) record.pollWarning = lastPollError;
      persistWalAndOutput('leg2-failed');
      throw new Error(
        `[BSC 56 ERC-8004] tx ${record.txHash} did not confirm (status=${record.status}, broadcast=${record.broadcastWarning ?? 'ok'}, poll=${lastPollError ?? 'none'})`,
      );
    }

    const gasUsed = BigInt(receipt.gasUsed);
    const totalFeeWei = gasUsed * effectiveGasPrice;
    record.blockNumber = parseInt(receipt.blockNumber, 16);
    record.gasUsed = gasUsed.toString();
    record.totalFeeWei = totalFeeWei.toString();
    record.totalFeeBnb = formatBnb(totalFeeWei);
    record.agentId = extractMintedAgentIdFromReceipt(receipt);
    record.status = receipt.status;

    if (!record.isolation.exactTwoLanesVerified) {
      persistWalAndOutput('leg2-isolation-failed');
      throw new Error('[BSC 56 ERC-8004] strict 2-lane Read != Broadcast isolation verification failed');
    }

    persistWalAndOutput('leg2-confirmed');
    return record;
  } finally {
    await proxy.close();
  }
}

if (opbnbSigner) {
  await runLeg1OpbnbMainnet(opbnbSigner);
}
if (bscSigner) {
  await runLeg2BscErc8004(bscSigner);
}

persistWalAndOutput('completed');
console.log(JSON.stringify(state, null, 2));

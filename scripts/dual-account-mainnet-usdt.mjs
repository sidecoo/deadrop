#!/usr/bin/env node
/**
 * Deadrop Dual-Account BSC Mainnet (Chain 56) Independent BEP-20 USDT Self-Transfer Proof Script
 *
 * Demonstrates real-world multi-account network isolation on BSC Mainnet (Chain 56) WITHOUT creating
 * any direct on-chain transfer link between Account A and Account B:
 *   - Account A: Isolated Read Lane (Exit #1, Quad9 9.9.9.10, PublicNode — incl. eth_gasPrice via X-Deadrop-Account)
 *                -> Offline Sign independent self-transfer USDT transfer(Account A, amount)
 *                -> Isolated Broadcast Lane (Exit #2, AdGuard 94.140.14.140, BNB Official)
 *   - Account B: Isolated Read Lane (Exit #3, Quad9 9.9.9.10, PublicNode — incl. eth_gasPrice via X-Deadrop-Account)
 *                -> Offline Sign independent self-transfer USDT transfer(Account B, amount)
 *                -> Isolated Broadcast Lane (Exit #4, AdGuard 94.140.14.140, BNB Official)
 *
 * Strict 4-Lane & Evidence Hardening:
 *   - Strictly 4 isolated lanes total (A-read, A-broadcast, B-read, B-broadcast) — zero extra `read:global` lane.
 *   - All 4 Nym exits are verified pairwise distinct (IP, /24 subnet, and verified validator node_id).
 *   - Pre-computes and persists `keccak256(rawTx)` BEFORE broadcast; keeps polling receipt on broadcast error/timeout
 *     (e.g. `already known` or transport timeout); writes incremental evidence after each leg; checks prior persisted
 *     txHash on rerun so already-confirmed legs are never double-broadcast.
 *   - Honest scope: protects the network layer (4 disjoint Nym exits); both accounts must independently hold
 *     `>= usdtAmount` USDT and BNB gas; if both accounts share an on-chain funding source, on-chain funding graph
 *     remains public on BNB Chain.
 *
 * Safety:
 *   - Default mode (without `--yes`) is a 100% offline DRY-RUN (zero keys required, zero broadcasts).
 *   - Broadcasts ONLY when `--yes` is explicitly passed alongside `DEADROP_ACCT_A_PK` and `DEADROP_ACCT_B_PK`.
 *   - Strict gas cap (`--max-gas-gwei`, default 2) and small USDT amount cap (`--usdt-amount`, default 0.01 USDT).
 *
 * Usage:
 *   node scripts/dual-account-mainnet-usdt.mjs                        # Safe dry-run verification
 *   DEADROP_ACCT_A_PK=0x... DEADROP_ACCT_B_PK=0x... \
 *     node scripts/dual-account-mainnet-usdt.mjs --yes --usdt-amount 0.01 --max-gas-gwei 2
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

const BSC_MAINNET_USDT = '0x55d398326f99059fF775485246999027B3197955';
const argv = process.argv.slice(2);
const getFlag = (name) => {
  const i = argv.indexOf(name);
  return i >= 0 ? argv[i + 1] : undefined;
};

const confirmed = argv.includes('--yes');
const chainId = Number(getFlag('--chain') ?? '56');
const tokenAddress = getFlag('--token') ?? BSC_MAINNET_USDT;
const usdtAmountStr = getFlag('--usdt-amount') ?? '0.01';
const maxGasGwei = Number(getFlag('--max-gas-gwei') ?? '2');
const outPath = resolve(repoRoot, getFlag('--out') ?? 'evidence/wallet-mainnet-session.json');
const proxyPort = Number(getFlag('--port') ?? '0');

if (![56, 97].includes(chainId)) {
  console.error(`Error: --chain must be 56 (BSC Mainnet) or 97 (BSC Testnet); got ${chainId}`);
  process.exit(1);
}
if (!/^0x[0-9a-fA-F]{40}$/.test(tokenAddress)) {
  console.error(`Error: --token must be a valid 0x address (got ${tokenAddress})`);
  process.exit(1);
}
if (!Number.isFinite(Number(usdtAmountStr)) || Number(usdtAmountStr) <= 0 || Number(usdtAmountStr) > 5) {
  console.error(`Error: --usdt-amount must be in (0, 5] USDT (got ${usdtAmountStr})`);
  process.exit(1);
}
if (!Number.isFinite(maxGasGwei) || maxGasGwei <= 0 || maxGasGwei > 20) {
  console.error(`Error: --max-gas-gwei must be in (0, 20] gwei (got ${maxGasGwei})`);
  process.exit(1);
}

const { encodeFunctionData, keccak256, parseAbi, parseUnits } = await import(
  pathToFileURL(transportReq.resolve('viem')).href
);
const { privateKeyToAccount } = await import(pathToFileURL(transportReq.resolve('viem/accounts')).href);

const ERC20_ABI = parseAbi([
  'function balanceOf(address owner) view returns (uint256)',
  'function transfer(address to, uint256 amount) returns (bool)',
]);

const amountUnits = parseUnits(usdtAmountStr, 18); // BSC-USD (USDT on BSC) has 18 decimals

if (!confirmed) {
  const sampleData = encodeFunctionData({
    abi: ERC20_ABI,
    functionName: 'transfer',
    args: ['0x000000000000000000000000000000000000dEaD', amountUnits],
  });
  console.log(
    JSON.stringify(
      {
        mode: 'dry-run',
        chainId,
        network: chainId === 56 ? 'BNB Smart Chain Mainnet (Chain 56)' : 'BNB Smart Chain Testnet (Chain 97)',
        transferTopology: 'Independent self-transfers: Account A -> Account A and Account B -> Account B (zero on-chain A<->B transfer edge)',
        token: { symbol: 'USDT (BSC-USD)', address: tokenAddress, decimals: 18 },
        usdtAmountPerTx: usdtAmountStr,
        usdtAmountWei: amountUnits.toString(),
        sampleCalldataSelector: sampleData.slice(0, 10),
        maxGasGwei,
        outputPath: outPath,
        fourLanePlan: {
          exactLaneCount: 4,
          lane1: 'read:acct-1 (Account A, incl. eth_gasPrice via X-Deadrop-Account) · Quad9 9.9.9.10 · bsc-rpc.publicnode.com · Nym Exit #1',
          lane2: 'broadcast:acct-1 (Account A -> Account A) · AdGuard 94.140.14.140 · bsc-dataseed.bnbchain.org · Nym Exit #2',
          lane3: 'read:acct-2 (Account B, incl. eth_gasPrice via X-Deadrop-Account) · Quad9 9.9.9.10 · bsc-rpc.publicnode.com · Nym Exit #3',
          lane4: 'broadcast:acct-2 (Account B -> Account B) · AdGuard 94.140.14.140 · bsc-dataseed.bnbchain.org · Nym Exit #4',
          isolationGuarantee:
            'Strictly 4 lanes (0 read:global); all 4 exits checked pairwise distinct (IP, /24 subnet, verified validator node_id); 0 clearnet RPCs',
          honestScopeNote:
            'Protects network-layer identity across both wallets; both accounts must hold >= usdtAmount USDT + gas independently; on-chain funding provenance remains public on BNB Chain.',
        },
        metamaskInteractiveCommand:
          'node apps/cli/src/main.ts proxy --host 127.0.0.1 --port 8545 --chain 56 --strict --pad-bytes 2048 --allow-mainnet-broadcast',
        automatedRunCommand:
          'DEADROP_ACCT_A_PK=0x<64-hex> DEADROP_ACCT_B_PK=0x<64-hex> node scripts/dual-account-mainnet-usdt.mjs --yes --usdt-amount 0.01 --max-gas-gwei 2',
      },
      null,
      2,
    ),
  );
  process.exit(0);
}

const pkA = process.env.DEADROP_ACCT_A_PK?.trim();
const pkB = process.env.DEADROP_ACCT_B_PK?.trim();
if (!pkA || !/^0x[0-9a-fA-F]{64}$/.test(pkA) || !pkB || !/^0x[0-9a-fA-F]{64}$/.test(pkB)) {
  console.error('Error: DEADROP_ACCT_A_PK and DEADROP_ACCT_B_PK must both be 0x-prefixed 32-byte private keys.');
  process.exit(1);
}

const acctA = privateKeyToAccount(pkA);
const acctB = privateKeyToAccount(pkB);
if (acctA.address.toLowerCase() === acctB.address.toLowerCase()) {
  console.error('Error: Account A and Account B must be two distinct addresses.');
  process.exit(1);
}

const { startDeadropProxy } = await import(proxyUrlMod);
const { assertExitIsolated } = await import(transportUrlMod);

const proxy = await startDeadropProxy({
  host: '127.0.0.1',
  port: proxyPort,
  chainId,
  strict: true,
  allowMainnetBroadcast: chainId === 56,
  kAnon: 0,
  padBytes: 2048,
});

const explorerBase = chainId === 56 ? 'https://bscscan.com/tx/' : 'https://testnet.bscscan.com/tx/';

async function rpc(method, params = [], accountHint) {
  const headers = { 'content-type': 'application/json' };
  if (accountHint) headers['x-deadrop-account'] = accountHint;
  const res = await fetch(proxy.url, {
    method: 'POST',
    headers,
    body: JSON.stringify({ jsonrpc: '2.0', id: Date.now(), method, params }),
  });
  const j = await res.json();
  if (j.error) throw new Error(`${method} error (${j.error.code}): ${j.error.message}`);
  return j.result;
}

function loadExistingCheckpoint() {
  if (!existsSync(outPath)) return null;
  try {
    const parsed = JSON.parse(readFileSync(outPath, 'utf8'));
    if (parsed && parsed.chainId === chainId && Array.isArray(parsed.transactions)) {
      return parsed;
    }
  } catch {
    // ignore malformed prior artifact
  }
  return null;
}

function buildLaneReport(lanes) {
  const acctALow = acctA.address.toLowerCase();
  const acctBLow = acctB.address.toLowerCase();
  const readA = lanes.find((l) => l.role === 'read' && l.pinnedAccount === acctALow) ?? null;
  const bcastA = lanes.find((l) => l.role === 'broadcast' && l.pinnedAccount === acctALow) ?? null;
  const readB = lanes.find((l) => l.role === 'read' && l.pinnedAccount === acctBLow) ?? null;
  const bcastB = lanes.find((l) => l.role === 'broadcast' && l.pinnedAccount === acctBLow) ?? null;
  const hasGlobalLane = lanes.some((l) => l.laneId === 'read:global');
  const requiredPresent = Boolean(readA?.exit && bcastA?.exit && readB?.exit && bcastB?.exit);

  let pairwiseDistinctExits = false;
  if (requiredPresent && lanes.length === 4 && !hasGlobalLane) {
    try {
      const exits = [readA.exit, bcastA.exit, readB.exit, bcastB.exit];
      for (let i = 0; i < exits.length; i++) {
        assertExitIsolated(exits[i], exits.slice(0, i), { requireNodeId: true });
      }
      pairwiseDistinctExits = true;
    } catch {
      pairwiseDistinctExits = false;
    }
  }

  return {
    exactFourLanesVerified: lanes.length === 4 && requiredPresent && !hasGlobalLane && pairwiseDistinctExits,
    requiredLanesPresent: {
      accountA_read: Boolean(readA?.exit),
      accountA_broadcast: Boolean(bcastA?.exit),
      accountB_read: Boolean(readB?.exit),
      accountB_broadcast: Boolean(bcastB?.exit),
    },
    extraGlobalLaneSpawned: hasGlobalLane,
    accountLaneMap: {
      accountA: {
        address: acctA.address,
        readLaneId: readA?.laneId ?? null,
        readExit: readA?.exit ?? null,
        broadcastLaneId: bcastA?.laneId ?? null,
        broadcastExit: bcastA?.exit ?? null,
      },
      accountB: {
        address: acctB.address,
        readLaneId: readB?.laneId ?? null,
        readExit: readB?.exit ?? null,
        broadcastLaneId: bcastB?.laneId ?? null,
        broadcastExit: bcastB?.exit ?? null,
      },
    },
  };
}

function persistSession(txRecords, statusLabel) {
  const lanes = proxy.lanes();
  const laneAudit = buildLaneReport(lanes);
  const session = {
    generatedAt: new Date().toISOString(),
    status: statusLabel,
    chainId,
    network: chainId === 56 ? 'BNB Smart Chain Mainnet' : 'BNB Smart Chain Testnet',
    transferTopology: 'independent-self-transfers (A -> A and B -> B; zero direct on-chain A<->B transfer)',
    honestScopeNote:
      'Deadrop isolates the network layer across 4 pairwise-distinct Nym exits; on-chain funding provenance and public EOA balances remain visible on BNB Chain.',
    proxyMode: `deadrop proxy --chain ${chainId} --strict --pad-bytes 2048${chainId === 56 ? ' --allow-mainnet-broadcast' : ''}`,
    distinctExitsVerified: laneAudit.exactFourLanesVerified,
    totalDistinctExits: lanes.map((l) => l.exit).filter(Boolean).length,
    exactFourLanesVerified: laneAudit.exactFourLanesVerified,
    requiredLanesPresent: laneAudit.requiredLanesPresent,
    extraGlobalLaneSpawned: laneAudit.extraGlobalLaneSpawned,
    accountLaneMap: laneAudit.accountLaneMap,
    lanes: lanes.map((l) => ({
      laneId: l.laneId,
      role: l.role,
      pinnedAccount: l.pinnedAccount ?? null,
      dohOperator: l.dohOperator,
      rpcOperator: l.rpcOperator,
      exit: l.exit,
      requestsServed: l.requestsServed,
    })),
    stats: proxy.stats(),
    transactions: txRecords,
  };
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, JSON.stringify(session, null, 2) + '\n', 'utf8');
  return session;
}

async function pollReceiptResilient(txHash, accountHint, maxPolls = 30) {
  let lastPollError = null;
  for (let i = 0; i < maxPolls; i++) {
    try {
      const rcpt = await rpc('eth_getTransactionReceipt', [txHash], accountHint);
      if (rcpt && rcpt.blockNumber) return { receipt: rcpt, lastPollError };
    } catch (e) {
      lastPollError = e instanceof Error ? e.message : String(e);
    }
    await new Promise((r) => setTimeout(r, 2000));
  }
  return { receipt: null, lastPollError };
}

async function runSelfTransferLeg(sender, legLabel, txRecords, priorTx) {
  // Rerun protection: if a prior checkpoint already recorded a txHash for this leg, verify receipt first!
  if (priorTx && priorTx.txHash && priorTx.from?.toLowerCase() === sender.address.toLowerCase()) {
    const existing = await pollReceiptResilient(priorTx.txHash, sender.address, 2);
    if (existing.receipt && existing.receipt.status === '0x1') {
      const reused = {
        ...priorTx,
        blockNumber: parseInt(existing.receipt.blockNumber, 16),
        gasUsed: BigInt(existing.receipt.gasUsed).toString(),
        status: existing.receipt.status,
        reusedExistingTx: true,
      };
      txRecords.push(reused);
      persistSession(txRecords, `leg-reused:${legLabel}`);
      return reused;
    }
  }

  // All 4 read RPCs (including eth_gasPrice) route strictly through this sender's isolated Read lane via X-Deadrop-Account
  const [bnbHex, nonceHex, gasPriceHex, usdtBalHex] = await Promise.all([
    rpc('eth_getBalance', [sender.address, 'latest'], sender.address),
    rpc('eth_getTransactionCount', [sender.address, 'pending'], sender.address),
    rpc('eth_gasPrice', [], sender.address),
    rpc(
      'eth_call',
      [
        {
          to: tokenAddress,
          data: encodeFunctionData({ abi: ERC20_ABI, functionName: 'balanceOf', args: [sender.address] }),
        },
        'latest',
      ],
      sender.address,
    ),
  ]);

  const gasPriceWei = BigInt(gasPriceHex);
  const maxGasWei = BigInt(Math.round(maxGasGwei * 1e9));
  const effectiveGasPrice = gasPriceWei > 100_000_000n ? gasPriceWei : 100_000_000n;
  if (effectiveGasPrice > maxGasWei) {
    throw new Error(`[${legLabel}] gasPrice ${effectiveGasPrice} exceeds cap ${maxGasWei}`);
  }
  if (BigInt(usdtBalHex) < amountUnits) {
    throw new Error(`[${legLabel}] insufficient USDT balance on ${sender.address}`);
  }
  if (BigInt(bnbHex) < effectiveGasPrice * 75_000n) {
    throw new Error(`[${legLabel}] insufficient BNB gas balance on ${sender.address}`);
  }

  // Independent self-transfer (sender -> sender): zero on-chain transfer link between Account A and Account B
  const data = encodeFunctionData({
    abi: ERC20_ABI,
    functionName: 'transfer',
    args: [sender.address, amountUnits],
  });

  const rawTx = await sender.signTransaction({
    chainId,
    to: tokenAddress,
    data,
    value: 0n,
    nonce: parseInt(nonceHex, 16),
    gas: 65_000n,
    gasPrice: effectiveGasPrice,
    type: 'legacy',
  });

  // Pre-compute and persist deterministic txHash BEFORE calling eth_sendRawTransaction so evidence is never lost
  const precomputedTxHash = keccak256(rawTx);
  const legRecord = {
    leg: legLabel,
    from: sender.address,
    to: sender.address,
    token: tokenAddress,
    usdtAmount: usdtAmountStr,
    txHash: precomputedTxHash,
    explorerUrl: `${explorerBase}${precomputedTxHash}`,
    nonce: parseInt(nonceHex, 16),
    gasPriceWei: effectiveGasPrice.toString(),
    blockNumber: null,
    gasUsed: null,
    status: 'broadcasting',
    broadcastWarning: null,
  };
  txRecords.push(legRecord);
  persistSession(txRecords, `broadcasting:${legLabel}`);

  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const returnedHash = await rpc('eth_sendRawTransaction', [rawTx], sender.address);
      if (typeof returnedHash === 'string' && /^0x[0-9a-fA-F]{64}$/.test(returnedHash)) {
        legRecord.txHash = returnedHash;
        legRecord.explorerUrl = `${explorerBase}${returnedHash}`;
      }
      legRecord.broadcastWarning = null;
      break;
    } catch (e) {
      // Do NOT abort immediately on broadcast timeout or "already known" — tx may already be in mempool.
      // After proxy rotates a dead Nym exit lane on -32603 transport error, verify receipt first then retry the exact signed rawTx (idempotent).
      const msg = e instanceof Error ? e.message : String(e);
      legRecord.broadcastWarning = `attempt ${attempt}: ${msg}`;
      persistSession(txRecords, `broadcast-warning-polling:${legLabel}:${attempt}`);
      if (/already known|nonce too low/i.test(msg)) break;
      const quick = await pollReceiptResilient(legRecord.txHash, sender.address, 2);
      if (quick.receipt && quick.receipt.status === '0x1') break;
    }
  }

  const { receipt, lastPollError } = await pollReceiptResilient(legRecord.txHash, sender.address, 30);
  if (!receipt || receipt.status !== '0x1') {
    legRecord.status = receipt ? receipt.status : 'unconfirmed';
    if (lastPollError) legRecord.pollWarning = lastPollError;
    persistSession(txRecords, `failed:${legLabel}`);
    throw new Error(
      `[${legLabel}] tx ${legRecord.txHash} did not confirm with status 0x1` +
        (legRecord.broadcastWarning ? ` (broadcast: ${legRecord.broadcastWarning})` : '') +
        (lastPollError ? ` (poll: ${lastPollError})` : ''),
    );
  }

  legRecord.blockNumber = parseInt(receipt.blockNumber, 16);
  legRecord.gasUsed = BigInt(receipt.gasUsed).toString();
  legRecord.status = receipt.status;
  persistSession(txRecords, `confirmed:${legLabel}`);
  return legRecord;
}

try {
  const checkpoint = loadExistingCheckpoint();
  const findPrior = (leg) => checkpoint?.transactions?.find((t) => t.leg === leg) ?? null;
  const txRecords = [];

  await runSelfTransferLeg(acctA, 'accountA-self-transfer', txRecords, findPrior('accountA-self-transfer'));
  await runSelfTransferLeg(acctB, 'accountB-self-transfer', txRecords, findPrior('accountB-self-transfer'));

  const finalSession = persistSession(txRecords, 'completed');
  if (!finalSession.exactFourLanesVerified) {
    throw new Error(
      `Strict 4-lane exit isolation check failed (lanes=${finalSession.lanes.length}, extraGlobal=${finalSession.extraGlobalLaneSpawned}, required=${JSON.stringify(finalSession.requiredLanesPresent)})`,
    );
  }

  console.log(JSON.stringify(finalSession, null, 2));
} finally {
  await proxy.close();
}

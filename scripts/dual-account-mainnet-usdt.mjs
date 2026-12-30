#!/usr/bin/env node
/**
 * Deadrop Dual-Account BSC Mainnet (Chain 56) BEP-20 USDT Transfer Proof Script
 *
 * Demonstrates real-world multi-account network isolation on BSC Mainnet (Chain 56):
 *   - Account A: Isolated Read Lane (Exit #1, Quad9 9.9.9.10, PublicNode)
 *                -> Offline Sign USDT transfer(Account B, amount)
 *                -> Isolated Broadcast Lane (Exit #2, AdGuard 94.140.14.140, BNB Official)
 *   - Account B: Isolated Read Lane (Exit #3, Quad9 9.9.9.10, PublicNode)
 *                -> Offline Sign USDT transfer(Account A, amount)
 *                -> Isolated Broadcast Lane (Exit #4, AdGuard 94.140.14.140, BNB Official)
 *
 * All 4 Nym exits are verified pairwise distinct (IP, /24 subnet, and verified validator node_id).
 * Also prints the exact `deadrop proxy --chain 56 --allow-mainnet-broadcast` command for live
 * MetaMask / Rabby / Noir Wallet 2.3.0 session recording.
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
import { mkdirSync, writeFileSync } from 'node:fs';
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
const usdtAmountStr = getFlag('--usdt-amount') ?? '0.01';
const maxGasGwei = Number(getFlag('--max-gas-gwei') ?? '2');
const outPath = resolve(repoRoot, getFlag('--out') ?? 'evidence/wallet-mainnet-session.json');
const proxyPort = Number(getFlag('--port') ?? '0');

if (!Number.isFinite(Number(usdtAmountStr)) || Number(usdtAmountStr) <= 0 || Number(usdtAmountStr) > 5) {
  console.error(`Error: --usdt-amount must be in (0, 5] USDT (got ${usdtAmountStr})`);
  process.exit(1);
}
if (!Number.isFinite(maxGasGwei) || maxGasGwei <= 0 || maxGasGwei > 20) {
  console.error(`Error: --max-gas-gwei must be in (0, 20] gwei (got ${maxGasGwei})`);
  process.exit(1);
}

const { encodeFunctionData, parseAbi, parseUnits } = await import(pathToFileURL(transportReq.resolve('viem')).href);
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
        network: 'BNB Smart Chain Mainnet (Chain 56)',
        token: { symbol: 'USDT (BSC-USD)', address: BSC_MAINNET_USDT, decimals: 18 },
        usdtAmountPerTx: usdtAmountStr,
        usdtAmountWei: amountUnits.toString(),
        sampleCalldataSelector: sampleData.slice(0, 10),
        maxGasGwei,
        outputPath: outPath,
        fourLanePlan: {
          lane1: 'read:acct-1 (Account A) · Quad9 9.9.9.10 · bsc-rpc.publicnode.com · Nym Exit #1',
          lane2: 'broadcast:acct-1 (Account A) · AdGuard 94.140.14.140 · bsc-dataseed.bnbchain.org · Nym Exit #2',
          lane3: 'read:acct-2 (Account B) · Quad9 9.9.9.10 · bsc-rpc.publicnode.com · Nym Exit #3',
          lane4: 'broadcast:acct-2 (Account B) · AdGuard 94.140.14.140 · bsc-dataseed.bnbchain.org · Nym Exit #4',
          isolationGuarantee: 'All 4 exits checked pairwise distinct (IP, /24 subnet, verified validator node_id); 0 clearnet RPCs',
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
  chainId: 56,
  strict: true,
  allowMainnetBroadcast: true,
  kAnon: 0,
  padBytes: 2048,
});

async function rpc(method, params = []) {
  const res = await fetch(proxy.url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: Date.now(), method, params }),
  });
  const j = await res.json();
  if (j.error) throw new Error(`${method} error (${j.error.code}): ${j.error.message}`);
  return j.result;
}

async function runTransferLeg(sender, recipient, legLabel) {
  const [bnbHex, nonceHex, gasPriceHex, usdtBalHex] = await Promise.all([
    rpc('eth_getBalance', [sender.address, 'latest']),
    rpc('eth_getTransactionCount', [sender.address, 'latest']),
    rpc('eth_gasPrice', []),
    rpc('eth_call', [
      {
        to: BSC_MAINNET_USDT,
        data: encodeFunctionData({ abi: ERC20_ABI, functionName: 'balanceOf', args: [sender.address] }),
      },
      'latest',
    ]),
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

  const data = encodeFunctionData({
    abi: ERC20_ABI,
    functionName: 'transfer',
    args: [recipient.address, amountUnits],
  });

  const rawTx = await sender.signTransaction({
    chainId: 56,
    to: BSC_MAINNET_USDT,
    data,
    value: 0n,
    nonce: parseInt(nonceHex, 16),
    gas: 65_000n,
    gasPrice: effectiveGasPrice,
    type: 'legacy',
  });

  const txHash = await rpc('eth_sendRawTransaction', [rawTx]);
  let receipt = null;
  for (let i = 0; i < 30; i++) {
    receipt = await rpc('eth_getTransactionReceipt', [txHash]);
    if (receipt && receipt.blockNumber) break;
    await new Promise((r) => setTimeout(r, 2000));
  }
  if (!receipt || receipt.status !== '0x1') {
    throw new Error(`[${legLabel}] tx ${txHash} did not confirm with status 0x1`);
  }
  return {
    leg: legLabel,
    from: sender.address,
    to: recipient.address,
    token: BSC_MAINNET_USDT,
    usdtAmount: usdtAmountStr,
    txHash,
    explorerUrl: `https://bscscan.com/tx/${txHash}`,
    blockNumber: parseInt(receipt.blockNumber, 16),
    gasUsed: BigInt(receipt.gasUsed).toString(),
    status: receipt.status,
  };
}

try {
  const legA = await runTransferLeg(acctA, acctB, 'accountA-to-accountB');
  const legB = await runTransferLeg(acctB, acctA, 'accountB-to-accountA');

  const lanes = proxy.lanes();
  const exits = lanes.map((l) => l.exit).filter(Boolean);
  for (let i = 0; i < exits.length; i++) {
    assertExitIsolated(exits[i], exits.slice(0, i), { requireNodeId: true });
  }

  const session = {
    generatedAt: new Date().toISOString(),
    chainId: 56,
    network: 'BNB Smart Chain Mainnet',
    proxyMode: 'deadrop proxy --chain 56 --strict --pad-bytes 2048 --allow-mainnet-broadcast',
    distinctExitsVerified: exits.length >= 4,
    totalDistinctExits: exits.length,
    lanes: lanes.map((l) => ({
      role: l.role,
      dohOperator: l.dohOperator,
      rpcOperator: l.rpcOperator,
      exit: l.exit,
      requestsServed: l.requestsServed,
    })),
    stats: proxy.stats(),
    transactions: [legA, legB],
  };

  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, JSON.stringify(session, null, 2) + '\n', 'utf8');
  console.log(JSON.stringify(session, null, 2));
} finally {
  await proxy.close();
}

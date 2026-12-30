#!/usr/bin/env node
/**
 * Refills the 3 public zero-value BSC Testnet (Chain 97) judge demo keys used by Deadrop's
 * one-click web console demo (apps/web/src/lib/judge-faucet-keys.ts).
 *
 * Default (without --yes): prints the 3 public slot addresses and their live BSC 97 balances.
 * With --yes and DEADROP_TESTNET_PK: sends `amount` tBNB (default 0.0005 tBNB) to any slot below threshold.
 *
 * Usage:
 *   node scripts/fund-judge-keys.mjs
 *   DEADROP_TESTNET_PK=0x... node scripts/fund-judge-keys.mjs --yes --amount 0.0005
 */
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..');
const req = createRequire(resolve(repoRoot, 'packages/nym-transport/package.json'));
const { createPublicClient, createWalletClient, formatEther, http, keccak256, parseEther, toHex } = await import(
  pathToFileURL(req.resolve('viem')).href
);
const { bscTestnet } = await import(pathToFileURL(req.resolve('viem/chains')).href);
const { privateKeyToAccount } = await import(pathToFileURL(req.resolve('viem/accounts')).href);

const SEEDS = [
  'deadrop-public-bsc-testnet-97-judge-demo-slot-1',
  'deadrop-public-bsc-testnet-97-judge-demo-slot-2',
  'deadrop-public-bsc-testnet-97-judge-demo-slot-3',
];
const slots = SEEDS.map((seed, i) => ({
  slot: i + 1,
  address: privateKeyToAccount(keccak256(toHex(seed))).address,
}));

const argv = process.argv.slice(2);
const yes = argv.includes('--yes');
const amtIdx = argv.indexOf('--amount');
const amountStr = amtIdx >= 0 && argv[amtIdx + 1] ? argv[amtIdx + 1] : '0.0005';
const rpcUrl = process.env.BSC_TESTNET_RPC_URL ?? 'https://bsc-testnet-rpc.publicnode.com';

const pub = createPublicClient({ chain: bscTestnet, transport: http(rpcUrl) });
const balances = await Promise.all(
  slots.map(async (s) => {
    const bal = await pub.getBalance({ address: s.address });
    return { ...s, balanceWei: bal.toString(), balanceTbnb: formatEther(bal) };
  }),
);

if (!yes) {
  console.log(JSON.stringify({ mode: 'check', chainId: 97, slots: balances }, null, 2));
  process.exit(0);
}

const pk = process.env.DEADROP_TESTNET_PK?.trim();
if (!pk || !/^0x[0-9a-fA-F]{64}$/.test(pk)) {
  console.error('Error: DEADROP_TESTNET_PK is required with --yes');
  process.exit(1);
}

const funder = privateKeyToAccount(pk);
const wallet = createWalletClient({ account: funder, chain: bscTestnet, transport: http(rpcUrl) });
const targetWei = parseEther(amountStr);
const txs = [];

for (const s of balances) {
  if (BigInt(s.balanceWei) >= targetWei) continue;
  const hash = await wallet.sendTransaction({ to: s.address, value: targetWei });
  txs.push({ slot: s.slot, address: s.address, valueTbnb: amountStr, txHash: hash });
}

console.log(JSON.stringify({ mode: 'funded', chainId: 97, funder: funder.address, txs }, null, 2));

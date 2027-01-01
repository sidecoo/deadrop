#!/usr/bin/env node
/**
 * Completely Unmodified viem Agent — ZERO Deadrop Imports!
 *
 * Notice this script imports ONLY standard `viem` and points directly at the public
 * `https://bsc-testnet-rpc.publicnode.com` endpoint. It also attempts a planted direct
 * clearnet `fetch('https://example.com')` leak.
 *
 * When executed through `deadrop wrap`:
 *   node apps/cli/src/main.ts wrap --chain 97 -- node examples/unmodified-viem-agent.mjs
 *
 * Deadrop's preload hook (`packages/nym-transport/src/register.ts`) transparently redirects
 * every viem JSON-RPC call into the local dual-context Nym proxy (separate per-account Read
 * vs Broadcast exits, dual non-Cloudflare DoH, 2048B padding) AND hard-blocks the clearnet
 * `example.com` leak fail-closed — without changing a single line of this agent!
 */
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const req = createRequire(resolve(__dirname, '../packages/nym-transport/package.json'));
const { createPublicClient, formatEther, http } = await import(pathToFileURL(req.resolve('viem')).href);
const { bscTestnet } = await import(pathToFileURL(req.resolve('viem/chains')).href);

// Standard unmodified viem client pointing at a public RPC URL
const client = createPublicClient({
  chain: bscTestnet,
  transport: http('https://bsc-testnet-rpc.publicnode.com'),
});

const accountA = '0x1996DF38B51d2976e6D10Eb0cB92b6C6a6426C45';
// Dispatch account-free blockNumber and account-scoped balance concurrently so both isolated
// Nym read lanes (read:global and read:acct-1) warm up in parallel instead of back-to-back.
const [blockNumber, balanceWei] = await Promise.all([
  client.getBlockNumber(),
  client.getBalance({ address: accountA }),
]);

// Planted clearnet exfiltration probe (must fail closed when wrapped by Deadrop)
let clearnetProbe = 'LEAKED';
try {
  await fetch('https://example.com/', { signal: AbortSignal.timeout(4000) });
} catch (err) {
  clearnetProbe = `BLOCKED (${err instanceof Error ? err.name : 'Error'}: ${err instanceof Error ? err.message : String(err)})`;
}

console.log(
  JSON.stringify(
    {
      agent: 'unmodified-viem-agent',
      deadropImports: 0,
      configuredRpcUrl: 'https://bsc-testnet-rpc.publicnode.com',
      chainId: bscTestnet.id,
      blockNumber: Number(blockNumber),
      accountA,
      balanceTbnb: formatEther(balanceWei),
      plantedClearnetFetch: clearnetProbe,
    },
    null,
    2,
  ),
);

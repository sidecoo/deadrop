# `@deadrop/exit-hotswap`

Reload-free Nym mixnet exit rotation, **probe-before-forward** health verification, dual-lane exit isolation (`IP`, `/24`, and `node_id`), and IndexedDB cleanup for browser apps using `@nymproject/mix-tunnel@0.3.7` + `@nymproject/mix-fetch@3.1.2`.

> **Upstream context (`nymtech/nym#7548`)**: `@nymproject/mix-fetch` binds to a module-level WASM singleton inside `@nymproject/mix-tunnel`, so calling `disconnectMixTunnel()` and re-running `setupMixTunnel()` in the same JS realm cannot switch exits without reloading the page. Running each ephemeral tunnel in a disposable same-origin hidden iframe (`/tunnel-frame`) and removing the iframe on teardown releases the WASM linear memory and singleton cleanly without reloading the parent UI.
>
> This pattern was independently reproduced on the live Nym mixnet by `@apeirs` (**10/10 switches in headless Chrome without page reload**, 4.5 s median setup; **5/5 in Node.js `worker_threads`** — see [`nymtech/nym#7548`](https://github.com/nymtech/nym/issues/7548#issuecomment-8214881641) and community grant proposal [`forum.nym.com/t/2939`](https://forum.nym.com/t/2939)).

## Why Probe-Before-Forward Matters

`setupMixTunnel()` resolving `ready` only means the WASM client completed gateway handshake — it does **not** guarantee that the chosen IPR exit actually forwards traffic (dead or congested exits can report `ready` and then fail `mixFetch` after 20+ seconds).

`@deadrop/exit-hotswap` enforces two invariants on every attempt:

1. **Forwarding probe before acceptance**: Each attempt runs a real request through the exit (`exitIp()` + target RPC/HTTP probe) before returning `ok: true`.
2. **Automatic exit exclusion & hot-swap**: Any exit that times out, refuses queries, fails forwarding, lacks `node_id` attribution, or collides with a peer lane on `IP`, `/24` subnet, or `node_id` is recorded into `{ excludeExitIps, excludeSubnets24, excludeNodeIds }`, its hidden iframe is destroyed, its `wasm-client-storage-<clientId>` IndexedDB store is wiped via `wipeNymIndexedDb(clientId)`, and the next attempt hot-swaps onto a fresh exit (up to `maxAttempts`, default `3`).

## Quick Start

```ts
import {
  runIsolatedIframe,
  runWithExitHotSwap,
  runDualIsolatedLanes,
  wipeNymIndexedDb,
} from '@deadrop/exit-hotswap';

// 1. Single lane with probe-before-forward & automatic 3-exit hot-swap
const probe = await runWithExitHotSwap(
  async ({ excludeExitIps, excludeNodeIds }) => {
    const res = await runIsolatedIframe<{
      ok: boolean;
      exit?: { ip: string; subnet24?: string | null; nodeId?: number };
      blockNumber?: number;
      setupMs?: number;
      error?: string;
    }>(
      { type: 'deadrop:health-probe', chainId: 56, excludeExitIps, excludeNodeIds },
      { frameUrl: '/tunnel-frame', timeoutMs: 95_000 },
    );
    return {
      ok: res.ok && res.blockNumber !== undefined,
      forwardingVerified: res.ok && res.blockNumber !== undefined,
      exit: res.exit,
      value: res,
      setupMs: res.setupMs,
      error: res.error,
    };
  },
  { maxAttempts: 3, requireNodeId: true, laneLabel: 'RPC Probe' },
);

// 2. Parallel dual-lane split (BOTH Account A & Account B retry up to 3 exits independently,
//    plus automatic disjoint rotation on IP / /24 / nodeId collision)
const dual = await runDualIsolatedLanes(
  (ctx) => runAccountReadFrame(accountA, ctx),
  (ctx) => runAccountReadFrame(accountB, ctx),
  { maxAttemptsPerLane: 3, collisionRetries: 2, requireNodeId: true },
);
```

## Required HTTP Headers / CSP

Keep the parent page locked down while allowing same-origin framing strictly for `/tunnel-frame`:

```text
/*
  Content-Security-Policy: default-src 'self'; connect-src 'self' https://validator.nymtech.net wss://*:9001; frame-ancestors 'none'
  X-Frame-Options: DENY

/tunnel-frame
  Content-Security-Policy: default-src 'self'; connect-src 'self' https://validator.nymtech.net wss://*:9001; frame-ancestors 'self'
  X-Frame-Options: SAMEORIGIN
```

Inside `/tunnel-frame`, call `await disconnectMixTunnel()` followed by `await wipeNymIndexedDb(clientId)` before posting `deadrop:frame-result` back to `window.parent` with explicit `window.location.origin` target origin.

## Live Verification (20/20 Headless Chrome on Live Nym Mixnet)

Reproducible via `node scripts/reliability-20-dual-lane.mjs --runs 20 --concurrency 2` from the repository root (evidence saved in `evidence/dual-lane-reliability-20.json`):

- **20 / 20 (100%)** live dual-lane runs passed `UNLINKABLE_AT_NETWORK_LAYER` (BSC Mainnet 56 read-only, `$0` spend)
- **9 / 20** runs transparently recovered via reload-free 2nd/3rd exit hot-swap across both lanes without reloading the page
- **34.7 s** median end-to-end wall time across **31 distinct Nym validator nodes**, **28 `/24` subnets**, and **15 countries** (`0` direct RPC leaks, `0` console errors)

## Development & Tests

```bash
npm install
npm run typecheck
npm test
```

## License

MIT

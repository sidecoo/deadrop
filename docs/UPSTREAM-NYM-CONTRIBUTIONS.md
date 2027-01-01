# Upstream Nym Ecosystem Contributions (Submitted & Independently Reproduced)

> **Status**: **Submitted upstream on 2026-12-30 UTC** (`nymtech/nym#7548` workaround comment + `nymtech/nym#7570` issue, both currently OPEN upstream). On 2026-12-30, independent Nym contributor **`@apeirs`** (`apeir` on Nym Forum) reproduced and confirmed our `#7548` reload-free exit hot-swap workaround on the live Nym mixnet (**10/10 switches in headless Chrome without page reload**; **5/5 in Node.js `worker_threads`**) and cited our `#7548` comment in community grant proposal [`forum.nym.com/t/2939`](https://forum.nym.com/t/2939), reducing Milestone 2 from **13,000 NYM to 8,000 NYM** (5,000 NYM saved). *(Note: independent contributor reproduction & community grant proposal citation, not an official Nym endorsement.)*

---

## Contribution #1 — Submitted Workaround on `nymtech/nym#7548` & Reusable `@deadrop/exit-hotswap` Package

- **Issue**: `https://github.com/nymtech/nym/issues/7548` *(OPEN — Deadrop provides an application-level workaround)*
- **Submitted Comment (2026-12-30T07:27:10Z)**: [`https://github.com/nymtech/nym/issues/7548#issuecomment-8213594680`](https://github.com/nymtech/nym/issues/7548#issuecomment-8213594680)
- **Independent Third-Party Verification (`@apeirs`, 2026-12-30T08:23:32Z)**: [`https://github.com/nymtech/nym/issues/7548#issuecomment-8214881641`](https://github.com/nymtech/nym/issues/7548#issuecomment-8214881641)
- **Community Grant Proposal Citation (`forum.nym.com/t/2939`, 2026-12-30)**: [`https://forum.nym.com/t/2939`](https://forum.nym.com/t/2939) — after independently reproducing our `#7548` iframe workaround **10/10** in headless Chrome and **5/5** in Node.js `worker_threads`, `@apeirs` revised Milestone 2 of *"Proposal: mixnet tunnels that survive idle time and can be replaced without a reload"* down from **13,000 NYM (5 weeks) to 8,000 NYM (4 weeks)** (**5,000 NYM saved**).
- **Standalone Reusable Package**: [`packages/exit-hotswap/`](../packages/exit-hotswap/) (`@deadrop/exit-hotswap`, MIT) — extracts the reload-free same-origin iframe host, probe-before-forward verification (directly addressing issue author `@PugarHuda`'s Dec 31 request for *"the check that the exit really forwards traffic before setup finishes, with a retry on another exit"*), independent 3-exit hot-swap retry per lane, and `indexedDB.deleteDatabase()` cleanup. Verified **20/20 (100%)** live in headless Chrome against BSC Mainnet (56 RO) across 31 validator nodes & 15 countries (`34.7 s` median, 9 multi-exit hot-swap recoveries, 0 leaks, 0 console errors — see [`evidence/dual-lane-reliability-20.json`](../evidence/dual-lane-reliability-20.json)).
- **Topic**: Reload-free exit rotation, probe-before-forward exit validation, and WASM client teardown in browsers using throwaway same-origin iframes + `indexedDB.databases()` verification

### Third-Party Reproduction Highlights (`@apeirs` on `nymtech/nym#7548`)

- **Browser (`mix-fetch` 3.1.2, `mix-tunnel` 0.3.7, headless Chrome on live mixnet)**: *"Thanks, this works for me too. I tried one hidden same-origin iframe per tunnel in headless Chrome on the live mixnet today (`mix-fetch` 3.1.2, `mix-tunnel` 0.3.7). 10 of 10 switches gave a new exit address without a page reload. Setup took 4.5 s and the first answer came after 11.3 s (medians)."*
- **Node.js (`worker_threads`)**: *"In Node.js, a `worker_threads` worker per tunnel does the same job: 5 of 5 worked. End the worker and start another one to get a new tunnel."*
- **Two operational caveats noted by `@apeirs` (both addressed in Deadrop)**:
  1. `ready` alone does not guarantee exit forwarding — Deadrop issues a live `exitIp()` + RPC check before trusting a lane or reporting a restored route.
  2. Each frame leaves a `wasm-client-storage-<clientId>` IndexedDB store unless explicitly deleted — Deadrop deletes it on `ctx.close(true)` and verifies removal via `indexedDB.databases()`.

### Submitted Comment Body (`#issuecomment-8213594680`)

```markdown
Sharing a production-tested application-level workaround we use on `@nymproject/mix-tunnel@0.3.7` + `@nymproject/mix-fetch@3.1.2` + `@nymproject/mix-websocket@0.3.7` when a web app needs to rotate IPR exits or run two isolated contexts (e.g., Read vs Broadcast) without forcing a full-page reload.

### Root Cause Observed in Browser
Because `@nymproject/mix-fetch` binds to a module-level singleton inside `@nymproject/mix-tunnel`'s WASM module, calling `disconnectMixTunnel()` and re-initializing inside the same JS realm can leave stale singleton state or fail cleanly when rotating to a different `preferredIpr` exit.

### Workaround: Throwaway Same-Origin Iframe Realm (`/tunnel-frame`)
Instead of booting `mix-tunnel` in the top-level document realm, we host a minimal same-origin iframe (`/tunnel-frame`) under strict CSP (`connect-src 'self' https://validator.nymtech.net wss://*:9001; frame-ancestors 'self'`):

1. Parent creates a hidden `<iframe src="/tunnel-frame">` on demand (zero connections on initial page load).
2. Iframe initializes a fresh WASM module, calls `setupMixTunnel({ clientId, preferredIpr, ... })`, performs the required `mixFetch` / `mixDNS` / `MixWebSocket` operations, and calls `disconnectMixTunnel()` + wipes `wasm-client-storage-<clientId>` from IndexedDB (verified via `indexedDB.databases()`).
3. Iframe posts the result back over `window.parent.postMessage(..., window.location.origin)`.
4. Parent calls `iframe.remove()`, letting the browser reclaim the entire WASM linear memory, worker threads, and singleton state cleanly.

### Measured Results (Chromium + `@nymproject/mix-tunnel@0.3.7`)
- **Reload-free exit hot-swap**: Launching sequential iframes with `preferredIpr` excluding the previous exit IP / `/24` / `node_id` cleanly rotates exits on demand without reloading the main UI.
- **Parallel dual-context in one tab**: Spawning two independent `/tunnel-frame` iframes concurrently with disjoint `clientId` and `preferredIpr` runs two isolated WASM tunnels simultaneously in one browser tab.
- **Cold setup inside iframe**: ~10–16 s median; IndexedDB store removal verified on teardown.

### Minimal Sketch
```ts
// Parent realm
function runIsolatedFrame<T>(cmd: Record<string, unknown>): Promise<T> {
  return new Promise((resolve, reject) => {
    const iframe = document.createElement('iframe');
    iframe.src = '/tunnel-frame';
    iframe.style.display = 'none';
    const onMsg = (ev: MessageEvent) => {
      if (ev.origin !== window.location.origin || ev.source !== iframe.contentWindow) return;
      if (ev.data?.type === 'frame-ready') {
        iframe.contentWindow?.postMessage(cmd, window.location.origin);
      } else if (ev.data?.type === 'frame-result') {
        window.removeEventListener('message', onMsg);
        iframe.remove(); // releases WASM singleton + memory
        resolve(ev.data as T);
      }
    };
    window.addEventListener('message', onMsg);
    document.body.appendChild(iframe);
  });
}
```

### Documentation Suggestion
Until in-realm re-initialization is fixed upstream in `#7548`, it would help browser integrators if `one-tunnel-one-wasm-instance.mdx` briefly documented the same-origin throwaway iframe pattern (and the need for `frame-ancestors 'self'` on the frame route alongside `frame-ancestors 'none'` on the parent page).
```

---

## Contribution #2 — Submitted Issue `nymtech/nym#7570` (`disconnectMixTunnel()` Active `wasmtimer` Handles in Node.js 24 + Quad9 `9.9.9.9` RFC 8484 NXDOMAIN Caveat)

- **Submitted Issue (2026-12-30T07:27:24Z, OPEN)**: [`https://github.com/nymtech/nym/issues/7570`](https://github.com/nymtech/nym/issues/7570)
- **Title**: `mix-tunnel@0.3.7 (Node.js 24): disconnectMixTunnel() leaves active timer handles preventing clean exit + RFC 8484 Quad9 9.9.9.9 NXDOMAIN caveat`

### Submitted Issue Body (`#7570`)

```markdown
### Environment
- Packages: `@nymproject/mix-tunnel@0.3.7`, `@nymproject/mix-fetch@3.1.2`, `@nymproject/mix-websocket@0.3.7`
- Runtime: Node.js `v24.22.1` (tested on Windows 11 and Linux Ubuntu 24.04 / Docker `node:24-slim`)

---

### Bug 1: `disconnectMixTunnel()` leaves active timer handles blocking clean Node.js process exit

#### Description
In Node.js 24, after a successful `setupMixTunnel()` + `mixFetch()` sequence, calling `await disconnectMixTunnel()` resolves without throwing, yet the Node.js event loop never drains naturally because background `wasmtimer` interval/timeout handles remain referenced. CLI tools and test runners hang indefinitely unless they invoke `process.exit(0)` or isolate each tunnel in a disposable child process.

#### Minimal Reproduction (Node.js 24)
```js
// repro-disconnect-hang.mjs
import { setupMixTunnel, disconnectMixTunnel } from '@nymproject/mix-tunnel';
import { mixFetch } from '@nymproject/mix-fetch';

await setupMixTunnel({
  clientId: `repro-${Date.now()}`,
  forceTls: true,
  disableCoverTraffic: false,
  disablePoissonTraffic: false,
});

const res = await mixFetch('https://api.ipify.org?format=json', { method: 'GET' });
console.log('exit:', await res.text());

await disconnectMixTunnel();
console.log('disconnectMixTunnel() resolved; active handles:', process.getActiveResourcesInfo?.());
// Expected: process exits naturally within ~1s.
// Actual: process stays alive indefinitely; active handles still include Timeout/Immediate created by WASM runtime.
```

#### Observed Behavior
- `disconnectMixTunnel()` resolves cleanly, `mixTunnelState()` transitions away from connected, yet `node repro-disconnect-hang.mjs` does not exit naturally.
- Attempting to call `setupMixTunnel()` a second time in the same Node process after a failed or rotated exit also hits stale singleton/timer state.

#### Current Application-Level Workaround
- Spawn one disposable OS child process per tunnel context (or per exit rotation) and terminate cleanly after `disconnectMixTunnel()`.
- In long-lived proxies, send a periodic lightweight keepalive (e.g., every 40 s) and recycle the worker child process on timeout (related to idle drops tracked in `#7558`).

---

### Observation 2 (Docs / Default DoH Caveat): Quad9 Filtered (`9.9.9.9`) returns `RCODE 3 (NXDOMAIN)` for valid public RPC domains

While configuring non-Cloudflare RFC 8484 DoH resolvers over Nym (`dnsServers` / IP-literal DoH), we tested both Quad9 anycast endpoints directly over HTTP/2 RFC 8484 against `bsc-testnet-rpc.publicnode.com`:

| Resolver | Endpoint | Observed RFC 8484 Response for `bsc-testnet-rpc.publicnode.com` | Result |
|---|---|---|---|
| Quad9 Filtered | `https://9.9.9.9/dns-query` | `HTTP 200 · RCODE 3 (NXDOMAIN) · ANCOUNT 0` | Fails RPC resolution |
| Quad9 Unfiltered (no blocklist, no ECS) | `https://9.9.9.10/dns-query` | `HTTP 200 · RCODE 0 (NOERROR) · ANCOUNT 2` | Succeeds (10/10 in 20-run bench) |
| AdGuard Unfiltered | `https://94.140.14.140/dns-query` | `HTTP 200 · RCODE 0 (NOERROR) · ANCOUNT 2` | Succeeds (10/10 in 20-run bench) |

#### Minimal Verification Command
```bash
node -e '
const q = Buffer.from("abcd01000001000000000000106273632d746573746e65742d7270630a7075626c69636e6f646503636f6d0000010001", "hex");
for (const ip of ["9.9.9.9", "9.9.9.10", "94.140.14.140"]) {
  const r = await fetch(`https://${ip}/dns-query`, { method: "POST", headers: { "content-type": "application/dns-message", accept: "application/dns-message" }, body: q });
  const b = Buffer.from(await r.arrayBuffer());
  console.log(ip, "HTTP", r.status, "RCODE", b[3] & 0x0f, "ANCOUNT", b.readUInt16BE(6));
}
'
```

#### Suggestion
1. Unref or explicitly cancel all scheduled WASM timers inside `disconnectMixTunnel()` so Node.js CLI/test processes exit cleanly without `process.exit(0)`.
2. Mention in the DoH configuration docs that threat-filtered endpoints like `9.9.9.9` may return `NXDOMAIN` for public blockchain RPC infrastructure, whereas unfiltered non-ECS endpoints (`9.9.9.10`, `94.140.14.140`) resolve reliably.
```

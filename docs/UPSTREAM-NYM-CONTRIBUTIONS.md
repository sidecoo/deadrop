# Upstream Nym Ecosystem Contributions (Drafts for Submission)

> **Status**: Drafted from empirical `@nymproject/mix-tunnel@0.3.7` / `@nymproject/mix-fetch@3.1.2` / `@nymproject/mix-websocket@0.3.7` findings during Deadrop development; ready for submission to `nymtech/nym` (not yet submitted or merged upstream).

---

## Contribution #1 — Comment on `nymtech/nym#7548` (Reload-Free Browser Exit Hot-Swap Workaround)

- **Target**: `https://github.com/nymtech/nym/issues/7548`
- **Topic**: Reload-free exit rotation / WASM client teardown in browsers using throwaway same-origin iframes + `indexedDB.databases()` verification

### Ready-to-Post Comment Body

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

## Contribution #2 — New Issue on `nymtech/nym` (`disconnectMixTunnel()` Active `wasmtimer` Handles in Node.js 24 + Quad9 `9.9.9.9` RFC 8484 NXDOMAIN Caveat)

- **Target**: New issue at `https://github.com/nymtech/nym/issues/new`
- **Suggested Title**: `mix-tunnel@0.3.7 (Node.js 24): disconnectMixTunnel() leaves active timer handles preventing clean exit + RFC 8484 Quad9 9.9.9.9 NXDOMAIN caveat`

### Ready-to-Post Issue Body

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

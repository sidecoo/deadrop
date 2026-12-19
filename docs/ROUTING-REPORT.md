# Deadrop — Nym Mixnet Routing Report

**Project**: Deadrop (`@deadrop/nym-transport`, `@deadrop/cli`, `@deadrop/web`, `DeadropEnvelope.sol`)  
**Target Track**: Nym — Network Privacy for Wallets, Apps and Agents ($10,000)  
**Measurement Date**: 2026-12-19 (UTC) · **Runtime**: Node.js `v24.22.1` · **Nym SDK**: `@nymproject/mix-fetch@0.0.15`, `@nymproject/mix-tunnel@0.0.16`, `@nymproject/mix-websocket@0.0.15`

---

## Part 1 — Outbound Flows

Every outbound network flow in Deadrop is inventoried below. **Zero** application-level RPC, DNS, or WebSocket calls bypass the Nym Mixnet; only the two Nym-required bootstrap connections touch clearnet during tunnel setup and are immediately sealed once `ctx.ready()` resolves.

| Flow | Destination Host / Port | Transport | Route | Context / Enforcement |
|---|---|---|---|---|
| BSC Testnet JSON-RPC (Chain 97) | `https://bsc-testnet-rpc.publicnode.com:443` (fallback `https://97.rpc.thirdweb.com:443`) | `mixFetch` (HTTP/TLS inside Nym) | **NYM_MIXNET** | Read (`read`) & Broadcast (`broadcast`) contexts; `forceTls: true` |
| BSC Testnet Live Block Stream | `wss://bsc-testnet-rpc.publicnode.com:443` | `MixWebSocket` (`eth_subscribe("newHeads")`) | **NYM_MIXNET** | Read context only |
| opBNB Testnet JSON-RPC (Chain 5611) | `https://opbnb-testnet-rpc.bnbchain.org:443` | `mixFetch` (HTTP/TLS inside Nym) | **NYM_MIXNET** | Read & Broadcast contexts (L2 deploy + attestation + dispatch) |
| BSC Mainnet Read-Only RPC (Chain 56) | `https://bsc-rpc.publicnode.com:443` | `mixFetch` (HTTP/TLS inside Nym) | **NYM_MIXNET** | Read-Only (`readonly`) context; `eth_sendRawTransaction` hard-refused |
| Read / Read-Only Tunnelled DNS | `https://9.9.9.10/dns-query` (**Quad9 Unfiltered**) | RFC 8484 DoH + native `mixDNS` inside Nym | **NYM_MIXNET** | Non-Cloudflare, non-ECS, IP-literal TLS SAN verified |
| Broadcast Tunnelled DNS | `https://94.140.14.140/dns-query` (**AdGuard Unfiltered**) | RFC 8484 DoH + native `mixDNS` inside Nym | **NYM_MIXNET** | Independent DNS operator from both Quad9 and Cloudflare Pages |
| Exit Identity Echo | `https://api.ipify.org:443/?format=json` | `mixFetch` inside Nym | **NYM_MIXNET** | Verifies exit IP, `/24` subnet, and Nym validator `node_id` isolation |
| Nym Topology & IPR Discovery | `https://validator.nymtech.net:443/api/v1/nym-nodes/described` | Direct HTTPS + OS DNS | **DECLARED_BOOTSTRAP** | Setup phase only; refused by `installNodeGuard()` / browser guard once sealed |
| Nym Entry Gateway Outer Socket | `wss://<verified-nym-gateway>:9001/` | Direct WSS + OS DNS (3-hop Sphinx encrypted) | **DECLARED_BOOTSTRAP** | Empirically verified: 580/580 (100%) WSS-enabled Nym entry gateways bind port `9001`; pinned in CSP (`wss://*:9001`) |
| Static Web Assets (Browser Demo) | `'self'` only | Same-origin HTTPS | **SAME_ORIGIN** | 0 external CDNs, 0 Google Fonts, 0 analytics, `X-DNS-Prefetch-Control: off` |

All mixnet tunnels explicitly enforce:
- `forceTls: true`
- `disableCoverTraffic: false`
- `disablePoissonTraffic: false`

---

## Part 2 — Source IP Verification

Per RFC 5737 documentation hygiene, the operator's real residential/ISP origin IP is redacted across all reports, code, and artifacts to **`203.0.113.7`** (`203.0.113.0/24`).

During live dual-chain deployment and on-chain execution (`packages/nym-transport/results/live-dual-chain-deploy.json`), Deadrop executed three isolated OS-process Nym contexts and verified each exit IP against the live Nym Validator directory (`validator.nymtech.net/api/v1/nym-nodes/described`), enforcing distinct IP, distinct `/24` subnet, distinct Nym `node_id`, and distinct DoH operator via `assertExitIsolated()`:

| Context & Role | Observed Exit IP | `/24` Subnet | Nym Validator Attribution | DoH Resolver Inside Tunnel | 3-Phase Bypass Verdict |
|---|---|---|---|---|---|
| Direct Clearnet Baseline *(run strictly post-app)* | `203.0.113.7` *(redacted)* | `203.0.113.0/24` | None (clearnet baseline) | OS Resolver | Baseline phase only |
| **Context A — Read / Sync** (BSC 97 + opBNB 5611 nonce/gas/block + `mixDNS` → `104.20.24.117`) | `185.100.84.204` | `185.100.84.0/24` | `nym-node #3243` (`nym-exit.ro-23.lunardao.net`, RO) | **Quad9 Unfiltered (`9.9.9.10`)** | **PASS** (0 bypass hosts) |
| **Context B1 — Broadcast Deploy** (BSC 97 + opBNB 5611 contract deploy + 933 ms Poisson delay + `mixDNS` → `52.68.151.225`) | `85.120.229.173` | `85.120.229.0/24` | `nym-node #2694` (`nym-exit-4.openstake.net`, RO) | **AdGuard Unfiltered (`94.140.14.140`)** | **PASS** (0 bypass hosts) |
| **Context B2 — Broadcast Attest & Dispatch** (`recordAttestation` + `dispatch` on chains 97 & 5611) | `138.226.252.61` | `138.226.252.0/24` | `nym-node #3411` (`nym-exit.ca15.bhsysmx.st`, CA) | **AdGuard Unfiltered (`94.140.14.140`)** | **PASS** (0 bypass hosts) |

**Result**: `distinctDohOperators = true`, `distinctSubnets = true`, `distinctNodeIds = true`. Neither BNB RPC nodes, nor any single Nym exit node, nor any single DoH operator can correlate the Read session with the Broadcast transactions or link either to `203.0.113.7`.

### Verified On-Chain Execution (`DeadropEnvelope.sol`)

| Chain | Contract Address (Sourcify `exact_match`) | Deploy Tx | `recordAttestation` Tx | `dispatch` Tx |
|---|---|---|---|---|
| **BSC Testnet (97)** | [`0xD67Efa74d1e3713230c37b77A4AaC78E9be3836B`](https://repo.sourcify.dev/contracts/full_match/97/0xD67Efa74d1e3713230c37b77A4AaC78E9be3836B/) (matchId `62625889`) | `0x668e65c2d185a29e52942ad38779d6238fd87e2975b1c80f5bf632ffaf666fbd` (block `149376966`) | `0x63b1b3e59f198e2963f1d908d1557e3cfd87a330030e2fb74ad8e874c387d499` (block `149377066`) | `0xcb92365a54956b3e5a1c50f63f9411ace7f4f79da4f66a017e3f34fda58cab0f` (block `149377070`) |
| **opBNB Testnet (5611)** | [`0x54Fba8Fb84841a1b7bE0E6F478AB1B44249f54Cf`](https://repo.sourcify.dev/contracts/full_match/5611/0x54Fba8Fb84841a1b7bE0E6F478AB1B44249f54Cf/) (matchId `62625892`) | `0xa6ec8d7636c9b09473968e4967164294820e2e09766e3bf4bbe197efa6279cdd` (block `235481036`) | `0x0db63e828508eaf788d3ee17e1cdc305ace3baf3e60602426ec2cbdad40f1fe0` (block `235481218`) | `0x9db8bd3806b3493e2c522a348510dc6c24490a57cc224d94bc8ca2b1de0d1879` (block `235481224`) |

---

## Part 3 — Bypass Checks & Leak Prevention

Deadrop verifies and enforces zero clearnet bypass across **three independent layers**:

### Layer 1: Official Node.js 3-Phase `diagnostics_channel` Bypass Monitor (`bypass-3phase.json`)

Implemented in `packages/nym-transport/src/bypass-monitor.ts` following Nym's official `net.client.socket` verification pattern plus `udp.socket` subscription on Node `24.22.1` (`setup` → `app` → `baseline`). All direct baselines run strictly **after** the `app` phase so idle HTTP Keep-Alive sockets can never mask leaks; loopback (`127.0.0.1` / `::1`) is never auto-allowed during `app`.

- **Positive Control** (`deadrop verify-bypass`, live Nym tunnel on BSC Testnet 97):
  - `verdict`: **`PASS`**
  - `tunnelHosts` learned during setup: `["validator.nymtech.net", "nym-exit.usa-2.silentriver.foo"]`
  - `appPhaseConnections`: `[]` (`bypassHosts: []`, `udpEventsDuringApp: 0`)
- **Negative Control** (`deadrop verify-bypass --negative`, planted direct TCP + UDP socket during `app` phase):
  - `result`: **`CAUGHT_FAIL`**
  - `verdict`: `FAIL` (`bypassHosts: ["127.0.0.1"]`, `udpEventsDuringApp: 1`)

#### Explicitly Disclosed Official Limits of Node `diagnostics_channel` (5/5)
1. Sees new TCP client socket attempts only; idle HTTP Keep-Alive sockets are avoided by running all direct baselines strictly AFTER the `app` phase.
2. Does not capture OS-level DNS lookups or QUIC/UDP outside `node:dgram` (`udp.socket` is additionally subscribed for `node:dgram` sockets; bootstrap OS DNS is explicitly listed in Part 1).
3. Allows tunnel hosts learned during setup (`validator.nymtech.net` and the active entry gateway); any app request directly to those hosts is disclosed by hand in Part 1.
4. Observes a single Node.js thread; worker threads or child processes maintain separate diagnostics channels.
5. Detection-only (records attempts after they begin); hard blocking enforcement is provided separately by `installNodeGuard()` in Node and `Content-Security-Policy` in browsers.

### Layer 2: Browser Tightened CSP (`wss://*:9001`) + 7-Vector Main-Thread Guard

- **Empirical Gateway Port Verification**: Live query of `validator.nymtech.net/api/v1/nym-nodes/described` (651 described nodes) confirmed **580 of 580 (100%)** WSS-enabled Nym entry gateways bind `wss_port = 9001` (the remaining 71 advertise `wss_port: null`).
- **Tightened CSP** (`apps/web/index.html` & `apps/web/public/_headers`):
  ```text
  default-src 'self';
  script-src 'self' 'wasm-unsafe-eval';
  style-src 'self';
  img-src 'self' data:;
  font-src 'self';
  connect-src 'self' https://validator.nymtech.net wss://*:9001;
  worker-src 'self' blob:;
  object-src 'none';
  base-uri 'none';
  form-action 'self';
  frame-ancestors 'none'
  ```
  Plus `X-DNS-Prefetch-Control: off` and `Referrer-Policy: no-referrer`. Pinning `wss://*:9001` closes clearnet port-443 WebSocket exfiltration even inside unguarded `blob:` Web Workers.
- **7-Vector Main-Thread Guard** (`packages/nym-transport/src/guard-browser.ts`): wraps `window.fetch` (using native `Request.prototype.url` getter to defeat spoofing), `XMLHttpRequest`, `WebSocket` (`wss:` port 9001 only), `EventSource`, `navigator.sendBeacon`, and unconditionally refuses `RTCPeerConnection` / `webkitRTCPeerConnection` (WebRTC STUN/ICE IP leak) and `WebTransport` (HTTP/3 QUIC).
- **Live `blob:` Web Worker CSP Verification**: `apps/web/src/lib/nym-bridge.ts` spawns an unguarded throwaway `blob:` Worker targeting only RFC 2606 reserved `csp-probe.invalid` (`https://csp-probe.invalid/rpc` and `wss://csp-probe.invalid/ws`), proving browser-kernel CSP enforcement with zero packets ever leaving the device.
- **Verified Production Browser Run (Chromium on built `dist/`)**:
  - Real Nym WASM tunnel bootstrapped (`16,020 ms`, `Quad9 Unfiltered 9.9.9.10`, `forceTls=true`, `coverTraffic=ON`, `poisson=ON`) via exit `91.226.227.195` (`91.226.227.0/24`, `nym-node #3281`, NL).
  - Live Tri-Transport verified in-browser: BSC Testnet 97 `block #149379134`, opBNB Testnet 5611 `block #235484958`, BSC Mainnet 56 Read-Only `block #140251011`, `mixDNS` (`bsc-testnet-rpc.publicnode.com -> 104.20.24.117`), `MixWebSocket newHeads [149379194, 149379195]`, and IndexedDB cleanly wiped on close.
  - Real `blob:` Worker CSP violations fired: `connect-src -> https://csp-probe.invalid/rpc | connect-src -> wss://csp-probe.invalid/ws`.

### Layer 3: Fail-Closed Node Guard & Role-Enforced `EgressPolicy`

- `installNodeGuard()` synchronizes allowed entry gateway hosts directly from live `validator.nymtech.net` (`syncVerifiedGateways()`), refusing arbitrary clearnet port-9001 hosts after `guard.seal()`.
- `EgressPolicy` hard-refuses cross-role leakage (`read` / `readonly` contexts throw `EgressRefused` on `eth_sendRawTransaction`; `broadcast` contexts throw `EgressRefused` on `eth_getBalance` / `eth_getTransactionCount` / `eth_call`).

---

## Part 4 — Latency & Dual-DoH Measurements

### Empirical DoH Discovery: Quad9 Filtered (`9.9.9.9`) vs Quad9 Unfiltered (`9.9.9.10`)

Direct HTTP/2 RFC 8484 (`application/dns-message`) testing against `bsc-testnet-rpc.publicnode.com` revealed:
- `https://9.9.9.9/dns-query` (Quad9 Filtered): **`HTTP 200 · RCODE 3 (NXDOMAIN) · ANCOUNT 0`** (false-positive threat-intel block on `publicnode.com`).
- `https://9.9.9.10/dns-query` (Quad9 Unfiltered): **`HTTP 200 · RCODE 0 (NOERROR) · ANCOUNT 2`**.
- `https://94.140.14.140/dns-query` (AdGuard Unfiltered): **`HTTP 200 · RCODE 0 (NOERROR) · ANCOUNT 2`**.

Deadrop therefore pairs **Quad9 Unfiltered (`9.9.9.10`)** for `read`/`readonly` contexts with **AdGuard Unfiltered (`94.140.14.140`)** for `broadcast` contexts — keeping both resolvers non-Cloudflare, non-ECS, IP-literal TLS SAN verified, and completely independent.

### 20-Run Isolated Subprocess Nym Benchmark (`benchmark-20.json`)

20 sequential/2-way isolated child-process runs (10 `read` on BSC Testnet 97 + `MixWebSocket newHeads` samples; 10 `broadcast` on opBNB Testnet 5611), with up to 3 subprocess IPR failover attempts excluding previously failed exit IPs:

| Metric | Read Context (`Quad9 Unfiltered 9.9.9.10`, BSC 97) | Broadcast Context (`AdGuard Unfiltered 94.140.14.140`, opBNB 5611) | Overall (20 Runs) |
|---|---|---|---|
| **Success Rate** | **10 / 10 (100%)** | **10 / 10 (100%)** | **20 / 20 (100%)** |
| **First-Attempt / Failover** | 7 first-attempt · 2 att=2 · 1 att=3 | 8 first-attempt · 2 att=2 | **15/20 first-attempt (75%) · 5/5 subprocess failover recovered** |
| **Median Tunnel Setup** | `14,426 ms` | `14,279 ms` | `~14.3 s` |
| **Median `mixDNS` Lookup** | `3,641 ms` | `3,913 ms` | `~3.8 s` |
| **Median JSON-RPC (`eth_blockNumber`)** | `4,354 ms` | `5,236 ms` | `~4.8 s` |
| **`MixWebSocket newHeads` Samples** | Run #1: `3,102 ms` (`[149376728, 149376729]`); Run #3: `2,540 ms` (`[149376893, 149376894]`) | — | Verified live |
| **Exit Diversity** | 10 distinct exit IPs | 10 distinct exit IPs | **20 distinct exit IPs across 18 distinct `/24` subnets** |
| **3-Phase Bypass Verdict** | **10 / 10 PASS** | **10 / 10 PASS** | **20 / 20 PASS (0 bypass hosts)** |

### Direct Clearnet Baselines (Measured Strictly Post-App, 5 Samples Each)

| Endpoint | Min | Median | Max | Nym Mixnet Overhead vs Direct |
|---|---|---|---|---|
| BSC Testnet RPC (`bsc-testnet-rpc.publicnode.com`) | `230 ms` | `340 ms` | `872 ms` | `+4,014 ms` median RPC (`~12.8×`) + one-time `14.4 s` tunnel setup |
| BSC Testnet Fallback (`97.rpc.thirdweb.com`) | `247 ms` | `375 ms` | `969 ms` | — |
| opBNB Testnet RPC (`opbnb-testnet-rpc.bnbchain.org`) | `38 ms` | `45 ms` | `224 ms` | `+5,191 ms` median RPC (`~116×`) + one-time `14.3 s` tunnel setup |
| BSC Mainnet Read-Only (`bsc-rpc.publicnode.com`) | `271 ms` | `289 ms` | `487 ms` | — |

---

## Considered & Intentionally Not Done

1. **2048-Byte JSON-RPC Whitespace Padding**: Nym Sphinx packets are already uniform fixed-size on the mixnet wire. Padding JSON requests to 2048 bytes risks splitting a single Sphinx payload into two packets (doubling latency and bandwidth) while the RPC endpoint still sees plaintext JSON and response sizes (`eth_getLogs`) remain unpadded. Deadrop relies on Nym's native cover traffic, Poisson sending, and bounded broadcast delay instead.
2. **In-Process ESM Query-String WASM Reloads**: `@nymproject/mix-fetch` binds to a bare-specifier `@nymproject/mix-tunnel` singleton and `disconnectMixTunnel()` can retain up to 3-hour `wasmtimer` handles in Node. Subprocess-isolated retries (`spawn`) guarantee clean `fake-indexeddb` storage, fresh cryptographic keys, and zero leaked timers.
3. **Service Worker (`sw.js`) Offline Caching**: Browsers still perform background update checks for `sw.js` on navigation, so it does not yield true zero-request reload while risking stale builds during judging.
4. **Multi-Provider 3-Echo IP Consensus**: Querying three external IP-check endpoints from both contexts introduces three additional cross-context observers. A single tunnelled echo (`api.ipify.org`) paired with `validator.nymtech.net` `/24` and `node_id` attribution leaks strictly less metadata.
5. **Running Live Nym Tests in GitHub Actions CI**: Public mixnet latency and transient IPR churn introduce flakiness into PR checks. CI runs 100% deterministic unit, contract, build, CSP, and remnant checks; live Nym proofs are reproduced on demand via `deadrop dual-check`, `deadrop verify-bypass`, and `run-20-benchmark.ts`.

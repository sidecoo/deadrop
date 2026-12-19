# Deadrop Threat Model

Deadrop provides **dual-context network-layer privacy** over the Nym Mixnet for BNB Smart Chain (Testnet `97` / Mainnet Read-Only `56`) and opBNB Testnet (`5611`) wallets, dApps, and agents.

## 1. Adversaries & Assumptions

| Adversary | Capabilities | What Deadrop Protects | Honest Limits |
|---|---|---|---|
| **BNB RPC Provider / Archive Node** | Sees incoming IP, TLS connection timing, JSON-RPC method & parameters | Never sees real client IP (sees Nym IPR exit IP only); cannot link Read/Sync session to Broadcast session (distinct exit IP, distinct `/24` subnet, distinct `node_id`, bounded Poisson delay) | Still sees public on-chain addresses queried inside JSON-RPC payloads (application-layer privacy such as shielded pools or PIR is orthogonal) |
| **Single Nym Exit Node (IPR)** | Sees decrypted inner TLS/TCP traffic exiting that specific IPR | Cannot link Read/Sync traffic to Broadcast traffic (`assertExitIsolated()` enforces distinct `/24` and `node_id` across contexts); TLS (`forceTls: true`) hides HTTP payloads from exit | A global passive adversary compromising both the entry gateway and both independent exit nodes could still perform end-to-end correlation |
| **Single DoH Operator / Local ISP DNS** | Logs DNS queries and timestamps | Local ISP DNS never sees BNB RPC hostnames (tunnelled DoH + `mixDNS`); Read uses **Quad9 Unfiltered (`9.9.9.10`)** while Broadcast uses **AdGuard Unfiltered (`94.140.14.140`)** so neither operator sees both contexts | Initial bootstrap resolves `validator.nymtech.net` and entry gateway hostname via OS DNS (explicitly disclosed in `docs/ROUTING-REPORT.md` Part 1) |
| **Compromised Third-Party Dependency / Clearnet Fallback Bug** | Attempts direct `fetch`, `XHR`, `WebSocket`, `EventSource`, `sendBeacon`, WebRTC STUN/ICE, or `WebTransport` | Blocked by 3 independent layers: (1) Node 3-phase `net.client.socket` + `udp.socket` bypass monitor & `installNodeGuard()` pinned to verified `validator.nymtech.net` entry gateways; (2) Browser 7-vector main-thread guard; (3) Browser CSP `connect-src 'self' https://validator.nymtech.net wss://*:9001` inherited by `blob:` Web Workers | Node `diagnostics_channel` is detection-only (see 5 official limits in `docs/ROUTING-REPORT.md` Part 3); enforcement relies on `installNodeGuard()` + CSP |
| **Static Web Host (e.g. Cloudflare Pages)** | Sees HTTP requests for HTML/JS/WASM bundle | Zero third-party CDNs, fonts, or analytics; neither DoH operator is Cloudflare (`9.9.9.10` / `94.140.14.140`) | Hosting origin sees the initial page load IP unless user accesses the static site over Tor/NymVPN |

## 2. Cryptographic & Operational Invariants

1. **Explicit Mixnet Privacy Flags**: Every Nym tunnel sets `forceTls: true`, `disableCoverTraffic: false`, and `disablePoissonTraffic: false`.
2. **Role-Separated Dual Contexts**:
   - `read` / `readonly`: Quad9 Unfiltered (`9.9.9.10`), `eth_sendRawTransaction` hard-refused by `EgressPolicy`.
   - `broadcast`: AdGuard Unfiltered (`94.140.14.140`), read/nonce/balance RPCs hard-refused by `EgressPolicy`; bounded Poisson delay (`waitBroadcastDelay`) inserted before broadcast.
3. **Subprocess-Isolated Retries**: Because `@nymproject/mix-tunnel` keeps a single WASM instance per Node process and leaves up to 3-hour `wasmtimer` handles on disconnect, Deadrop isolates each context and retry in a dedicated OS child process (`spawn`) with `selectAlternativeIpr()` excluding failed IPs and peer `/24` subnets / `node_id`s.
4. **Tightened Browser CSP (`wss://*:9001`)**: Live audit of `validator.nymtech.net/api/v1/nym-nodes/described` confirmed 580/580 (100%) WSS-enabled Nym entry gateways bind `wss_port = 9001`. Pinning CSP to `wss://*:9001` closes clearnet port-443 WebSocket exfiltration even inside unguarded `blob:` Web Workers.
5. **Ephemeral Client State**: `ctx.close(true)` wipes `wasm-client-storage-*` IndexedDB stores in both browser and Node (`fake-indexeddb`) so successive contexts never share Nym cryptographic identities.

## 3. Scope & Shared-Transport Disclosure

Deadrop is a standalone submission exclusively targeting the **Nym — Network Privacy for Wallets, Apps and Agents** track. Its core transport library (`@deadrop/nym-transport`) shares open-source heritage with our sibling Privacy Pools track submission (**Twofold**), which focuses on application-layer Privacy Pools v2 cryptography. Deadrop strips all Privacy Pools contracts, circuits, and UI to concentrate 100% on network-layer transport hardening, dual-context/dual-DoH isolation, multi-chain BNB/opBNB delivery, and verifiable routing audits.

# Deadrop — Nym Mixnet Routing Report

**Project**: Deadrop (`@deadrop/nym-transport`, `@deadrop/cli`, `@deadrop/mcp`, `@deadrop/web`, `DeadropEnvelope.sol`, `DeadropPQAttestor.sol`, `docker/airlock`)  
**Target Track**: Nym — Network Privacy for Wallets, Apps and Agents ($10,000)  
**Measurement Dates**: 2026-12-19 & 2026-12-23 (UTC) · **Runtime**: Node.js `v24.22.1`  
**Installed Nym SDK Versions** *(auto-read from `node_modules/@nymproject/*/package.json`)*: `@nymproject/mix-fetch@3.1.2`, `@nymproject/mix-tunnel@0.3.7`, `@nymproject/mix-websocket@0.3.7`

---

## Peer-Reviewed Research Motivation

Deadrop's five-dimension Read/Broadcast architecture, dual-DoH operator separation, optional 2048B fixed-size JSON-RPC padding, and epoch-pinned `k`-anonymous decoy rings are grounded in peer-reviewed traffic-analysis literature:

1. **TRAP Passive RPC Timing Deanonymization — ACM CCS 2025 / [`arXiv:2508.21440`](https://arxiv.org/abs/2508.21440)** *(Shan Wang, Ming Yang, Yu Liu, Yue Zhang, Shuaiqing Zhang, Zhen Ling, Jiannong Cao, Xinwen Fu — *Time Tells All: Deanonymization of Blockchain RPC Users with Zero Transaction Fee*, extending IEEE INFOCOM 2024)*: demonstrates that a passive network adversary observing encrypted RPC traffic and correlating confirmation timestamps against receipt-polling packets achieves **>95% deanonymization accuracy at zero transaction fee**. TLS alone or a single-RPC/single-tunnel path cannot defeat passive timing correlation; Deadrop splits Read and Broadcast across distinct Nym exits, distinct RPC operators, bounded Poisson broadcast delays, and fixed 2048B RPC padding.
2. **Encrypted DNS (DoH) Traffic Fingerprinting — NDSS 2020** *(Sandra Siby, Marc Juarez, Claudia Diaz, Narseo Vallina-Rodriguez, Carmela Troncoso — *Encrypted DNS ⇒ Privacy? A Traffic Analysis Perspective*)* & **USENIX FOCI 2020** *(Jonas Bushart & Christian Rossow — *Padding Ain't Enough: Assessing the Privacy Guarantees of Encrypted DNS*)*: establishes that DoH traffic fingerprinting requires **124× less data** than standard HTTPS fingerprinting and that RFC 7830/8467 padding alone does not defeat sequential timing analysis. Deadrop therefore encapsulates DoH (`mixDNS`) inside Nym Sphinx mixnet packets AND assigns distinct non-Cloudflare DoH operators to Read (**Quad9 Unfiltered `9.9.9.10`**) vs Broadcast (**AdGuard Unfiltered `94.140.14.140`**).
3. **Mixnet Foundations — USENIX Security 2017** *(Ania M. Piotrowska et al., *The Loopix Anonymity System*)* & **Nym Whitepaper (2021)** *(Claudia Díaz, Harry Halpin, Aggelos Kiayias)*: motivates Deadrop's hardcoded `forceTls: true`, `disableCoverTraffic: false`, and `disablePoissonTraffic: false` invariants.

---

## Part 1 — Outbound Flows

Every outbound network flow in Deadrop is inventoried below. **Zero** application-level RPC, DNS, WebSocket, or receipt-polling calls bypass the Nym Mixnet. Both the orchestrator and child processes install and seal `installNodeGuard()`.

| Flow | Destination Host / Port | Transport | Route | Context / Enforcement |
|---|---|---|---|---|
| BSC Testnet Read Context RPC (Chain 97) | `https://bsc-testnet-rpc.publicnode.com:443` (fallback `97.rpc.thirdweb.com`) | `mixFetch` (HTTP/TLS over Nym; optional 2048B pad) | **NYM_MIXNET** | Read context (PublicNode); `eth_sendRawTransaction` refused in `dapp` & `strict`; optional Epoch-Pinned `k`-anon decoy ring |
| BSC Testnet Broadcast Context RPC (Chain 97) | `https://data-seed-prebsc-1-s1.bnbchain.org:8545` (fallback `97.rpc.thirdweb.com`) | `mixFetch` (HTTP/TLS over Nym; optional 2048B pad) | **NYM_MIXNET** | Broadcast context (**BNB Chain Official — distinct operator from Read**); balance/nonce/`eth_call` refused in `dapp` & `strict` |
| BSC Testnet Live Block Stream | `wss://bsc-testnet-rpc.publicnode.com:443` | `MixWebSocket` (`eth_subscribe("newHeads")`) | **NYM_MIXNET** | Read context only |
| opBNB Testnet Read Context RPC (Chain 5611) | `https://opbnb-testnet-rpc.bnbchain.org:443` | `mixFetch` (HTTP/TLS over Nym) | **NYM_MIXNET** | Read context (BNB Chain Official) |
| opBNB Testnet Broadcast Context RPC (Chain 5611) | `https://opbnb-testnet-rpc.publicnode.com:443` (fallback `opbnb-testnet.drpc.org`) | `mixFetch` (HTTP/TLS over Nym) | **NYM_MIXNET** | Broadcast context (**PublicNode — distinct operator from Read**); deploy, attest, dispatch & receipt polling |
| BSC Mainnet Read-Only RPC (Chain 56) | `https://bsc-rpc.publicnode.com:443` | `mixFetch` (HTTP/TLS over Nym) | **NYM_MIXNET** | Read-only context (`0` keys, `0` funds; Single-Account `Multicall3` BEP-20 reads allowed, broadcasts hard-refused) |
| opBNB Mainnet Read-Only RPC (Chain 204) | `https://opbnb-mainnet-rpc.bnbchain.org:443` (fallback `opbnb-rpc.publicnode.com`) | `mixFetch` (HTTP/TLS over Nym) | **NYM_MIXNET** | Read-only context (`0` keys, `0` funds; Single-Account `Multicall3` BEP-20 reads allowed, broadcasts hard-refused) |
| Local Wallet Proxy / MCP Loopback (`deadrop proxy`) | `http://127.0.0.1:8545` (or `http://deadrop-exit:8545` inside `docker/airlock`) | Local HTTP JSON-RPC → OS-process Nym workers | **LOCAL_LOOPBACK → NYM_MIXNET** | Zero-modification wallet/agent ingress; allows verified Single-Account `Multicall3` BEP-20 reads while hard-blocking Cross-Account `Multicall3`, cross-account batches, and mainnet broadcasts |
| Read / Read-Only Tunnelled DNS | `https://9.9.9.10/dns-query` (**Quad9 Unfiltered**) | RFC 8484 DoH + native `mixDNS` over Nym | **NYM_MIXNET** | Non-Cloudflare, non-ECS, IP-literal TLS SAN verified |
| Broadcast Tunnelled DNS | `https://94.140.14.140/dns-query` (**AdGuard Unfiltered**) | RFC 8484 DoH + native `mixDNS` over Nym | **NYM_MIXNET** | Independent DNS operator from Quad9 and Cloudflare Pages |
| Exit Identity Echo | `https://api.ipify.org:443/?format=json` | `mixFetch` over Nym | **NYM_MIXNET** | Verifies exit IP, `/24` subnet, and validator `node_id` isolation |
| Nym Topology & IPR Discovery (Bootstrap) | `https://validator.nymtech.net:443/api/v1/nym-nodes/described` | Direct HTTPS + OS DNS | **DECLARED_BOOTSTRAP** | Setup phase only; refused once `guard.seal()` runs |
| Nym Entry Gateway Outer Socket (Bootstrap) | `wss://<verified-nym-gateway>:9001/` | Direct WSS + OS DNS (3-hop Sphinx encrypted) | **DECLARED_BOOTSTRAP** | Directory audit (`2026-12-19T15:00:19Z`): **580/580 (100%)** WSS-enabled entry gateways (out of 650 entry gateways / 904 described nodes) bind port `9001` |
| Static Web Assets (Browser Demo) | `'self'` only (`index.html`, `/tunnel-frame.html`) | Same-origin HTTPS | **SAME_ORIGIN** | 0 external CDNs, 0 Google Fonts, 0 analytics, `X-DNS-Prefetch-Control: off` |
| Post-App Measurement Baselines *(audit scripts only)* | `api.ipify.org`, BNB RPC endpoints | Direct HTTPS/WSS in Phase 3 (`baseline`) | **MEASUREMENT_ONLY** | Executed strictly AFTER `app` phase ends in `routing-report.ts` / `verify-bypass` / `run-20-benchmark.ts` (never in wallet/deploy flows) |

All mixnet tunnels explicitly enforce `forceTls: true`, `disableCoverTraffic: false`, and `disablePoissonTraffic: false`.

---

## Part 2 — Source IP Verification

### Live Direct vs Nym Mixnet Echo Comparison (`routing-report-live.json`)

Measured live by `packages/nym-transport/scripts/routing-report.ts` (direct clearnet echo run strictly in the post-app `baseline` phase; raw residential IP immediately masked to `/16` + salted SHA-256 commitment and documented as RFC 5737 `203.0.113.7` in narrative examples):

- **Direct Clearnet Echo (Post-App Baseline)**: `114.36.0.0/16` (salted SHA-256 `bb2e0e94685cd30bd1752b5ce49ee60b0b4b512fceb984e0e1ad5718e1fd11e8`)
- **Nym Mixnet Echo (Workflow Run)**: `185.246.188.216` (`185.246.188.0/24`, `nym-node #3127`)
- **Verified**: `directDiffersFromMixnetExit = true`

### 100%-Nym Dual-Chain Deployment Isolation Proof (`live-dual-chain-deploy.json`)

Orchestrator installed and sealed `installNodeGuard()` immediately after fetching the Nym directory (`orchestratorGuardViolations: 0`, `zeroClearnetRpcVerified: true`). Balance reads, nonce/gas reads, deployments, attestations, dispatches, and **all 6 receipt polls** ran exclusively through three isolated Nym contexts across three countries, three `/24` subnets, two distinct DoH operators, and distinct Read vs Broadcast RPC operators:

| Context & Role | Observed Exit IP | `/24` Subnet | Nym Validator Attribution | DoH Operator | RPC Operator (97 / 5611) | 3-Phase Bypass |
|---|---|---|---|---|---|---|
| **Context A — Read / Sync** (balance, nonce, gas, `mixDNS → 172.66.150.162`) | `128.127.180.224` | `128.127.180.0/24` | `nym-node #2950` (`stake-16.turquoiselab.io`, CA) | **Quad9 Unfiltered (`9.9.9.10`)** | `publicnode.com` / `opbnb-testnet-rpc.bnbchain.org` | **PASS** (0 bypass) |
| **Context B1 — Broadcast Deploy** (deploys + receipt polls + 561 ms Poisson delay + `mixDNS → 15.197.152.159`) | `185.100.86.106` | `185.100.86.0/24` | `nym-node #2894` (`exit-node.finland-1.nym.cat`, FI) | **AdGuard Unfiltered (`94.140.14.140`)** | `data-seed-prebsc-1-s1.bnbchain.org` / `opbnb-testnet-rpc.publicnode.com` | **PASS** (0 bypass) |
| **Context B2 — Broadcast Attest & Dispatch** (`recordAttestation` + `dispatch` + receipt polls) | `152.53.106.179` | `152.53.106.0/24` | `nym-node #37` (`nym-exit-nl01.hermes-stakepool.de`, NL) | **AdGuard Unfiltered (`94.140.14.140`)** | `data-seed-prebsc-1-s1.bnbchain.org` / `opbnb-testnet-rpc.publicnode.com` | **PASS** (0 bypass) |

### 100%-Nym BEP-736 (`0x71` ML-DSA-65) Post-Quantum Routing Attestation Proof (`evidence/live-pq-attest-bsc97.json`)

Executed on 2026-12-23 UTC on **BSC Testnet (97 · Hooke hard fork)** with `orchestratorGuardViolations: 0` across 3 additional distinct Nym exit countries (**DE → CH → AT**):

| Context & Role | Observed Exit IP | `/24` Subnet | Nym Validator Attribution | DoH / RPC Operator | 3-Phase Bypass |
|---|---|---|---|---|---|
| **PQ Read & `0x71` Preflight** (balance, nonce, gas, `eth_call(0x71) → 0x...0001`) | `185.55.241.210` | `185.55.241.0/24` | `nym-node #2734` (`de.pierrot-nym.net`, DE) | Quad9 `9.9.9.10` / `bsc-testnet-rpc.publicnode.com` | **PASS** (0 bypass) |
| **PQ Broadcast #1 — Deploy `DeadropPQAttestor`** (`0x6Eea3a2a...46De`, Sourcify `#63232025`, `963,186` gas) | `217.118.194.67` | `217.118.194.0/24` | `nym-node #3347` (`ch2.oceanus-nym-vpn-exit.ch`, CH) | AdGuard `94.140.14.140` / `data-seed-prebsc-1-s1.bnbchain.org` | **PASS** (0 bypass) |
| **PQ Broadcast #2 — `attestPostQuantum` (ML-DSA-65)** (tx `0xdf0588...b847d916`, block `150177754`, `554,820` gas, 3 logs) | `152.53.95.239` | `152.53.95.0/24` | `nym-node #2680` (`at1.oceanus-nym-vpn-exit.ch`, AT) | AdGuard `94.140.14.140` / `data-seed-prebsc-1-s1.bnbchain.org` | **PASS** (0 bypass) |

### Verified On-Chain Execution & Reproducible Commitments (`DeadropEnvelope.sol` & `DeadropPQAttestor.sol`)

On-chain attestations store ONLY salted `keccak256` commitments and reproducible `reportHash` — **zero plaintext exit `node_id`s or IPs on-chain**. All salts, canonical JSON preimages, and FIPS 204 ML-DSA-65 public keys/signatures are saved in `packages/nym-transport/results/live-dual-chain-deploy.json` and `evidence/live-pq-attest-bsc97.json`.

| Chain | Contract Address (Sourcify `exact_match`) | Deploy Tx (Block Time UTC) | Attest / PQ Attest Tx | Follow-Up Tx |
|---|---|---|---|---|
| **BSC Testnet (97 · Hooke)** | **`DeadropPQAttestor`** [`0x6Eea3a2a9922c2FeA4E4eb3743Cd1Baf826346De`](https://repo.sourcify.dev/contracts/full_match/97/0x6Eea3a2a9922c2FeA4E4eb3743Cd1Baf826346De/) (matchId `63232025`) | `0x68e7e558...70b6326` (block `150177614`, `2026-12-23T15:42:17Z`) | **`attestPostQuantum` (BEP-736 `0x71`)** `0xdf0588a3...b847d916` (block `150177754`, `2026-12-23T15:43:21Z`, `554,820` gas) | Forwarded to `DeadropEnvelope.recordAttestation` in same tx |
| **BSC Testnet (97)** | **`DeadropEnvelope`** [`0x2Fb0fEB00C8B9cC8B65fb794fDb464dF4A764B21`](https://repo.sourcify.dev/contracts/full_match/97/0x2Fb0fEB00C8B9cC8B65fb794fDb464dF4A764B21/) (matchId `62634280`) | `0x3365a228...dec2538` (block `149403869`, `2026-12-19T14:48:24Z`) | `0xdbc179ff...c71a0` (block `149404418`, `14:52:32Z`) | `dispatch` `0xce0d62c3...4401e` (block `149404439`, `14:52:42Z`) |
| **opBNB Testnet (5611)** | **`DeadropEnvelope`** [`0xD67Efa74d1e3713230c37b77A4AaC78E9be3836B`](https://repo.sourcify.dev/contracts/full_match/5611/0xD67Efa74d1e3713230c37b77A4AaC78E9be3836B/) (matchId `62634281`) | `0x1feb1b70...1a7f2aa` (block `235529563`, `2026-12-19T14:48:37Z`) | `0x892f5b86...ab01b` (block `235530598`, `14:52:56Z`) | `dispatch` `0x04753aa3...6fd71` (block `235530623`, `14:53:02Z`) |

---

## Part 3 — Bypass Checks & Leak Prevention

### Layer 1: Official Node.js 3-Phase `diagnostics_channel` Bypass Monitor (`bypass-3phase.json`)

Implemented in `packages/nym-transport/src/bypass-monitor.ts` (`net.client.socket` + `udp.socket` on Node `24.22.1`, phases `setup` → `app` → `baseline`). All direct baselines run strictly **after** `app` ends to defeat HTTP Keep-Alive socket reuse masking.

- **Positive Control** (`deadrop verify-bypass`, live Nym tunnel on BSC 97):
  - `verdict`: **`PASS`** (`setupMs: 15409`, `blockNumber: 149405361`, exit `138.226.252.47` `nym-node #3397`)
  - `tunnelHosts`: `["validator.nymtech.net", "gateway22.petroff-staking.space"]`
  - `appPhaseConnections`: `[]` (`bypassHosts: []`, `udpEventsDuringApp: 0`)
  - `baselineHosts` *(post-app direct baseline)*: **`["api.ipify.org", "bsc-testnet-rpc.publicnode.com"]`** (`echoDiffersFromExit: true`)
- **Live Remote Negative Control** (`deadrop verify-bypass --negative-live`, real Nym tunnel up, Node guard disabled, deliberate clearnet leak during `app` phase):
  - `result`: **`CAUGHT_FAIL`** (`verdict: "FAIL"`)
  - `bypassHosts`: **`["api.ipify.org", "bsc-testnet-rpc.publicnode.com"]`** (real remote hosts caught!)
- **Deterministic Offline Negative Control** (`deadrop verify-bypass --negative`, CI-friendly):
  - `result`: **`CAUGHT_FAIL`** (`bypassHosts: ["127.0.0.1"]`, `udpEventsDuringApp: 1`)

#### Explicitly Disclosed Official Limits of Node `diagnostics_channel` (5/5)
1. Sees new TCP client socket attempts only; idle HTTP Keep-Alive sockets are avoided by running all direct baselines strictly AFTER the app phase.
2. Does not capture OS-level DNS lookups or QUIC/UDP outside `node:dgram` (`udp.socket` is additionally subscribed for `node:dgram` sockets; bootstrap OS DNS is explicitly listed in Part 1).
3. Allows tunnel hosts learned during setup (`validator.nymtech.net` and the active entry gateway); any app request directly to those hosts is disclosed by hand in Part 1.
4. Observes a single Node.js thread; worker threads or child processes maintain separate diagnostics channels.
5. Detection-only (records attempts after they begin); hard blocking enforcement is provided separately by `installNodeGuard()` in Node, `Content-Security-Policy` in browsers, and `docker/airlock/` at the OS/container boundary.

### Layer 2: Browser CSP (`wss://*:9001`) + 9-Vector Guard + Reload-Free Dual-Iframe Isolation

- **Tightened CSP** (`apps/web/index.html`, `apps/web/tunnel-frame.html`, `apps/web/public/_headers`): pins `connect-src` to `'self' https://validator.nymtech.net wss://*:9001`, adds `X-DNS-Prefetch-Control: off`, `Referrer-Policy: no-referrer`, and keeps `frame-ancestors 'none'` on `/*` while allowing `frame-ancestors 'self'` solely for `/tunnel-frame.html`.
- **9-Vector Main-Thread & Iframe Guard**: blocks `fetch`, `XMLHttpRequest`, `WebSocket` (`wss:443` & `ws://`), **Trojan `:9001` unverified hosts** (pinned via `syncVerifiedGateways(extractVerifiedEntryGateways(nodes))`), `EventSource`, `navigator.sendBeacon`, `RTCPeerConnection`, `WebTransport`, and **`SharedWorker`**.
- **Reload-Free Exit Hot-Swap (`nymtech/nym#7548` defense)**: live audits and dual-context transfers each boot a throwaway `/tunnel-frame.html` iframe, verify IndexedDB wipe, and destroy the iframe so judges can hot-swap Nym exits without refreshing the page.
- **Residual Risk (Honest Disclosure)**: Pinning `wss://*:9001` blocks all clearnet port-443 WebSocket exfiltration even inside unguarded `blob:` Workers; however, an unguarded Worker could still target an arbitrary non-Nym host listening specifically on port `9001`. Main-thread and iframe `installBrowserGuard()` + Node `installNodeGuard()` block arbitrary port-9001 hosts.
- **Verified Production Browser Run (Chromium on built `dist/`)**:
  - Live Nym WASM audit (`16,020 ms` setup, exit `91.226.227.195` `nym-node #3281`, NL) queried BSC 97 `#149379134`, opBNB 5611 `#235484958`, BSC 56 RO `#140251011`, `mixDNS → 104.20.24.117`, `MixWebSocket newHeads [149379194, 149379195]`, and wiped IndexedDB.
  - Unguarded `blob:` Worker CSP probe captured real violations: `connect-src -> https://csp-probe.invalid/rpc | connect-src -> wss://csp-probe.invalid/ws`.

### Layer 3: Fail-Closed Role Separation + Live Verified OS Container Airlock (`docker/airlock/` + `evidence/airlock-escape-audit.json`)

- Enforced in **both** `dapp` and `strict` modes: `read`/`readonly` hard-refuse `eth_sendRawTransaction`; `broadcast` hard-refuses `eth_getBalance`, `eth_getTransactionCount`, `eth_call`, `eth_getCode`, `eth_getStorageAt`, `eth_estimateGas`, and `eth_getLogs`.
- `deadrop proxy --strict` and `@deadrop/mcp` allow verified **single-account `Multicall3`** (`0xcA11...CA11`) BEP-20/native reads (collapsing multiple reads into 1 RTT on that account's isolated Read lane) while hard-blocking **cross-account `Multicall3`**, nested/unverified multicalls, cross-account batches, and mixed read+broadcast batches.
- **Live 16-Vector × 4-Mode Controlled `tcpdump 4.99.5` Airlock Matrix (`evidence/airlock-escape-audit.json`)**:
  - **Mode 1 · Plain Container (Control)**: **`15/16 LEAKED`** (`1` IPv4-only `NO_IPV6`), **`77` external clearnet packets** (`171` total) across ports `53`, `443`, `8545`, and ICMP (`11` distinct external destinations) — proves all probes genuinely leak without isolation.
  - **Mode 2 · In-Process Node Guard (`installNodeGuard()`)**: **`7/16 LEAKED`** (`9/16` blocked), **`37` external clearnet packets** (`88` total) — honestly demonstrates JS-layer interception (`fetch`, `net.connect`, `dgram`, DoH, QUIC UDP, WSS) vs native subprocess / `worker_threads` escapes (`curl`, `python3`, `ping`, `dig`, `worker_threads`).
  - **Mode 3 · Deadrop Airlock (`internal: true`, zero default route, `cap_drop: ALL`, `read_only: true`)**: **`0/16 LEAKED`** (`16/16` blocked), **`110` internal bridge/loopback packets** and **`0` external IPv4/IPv6 clearnet packets**; live BSC 97 `eth_blockNumber` returned **`#150,595,418`** (`0x8f9e75a`) over Nym; unverified Multicall3 refused (`-32010`); `after-tunnel-kill` fail-closed (`0` external packets after stopping `deadrop-airlock-exit`).
  - **Mode 4 · Offline Signer (`network_mode: none`)**: **`0/16 LEAKED`** (`16/16` blocked), **`0` non-`lo` interfaces**, `0` external packets.
  - **`deadrop-airlock-exit` namespace capture (`8,113` packets)**: external IPv4 destinations strictly limited to Nym Entry Gateway `:9001` (`3,136` packets to `131.123.39.153:9001`) and declared bootstrap `validator.nymtech.net:443` (`629` packets to `92.39.63.14:443`), with **`0` non-Nym clearnet packets**.

---

## Part 4 — Latency & Dual-DoH Measurements

### Empirical DoH Discovery: Quad9 Filtered (`9.9.9.9`) vs Quad9 Unfiltered (`9.9.9.10`)

Direct HTTP/2 RFC 8484 testing against `bsc-testnet-rpc.publicnode.com` showed `9.9.9.9` returns `HTTP 200 · RCODE 3 (NXDOMAIN) · ANCOUNT 0`, whereas **Quad9 Unfiltered (`9.9.9.10`)** and **AdGuard Unfiltered (`94.140.14.140`)** both return `HTTP 200 · RCODE 0 (NOERROR) · ANCOUNT 2`.

### Part 4A — Real BNB Chain Workflows: Direct Clearnet vs Nym Mixnet (`routing-report-live.json`, `live-dual-chain-deploy.json`, `live-pq-attest-bsc97.json`)

| Real Workflow | Direct Clearnet (min / med / max) | Nym Mixnet (min / med / max) | Notes |
|---|---|---|---|
| **1. Account State Read** (`eth_getBalance` + `eth_getTransactionCount`, BSC 97, 3 samples) | `649 / 863 / 1,020 ms` | `1,705 / 1,822 / 9,233 ms` | First call includes warm-up; steady-state `~1.8 s` (`~2.1×` direct) |
| **2. Signed Tx Broadcast + Receipt Poll** (BSC 97 & opBNB 5611, 6 live `DeadropEnvelope` txs) | `45–340 ms` single RPC baseline | **BSC 97**: tx `3,368 / 5,701 / 8,268 ms`, receipt `939 / 4,083 / 4,758 ms`<br>**opBNB 5611**: tx `1,733 / 7,853 / 10,581 ms`, receipt `971 / 3,630 / 4,296 ms` | Includes 561 ms Poisson delay + distinct RPC operator; 0 clearnet RPCs |
| **3. BEP-736 `0x71` ML-DSA-65 PQ Deploy + Attest** (BSC 97 Hooke, 2 live txs, ~5.6 KB calldata) | `~120 ms` clearnet baseline | Deploy: `14,610 ms` tx / `1,163 ms` receipt (`963,186` gas)<br>ML-DSA-65 Attest: `9,456 ms` tx / `3,278 ms` receipt (`554,820` gas; `9,000` gas precompile) | 3 distinct Nym exits (DE/CH/AT), 0 clearnet RPCs, 3/3 PASS bypass verdicts |
| **4. Live Block Stream** (`eth_subscribe("newHeads")` WSS, BSC 97) | connect `587 ms` · 1st head `1,221 ms` | connect `3,278 ms` · 1st head `4,218 ms` | Nym heads `[149405167, 149405168]` vs direct `[149405183, 149405184]` |
| **5. BSC Mainnet (56) Read-Only Block Query** (3 samples) | `272 / 578 / 581 ms` | `573 / 914 / 8,614 ms` | Live block `#140277017` verified over Nym (`~1.6×` steady-state) |

### Part 4B — 20-Run Dual-DoH Isolated Subprocess Reliability Benchmark (`benchmark-20.json`)

| Metric | Read (`Quad9 Unfiltered 9.9.9.10`, BSC 97) | Broadcast (`AdGuard Unfiltered 94.140.14.140`, opBNB 5611) | Overall (20 Runs) |
|---|---|---|---|
| **Success Rate** | **10 / 10 (100%)** | **10 / 10 (100%)** | **20 / 20 (100%)** |
| **First-Attempt / Failover** | 7 first-attempt · 2 att=2 · 1 att=3 | 8 first-attempt · 2 att=2 | **15/20 first-attempt (75%) · 5/5 subprocess failover recovered** |
| **Median Tunnel Setup** | `14,426 ms` | `14,279 ms` | `~14.3 s` |
| **Median `mixDNS` / RPC** | `3,641 ms` / `4,354 ms` | `3,913 ms` / `5,236 ms` | `~3.8 s` / `~4.8 s` |
| **Exit Diversity & Bypass** | 10 distinct exits · 10/10 PASS | 10 distinct exits · 10/10 PASS | **20 distinct exit IPs · 18 distinct `/24` subnets · 20/20 PASS** |

---

## Considered & Intentionally Not Done (and Opt-In Hardening Tradeoffs)

1. **Opt-In 2048-Byte JSON-RPC Padding (`--pad-bytes 2048` / `padBytes: 2048`)**: Nym Sphinx packets are already uniform fixed-size on the mixnet wire. Deadrop makes 2048B RFC 8259 whitespace padding **configurable (default on in `deadrop proxy` and `@deadrop/mcp`, opt-in in `createTunnelContext`)** to normalize HTTP request sizes against exit-node / network-path payload-size analysis (large payloads such as 5.6 KB ML-DSA-65 calldata bucket up to the next 2048B multiple). Honest tradeoff: RPC servers still read plaintext JSON content, responses remain unpadded by public RPCs, and padding can split one Sphinx packet into two.
2. **Opt-In Secret-Salted Epoch-Pinned Decoy Rings (`--k-anon 8`)**: Unsalted decoy derivation is trivially invertible by testing each ring member as the target, and unpinned random decoys leak under cross-batch intersection (`Batch_1 ∩ Batch_2`). Deadrop derives decoys with a per-instance 256-bit CSPRNG secret salt pinned per `(chainId, UTC week epoch, targetAddress)` and shuffles execution order via CSPRNG; callers can additionally supply an active-EOA `decoyPool` (without an active pool, synthetic addresses have zero balance/nonce on-chain, so stateful RPC balance heuristics remain an explicitly disclosed limit and on-chain address privacy is orthogonal).
3. **In-Process ESM Query-String WASM Reloads**: `@nymproject/mix-fetch` binds to a bare-specifier `@nymproject/mix-tunnel` singleton and leaves long-lived `wasmtimer` handles on disconnect. Subprocess isolation (Node CLI/Proxy/MCP) and same-origin `/tunnel-frame.html` iframes (browser) guarantee clean state.
4. **Service Worker Caching (`sw.js`)**: Browsers still perform background update checks on navigation while risking stale builds for judges.
5. **Running Live Nym in GitHub Actions CI**: Public mixnet latency and transient IPR churn add flakiness to PR checks; CI runs deterministic unit, proxy, MCP, contract, build, CSP, and remnant audits, while live Nym verification is reproducible on demand via CLI & scripts.

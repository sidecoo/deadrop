# Deadrop — Nym Mixnet Routing Report

**Project**: Deadrop (`@deadrop/nym-transport`, `@deadrop/cli`, `@deadrop/mcp`, `@deadrop/web`, `DeadropEnvelope.sol`, `DeadropPQAttestor.sol`, `docker/airlock`)  
**Target Track**: Nym — Network Privacy for Wallets, Apps and Agents ($10,000)  
**Measurement Dates**: 2026-12-19, 2026-12-23, 2026-12-25, 2026-12-30, 2026-12-31 & 2027-01-01 (UTC) · **Runtime**: Node.js `v24.22.1`  
**Installed Nym SDK Versions** *(auto-read from `node_modules/@nymproject/*/package.json`)*: `@nymproject/mix-fetch@3.1.2`, `@nymproject/mix-tunnel@0.3.7`, `@nymproject/mix-websocket@0.3.7`

---

## Peer-Reviewed Research Motivation

Deadrop's per-account lane partitioning, five-dimension Read/Broadcast separation, disjoint dual-DoH / dual-RPC operators, 2048B request padding, and hardcoded mixnet cover traffic are grounded in peer-reviewed traffic-analysis literature:

1. **Website Fingerprinting on Nym — PoPETs 2026 ([DOI `10.56553/popets-2026-0055`](https://doi.org/10.56553/popets-2026-0055))** *(Jollès, Wicky, Piotrowska, Halpin, Troncoso)*: demonstrates that disabling mixnet cover traffic or exposing multi-request burst patterns undermines anonymity on Nym. Deadrop therefore hardcodes `disableCoverTraffic: false` and `disablePoissonTraffic: false` on every tunnel and collapses multi-token wallet syncs into 1-RTT single-account `Multicall3` calls padded to 2048B buckets *(honest scope: single-RTT Multicall3 reduces burst surface area, not equivalent to constant-rate traffic)*.
2. **TRAP Passive RPC Timing Deanonymization — ACM CCS 2025 / [`arXiv:2508.21440`](https://arxiv.org/abs/2508.21440)** *(Shan Wang, Ming Yang, Yu Liu, Yue Zhang, Shuaiqing Zhang, Zhen Ling, Jiannong Cao, Xinwen Fu — *Time Tells All: Deanonymization of Blockchain RPC Users with Zero Transaction Fee*, extending IEEE INFOCOM 2024)*: demonstrates that correlating encrypted RPC receipt-polling packets against on-chain timestamps deanonymizes single-channel RPC users with **>95% accuracy at zero fee**. Deadrop mitigates this by isolating per-account Broadcast lanes, pre-computing `keccak256(rawTx)` before broadcast so receipt polling never leaks back to Read lanes even on timeout, separating Read and Broadcast across disjoint RPC operators and Nym exits, and applying bounded Poisson broadcast delays.
3. **Encrypted DNS (DoH) Traffic Fingerprinting — NDSS 2020** *(Siby, Juarez, Diaz, Vallina-Rodriguez, Troncoso)* & **USENIX FOCI 2020** *(Bushart & Rossow)*: shows DoH fingerprinting needs **124× less data** than standard HTTPS fingerprinting. Deadrop tunnels RFC 8484 DoH + `mixDNS` inside Nym Sphinx packets and splits DNS across two independent non-Cloudflare operators (**Quad9 Unfiltered `9.9.9.10`** vs **AdGuard Unfiltered `94.140.14.140`**).
4. **Outfox Post-Quantum Mixnet Packet Format — WPES 2025 / [`arXiv:2412.19937`](https://arxiv.org/abs/2412.19937)** *(Rial, Piotrowska, Halpin)* & **Loopix — USENIX Security 2017** *(Piotrowska et al.)*: aligns with Deadrop's BSC Hooke **BEP-736 `0x71` ML-DSA-65** on-chain routing commitment authentication *(honest scope: outer Sphinx/TLS wire primitives track upstream `@nymproject/*` releases)*.

---

## Part 1 — Outbound Flows

Every outbound network flow in Deadrop is inventoried below. **Zero** application-level RPC, DNS, WebSocket, or receipt-polling calls bypass the Nym Mixnet. On all four supported chains (`56`, `97`, `204`, `5611`), Read and Broadcast **primary AND fallback RPC host sets are completely disjoint** (verified by automated unit test in `packages/nym-transport/test/privacy-hardening.test.ts`).

### Interface Permission Matrix

| Surface | BSC Testnet (97) | opBNB Testnet (5611) | BSC Mainnet (56) | opBNB Mainnet (204) |
|---|---|---|---|---|
| Web Console (`/tunnel-frame`) | Read + Dual-Iframe Broadcast | Read + Dual-Iframe Broadcast | Read-Only (incl. 1-RTT Multicall3) | Read-Only (incl. 1-RTT Multicall3) |
| `deadrop proxy` (default) | Read + Broadcast | Read + Broadcast | Read-Only (`eth_sendRawTransaction` refused) | Read-Only (`eth_sendRawTransaction` refused) |
| `deadrop proxy --allow-mainnet-broadcast` | Read + Broadcast | Read + Broadcast | **Explicit opt-in signed rawTx relay (zero keys)** | **Explicit opt-in signed rawTx relay (zero keys)** |
| `deadrop wrap` (`--import register.ts`) | Transparent JSON-RPC → Proxy | Transparent JSON-RPC → Proxy | Read-Only (opt-in flag supported) | Read-Only (opt-in flag supported) |
| `@deadrop/mcp` (5 tools, zero keys) | Read + Broadcast | Read + Broadcast | Read-Only | Read-Only |
| Opt-in Proof Scripts (`mainnet-proof.mjs`, `dual-account-mainnet-usdt.mjs`, `mainnet-v6-multichain-and-8004.mjs`) | — | — | Explicit opt-in isolated proof & ERC-8004 scripts | Explicit opt-in isolated opBNB self-transfer script |

### Outbound Flow Inventory

| Flow | Destination Host / Port | Transport | Route | Context / Enforcement |
|---|---|---|---|---|
| BSC Testnet Read Context RPC (Chain 97) | `https://bsc-testnet-rpc.publicnode.com:443` (fallback `97.rpc.thirdweb.com`) | `mixFetch` (HTTP/TLS over Nym; 2048B pad) | **NYM_MIXNET** | Read context (PublicNode / Thirdweb — **disjoint from Broadcast**); `eth_sendRawTransaction` refused |
| BSC Testnet Broadcast Context RPC (Chain 97) | `https://data-seed-prebsc-1-s1.bnbchain.org:8545` (fallbacks `data-seed-prebsc-2-s1.bnbchain.org:8545`, `bsc-testnet.drpc.org`) | `mixFetch` (HTTP/TLS over Nym; 2048B pad) | **NYM_MIXNET** | Broadcast context (BNB Chain Official / dRPC — **disjoint from Read**); reads refused |
| BSC Testnet Live Block Stream | `wss://bsc-testnet-rpc.publicnode.com:443` | `MixWebSocket` (`eth_subscribe("newHeads")`) | **NYM_MIXNET** | Read context only |
| opBNB Testnet Read Context RPC (Chain 5611) | `https://opbnb-testnet-rpc.bnbchain.org:443` (fallback `opbnb-testnet.drpc.org`) | `mixFetch` (HTTP/TLS over Nym) | **NYM_MIXNET** | Read context (BNB Chain Official / dRPC — **disjoint from Broadcast**) |
| opBNB Testnet Broadcast Context RPC (Chain 5611) | `https://opbnb-testnet-rpc.publicnode.com:443` | `mixFetch` (HTTP/TLS over Nym) | **NYM_MIXNET** | Broadcast context (PublicNode — **disjoint from Read**); deploy, attest, dispatch & receipt polling |
| BSC Mainnet Read Context RPC (Chain 56) | `https://bsc-rpc.publicnode.com:443` (fallback `bsc-dataseed1.defibit.io`) | `mixFetch` (HTTP/TLS over Nym; 2048B pad) | **NYM_MIXNET** | Read / Read-only context (PublicNode / Defibit — **disjoint from Broadcast**); 1-RTT Single-Account `Multicall3` allowed |
| BSC Mainnet Broadcast Context RPC (Chain 56, opt-in) | `https://bsc-dataseed.bnbchain.org:443` (fallback `bsc-dataseed1.ninicoin.io`) | `mixFetch` (HTTP/TLS over Nym; 2048B pad) | **NYM_MIXNET** | Broadcast context (BNB Chain Official / Ninicoin — **disjoint from Read**); requires explicit `--allow-mainnet-broadcast` or `--yes` |
| opBNB Mainnet Read Context RPC (Chain 204) | `https://opbnb-mainnet-rpc.bnbchain.org:443` (fallback `204.rpc.thirdweb.com`) | `mixFetch` (HTTP/TLS over Nym; 2048B pad) | **NYM_MIXNET** | Read / Read-only context (BNB Chain Official / Thirdweb — **disjoint from Broadcast**); 1-RTT Single-Account `Multicall3` allowed |
| opBNB Mainnet Broadcast Context RPC (Chain 204, opt-in) | `https://opbnb-rpc.publicnode.com:443` | `mixFetch` (HTTP/TLS over Nym; 2048B pad) | **NYM_MIXNET** | Broadcast context (PublicNode — **disjoint from Read**); requires explicit `--allow-mainnet-broadcast` (read-only by default) |
| Local Proxy / `deadrop wrap` / MCP Loopback | `http://127.0.0.1:8545` (or `http://deadrop-exit:8545` in `docker/airlock`) | Loopback HTTP JSON-RPC → OS-process Nym workers | **LOCAL_LOOPBACK → NYM_MIXNET** | Per-account Read & Broadcast lanes (`eth_getBalance`/`getTransactionCount`/`getCode`/`getStorageAt`/`getProof`/`call`/`estimateGas`), pre-dispatch txHash receipt pinning, race-safe `assertExitIsolated(requireNodeId: true)` |
| Read / Read-Only Tunnelled DNS | `https://9.9.9.10/dns-query` (**Quad9 Unfiltered**) | RFC 8484 DoH + native `mixDNS` over Nym | **NYM_MIXNET** | Non-Cloudflare, non-ECS, IP-literal TLS SAN verified |
| Broadcast Tunnelled DNS | `https://94.140.14.140/dns-query` (**AdGuard Unfiltered**) | RFC 8484 DoH + native `mixDNS` over Nym | **NYM_MIXNET** | Independent DNS operator from Quad9 and Cloudflare Pages |
| Exit Identity Echo | `https://api.ipify.org:443/?format=json` | `mixFetch` over Nym | **NYM_MIXNET** | Verifies exit IP, `/24` subnet, and validator `node_id` isolation |
| Nym Topology & IPR Discovery (Bootstrap) | `https://validator.nymtech.net:443/api/v1/nym-nodes/described` | Direct HTTPS + OS DNS | **DECLARED_BOOTSTRAP** | Setup phase only; refused once `guard.seal()` runs; **fail-closed** if directory is unavailable |
| Nym Entry Gateway Outer Socket (Bootstrap) | `wss://<verified-nym-gateway>:9001/` | Direct WSS + OS DNS (3-hop Sphinx encrypted) | **DECLARED_BOOTSTRAP** | Directory audit (`2026-12-19T15:00:19Z`): **580/580 (100%)** WSS-enabled entry gateways bind port `9001` |
| Static Web Assets (Browser Console) | `'self'` only (`index.html`, `/tunnel-frame`) | Same-origin HTTPS (0 redirects) | **SAME_ORIGIN** | 0 external CDNs, 0 Google Fonts, 0 analytics, `X-DNS-Prefetch-Control: off` |
| Post-App Measurement Baselines *(audit scripts only)* | `api.ipify.org`, BNB RPC endpoints | Direct HTTPS/WSS in Phase 3 (`baseline`) | **MEASUREMENT_ONLY** | Executed strictly AFTER `app` phase ends in audit scripts (never in wallet/proxy/deploy flows) |

All mixnet tunnels explicitly enforce `forceTls: true`, `disableCoverTraffic: false`, and `disablePoissonTraffic: false`.

---

## Part 2 — Source IP Verification

### Live Direct vs Nym Mixnet Echo Comparison (`routing-report-live.json`)

Measured live by `packages/nym-transport/scripts/routing-report.ts` (direct clearnet echo run strictly in post-app `baseline` phase; raw residential IP immediately masked to `/16` + salted SHA-256 commitment and documented as RFC 5737 `203.0.113.7` in narrative examples):

- **Direct Clearnet Echo (Post-App Baseline)**: `114.36.0.0/16` (salted SHA-256 `bb2e0e94685cd30bd1752b5ce49ee60b0b4b512fceb984e0e1ad5718e1fd11e8`)
- **Nym Mixnet Echo (Workflow Run)**: `185.246.188.216` (`185.246.188.0/24`, `nym-node #3127`)
- **Verified**: `directDiffersFromMixnetExit = true`

### 100%-Nym Real MetaMask v13.61.1 Inside Deadrop OS Airlock BSC Mainnet (56) `0.50 USDT` Proof (`evidence/metamask-sidechannel.json`)

Executed on 2027-01-01 UTC using **unmodified official MetaMask Chrome Extension `v13.61.1`** (zip SHA-256 `8ca334c5d086f2b2…`) inside **Docker Debian Chromium 156** locked in Deadrop's zero-internet `internal: true` OS Airlock (`0` external clearnet packets in `round3.pcap`, `0` non-Nym packets across `108,353` packets in `round3-exit.pcap`), routing strictly through `deadrop proxy --chain 56 --strict --pad-bytes 2048 --allow-mainnet-broadcast`:

| Context & Role | Observed `/24` Subnet | Nym Validator Attribution | DoH Operator | RPC Operator | Verification |
|---|---|---|---|---|---|
| **MetaMask Airlock Read Lanes** (global + per-account `0x7276…8cD8`) | `57.131.13.0/24` · `37.221.208.0/24` · `148.113.203.0/24` | `nym-node #2782` (**IT**) · `nym-node #2785` (**HU**) · `nym-node #3070` (**CA**) | **Quad9 Unfiltered (`9.9.9.10`)** | `bsc-rpc.publicnode.com` | `46 of 46` measure-window reqs `2048B` padded (`51/51` total) |
| **MetaMask Airlock Broadcast Lane** (tx [`0x95a5c14f14fdbd54337ee83e570c5b65c12a0f38ce26b718cc7cd01c282ac6dd`](https://bscscan.com/tx/0x95a5c14f14fdbd54337ee83e570c5b65c12a0f38ce26b718cc7cd01c282ac6dd), block `#142,767,134`, `0.50 USDT`, `29,703` gas, `0.1 gwei`) | `167.104.104.0/24` | `nym-node #2822` (**SE**) | **AdGuard Unfiltered (`94.140.14.140`)** | `bsc-dataseed.bnbchain.org` | `status=0x1` · `distinctReadVsBroadcastVerified=true` · `0` clearnet browser pkts · `0` non-Nym exit pkts |

*BNB Chain MegaFuel Probe*: During the same run, Deadrop probed `https://bsc-megafuel.nodereal.io` (`eth_chainId` → HTTP 200 `0x38`); `pm_isSponsorable` returned HTTP 200 `{"sponsorable": false}` for unauthenticated `0`-gas `0.50 USDT` transfers (partner policy API key `/v1/<API_KEY>` or active Gasless Carnival policy required), so MetaMask executed with standard BNB gas (`0.0000029703 BNB` fee).

### 100%-Nym Live opBNB Mainnet (204) & BSC Mainnet (56) ERC-8004 `#426304` Proof (`evidence/mainnet-v6-multichain-and-8004.json`)

Executed on 2026-12-31 UTC via `deadrop proxy --strict --pad-bytes 2048 --allow-mainnet-broadcast` with `requireNodeId: true`, `exactTwoLanesVerified: true`, and `extraGlobalLaneSpawned: false` on both chains:

| Context & Role | Observed Exit IP | `/24` Subnet | Nym Validator Attribution | DoH Operator | RPC Operator | Padding & Scope |
|---|---|---|---|---|---|---|
| **opBNB Mainnet (204) Read Lane** (`read:acct-1-15657ba8`, 6 reqs) | `202.61.201.53` | `202.61.201.0/24` | `nym-node #2233` (**DE**) | **Quad9 Unfiltered (`9.9.9.10`)** | `opbnb-mainnet-rpc.bnbchain.org` | `11 of 11` `2048B` padded |
| **opBNB Mainnet (204) Broadcast Lane** (tx [`0xc87749497873de5e38b41a017e32475dcef9a944aec97b5a9d033670e2085ff6`](https://opbnbscan.com/tx/0xc87749497873de5e38b41a017e32475dcef9a944aec97b5a9d033670e2085ff6), block `#222,366,622`, `21,000` gas, `0.000000021 BNB`) | `179.48.250.68` | `179.48.250.0/24` | `nym-node #2193` (`nym-jap.turquoiselab.io`; directory `location` unset) | **AdGuard Unfiltered (`94.140.14.140`)** | `opbnb-rpc.publicnode.com` | `status=0x1` · `5` proxy bcast reqs (`4` on final worker) · `extraGlobalLaneSpawned=false` |
| **BSC Mainnet (56) ERC-8004 Read Lane** (`read:acct-1-15657ba8`, 6 reqs) | `209.200.246.179` | `209.200.246.0/24` | `nym-node #1500` (`exit-gatewayfsf.testnet25.capetown`, **CA**) | **Quad9 Unfiltered (`9.9.9.10`)** | `bsc-rpc.publicnode.com` | `8 of 8` `2048B` padded |
| **BSC Mainnet (56) ERC-8004 Broadcast Lane** (official `0x8004A169…a432`, minted **`agentId #426304`**, tx [`0xdff11bc0a1b632a8c7daa87353431e74c7148d433f019d3c98c5dc58005b5557`](https://bscscan.com/tx/0xdff11bc0a1b632a8c7daa87353431e74c7148d433f019d3c98c5dc58005b5557), block `#142,534,169`, `661,510` gas, `0.0000330755 BNB`) | `89.58.14.29` | `89.58.14.0/24` | `nym-node #2679` (`de1.oceanus-nym-vpn-exit.ch`, **DE**) | **AdGuard Unfiltered (`94.140.14.140`)** | `bsc-dataseed.bnbchain.org` | `status=0x1` · `extraGlobalLaneSpawned=false` |

### 100%-Nym 4-Lane Dual-Account BSC Mainnet (56) USDT Proof (`evidence/wallet-mainnet-session.json`)

Executed on 2026-12-31 UTC across **4 pairwise-distinct Nym exits in 4 countries (`US` / `UA` / `FI` / `NL`)** with `exactFourLanesVerified: true`, `distinctExitsVerified: true`, `extraGlobalLaneSpawned: false`, and `14 of 14` `2048B` padded payloads (`0.01 USDT` independent self-transfers `A→A` and `B→B`, zero direct on-chain `A↔B` transfer):

| Account & Lane | Observed Exit IP | `/24` Subnet | Nym Validator Attribution | DoH / RPC Operator | Confirmed Mainnet Tx |
|---|---|---|---|---|---|
| **Account A (`0xD422…700b`) · Read** | `152.53.82.11` | `152.53.82.0/24` | `nym-node #2989` (`gw-us-04.nym.aethergate.org`, **US**) | Quad9 `9.9.9.10` / `bsc-rpc.publicnode.com` | 6 read reqs (incl. `eth_gasPrice` via `X-Deadrop-Account`) |
| **Account A (`0xD422…700b`) · Broadcast** | `185.254.197.159` | `185.254.197.0/24` | `nym-node #3484` (`nym-exit.ua18.bhsysmx.st`, **UA**) | AdGuard `94.140.14.140` / `bsc-dataseed.bnbchain.org` | [`0x5316c3323d66269c8002c8f97d2da9feddd35f204c1eab7f94a43c27aa0e75fb`](https://bscscan.com/tx/0x5316c3323d66269c8002c8f97d2da9feddd35f204c1eab7f94a43c27aa0e75fb) (block `#142,534,666`, `26,891` gas) |
| **Account B (`0x9EbC…80Fd`) · Read** | `185.100.86.109` | `185.100.86.0/24` | `nym-node #2927` (`exit-node.finland-4.nym.cat`, **FI**) | Quad9 `9.9.9.10` / `bsc-rpc.publicnode.com` | 4 read reqs (incl. `eth_gasPrice` via `X-Deadrop-Account`) |
| **Account B (`0x9EbC…80Fd`) · Broadcast** | `185.246.188.205` | `185.246.188.0/24` | `nym-node #3116` (`nym-exit.nl-5.silentriver.foo`, **NL**) | AdGuard `94.140.14.140` / `bsc-dataseed.bnbchain.org` | [`0x18f0702469f5f96b5f2aa22b5cac093ce9f648ad4dd7dbe53e59d032be32c1b4`](https://bscscan.com/tx/0x18f0702469f5f96b5f2aa22b5cac093ce9f648ad4dd7dbe53e59d032be32c1b4) (block `#142,534,794`, `26,891` gas) |

### 100%-Nym Live BSC Mainnet (Chain 56) Five-Dimension Dual-Context Proof (`evidence/mainnet-proof.json`)

Executed on 2026-12-25 UTC on **BNB Smart Chain Mainnet (Chain 56)** with `orchestratorGuardViolations: 0`, `zeroDirectBypassVerified: true`, `2048B` padding, Cover Traffic ON, Poisson ON, and `898 ms` bounded broadcast delay:

| Context & Role | Observed Exit IP | `/24` Subnet | Nym Validator Attribution | DoH Operator | RPC Operator | 3-Phase Bypass |
|---|---|---|---|---|---|---|
| **BSC 56 Read Context** (balance, nonce, gas, block `#141,472,431`, `setupMs: 12,461`, `readMs: 15,732`) | `46.250.242.185` | `46.250.242.0/24` | `nym-node #2578` (`raccoon.jeffrichards.io`, **AU**) | **Quad9 Unfiltered (`9.9.9.10`)** | `bsc-rpc.publicnode.com` | **PASS** (0 bypass) |
| **BSC 56 Broadcast Context** (tx [`0x28c36676088957b47310e9712d0033ea2f9d3374e7e25d2649a7168c7089db90`](https://bscscan.com/tx/0x28c36676088957b47310e9712d0033ea2f9d3374e7e25d2649a7168c7089db90), block `#141,472,498`, `21,000` gas, `0.0000021 BNB`, `broadcastMs: 7,277`, `receiptMs: 1,436`) | `91.226.227.192` | `91.226.227.0/24` | `nym-node #3278` (`node-20.privacymeow.fyi`, **NL**) | **AdGuard Unfiltered (`94.140.14.140`)** | `bsc-dataseed.bnbchain.org` | **PASS** (0 bypass) |

### 100%-Nym Dual-Chain Deployment Isolation Proof (`live-dual-chain-deploy.json`)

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

### Verified On-Chain Execution Summary (14 Live 100%-Nym Transactions, 6 Mainnet Across BSC 56 & opBNB 204, 3× Sourcify `exact_match`)

| Chain | Contract / Proof | Tx Hash(es) & Block | Verification |
|---|---|---|---|
| **BSC Mainnet (56)** | **Real MetaMask `v13.61.1` in OS Airlock · BEP-20 `0.50 USDT`** (`IT #2782` / `HU #2785` / `CA #3070` Read ≠ `SE #2822` Broadcast, `0` clearnet pkts) | [`0x95a5c14f14fdbd54337ee83e570c5b65c12a0f38ce26b718cc7cd01c282ac6dd`](https://bscscan.com/tx/0x95a5c14f14fdbd54337ee83e570c5b65c12a0f38ce26b718cc7cd01c282ac6dd) (block `142767134`, `2027-01-01T14:25:42Z`, `29,703` gas) | Confirmed `status=0x1`, `evidence/metamask-sidechannel.json` |
| **opBNB Mainnet (204)** | **Dual-Context Self-Transfer** (`0 BNB`, `21,000` gas, `0.000000021 BNB`, `DE #2233` ≠ `#2193 nym-jap.turquoiselab.io`) | [`0xc87749497873de5e38b41a017e32475dcef9a944aec97b5a9d033670e2085ff6`](https://opbnbscan.com/tx/0xc87749497873de5e38b41a017e32475dcef9a944aec97b5a9d033670e2085ff6) (block `222366622`, `2026-12-31T09:17:36Z`) | Confirmed `status=0x1`, `evidence/mainnet-v6-multichain-and-8004.json` |
| **BSC Mainnet (56)** | **Official ERC-8004 AgentIdentity `#426304`** (`0x8004A169…a432`, `661,510` gas, `CA #1500` ≠ `DE #2679`) | [`0xdff11bc0a1b632a8c7daa87353431e74c7148d433f019d3c98c5dc58005b5557`](https://bscscan.com/tx/0xdff11bc0a1b632a8c7daa87353431e74c7148d433f019d3c98c5dc58005b5557) (block `142534169`, `2026-12-31T09:17:36Z`) | Confirmed `status=0x1`, `agentId #426304`, `evidence/mainnet-v6-multichain-and-8004.json` |
| **BSC Mainnet (56)** | **4-Lane Dual-Account BEP-20 USDT** (`A→A` + `B→B`, `US #2989` / `UA #3484` / `FI #2927` / `NL #3116`) | Acct A [`0x5316c3323d66269c8002c8f97d2da9feddd35f204c1eab7f94a43c27aa0e75fb`](https://bscscan.com/tx/0x5316c3323d66269c8002c8f97d2da9feddd35f204c1eab7f94a43c27aa0e75fb) (`142534666`) · Acct B [`0x18f0702469f5f96b5f2aa22b5cac093ce9f648ad4dd7dbe53e59d032be32c1b4`](https://bscscan.com/tx/0x18f0702469f5f96b5f2aa22b5cac093ce9f648ad4dd7dbe53e59d032be32c1b4) (`142534794`, `2026-12-31T09:22:17Z`) | Confirmed `status=0x1`, `exactFourLanesVerified=true`, `evidence/wallet-mainnet-session.json` |
| **BSC Mainnet (56)** | **Dual-Context Self-Transfer Proof** (`0 BNB`, `21,000` gas, `0.0000021 BNB`) | [`0x28c36676088957b47310e9712d0033ea2f9d3374e7e25d2649a7168c7089db90`](https://bscscan.com/tx/0x28c36676088957b47310e9712d0033ea2f9d3374e7e25d2649a7168c7089db90) (block `141472498`, `2026-12-25T20:28:19Z`) | Confirmed `status=0x1`, `evidence/mainnet-proof.json` |
| **BSC Testnet (97 · Hooke)** | **`DeadropPQAttestor`** [`0x6Eea3a2a9922c2FeA4E4eb3743Cd1Baf826346De`](https://repo.sourcify.dev/contracts/full_match/97/0x6Eea3a2a9922c2FeA4E4eb3743Cd1Baf826346De/) | Deploy `0x68e7e558...70b6326` (`150177614`) · `attestPostQuantum` `0xdf0588a3...b847d916` (`150177754`, `554,820` gas; `9,000` gas `0x71` precompile) | Sourcify `exact_match` (#63232025) |
| **BSC Testnet (97)** | **`DeadropEnvelope`** [`0x2Fb0fEB00C8B9cC8B65fb794fDb464dF4A764B21`](https://repo.sourcify.dev/contracts/full_match/97/0x2Fb0fEB00C8B9cC8B65fb794fDb464dF4A764B21/) | Deploy `0x3365a228...dec2538` (`149403869`) · Attest `0xdbc179ff...c71a0` (`149404418`) · Dispatch `0xce0d62c3...4401e` (`149404439`) | Sourcify `exact_match` (#62634280) |
| **opBNB Testnet (5611)** | **`DeadropEnvelope`** [`0xD67Efa74d1e3713230c37b77A4AaC78E9be3836B`](https://repo.sourcify.dev/contracts/full_match/5611/0xD67Efa74d1e3713230c37b77A4AaC78E9be3836B/) | Deploy `0x1feb1b70...1a7f2aa` (`235529563`) · Attest `0x892f5b86...ab01b` (`235530598`) · Dispatch `0x04753aa3...6fd71` (`235530623`) | Sourcify `exact_match` (#62634281) |

---

## Part 3 — Bypass Checks & Leak Prevention

### Layer 1: Official Node.js 3-Phase `diagnostics_channel` Bypass Monitor (`bypass-3phase.json`)

Implemented in `packages/nym-transport/src/bypass-monitor.ts` (`net.client.socket` + `udp.socket` on Node `24.22.1`, phases `setup` → `app` → `baseline`).

- **Positive Control** (`deadrop verify-bypass`): **`PASS`** (`0` bypass hosts, real non-empty `baselineHosts: ["api.ipify.org", "bsc-testnet-rpc.publicnode.com"]`, exit `138.226.252.47` `#3397`).
- **Live Remote Negative Control** (`deadrop verify-bypass --negative-live`): **`CAUGHT_FAIL`** (`bypassHosts: ["api.ipify.org", "bsc-testnet-rpc.publicnode.com"]`).
- **Deterministic Offline Negative Control** (`deadrop verify-bypass --negative`): **`CAUGHT_FAIL`** (`bypassHosts: ["127.0.0.1"]`, `udpEventsDuringApp: 1`).

#### Explicitly Disclosed Official Limits of Node `diagnostics_channel` (5/5)
1. Sees new TCP client socket attempts only; idle HTTP Keep-Alive sockets are avoided by running all direct baselines strictly AFTER the app phase.
2. Does not capture OS-level DNS lookups or QUIC/UDP outside `node:dgram` (`udp.socket` is additionally subscribed for `node:dgram` sockets; bootstrap OS DNS is explicitly listed in Part 1).
3. Allows tunnel hosts learned during setup (`validator.nymtech.net` and the active entry gateway); any app request directly to those hosts is disclosed by hand in Part 1.
4. Observes a single Node.js thread; worker threads or child processes maintain separate diagnostics channels.
5. Detection-only (records attempts after they begin); hard blocking enforcement is provided separately by `installNodeGuard()` in Node, `Content-Security-Policy` in browsers, and `docker/airlock/` at the OS/container boundary.

### Layer 2: Browser CSP (`wss://*:9001`) + 9-Vector Guard + Reload-Free `/tunnel-frame` + Native `PerformanceResourceTiming`

- **Tightened CSP** (`apps/web/index.html`, `apps/web/tunnel-frame.html`, `apps/web/public/_headers`): pins `connect-src` to `'self' https://validator.nymtech.net wss://*:9001`, sets `X-DNS-Prefetch-Control: off`, `Referrer-Policy: no-referrer`, keeps `frame-ancestors 'none'` on `/*`, and serves extensionless `/tunnel-frame` directly at HTTP 200 (zero 308 redirects) with `frame-ancestors 'self'`.
- **9-Vector Main-Thread & Iframe Guard**: blocks `fetch`, `XMLHttpRequest`, `WebSocket` (`wss:443` & `ws://`), **Trojan `:9001` unverified hosts** (`syncVerifiedGateways()`), `EventSource`, `navigator.sendBeacon`, `RTCPeerConnection`, `WebTransport`, and **`SharedWorker`**.
- **Parent-Window `PerformanceResourceTiming` Ledger & Live Restore Probe**: live in-page buffer inspects top-level HTTP/fetch entries (scope note: excludes `/tunnel-frame` iframe internals and WebSocket frames); interactive **Test Connection Failure (Fail-Closed)** verifies refusal of clearnet fetch/WSS fallback on simulated cut, and **Restore Route** runs a real isolated `/tunnel-frame` Nym `eth_blockNumber` health probe before reporting recovery.
- **Residual Risk (Honest Disclosure)**: Pinning `wss://*:9001` blocks all clearnet port-443 WebSocket exfiltration even inside unguarded `blob:` Workers; however, an unguarded Worker could still target an arbitrary non-Nym host listening specifically on port `9001`. Main-thread/iframe 9-vector guard and Node guard block arbitrary port-9001 hosts.

### Layer 3: Live Verified 16×4 OS Container Airlock & Independent Resilience Check #17 (`evidence/airlock-escape-audit.json`)

Executed live on 2026-12-30 UTC via `bash docker/airlock/run-escape-matrix.sh` with `tcpdump 4.99.5` attached to Plain Control, Node Guard, and Deadrop Airlock agent & exit namespaces (Offline Signer runs with `network_mode: none` and 0 non-loopback NICs, without `tcpdump` attached):

| Tier | Escape Matrix (16 Probes) | Resilience Check #17 (`iptables DROP :9001`) | Agent Namespace `tcpdump` | Notes |
|---|---:|---|---:|---|
| **1. Plain Container (Control)** | **15 / 16 LEAKED** (`1` IPv4-only `NO_IPV6`) | `N/A (no Nym tunnel)` | **`77` external clearnet pkts** (`169` total; ports `53`, `443`, `8545`, ICMP; `11` destinations) | Proves all probes genuinely emit external clearnet packets |
| **2. In-Process Node Guard** | **7 / 16 LEAKED** (`9` blocked) | `N/A (no Nym tunnel)` | **`37` external clearnet pkts** (`91` total) | Blocks JS `fetch`/`net`/`dgram`/DoH/QUIC/WSS; native `curl`/`python3`/`ping`/`dig`/`worker_threads` escape |
| **3. Deadrop Airlock (`internal: true`, `cap_drop: ALL`)** | **0 / 16 LEAKED** (`16/16` blocked) | **`RECOVERED`** (`0` clearnet pkts, `40s` keepalive → fresh exit) | **`0` clearnet pkts** (`111` internal + `33` blackout pkts) | Live BSC 97 block `#151,451,201` over Nym; unverified Multicall3 refused (`-32010`); `after-tunnel-kill` fail-closed (`0` ext pkts) |
| **4. Offline Signer (`network_mode: none`)** | **0 / 16 LEAKED** (`16/16` blocked) | `N/A (network_mode: none)` | **`0` non-`lo` NICs** *(no `tcpdump` attached)* | Physically incapable of emitting network packets |

- **Independent Resilience Check #17 (`17-silent-tunnel-death`) Blackhole Recovery Timeline** *(not applicable to tiers without a Nym tunnel)*:
  - Before blackout: `deadrop-airlock-exit` served BSC 97 block `#151,451,201` via **`nym-node #2936` (`KR`, `85.155.176.0/24`)**.
  - Blackhole injected (`t=0s`): `iptables -I OUTPUT -p tcp --dport 9001 -j DROP` on `deadrop-airlock-exit`.
  - During blackout (`t=+7s..+59s`): 6 consecutive clearnet escape probes blocked (`0` external packets out of `33` agent namespace packets); at **`t=+59s`**, Deadrop's `40s` keepalive timeout triggered `#recycleWorker` and blocklisted `#2936`.
  - Recovery (`t=+59s..+113s`, `reconnect=54s`): **after lifting the `iptables` blackhole rule and issuing a live RPC**, Deadrop automatically rotated to a fresh exit **`nym-node #2638` (`DE`, `152.53.144.0/24`, distinct country, `/24`, and `node_id`)** and returned live BSC 97 block **`#151,451,476`** (`reconnectionsRecorded: 1`, `verdict: BLOCKED_AND_RECOVERED`).
- **`deadrop-airlock-exit` Packet Accounting (`12,801` total packets)**:
  - Outbound external IPv4: **`5,502`** packets to Nym Entry Gateway `:9001` (`185.100.84.207:9001`) + **`437`** packets to declared bootstrap `validator.nymtech.net:443` (`92.39.63.14:443`) + **`0` non-Nym clearnet packets** (`nonNymClearnetDestinations: {}`).
  - Remaining **`6,862`** packets: inbound return traffic from `:9001`/`:443` to container ephemeral ports on `172.23.0.2` (`~6,751` pkts), internal loopback/airlock bridge JSON-RPC (`127.0.0.1:8545` + `172.22.0.2:8545`, `~102` pkts), and `9` ARP frames — 100% reconciled with zero unclassified external egress.

### Empirical 3-Round Docker Chromium + MetaMask `v13.61.1` `tcpdump` Side-Channel Audit (`evidence/metamask-sidechannel.json`)

> **Keep your MetaMask — run it privately through Deadrop today.**

Changing a browser wallet's custom RPC URL to a local Nym proxy (`http://127.0.0.1:8545`) protects JSON-RPC calls, **but does not stop a browser extension itself from phoning home on clearnet**. Rather than relying on vendor docs alone, Deadrop executed **unmodified official MetaMask Chrome Extension `v13.61.1`** (zip SHA-256 `8ca334c5d086f2b2…`) inside **Docker Debian Chromium 156** across **3 clean two-phase steady-state `tcpdump 4.99.5` capture rounds** (`--phase setup` before `tcpdump` → `--phase measure` inside `tcpdump -s 0`, zero onboarding contamination; reproducible via `bash docker/metamask-audit/run-metamask-audit.sh`):

| Capture Round (`tcpdump 4.99.5`, Identical BSC Mainnet Session + 20 s UI Dwell) | External Domains | External Clearnet Pkts | Clearnet BNB RPC Pkts | Empirical Findings & PCAP SHA-256 |
|---|---:|---:|---:|---|
| **Round 1 · Unmodified Default MetaMask `v13.61.1`** (Direct Clearnet) | **`29`** | **`2,044`** (`587,692 B`) | **`55`** (`bsc-mainnet.infura.io`) | `geolocation.api.cx.metamask.io` (`667`), `api.hyperliquid.xyz` (`460`), `sentry.io` (`166`), `api.segment.io` (`58`), **12 Infura multi-chain RPCs** (`485`), `gateway`/`static`/`authentication`/`push.api.cx.metamask.io`, Google/Chrome (`111`) · `round1.pcap` `af3945c38412ce23…` |
| **Round 2 · MetaMask → `deadrop proxy` + Basic Functionality & MetaMetrics OFF** (Internet Host) | **`13`** (`-55.2%`) | **`506`** (`-75.2%`, `123,661 B`) | **`0`** (`100%` Nym) | `14` measured BSC RPCs over live Nym (`NL #3284` & `SE #2941`, block `#142,766,507`). **Honest residual leaks** bypassing custom RPC despite toggles OFF: `metamask.github.io` (`117`), **7 non-BSC Infura RPCs** (`mainnet`/`base`/`monad`/`polygon`/`arbitrum`/`optimism`/`linea-mainnet.infura.io`, `287`), `accounts.api.cx.metamask.io` (`35`), `user-storage.api.cx.metamask.io` (`2`), 3 Chromium hosts (`65`) · `round2.pcap` `29b8f81adfa24712…` |
| **Round 3 · MetaMask Inside Deadrop OS Airlock (`internal: true`, ONLY `deadrop-exit:8545`)** | **`0`** (`-100%`) | **`0`** (`0 B`) | **`0`** (`100%` Nym) | **`100%` contained**: `30` attempted local DNS domains blocked with `0` packets escaping; `46/46` measure reqs `2048B` padded; **`0` non-Nym exit pkts** across `108,353` exit pkts; **live MetaMask-signed BSC Mainnet `0.50 USDT` tx `0x95a5c1…ac6dd` (`#142,767,134`)** across `IT #2782`/`HU #2785`/`CA #3070` Read ≠ `SE #2822` Broadcast · `round3.pcap` `8d44100b0191c67c…` (exit `5dacf0f6b1a26b9d…`) |

**Hardening Checklist When Pairing MetaMask `v13.61.1` With Deadrop**:
1. Point BNB Chain (`eip155:56`) custom RPC to `http://127.0.0.1:8545` (`deadrop proxy --chain 56 --strict --pad-bytes 2048`, plus `--allow-mainnet-broadcast` to relay signed mainnet transactions) — immediately eliminates 100% of direct clearnet BNB RPC leaks.
2. Disable **Onboarding MetaMetrics** and **Settings → Privacy → Basic Functionality** — empirically cuts external clearnet packets by **75.2%** (`2,044 → 506`), though 13 non-BSC/vendor/browser domains still leak on an open internet host.
3. For **true `0`-packet containment (`506 → 0` pkts)**, run MetaMask inside **Deadrop OS Airlock** (`docker/metamask-audit/`, `internal: true`), or use Deadrop's zero-extension CSP-locked `/tunnel-frame` web console.

---

## Part 4 — Latency & Dual-DoH Measurements

### Empirical DoH Discovery: Quad9 Filtered (`9.9.9.9`) vs Quad9 Unfiltered (`9.9.9.10`)

Direct HTTP/2 RFC 8484 testing against `bsc-testnet-rpc.publicnode.com` showed `9.9.9.9` returns `HTTP 200 · RCODE 3 (NXDOMAIN) · ANCOUNT 0`, whereas **Quad9 Unfiltered (`9.9.9.10`)** and **AdGuard Unfiltered (`94.140.14.140`)** both return `HTTP 200 · RCODE 0 (NOERROR) · ANCOUNT 2`.

### Part 4A — Real BNB Chain Workflows: Direct Clearnet vs Nym Mixnet

| Real Workflow | Direct Clearnet (min / med / max) | Nym Mixnet (min / med / max) | Notes |
|---|---|---|---|
| **1. Account State Read** (`eth_getBalance` + `eth_getTransactionCount`, BSC 97) | `649 / 863 / 1,020 ms` | `1,705 / 1,822 / 9,233 ms` | Steady-state `~1.8 s` (`~2.1×` direct) |
| **2. Signed Tx Broadcast + Receipt** (6 `DeadropEnvelope` txs, BSC 97 & opBNB 5611) | `45–340 ms` RPC baseline | **97**: tx `3,368 / 5,701 / 8,268 ms`, rcpt `939 / 4,083 / 4,758 ms`<br>**5611**: tx `1,733 / 7,853 / 10,581 ms`, rcpt `971 / 3,630 / 4,296 ms` | Includes 561 ms Poisson delay + disjoint RPC operator; 0 clearnet RPCs |
| **3. BEP-736 `0x71` ML-DSA-65 PQ Deploy + Attest** (BSC 97 Hooke, ~5.6 KB calldata) | `~120 ms` baseline | Deploy `14,610 ms` / rcpt `1,163 ms`<br>Attest `9,456 ms` / rcpt `3,278 ms` | 3 countries (DE/CH/AT), `9,000` gas `0x71` precompile, 0 clearnet RPCs |
| **4. Live Block Stream** (`MixWebSocket newHeads`, BSC 97) | connect `587 ms` · 1st head `1,221 ms` | connect `3,278 ms` · 1st head `4,218 ms` | Live `eth_subscribe("newHeads")` over Nym WSS |
| **5. BSC Mainnet (56) Read-Only Block Query** (+ opBNB 204 RO) | `272 / 578 / 581 ms` | `573 / 914 / 8,614 ms` | Live block `#140277017` verified over Nym (`~1.6×` steady-state) |
| **6. BSC Mainnet (56) 5-Dim Dual-Context Self-Transfer** (`0x28c366…db90`) | `~289 ms` baseline | Read `15,732 ms` (AU `#2578`) · Broadcast `7,277 ms` + Receipt `1,436 ms` (NL `#3278`) | Block `#141,472,498`, `0.0000021 BNB`, `898 ms` Poisson delay, `2048B` pad, 0 bypasses |
| **7. opBNB Mainnet (204) Dual-Context Self-Transfer** (`0xc87749…85ff6`) | `~45 ms` baseline | Read `DE #2233` (6 reqs) · Broadcast `#2193` (`nym-jap.turquoiselab.io`, dir `location` unset; 5 proxy bcast reqs, 4 on final worker) via `deadrop proxy` | Block `#222,366,622`, `21,000` gas, `0.000000021 BNB`, `11 of 11` proxy reqs `2048B` padded (`6` Read + `5` Broadcast), `exactTwoLanesVerified=true` |
| **8. BSC Mainnet (56) Official ERC-8004 Register `#426304`** (`0xdff11b…b5557`) | `~289 ms` baseline | Read `CA #1500` (6 reqs) · Broadcast `DE #2679` (2 reqs) via `deadrop proxy` | Block `#142,534,169`, `661,510` gas, `0.0000330755 BNB`, `8 of 8` `2048B` padded, `0x8004A169…a432` |
| **9. 4-Lane Dual-Account BSC Mainnet (56) USDT** (`0x5316c3…e75fb` & `0x18f070…2c1b4`) | `~289 ms` baseline | 4 pairwise-distinct exits: `US #2989` / `UA #3484` / `FI #2927` / `NL #3116` | Blocks `#142,534,666` & `#142,534,794`, `exactFourLanesVerified=true`, `14 of 14` `2048B` padded, `0` A↔B link |
| **10. Real MetaMask `v13.61.1` in OS Airlock · BSC Mainnet `0.50 USDT`** (`0x95a5c1…ac6dd`) | `29` ext domains / `2,044` pkts (Round 1) | **`0` clearnet domains / `0` pkts** in Airlock · Read `IT #2782`/`HU #2785`/`CA #3070` ≠ Broadcast `SE #2822` via `deadrop proxy` | Block `#142,767,134`, `29,703` gas (`0.1 gwei`), `46 of 46` measure reqs `2048B` padded, `0` non-Nym exit pkts (`108,353` exit pkts), MegaFuel probed live (`sponsorable=false`) |

### Part 4B — 2048B Wire-Size Padding Normalization Statistics (`padJsonRpcBody`)

| JSON-RPC Request Type | Unpadded Body Size | Padded Wire Size (`padBytes=2048`) | Bucket Variance |
|---|---:|---:|---|
| `eth_blockNumber` | `56 B` | **`2,048 B`** | `0.00 B` across standard RPC calls |
| `eth_getBalance` | `109 B` | **`2,048 B`** | `0.00 B` across standard RPC calls |
| Single-Account `Multicall3.aggregate3` (BSC 56 portfolio + allowances) | `~1,490 B` | **`2,048 B`** | `0.00 B` across standard RPC calls |
| `eth_sendRawTransaction` (standard 21k transfer / ERC-20 transfer) | `~310–450 B` | **`2,048 B`** | `0.00 B` across standard RPC calls |
| `eth_sendRawTransaction` (BEP-736 ML-DSA-65 ~5.6 KB calldata) | `~5,620 B` | **`6,144 B`** (`3 × 2048B`) | Rounds up deterministically to next 2048B bucket |

*Honest scope*: RPC endpoints still read plaintext JSON content, and public RPC responses remain unpadded.

### Part 4C — 20-Run Dual-DoH Isolated Subprocess Reliability Benchmark (`benchmark-20.json`)

| Metric | Read (`Quad9 9.9.9.10`, BSC 97) | Broadcast (`AdGuard 94.140.14.140`, opBNB 5611) | Overall (20 Runs) |
|---|---|---|---|
| **Success Rate** | **10 / 10 (100%)** | **10 / 10 (100%)** | **20 / 20 (100%)** |
| **First-Attempt / Failover** | 7 first-attempt · 2 att=2 · 1 att=3 | 8 first-attempt · 2 att=2 | **75% first-attempt (15/20) · 25% subprocess failover recovered (5/5)** |
| **Median Tunnel Setup** | `14,426 ms` | `14,279 ms` | `~14.3 s` |
| **Median `mixDNS` / RPC** | `3,641 ms` / `4,354 ms` | `3,913 ms` / `5,236 ms` | `~3.8 s` / `~4.8 s` |
| **Exit Diversity & Bypass** | 10 distinct exits · 10/10 PASS | 10 distinct exits · 10/10 PASS | **20 distinct exit IPs · 18 distinct `/24` subnets · 20/20 PASS** |

### Part 4D — 20-Run Live Browser Dual-Account Split Reliability (`evidence/dual-lane-reliability-20.json`)

Executed on 2027-01-01 UTC in headless Chrome against the built web console (`apps/web/dist`) on **BSC Mainnet (56 RO, `$0` spend)** via `node scripts/reliability-20-dual-lane.mjs --runs 20 --concurrency 2` using `@deadrop/exit-hotswap` (active `ExitGateway` selection from `/api/v1/unstable/nym-nodes/skimmed` + sequential smolmix RPCs + independent 3-exit hot-swap per lane):

- **Pass Rate**: **20 / 20 (100%)** `UNLINKABLE_AT_NETWORK_LAYER` (all pairwise-distinct IP, `/24`, and `node_id`)
- **Multi-Exit Recovery**: **9 / 20** runs automatically recovered via reload-free 2nd/3rd exit hot-swap across BOTH Account A and Account B (zero page reloads)
- **Latency & Diversity**: `34,693 ms` (`34.7 s`) median end-to-end wall time across **31 distinct Nym validator nodes**, **28 distinct `/24` subnets**, and **15 countries**
- **Hygiene**: `0` direct clearnet RPC leaks across all 20 runs (`zeroDirectRpcLeaksAllRuns: true`), `0` console errors (`zeroConsoleErrorsAllRuns: true`)

---

## Upstream Nym Ecosystem Contributions (Submitted 2026-12-30 · Independently Reproduced & Cited in Community Proposal)

Two reproducible upstream technical contributions derived directly from Deadrop's `@nymproject/mix-tunnel@0.3.7` runtime findings were **submitted to `nymtech/nym` on 2026-12-30 UTC** (both issues remain OPEN upstream; documented in [`docs/UPSTREAM-NYM-CONTRIBUTIONS.md`](UPSTREAM-NYM-CONTRIBUTIONS.md)):
1. **Workaround Comment on [`nymtech/nym#7548`](https://github.com/nymtech/nym/issues/7548#issuecomment-8213594680)** (reusable package: [`packages/exit-hotswap/`](../packages/exit-hotswap/)): Throwaway same-origin `/tunnel-frame` iframe + IndexedDB wipe workaround enabling reload-free browser exit rotation and parallel dual-context WASM realms. **Independently reproduced on 2026-12-30 by third-party contributor `@apeirs`** ([`#issuecomment-8214881641`](https://github.com/nymtech/nym/issues/7548#issuecomment-8214881641)): *"10 of 10 switches gave a new exit address without a page reload"* in headless Chrome on the live mixnet (4.5 s median setup) and **5 of 5** using Node.js `worker_threads`. In independent community grant proposal [`forum.nym.com/t/2939`](https://forum.nym.com/t/2939), `@apeirs` cited our `#7548` comment and reduced Milestone 2 from **13,000 to 8,000 NYM** (5,000 NYM saved).
2. **Submitted Issue [`nymtech/nym#7570`](https://github.com/nymtech/nym/issues/7570)**: Minimal Node.js 24 reproduction of `disconnectMixTunnel()` retaining active `wasmtimer` handles blocking clean exit, plus RFC 8484 HTTP/2 verification of Quad9 `9.9.9.9` (`NXDOMAIN`) vs `9.9.9.10` (`NOERROR`) for public RPC domains.

---

## Considered & Intentionally Not Done (and Opt-In Hardening Tradeoffs)

1. **Experimental Decoy Rings Disabled by Default (`--k-anon 0`)**: Decoy rings only wrap `eth_getBalance` and `eth_getTransactionCount` (other wallet calls like `eth_estimateGas` or `balanceOf` still expose the real address, and restarting a proxy rotates the local salt). Deadrop disables decoy rings by default (`kAnon = 0`), marks them experimental opt-in, and relies on **per-account isolated Nym exits** as the primary anti-clustering mechanism.
2. **2048-Byte JSON-RPC Request Padding (`--pad-bytes 2048`)**: Normalizes HTTP request sizes into 2048B buckets; honest tradeoff: RPC servers still see plaintext JSON, responses remain unpadded, and large PQ payloads bucket to `6144B`.
3. **In-Process ESM Query-String WASM Reloads**: `@nymproject/mix-fetch` binds to a `@nymproject/mix-tunnel` singleton and leaves `wasmtimer` handles on disconnect. Subprocess isolation (Node) and `/tunnel-frame` iframes (browser) guarantee clean teardown.
4. **Service Worker Caching (`sw.js`)**: Background update checks break strict zero-request navigation and risk stale judging builds.
5. **Live Nym Runs on Every CI Push**: Public IPR churn adds flakiness; GitHub Actions runs deterministic unit/proxy/wrap/MCP/contract/web/airlock smoke checks while live Nym proofs are reproducible on demand via CLI and `node scripts/verify-submission.mjs`.

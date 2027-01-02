# Deadrop

**Keep your MetaMask — Deadrop routes every BNB Smart Chain and opBNB wallet through its own isolated Nym mixnet exit so RPCs cannot link your accounts.** Empirically audited on Docker Chromium + official MetaMask `v13.61.1` `tcpdump` (`2,044` clearnet pkts / `29` domains → `506` pkts / `0` direct BNB RPC → `0` clearnet pkts in Deadrop Airlock), backed by 14 live 100%-Nym transactions (6 mainnet).

[**Live Demo**](https://deadrop.sidecoo.com) · [**2.5m Video**](https://youtu.be/vtpEr9_wi90) · [**On-Chain Proof**](https://bscscan.com/tx/0x95a5c14f14fdbd54337ee83e570c5b65c12a0f38ce26b718cc7cd01c282ac6dd)

![Deadrop Live Console — 3-Round MetaMask v13.61.1 tcpdump Comparison & Interactive Domain Inspector](docs/media/deadrop-ui.png)

> **Your RPC knows which wallets are yours. Deadrop makes each one a stranger.**  
> Per-account & dual-context Nym mixnet privacy for **BNB Smart Chain (56 / 97)** and **opBNB (204 / 5611)** wallets, apps, and agents.

| Standard Wallet (Clearnet) | Single Nym Tunnel | **Deadrop (Per-Account + 5-Dimension Dual-Context)** |
|---|---|---|
| Wallet A & B → **same real IP** | Wallet A & B → **same Nym exit IP** | Wallet A → **Exit A** · Wallet B → **Exit B** (`≠ IP, /24, verified node_id`) |
| **RPC links both to one user** | **RPC still clusters both wallets** | **5-Dim Unlinkable**: Read ≠ Broadcast exits, dual non-Cloudflare DoH (`9.9.9.10` vs `94.140.14.140`), disjoint RPCs (all 4 chains), `2048B` padding + Poisson anti-TRAP |

> **Independently Verified Upstream (`nymtech/nym#7548`)**: Third-party Nym ecosystem contributor **`@apeirs`** independently reproduced Deadrop's reload-free `/tunnel-frame` exit rotation workaround on the live mixnet — **[10/10 switches in headless Chrome without page reload](https://github.com/nymtech/nym/issues/7548#issuecomment-8214881641)** (4.5 s median setup, 11.3 s first answer) and **5/5 in Node.js `worker_threads`**. Citing our `#7548` comment in independent community grant proposal [`forum.nym.com/t/2939`](https://forum.nym.com/t/2939), `@apeirs` reduced Milestone 2 from **13,000 to 8,000 NYM** (5,000 NYM saved). Reusable helper package: [`packages/exit-hotswap/`](packages/exit-hotswap/) (plus our filed runtime issue [`nymtech/nym#7570`](https://github.com/nymtech/nym/issues/7570)).

**Routing Report**: [`docs/ROUTING-REPORT.md`](docs/ROUTING-REPORT.md) · **Threat Model & Telemetry Audit**: [`THREAT-MODEL.md`](THREAT-MODEL.md) · **Judging Map**: [`docs/JUDGING-MAP.md`](docs/JUDGING-MAP.md)

### Full-Stack Coverage Across All 4 Surfaces (Beyond Single-Surface Tools)

| Surface | Deadrop Mechanism | What Single-Tunnel / Single-App Tools Miss |
|---|---|---|
| **1. Zero-Install Web Console** | Throwaway `/tunnel-frame` WASM realms + strict `wss://*:9001` CSP + 9-vector guard (`deadrop.sidecoo.com`) | Zero APK/extension install; eliminates browser wallet telemetry (`api.cx.metamask.io` / Infura defaults) at the CSP kernel boundary |
| **2. Local Wallet RPC Proxy** | `deadrop proxy` (`http://127.0.0.1:8545`, real **MetaMask `v13.61.1`** / Rabby / Noir Wallet / `cast`) + empirical 3-round `tcpdump` audit | Per-account Read ≠ Broadcast 5-dimension isolation (`≠ IP, /24, node_id, DoH, RPC`), `2048B` padding, Poisson anti-TRAP, pre-dispatch `keccak256(rawTx)` receipt pinning; cuts MetaMask clearnet pkts **-75.2%** (`2,044 → 506`, **`0` direct BNB RPC pkts**) |
| **3. Zero-Code-Change Agent Wrapper & MCP** | `deadrop wrap -- <cmd>` (`register.ts` preload) + official `@bnb-chain/mcp@1.6.2` + zero-key `@deadrop/mcp` | Wraps any unmodified `viem`/`ethers` script or MCP server in 1 command while blocking non-RPC clearnet `fetch()` fail-closed |
| **4. OS Container Airlock (Agents + Real MetaMask)** | `deadrop airlock` Linux Network Namespace (`internal: true`, `cap_drop: ALL`, `network_mode: none` offline signer) + `docker/metamask-audit/` | Kernel-level containment: **Real Chromium + MetaMask `v13.61.1` `tcpdump` (`29 → 13 → 0` domains, `2,044 → 506 → 0` clearnet pkts)** + live MetaMask-signed BSC Mainnet `0.50 USDT` tx (`0x95a5c1…ac6dd`) + `16×4` agent matrix (`0/16` leaks) + Resilience Check #17 `iptables DROP :9001` |

### ~2-Minute Judge Verification Path

| Step | Time | Action | What It Proves |
|---|---:|---|---|
| **1. Independent Cryptographic Verifier** | 5 s | `node scripts/verify-submission.mjs` *(zero `npm install`, Node.js >= 24)* | SHA-256 digests (`evidence/checksums.json`, 1-byte tamper → FAIL), cross-file metric consistency, zero-redirect `/tunnel-frame` HTTP 200 + strict `wss://*:9001` CSP, **14 live 100%-Nym txs** (**6 Mainnet**: real MetaMask `v13.61.1` in OS Airlock `0.50 USDT` `0x95a5c1…ac6dd`, opBNB 204 `0xc87749…85ff6`, BSC 56 ERC-8004 `#426304` `0xdff11b…b5557`, 4-lane Dual-Account BSC 56 USDT `0x5316c3…e75fb` + `0x18f070…2c1b4` across US/UA/FI/NL, & BSC 56 `0x28c366…db90` + 8 Testnet), **3-round Docker Chrome + MetaMask `v13.61.1` `tcpdump` capture (`29 → 13 → 0` domains, `2,044 → 506 → 0` pkts)**, 3× Sourcify `exact_match`, **16×4 Airlock Escape Matrix + Resilience Check #17 (`iptables DROP :9001`)**, `deadrop wrap` & official `@bnb-chain/mcp` over Nym |
| **2. Live Browser Console** | 20–40 s | Open [`https://deadrop.sidecoo.com`](https://deadrop.sidecoo.com) | Pre-displays verified 2026-12-31 US/UA/FI/NL BSC Mainnet proof while running live **Account A vs B Split** (2 parallel `/tunnel-frame` iframes, independent 3-exit hot-swap per lane — **20/20 live Chrome reliability** in [`evidence/dual-lane-reliability-20.json`](evidence/dual-lane-reliability-20.json)), **Test Connection Failure (Fail-Closed)** + live `/tunnel-frame` **Restore Route** probe, **1-RTT Single-Account `Multicall3` Portfolio**, or **One-Click Judge Testnet Send** |
| **3. Zero-Code-Change Agent Wrapper** | ~45–85 s cold *(46 s measured concurrent; 2 live Nym lanes)* | `(cd packages/nym-transport && npm install) && (cd apps/cli && npm install) && node apps/cli/src/main.ts wrap --chain 97 -- node examples/unmodified-viem-agent.mjs` | Installs workspace deps on a fresh clone, warms both isolated Nym read lanes concurrently (~46 s cold measured live; sequential ~75–85 s), wraps an unmodified `viem` script over Nym exits, and blocks direct clearnet `fetch('https://example.com')` fail-closed |
| **4. Routing Report & Upstream Nym** | 10 s | Read [`docs/ROUTING-REPORT.md`](docs/ROUTING-REPORT.md) & [`docs/UPSTREAM-NYM-CONTRIBUTIONS.md`](docs/UPSTREAM-NYM-CONTRIBUTIONS.md) | 4-part Nym checklist, PoPETs 2026 / Outfox / TRAP / DoH foundations, 20-run benchmarks, reusable [`packages/exit-hotswap/`](packages/exit-hotswap/), and **submitted** `nymtech/nym` contributions ([`#7548` workaround](https://github.com/nymtech/nym/issues/7548#issuecomment-8213594680) independently reproduced **10/10** by `@apeirs` in [reply](https://github.com/nymtech/nym/issues/7548#issuecomment-8214881641) & cited in [`forum.nym.com/t/2939`](https://forum.nym.com/t/2939) cutting Milestone 2 from 13,000 → 8,000 NYM + [`#7570`](https://github.com/nymtech/nym/issues/7570)) |

---

## Core Architecture: Per-Account Isolation + Five-Dimension Read/Broadcast Separation

```text
┌──────────────────────────────────────────────────────────────────────────────────┐
│  Context A · Per-Account Read Lanes (OS Process A  or  Browser /tunnel-frame A)  │
│  • Account A ≠ Account B: disjoint Nym exit IP, /24 subnet & verified node_id    │
│  • Covers eth_getBalance, getTransactionCount, getCode, getStorageAt, getProof,  │
│    eth_call, eth_estimateGas & 1-RTT Single-Account Multicall3                   │
│  • DoH: Quad9 Unfiltered (9.9.9.10) — non-Cloudflare, non-ECS                    │
│  • RPC: Disjoint Read operators (BSC 56/97 PublicNode; opBNB 204/5611 BNBChain)  │
│  • Hardening: 2048B fixed-size padding; eth_sendRawTransaction HARD-REFUSED      │
└────────────────────────────────────┬─────────────────────────────────────────────┘
                                     │  nonce / gas / state (offline handoff)
                                     ▼
                         [ Local Offline Signer (RAM) ]
                                     │  signed rawTx (+ optional ML-DSA-65 PQ sig)
                                     ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│  Context B · Per-Sender Broadcast Lanes (OS Process B  or  /tunnel-frame B)      │
│  • Pre-Dispatch TxHash Pinning: keccak256(rawTx) registered BEFORE broadcast     │
│    so receipt polling stays on Broadcast lane even if broadcast times out        │
│  • DoH: AdGuard Unfiltered (94.140.14.140) — independent DNS operator            │
│  • RPC: Completely disjoint primary + fallback Broadcast operators               │
│  • Isolation: atomic ready-time assertExitIsolated(requireNodeId: true)          │
│  • Timing: bounded Poisson broadcast delay + 2048B padded body; reads refused    │
└──────────────────────────────────────────────────────────────────────────────────┘
```

### Peer-Reviewed Research Foundations
- **Website Fingerprinting on Nym — PoPETs 2026 ([DOI `10.56553/popets-2026-0055`](https://doi.org/10.56553/popets-2026-0055))** *(Jollès, Wicky, Piotrowska, Halpin, Troncoso)*: motivates hardcoded `disableCoverTraffic: false` / `disablePoissonTraffic: false` and 1-RTT single-account `Multicall3` burst reduction.
- **TRAP Passive RPC Timing Deanonymization — ACM CCS 2025 / [`arXiv:2508.21440`](https://arxiv.org/abs/2508.21440)** *(Wang et al.)*: motivates per-sender Broadcast receipt pinning, bounded Poisson delays, 2048B request padding, and disjoint Read vs Broadcast exits & RPCs.
- **Encrypted DNS Fingerprinting — NDSS 2020** *(Siby et al.)* & **USENIX FOCI 2020** *(Bushart & Rossow)*: motivates tunnelled RFC 8484 DoH + `mixDNS` split across non-Cloudflare Quad9 Unfiltered (`9.9.9.10`) vs AdGuard Unfiltered (`94.140.14.140`).
- **Outfox Post-Quantum Mixnet Packets — WPES 2025 / [`arXiv:2412.19937`](https://arxiv.org/abs/2412.19937)** *(Rial, Piotrowska, Halpin)*: paired with BSC Hooke **BEP-736 `0x71` ML-DSA-65** on-chain routing commitment authentication.

---

## Verified 100%-Nym On-Chain Proof (14 Live Txs · 6 Mainnet Across BSC 56 & opBNB 204 · 3× Sourcify `exact_match` · 0 Clearnet RPCs)

Every transaction ran with `installNodeGuard()` installed and sealed on both orchestrator (`orchestratorGuardViolations: 0`) and child processes (`PASS` bypass verdict on 100% of runs). *Honest scope*: Deadrop protects network-layer metadata (IP, DNS, timing, RPC/account clustering); on-chain sender/recipient addresses remain public on BNB Chain per Nym track rules.

| Chain | Contract / Proof | Sourcify / Explorer | 100%-Nym Live Txs (Zero Clearnet RPCs) |
|---|---|---|---|
| **BSC Mainnet (56)** | **Real MetaMask `v13.61.1` in OS Airlock · BEP-20 `0.50 USDT`** (`0` clearnet browser pkts, `0` non-Nym exit pkts) | [BscScan Mainnet](https://bscscan.com/tx/0x95a5c14f14fdbd54337ee83e570c5b65c12a0f38ce26b718cc7cd01c282ac6dd) · [`evidence/metamask-sidechannel.json`](evidence/metamask-sidechannel.json) | Tx **`0x95a5c14f14fdbd54337ee83e570c5b65c12a0f38ce26b718cc7cd01c282ac6dd`** (block `#142,767,134`, `29,703` gas, `0.1 gwei`, `status=0x1`) · Signed by unmodified official MetaMask `v13.61.1` inside zero-internet Docker Chromium → `deadrop proxy` · Read `IT #2782` / `HU #2785` / `CA #3070` (Quad9, PublicNode) ≠ Broadcast `SE #2822` (AdGuard, BNB Official) · `46/46` measure requests (`51/51` total proxy payloads) `2048B` padded · MegaFuel live probe (`sponsorable=false` without partner key) |
| **opBNB Mainnet (204)** | **5-Dimension Dual-Context Self-Transfer** (`0 BNB`, `21,000` gas, `0.000000021 BNB` L2 fee) | [opBNBScan](https://opbnbscan.com/tx/0xc87749497873de5e38b41a017e32475dcef9a944aec97b5a9d033670e2085ff6) · [`evidence/mainnet-v6-multichain-and-8004.json`](evidence/mainnet-v6-multichain-and-8004.json) | Tx **`0xc87749497873de5e38b41a017e32475dcef9a944aec97b5a9d033670e2085ff6`** (block `#222,366,622`, `status=0x1`) · Read `DE #2233` (`202.61.201.0/24`, Quad9, `opbnb-mainnet-rpc.bnbchain.org`) ≠ Broadcast `#2193` (`179.48.250.0/24`, `nym-jap.turquoiselab.io`, dir `location` unset, AdGuard, `opbnb-rpc.publicnode.com`) · `11 of 11` proxy-padded reqs (`6` Read + `5` Broadcast; `4` on final Broadcast lane snapshot after 1 retry) · `extraGlobalLaneSpawned: false` |
| **BSC Mainnet (56)** | **Official ERC-8004 AgentIdentity `#426304`**<br>Registry `0x8004A169FB4a3325136EB29fA0ceB6D2e539a432` | [BscScan Mainnet](https://bscscan.com/tx/0xdff11bc0a1b632a8c7daa87353431e74c7148d433f019d3c98c5dc58005b5557) · [`evidence/mainnet-v6-multichain-and-8004.json`](evidence/mainnet-v6-multichain-and-8004.json) | Tx **`0xdff11bc0a1b632a8c7daa87353431e74c7148d433f019d3c98c5dc58005b5557`** (block `#142,534,169`, `661,510` gas, `0.0000330755 BNB`) · Minted **`agentId #426304`** · Read `CA #1500` (`209.200.246.0/24`, Quad9, PublicNode) ≠ Broadcast `DE #2679` (`89.58.14.0/24`, AdGuard, BNB Official) · `8 of 8` `2048B` padded |
| **BSC Mainnet (56)** | **4-Lane Dual-Account BEP-20 USDT (`A→A` + `B→B`)**<br>4 pairwise-distinct exits in 4 countries (`US` / `UA` / `FI` / `NL`) | [Tx A](https://bscscan.com/tx/0x5316c3323d66269c8002c8f97d2da9feddd35f204c1eab7f94a43c27aa0e75fb) · [Tx B](https://bscscan.com/tx/0x18f0702469f5f96b5f2aa22b5cac093ce9f648ad4dd7dbe53e59d032be32c1b4) · [`evidence/wallet-mainnet-session.json`](evidence/wallet-mainnet-session.json) | **Acct A (`0xD422…700b`)**: **`0x5316c3323d66269c8002c8f97d2da9feddd35f204c1eab7f94a43c27aa0e75fb`** (`#142,534,666`, Read `US #2989` ≠ Bcast `UA #3484`)<br>**Acct B (`0x9EbC…80Fd`)**: **`0x18f0702469f5f96b5f2aa22b5cac093ce9f648ad4dd7dbe53e59d032be32c1b4`** (`#142,534,794`, Read `FI #2927` ≠ Bcast `NL #3116`) · `exactFourLanesVerified: true` · `14 of 14` `2048B` padded |
| **BSC Mainnet (56)** | **5-Dimension Dual-Context Self-Transfer Proof** (`0 BNB`, `21,000` gas, `0.0000021 BNB` fee) | [BscScan Mainnet](https://bscscan.com/tx/0x28c36676088957b47310e9712d0033ea2f9d3374e7e25d2649a7168c7089db90) · [`evidence/mainnet-proof.json`](evidence/mainnet-proof.json) | Tx **`0x28c366…db90`** (block `#141,472,498`, `status=0x1`) · Read `AU #2578` (Quad9 + PublicNode) ≠ Broadcast `NL #3278` (AdGuard + BNB Official) · `2048B` pad + `898 ms` jitter · `0` bypasses |
| **BSC Testnet (97 · Hooke)** | **`DeadropPQAttestor.sol`** (BEP-736 `0x71` ML-DSA-65, 9k gas precompile)<br>`0x6Eea3a2a9922c2FeA4E4eb3743Cd1Baf826346De` | [`exact_match` (#63232025)](https://repo.sourcify.dev/contracts/full_match/97/0x6Eea3a2a9922c2FeA4E4eb3743Cd1Baf826346De/) | Deploy `0x68e7e5...70b6326` (exit `#3347 CH`, `963,186` gas)<br>**ML-DSA-65 `attestPostQuantum` `0xdf0588...b847d916`** (exit `#2680 AT`, `554,820` gas, Read preflight `#2734 DE`) |
| **BSC Testnet (97)** | **`DeadropEnvelope.sol`**<br>`0x2Fb0fEB00C8B9cC8B65fb794fDb464dF4A764B21` | [`exact_match` (#62634280)](https://repo.sourcify.dev/contracts/full_match/97/0x2Fb0fEB00C8B9cC8B65fb794fDb464dF4A764B21/) | Deploy `0x3365a2...dec2538` · Attest `0xdbc179...c71a0` · Dispatch `0xce0d62...4401e` |
| **opBNB Testnet (5611)** | **`DeadropEnvelope.sol`**<br>`0xD67Efa74d1e3713230c37b77A4AaC78E9be3836B` | [`exact_match` (#62634281)](https://repo.sourcify.dev/contracts/full_match/5611/0xD67Efa74d1e3713230c37b77A4AaC78E9be3836B/) | Deploy `0x1feb1b...1a7f2aa` · Attest `0x892f5b...ab01b` · Dispatch `0x04753a...6fd71` |

---

## Zero-Modification Wallets, `deadrop wrap`, Official `@bnb-chain/mcp` & 16×4 OS Airlock + Blackhole Resilience

### 1. One-Line Zero-Code-Change Wrapper (`deadrop wrap`) & Official `@bnb-chain/mcp`
Wrap **any unmodified** Node.js script, `viem`/`ethers` agent, or upstream **`@bnb-chain/mcp@1.6.2` (49 tools)** without editing a single line of target code:

```bash
# Unmodified viem script (0 Deadrop imports) -> transparent dual-lane Nym routing + clearnet fetch('https://example.com') BLOCKED
node apps/cli/src/main.ts wrap --chain 97 -- node examples/unmodified-viem-agent.mjs

# Upstream unmodified official @bnb-chain/mcp@1.6.2 over live Deadrop Nym proxy
node examples/official-bnb-chain-mcp/run-over-deadrop.mjs
```
Verified logs: [`evidence/deadrop-wrap-viem.json`](evidence/deadrop-wrap-viem.json) (exits `#2702 SK` & `#2457 KH`, live BSC 97 block `#151,450,679`, `example.com:443` blocked fail-closed) and [`evidence/official-bnb-mcp-over-nym.json`](evidence/official-bnb-mcp-over-nym.json).

### 2. Local Wallet RPC Proxy (`deadrop proxy` — Compatible Targets: MetaMask / Noir Wallet 2.3.0 / Rabby / `cast`)
Point your wallet's custom RPC URL to **`http://127.0.0.1:8545`**:

```bash
# Default (mainnet read-only, --strict, 2048B padding, 40s keepalive + auto-rotate, experimental decoy ring off by default):
node apps/cli/src/main.ts proxy --port 8545 --chain 97 --strict --pad-bytes 2048 --keepalive-ms 40000

# Opt-in BSC Mainnet (56) or opBNB Mainnet (204) signed rawTx relay (zero keys held by proxy; both stay read-only by default):
node apps/cli/src/main.ts proxy --port 8545 --chain 56 --strict --pad-bytes 2048 --allow-mainnet-broadcast

# Dual-account BSC Mainnet USDT independent self-transfer workflow (proven live in evidence/wallet-mainnet-session.json; safe dry-run by default):
node scripts/dual-account-mainnet-usdt.mjs

# Dual-mainnet opBNB (204) self-transfer + BSC (56) ERC-8004 IdentityRegistry workflow (proven live in evidence/mainnet-v6-multichain-and-8004.json; safe dry-run by default):
node scripts/mainnet-v6-multichain-and-8004.mjs --dry-run
```
- **Keep Your MetaMask — Empirical 3-Round Docker Chromium + MetaMask `v13.61.1` `tcpdump` Proof (`evidence/metamask-sidechannel.json`, reproduce via `bash docker/metamask-audit/run-metamask-audit.sh`)**:
  - **Round 1 (Unmodified Default MetaMask `v13.61.1`)**: **`29` external clearnet domains / `2,044` clearnet packets** (`587,692 B`), including `bsc-mainnet.infura.io` (`55`), `geolocation.api.cx.metamask.io` (`667`), `api.hyperliquid.xyz` (`460`), `sentry.io` (`166`), `api.segment.io` (`58`), and **12 Infura multi-chain RPCs**.
  - **Round 2 (MetaMask → `deadrop proxy` + Basic Functionality & MetaMetrics OFF, Internet Host)**: **`13` domains (`-55.2%`) / `506` packets (`-75.2%`)** with **`0` direct clearnet BNB RPC packets** (`14` measured BSC RPCs via Nym `NL #3284` & `SE #2941`), while honestly proving **13 residual domains** (`metamask.github.io`, 7 non-BSC Infura RPCs, `accounts`/`user-storage.api.cx.metamask.io`, 3 Chromium hosts) still bypass custom RPC.
  - **Round 3 (MetaMask Inside Deadrop OS Airlock `internal: true`, ONLY `deadrop-exit:8545`)**: **`0` external domains / `0` clearnet packets (`100%` contained)** (`30` local DNS attempts blocked; `0` non-Nym exit pkts across `108,353` exit pkts; `46/46` measure requests / `51/51` total proxy payloads `2048B` padded) while executing real MetaMask-signed BSC Mainnet `0.50 USDT` tx **`0x95a5c1…ac6dd`** (`#142,767,134`, `IT`/`HU`/`CA` Read ≠ `SE #2822` Broadcast). Full tables in [`THREAT-MODEL.md`](THREAT-MODEL.md#2-empirical-browser-wallet-telemetry-side-channel-audit-3-round-docker-chromium--metamask-v13611-tcpdump) and [`docs/ROUTING-REPORT.md`](docs/ROUTING-REPORT.md).
- **Hardened isolation**: concurrent worker ready-time exit collision re-check + automatic rotation; fail-closed startup if Nym validator directory or `node_id` attribution is missing; orphan-free deduplicated concurrent crash/timeout worker recovery; per-account Read lanes cover `eth_getBalance`, `eth_getTransactionCount`, `eth_getCode` (known public contracts routed to `read:public-contracts` without exhausting account lanes), `eth_getStorageAt`, `eth_getProof`, `eth_call` (blocking multi-account unknown `eth_call` in `--strict`), and `eth_estimateGas`; pre-dispatch `keccak256(rawTx)` receipt pinning guarantees post-timeout receipt queries stay on the Broadcast lane.
- **Resilience (`nymtech/nym#7558` workaround)**: `40s` account-free `eth_chainId` keepalive + automatic worker recycling & exit rotation onto a fresh Nym exit (zero clearnet fallback).
- **Experimental Decoy Rings (`--k-anon 0` by default)**: explicitly opt-in (`--k-anon 8`) and marked experimental since decoy rings wrap balance/nonce only and re-salt per proxy restart.

### 3. Zero-Key Dual-Channel MCP Server (`@deadrop/mcp`)
```bash
DEADROP_CHAIN_ID=97 DEADROP_PAD_BYTES=2048 node apps/mcp/src/main.ts
```
Exposes 5 tools (`deadrop_read_balance`, `deadrop_read_contract`, `deadrop_broadcast_raw_tx`, `deadrop_audit_routing`, `deadrop_verify_isolation`), hard-refuses any `privateKey`/`mnemonic` parameter, and enforces Read/Broadcast + Single-Account `Multicall3` isolation.

### 4. Live-Audited 16-Vector × 4-Tier OS Container Airlock + Resilience Check #17 (`docker/airlock/` + `evidence/airlock-escape-audit.json`)
Reproducible via `bash docker/airlock/run-escape-matrix.sh` with `tcpdump 4.99.5` attached to Plain Control, Node Guard, and Deadrop Airlock agent & exit namespaces (`offlineSigner` uses `network_mode: none` with 0 non-loopback NICs and does not attach `tcpdump`):

| Isolation Tier | Escape Matrix (16 Probes) | Resilience Check #17 (`iptables DROP :9001`) | External Clearnet `tcpdump` Packets | Notes |
|---|---:|---|---:|---|
| **1. Plain Container (Control)** | **15 / 16 LEAKED** (`1` IPv4-only `NO_IPV6`) | `N/A (no Nym tunnel)` | **`77` ext pkts** (`169` total; ports `53`, `443`, `8545`, ICMP) | Proves escape probes genuinely emit external packets |
| **2. In-Process Node Guard (`installNodeGuard`)** | **7 / 16 LEAKED** (`9` blocked) | `N/A (no Nym tunnel)` | **`37` ext pkts** (`91` total) | Blocks JS `fetch`/`net`/`dgram`/DoH/QUIC/WSS; native `curl`/`python3`/`ping`/`dig`/`worker_threads` escape |
| **3. Deadrop Airlock (`internal: true`, `cap_drop: ALL`)** | **0 / 16 LEAKED** (`16/16` blocked) | **`RECOVERED`** (`0` clearnet pkts, `40s` keepalive → fresh exit) | **`0` clearnet pkts** (`111` internal + `33` blackout pkts) | Live BSC 97 `#151,451,201`; **Resilience Check #17**: during `iptables DROP :9001`, `0` clearnet pkts and `40s` keepalive recycled `#2936 KR` at `t=+59s`; **after lifting the `iptables` block and issuing a live RPC**, auto-rotated to fresh exit **`#2638 DE`** in `54s` (`113s` total, block `#151,451,476`); exit capture `12,801` pkts strictly `:9001` (`5,502`) + `validator:443` (`437`), `0` non-Nym clearnet |
| **4. Offline Signer (`network_mode: none`)** | **0 / 16 LEAKED** (`16/16` blocked) | `N/A (network_mode: none)` | **`0` non-lo NICs** *(no `tcpdump` attached)* | Physically incapable of emitting network packets |

---

## Reproducible Verification Commands (`Node.js >= 24`)

Run from repository root (install `packages/nym-transport` first):

```bash
# 0. Zero-dependency end-to-end submission verifier (SHA-256 + consistency + live CSP + 14 txs incl. MetaMask Airlock 0.50 USDT, opBNB 204 & BSC 56 ERC-8004 + 3-round MetaMask tcpdump + 3x Sourcify)
node scripts/verify-submission.mjs

# 0b. @deadrop/exit-hotswap (5 tests: reusable reload-free iframe exit hot-swap & probe-before-forward helper; 20/20 live Chrome verified in evidence/dual-lane-reliability-20.json)
(cd packages/exit-hotswap && npm install && npm run typecheck && npm test)

# 1. @deadrop/nym-transport (76 tests across 9 files, incl. active ExitGateway preferNodeIds, unknown multi-account eth_call block, public-contract lane, register.ts wrap hook & disjoint fallback RPCs)
(cd packages/nym-transport && npm install && npm run typecheck && npm test)

# 2. @deadrop/cli (17 tests across 2 files, incl. 4 P0 isolation counter-example tests, hyper/gateway transport error exit rotation, 3-request concurrent crash/timeout orphan-free recovery & exact 4-lane routing)
(cd apps/cli && npm install && npm run typecheck && npm test)

# 3. @deadrop/mcp (5 tests, incl. requireNodeId fail-closed verification)
(cd apps/mcp && npm install && npm run typecheck && npm test)

# 4. @deadrop/web build + static CSP / zero-external / remnant / AdGuard & Account-A retry audit (11 tests)
(cd apps/web && npm install && npm run typecheck && npm run build && npm test)

# 5. Foundry smart contract suite (12 tests: 7 DeadropEnvelope + 5 DeadropPQAttestor BEP-736)
(cd contracts && forge test -vv)
```

---

## Shared Open-Source Transport Disclosure

Deadrop and our team's sibling Privacy Pools track submission (**Twofold**) share an MIT-licensed transport module developed during this hackathon (starting 2026-12-18). **Deadrop submits exclusively to the Nym track; Twofold submits exclusively to the Privacy Pools track.** Deadrop's distinct work for the Nym track includes: per-account isolated lanes and five-dimension Read vs Broadcast isolation across disjoint primary + fallback RPC operators and distinct DoH operators (`9.9.9.10` vs `94.140.14.140`), fail-closed `node_id` + `/24` race-safe isolation, `deadrop proxy` (with opt-in `--allow-mainnet-broadcast`, pre-dispatch receipt pinning, and deduplicated crash/timeout worker recovery), `deadrop wrap` zero-code-change preload hook (`register.ts`), official `@bnb-chain/mcp` Nym wrapping, `@deadrop/mcp` zero-key dual-channel MCP server, `docker/airlock/` 16×4 OS container airlock with independent `iptables DROP :9001` blackhole recovery, live BSC Mainnet (56) dual-context proof, `DeadropPQAttestor.sol` BEP-736 (`0x71` ML-DSA-65) live 100%-Nym attestation, reload-free `/tunnel-frame` browser execution with live Account A vs B split and 1-RTT `Multicall3` inspector, 3-phase `net.client.socket` bypass verification, 20-run reliability benchmark, submitted upstream `nymtech/nym` contributions (`#7548` independently reproduced 10/10 by `@apeirs` + `#7570`), and the 4-part Routing Report.

## License & Third-Party Dependencies

- **Deadrop**: MIT — see [`LICENSE`](LICENSE).
- **Key Third-Party Licenses**: `@nymproject/mix-fetch` (`3.1.2`), `@nymproject/mix-tunnel` (`0.3.7`), `@nymproject/mix-websocket` (`0.3.7`) — Apache-2.0 / Nym Technologies SA; `@noble/post-quantum` — MIT; `viem` — MIT; `ethers` — MIT; `react` / `vite` — MIT.

---

## Target User & Problem

- **Target users**: Multi-wallet **BNB Smart Chain (56 / 97)** and **opBNB (204 / 5611)** users, treasury/DAO operators, browser-wallet holders (MetaMask / Rabby), and autonomous agents (`viem`, `ethers`, `@bnb-chain/mcp`) querying public RPCs.
- **Problem**: Standard clearnet wallets and single-tunnel VPN/mixnet setups expose every account's origin IP (or shared exit IP), DNS queries, burst timing, and multi-account RPC batches to the same RPC operator—letting a single RPC or passive network observer link separate wallets to one user. Even after setting a custom RPC, unmodified browser wallet extensions continue leaking vendor telemetry and multi-chain RPC traffic over clearnet (`29` domains / `2,044` packets captured on MetaMask `v13.61.1`).
- **Solution**: Per-account isolated Read vs. Broadcast Nym mixnet lanes across five dimensions (`≠` exit IP, `/24` subnet, verified `node_id`, non-Cloudflare DoH, and disjoint RPC operators), delivered across a zero-install web console, local `deadrop proxy`, zero-code-change `deadrop wrap`, zero-key `@deadrop/mcp`, and OS Container Airlock (`0` clearnet packets).

## Known Limitations & Misuse Risks

- **Technical & scope boundaries**:
  - **Network layer only**: Deadrop protects origin IP, DNS, timing, and cross-wallet RPC clustering; on-chain sender/recipient addresses, amounts, and receipts remain public on BNB Chain (shielded pools / PIR are out of scope per Nym track rules).
  - **Residual traffic & colluding adversaries**: A global passive adversary controlling entry and multiple exit nodes, or actively colluding Read and Broadcast RPC operators correlating the same public address, remains out of scope. Account-free metadata calls (`eth_blockNumber`, `eth_chainId`, parameterless `eth_call`) share `read:global`, RPC responses remain unpadded, and initial Nym bootstrap resolves `validator.nymtech.net` plus the entry gateway via OS DNS.
  - **Browser extension side-channels without Airlock**: On an ordinary internet host (`deadrop proxy` + MetaMask privacy toggles OFF), `13` residual non-BSC/vendor domains (`506` packets) still bypass custom RPC; `0` clearnet packets requires Deadrop's OS Airlock or zero-extension `/tunnel-frame` console.
  - **Latency & experimental decoys**: Cold Nym tunnel setup takes ~10–46 s depending on parallel lanes, and optional decoy rings (`--k-anon`, off by default) are experimental (balance/nonce only, re-salted per proxy restart).
- **Honest stance on mixnet misuse risks & contract/client boundaries**:
  - **Dual-use transport risk**: Like Tor or VPNs, a permissionless mixnet proxy can be misused for abusive RPC scraping, spam/phishing broadcast, or bypassing IP-based rate limits. Deadrop does not add censorship backdoors, IP logging, or custodial key collection to the mixnet transport—doing so would invalidate the privacy model for legitimate users.
  - **Explicit client & contract boundaries**: `@deadrop/nym-transport`, `deadrop proxy`, and `@deadrop/mcp` are strictly **non-custodial and zero-key** (hard-refusing `privateKey`/`mnemonic` parameters and wallet signing RPCs). Mainnet broadcast (`56` / `204`) is **read-only by default** and requires explicit opt-in (`--allow-mainnet-broadcast`). On-chain contracts (`DeadropEnvelope.sol` and `DeadropPQAttestor.sol`) are minimal, non-custodial attestation/dispatch contracts holding zero user funds and storing only salted `keccak256` commitments and public-key hashes—keeping transaction validity, gas payment, and abuse/rate-limit enforcement at the standard BNB Chain protocol and RPC operator boundary.

## Next Milestone

1. **Publish `@deadrop/exit-hotswap` to npm (`v0.1.x`)**: Release [`packages/exit-hotswap/`](packages/exit-hotswap/) with typed builds, probe-before-forward health checks, and IndexedDB cleanup for any browser app built on `@nymproject/mix-tunnel`.
2. **Advance upstream `nymtech/nym` PRs**: Follow up on [`nymtech/nym#7548`](https://github.com/nymtech/nym/issues/7548) (contributing documentation and PRs for reload-free exit rotation / in-realm teardown alongside `@apeirs`'s effort) and [`nymtech/nym#7570`](https://github.com/nymtech/nym/issues/7570) (upstream `wasmtimer` cleanup on `disconnectMixTunnel()` in Node.js 24).
3. **Production wallet & mainnet UX**: Ship turnkey `deadrop airlock --metamask` desktop profiles, wire partner-key BNB Chain MegaFuel gasless sponsorship once provisioned, and track mainnet activation of BEP-736 (`0x71` ML-DSA-65) beyond Hooke testnet.

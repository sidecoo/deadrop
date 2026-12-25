# Deadrop

**Dual-Context, Post-Quantum-Attested Nym Mixnet Transport for BNB Smart Chain & opBNB**  
Built for **BNB Chain Privacy Hackathon — Track: Nym (Network Privacy for Wallets, Apps and Agents)**.

> **When you check your balance and when you send a transaction, the network sees two strangers.**  
> Deadrop splits BNB Chain & opBNB wallet reads and transaction broadcasts across separate Nym mixnet exits, separate DNS resolvers, and separate RPC providers — directly in your browser, local wallet proxy, or zero-internet container.

**One-Command Judge Verification (Zero `npm install`, Node >= 22):**
```bash
node scripts/verify-submission.mjs
```

Deadrop ships:
- **Live Web Console (`https://deadrop.sidecoo.com`)**: zero-external-asset browser console with **reload-free isolated Nym WASM iframes** (`/tunnel-frame.html`, solving `nymtech/nym#7548` exit hot-swapping), strict `wss://*:9001` CSP + **9-vector** main-thread guard (with `syncVerifiedGateways` Trojan `:9001` pinning & `SharedWorker` blocking), honest 4-chain live Nym audit (`BSC 97/56 RO` + `opBNB 5611/204 RO`), interactive **16×4 Escape Control Matrix**, and 4-part Routing Report.
- **Demo Video (`https://youtu.be/JQ-FSk4iGnQ`)**: end-to-end walkthrough of reload-free 4-chain Nym mixnet routing, 16×4 Docker `tcpdump` airlock escape matrix, live BSC Mainnet (Chain 56) dual-context self-transfer proof, BEP-736 `0x71` ML-DSA-65 attestation, `deadrop proxy`, and `@deadrop/mcp`.
- **`@deadrop/nym-transport`**: drop-in EIP-1193 / `viem` / `ethers v6` transport SDK covering **BSC 97/56** & **opBNB 5611/204 RO**, five-dimension Read vs Broadcast isolation, ordered multi-operator RPC fallbacks, single-RTT Single-Account `Multicall3` BEP-20 reads, optional 2048B fixed-size JSON-RPC padding, Epoch-Pinned Pure-EOA `k`-Anonymous Decoy Rings, and strict Cross-Account `Multicall3` anti-clustering.
- **`deadrop proxy` (`@deadrop/cli`)**: zero-modification local JSON-RPC proxy (`http://127.0.0.1:8545`) for **Noir Wallet 2.3.0**, **MetaMask**, **Rabby**, and Foundry `cast` — per-account isolated Read lanes, isolated Broadcast tunnel, **40-second keepalive heartbeat + dead-tunnel auto-reconnect & exit rotation** (defending against `nymtech/nym#7558` >60s idle drops), `--strict` Single-Account vs Cross-Account `Multicall3` enforcement, `k`-anon decoy rings, 2048B padding, plus `deadrop send` and opt-in `deadrop mainnet-proof --yes`.
- **`@deadrop/mcp` + Verified `docker/airlock/` 16×4 Escape Matrix**: zero-key, dual-channel isolated **Model Context Protocol (MCP)** server (5 tools across BSC 97/56 + opBNB 5611/204 RO), plus live-audited **`docker/airlock/`** 16-vector × 4-tier controlled `tcpdump 4.99.5` experiment (**Plain Control `15/16` leaked [77 ext pkts]** → **In-Process Node Guard `7/16` leaked [37 ext pkts]** → **Deadrop Airlock `0/16` leaked [0 clearnet pkts]** → **Offline Signer `0/16` leaked [0 NICs]**, live BSC 97 block `#150,595,418`, exit capture `8,113` pkts strictly `:9001` + `validator.nymtech.net:443` in [`evidence/airlock-escape-audit.json`](evidence/airlock-escape-audit.json)) and deterministic Ubuntu CI fail-closed Docker smoke job.
- **`DeadropEnvelope.sol` + `DeadropPQAttestor.sol` + Live BSC Mainnet Proof**: salted-commitment dual-chain anchor (`97` + `5611`), **BSC Hooke BEP-736 (`0x71` ML-DSA-65, 9,000 gas)** post-quantum routing attestation verifier, and a **live BSC Mainnet (Chain 56) 5-dimension dual-context Nym self-transfer** ([`0x28c366…db90`](https://bscscan.com/tx/0x28c36676088957b47310e9712d0033ea2f9d3374e7e25d2649a7168c7089db90), block `#141,472,498`, Read `AU #2578` vs Broadcast `NL #3278`, `0.0000021 BNB`, `21/21` `verify-submission.mjs` PASS) — **9 live 100%-Nym on-chain txs** with zero clearnet RPCs and 3× Sourcify `exact_match`.

---

## Why Dual-Context Isolation? (Peer-Reviewed Foundations)

Single-tunnel TLS or single-exit mixnet routing hides a client's IP from one hop, yet leaves RPC and DNS metadata exposed to timing and sequence correlation:

1. **TRAP Passive RPC Timing Deanonymization — ACM CCS 2025 / [`arXiv:2508.21440`](https://arxiv.org/abs/2508.21440)** *(Shan Wang, Ming Yang, Yu Liu, Yue Zhang, Shuaiqing Zhang, Zhen Ling, Jiannong Cao, Xinwen Fu)*: proves a passive network observer (IXP / border router) correlating on-chain confirmation timestamps with encrypted RPC receipt-query packets deanonymizes blockchain RPC users with **>95% accuracy at zero transaction fee** (extending their IEEE INFOCOM 2024 study). Deadrop mitigates TRAP by separating Read and Broadcast across distinct Nym exits, distinct RPC operators, per-account Broadcast lanes (keeping receipt polling on the same Broadcast lane rather than merging across accounts), bounded Poisson broadcast delays, and uniform 2048B RPC padding.
2. **Encrypted DNS (DoH) Traffic Fingerprinting — NDSS 2020** *(Sandra Siby, Marc Juarez, Claudia Diaz, Narseo Vallina-Rodriguez, Carmela Troncoso — *Encrypted DNS ⇒ Privacy? A Traffic Analysis Perspective*)* & **USENIX FOCI 2020** *(Jonas Bushart & Christian Rossow — *Padding Ain't Enough*)*: demonstrates DoH traffic analysis requires **124× less data** than standard HTTPS fingerprinting and that RFC 7830/8467 padding alone fails against sequence timing. Deadrop tunnels RFC 8484 DoH + `mixDNS` inside Nym Sphinx packets and splits DNS across two independent non-Cloudflare operators (**Quad9 Unfiltered `9.9.9.10`** vs **AdGuard Unfiltered `94.140.14.140`**).
3. **Loopix & Nym Mixnet Cryptography — USENIX Security 2017** *(Piotrowska et al., *The Loopix Anonymity System*)* & **Nym Whitepaper (2021)** *(Díaz, Halpin, Kiayias)*: Deadrop hardcodes `forceTls: true`, `disableCoverTraffic: false`, and `disablePoissonTraffic: false` on every tunnel.

---

## Five-Dimension Read vs Broadcast Isolation

```text
┌──────────────────────────────────────────────────────────────────────────────────┐
│  Context A · Read / Sync (OS Process A  or  Browser Iframe A  or  Per-Acct Lane) │
│  • DoH: Quad9 Unfiltered (9.9.9.10) — non-Cloudflare, non-ECS                    │
│  • RPC: PublicNode (BSC 97) / BNB Chain Official (opBNB 5611)                    │
│  • Transports: mixFetch + mixDNS + MixWebSocket (newHeads)                       │
│  • Hardening: Epoch-Pinned Pure-EOA k-Anon Decoy Ring + 2048B Fixed-Size Padding │
│  • Policy: eth_sendRawTransaction HARD-REFUSED; --strict blocks Multicall3       │
└────────────────────────────────────┬─────────────────────────────────────────────┘
                                     │  nonce / gas / state (offline handoff)
                                     ▼
                         [ Local Offline Signer (RAM) ]
                                     │  signed rawTx (+ optional ML-DSA-65 PQ sig)
                                     ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│  Context B · Broadcast (OS Process B  or  Browser Iframe B)                      │
│  • DoH: AdGuard Unfiltered (94.140.14.140) — distinct DNS operator               │
│  • RPC: BNB Chain Official (BSC 97) / PublicNode (opBNB 5611) — DISTINCT         │
│  • Isolation: assertExitIsolated() enforces distinct IP, /24, & node_id          │
│  • Timing: bounded Poisson broadcast delay + 2048B bucketed RPC body             │
│  • Policy: balance/nonce/eth_call HARD-REFUSED; receipts polled strictly over Nym│
└──────────────────────────────────────────────────────────────────────────────────┘
```

---

## Verified 100%-Nym Dual-Chain & BEP-736 Post-Quantum On-Chain Proof (Zero Clearnet RPCs)

Every contract deployment, attestation, dispatch, ML-DSA-65 verification, and receipt poll ran with `installNodeGuard()` installed and sealed on **both** the orchestrator (`orchestratorGuardViolations: 0`) and every child process (`PASS` bypass verdict on 100% of runs). No plaintext exit `node_id`s or IPs are stored on-chain; salts, canonical preimages, and full FIPS 204 ML-DSA-65 public keys/signatures are published in `evidence/` and `packages/nym-transport/results/` for independent recomputation.

| Chain | Contract / Proof | Sourcify / Explorer | 100%-Nym Live Txs (Zero Clearnet RPCs) |
|---|---|---|---|
| **BSC Mainnet (56)** | **Opt-In 5-Dimension Dual-Context Self-Transfer Proof** (`0 BNB` value, `21,000` gas, `0.0000021 BNB` fee) | [BscScan Mainnet](https://bscscan.com/tx/0x28c36676088957b47310e9712d0033ea2f9d3374e7e25d2649a7168c7089db90) · [`evidence/mainnet-proof.json`](evidence/mainnet-proof.json) | Tx **`0x28c366…db90`** (block `#141,472,498`, `status=0x1`) · Read: Quad9 + `publicnode` via exit `#2578 AU` (`46.250.242.185`) · Broadcast: AdGuard + `bnbchain` via exit `#3278 NL` (`91.226.227.192`) · 2048B pad + `898ms` jitter · `0` bypasses |
| **BSC Testnet (97 · Hooke)** | **`DeadropPQAttestor.sol`** (BEP-736 `0x71` ML-DSA-65, 9k gas)<br>`0x6Eea3a2a9922c2FeA4E4eb3743Cd1Baf826346De` | [`exact_match` (#63232025)](https://repo.sourcify.dev/contracts/full_match/97/0x6Eea3a2a9922c2FeA4E4eb3743Cd1Baf826346De/) | Deploy `0x68e7e5...70b6326` (exit `#3347 CH`, `963,186` gas)<br>**ML-DSA-65 `attestPostQuantum` `0xdf0588...b847d916`** (exit `#2680 AT`, `554,820` gas, 3 logs incl. `DeadropEnvelope.RoutingAttested`, Read preflight exit `#2734 DE`) |
| **BSC Testnet (97)** | **`DeadropEnvelope.sol`**<br>`0x2Fb0fEB00C8B9cC8B65fb794fDb464dF4A764B21` | [`exact_match` (#62634280)](https://repo.sourcify.dev/contracts/full_match/97/0x2Fb0fEB00C8B9cC8B65fb794fDb464dF4A764B21/) | Deploy `0x3365a2...dec2538` · Attest `0xdbc179...c71a0` · Dispatch `0xce0d62...4401e` |
| **opBNB Testnet (5611)** | **`DeadropEnvelope.sol`**<br>`0xD67Efa74d1e3713230c37b77A4AaC78E9be3836B` | [`exact_match` (#62634281)](https://repo.sourcify.dev/contracts/full_match/5611/0xD67Efa74d1e3713230c37b77A4AaC78E9be3836B/) | Deploy `0x1feb1b...1a7f2aa` · Attest `0x892f5b...ab01b` · Dispatch `0x04753a...6fd71` |

Full verifiable BEP-736 proof JSON (1,952B FIPS 204 public key, 32B domain-separated digest, 3,309B signature, 3-country exit isolation proof DE/CH/AT): [`evidence/live-pq-attest-bsc97.json`](evidence/live-pq-attest-bsc97.json). *Honest scope*: `DeadropPQAttestor` verifies on-chain via native Hooke precompile `0x71` (9,000 gas) that the reporter's registered ML-DSA-65 key signed the salted routing commitments and forwards the anchor to `DeadropEnvelope`; it is a post-quantum signature-bound public commitment anchor, not a trustless zero-knowledge proof of off-chain network routing.

### Highlights from [`docs/ROUTING-REPORT.md`](docs/ROUTING-REPORT.md)
- **Live Direct vs Nym Echo**: Direct post-app echo (`114.36.0.0/16`, salted SHA-256 committed) strictly differs from Nym exit (`185.246.188.216`, `nym-node #3127`).
- **Official Node 3-Phase Bypass Verification**: Positive control **`PASS`** (0 bypass hosts, real non-empty `baselineHosts: ["api.ipify.org", "bsc-testnet-rpc.publicnode.com"]`) + Live Remote Negative Control **`CAUGHT_FAIL`** (guard off → caught real `api.ipify.org` & `bsc-testnet-rpc.publicnode.com`).
- **20-Run Dual-DoH Reliability Benchmark**: **20/20 (100%)** success (15 first-attempt + 5 subprocess IPR failover), **20 distinct exit IPs** across **18 distinct `/24` subnets**, **20/20 PASS**.

#### Real Workflow Latency: Direct Clearnet vs Nym Mixnet

| Workflow | Direct Clearnet (Median) | Nym Mixnet (Median) | Overhead / Notes |
|---|---:|---:|---|
| **1. Account State Read** (BSC 97 balance + nonce) | `0.86 s` (`863 ms`) | `1.82 s` (`1,822 ms`) | `~2.1×` steady-state over Nym |
| **2. Signed Tx Broadcast + Receipt** (BSC 97 & opBNB 5611) | `0.05–0.34 s` RPC baseline | `5.70 s` (97) / `7.85 s` (5611) | Includes `561 ms` Poisson delay + distinct RPC operator; `8` live txs, 0 clearnet RPCs |
| **3. Live Block Stream** (`MixWebSocket newHeads`, BSC 97) | `1.22 s` (1st head) | `4.22 s` (1st head) | Live `eth_subscribe("newHeads")` over Nym WSS |
| **4. BSC Mainnet (56) Read-Only Block Query** | `0.58 s` (`578 ms`) | `0.91 s` (`914 ms`) | `~1.6×` steady-state over Nym |

---

## Zero-Modification Wallets, AI Agents & OS Airlock

### 1. Local Wallet RPC Proxy (`deadrop proxy` — Noir Wallet 2.3.0 / MetaMask / Rabby / `cast`)
Point any existing BNB wallet's custom RPC URL to **`http://127.0.0.1:8545`**:

```bash
node apps/cli/src/main.ts proxy --port 8545 --chain 97 --strict --k-anon 8 --pad-bytes 2048 --keepalive-ms 40000
```
- Separate isolated Nym OS-process Read lanes per account (`Quad9 9.9.9.10` + Read RPC) + per-account Broadcast lanes (`AdGuard 94.140.14.140` + Broadcast RPC + Poisson delay; receipt polling for locally broadcast txs stays on that exact Broadcast lane).
- **Resilience (`nymtech/nym#7558`)**: sends an account-free `eth_chainId` keepalive every 40s (`--keepalive-ms 40000`) and automatically recycles dead/timed-out tunnels onto a fresh rotated Nym exit (never falling back to clearnet).
- Hardened local HTTP surface: anti-DNS-rebinding `Host` header check, extension/loopback-only CORS (no wildcard `*`), and redacted `/health` (never exposes wallet addresses or exit IPs).
- `--strict` allows verified **single-account `Multicall3`** (`0xcA11...CA11`) BEP-20/native reads (collapsing N reads into 1 RTT on that account's isolated Read lane) while hard-blocking **cross-account `Multicall3`**, unverified/nested multicalls, cross-account batches, mixed read+broadcast batches, mainnet (`56` / `204`) broadcasts, and key-bearing methods (`eth_accounts`, `personal_sign`).
- `--k-anon 8` wraps `eth_getBalance`/`eth_getTransactionCount` in a **secret-salted** Epoch-Pinned Decoy Ring (resistant to ring inversion and within-epoch `Batch_1 ∩ Batch_2` intersection; supports caller-supplied active-EOA `decoyPool` for stateful indistinguishability).
- `--pad-bytes 2048` normalizes outgoing JSON-RPC request payloads to exact 2048-byte buckets.

### 2. Zero-Key Dual-Channel MCP Server (`@deadrop/mcp`)
```bash
DEADROP_CHAIN_ID=97 DEADROP_PAD_BYTES=2048 node apps/mcp/src/main.ts
```
Exposes 5 tools over stdio MCP (`deadrop_read_balance`, `deadrop_read_contract`, `deadrop_broadcast_raw_tx`, `deadrop_audit_routing`, `deadrop_verify_isolation`), hard-rejects any `privateKey`/`mnemonic` parameter, enforces Read vs Broadcast isolation, and enforces strict Multicall3 protection.

### 3. Live-Audited 16-Vector × 4-Mode OS Container Airlock (`docker/airlock/` + `evidence/airlock-escape-audit.json`)
For untrusted AI agents or multi-language subprocesses (`curl`, Python, raw TCP/UDP/DNS/QUIC, ICMP, `worker_threads`) that can bypass an in-process Node guard, [`docker/airlock/`](docker/airlock/README.md) runs a 16-vector controlled `tcpdump 4.99.5` experiment (`bash docker/airlock/run-escape-matrix.sh`):

| Isolation Tier | Leaked Vectors | External Clearnet `tcpdump` Packets | Notes |
|---|---:|---:|---|
| **1. Plain Container (Control)** | **15 / 16 LEAKED** (`1` IPv4-only `NO_IPV6`) | **`77` ext pkts** (`171` total; ports `53`, `443`, `8545`, ICMP) | Proves all probes genuinely emit external traffic |
| **2. In-Process Node Guard (`installNodeGuard`)** | **7 / 16 LEAKED** (`9` blocked) | **`37` ext pkts** (`88` total) | Blocks JS `fetch`/`net`/`dgram`/DoH/QUIC/WSS; native `curl`/`python3`/`ping`/`dig`/`worker_threads` escape |
| **3. Deadrop Airlock (`internal: true`, `cap_drop: ALL`)** | **0 / 16 LEAKED** (`16/16` blocked) | **`0` clearnet pkts** (`110` internal pkts) | Live BSC 97 block `#150,595,418` over Nym; `after-tunnel-kill` fail-closed (`0` ext pkts); exit capture `8,113` pkts strictly `:9001` + `validator.nymtech.net:443` |
| **4. Offline Signer (`network_mode: none`)** | **0 / 16 LEAKED** (`16/16` blocked) | **`0` pkts** (`0` non-loopback NICs) | Physically incapable of emitting network packets |

### 4. Drop-In EIP-1193 SDK (`viem` & `ethers v6`) & Agent One-Liner
```ts
import { createPublicClient, custom } from 'viem';
import { bscTestnet } from 'viem/chains';
import { createTunnelContext, createNymProvider } from './packages/nym-transport/src/index.ts';

const readCtx = createTunnelContext({ role: 'read', padBytes: 2048 });
await readCtx.ready();
const client = createPublicClient({
  chain: bscTestnet,
  transport: custom(createNymProvider({ chainId: 97, context: readCtx })),
});
const blockNumber = await client.getBlockNumber();
await readCtx.close(true);
```

```bash
# Single-command agent transfer (Read over Nym -> Offline Sign -> Isolated Broadcast + Receipt over Nym)
DEADROP_TESTNET_PK=0x... node apps/cli/src/main.ts send --chain 97 --to 0x000000000000000000000000000000000000dEaD --value 0.00005

# Opt-in BSC Mainnet (56) 0-value self-transfer proof over dual-context Nym (dry-run without --yes; proxy/MCP stay mainnet read-only)
node scripts/mainnet-proof.mjs
DEADROP_MAINNET_PK=0x... node scripts/mainnet-proof.mjs --yes
```

---

## Prerequisites & Reproducible Verification Commands

- **Node.js**: `>= 24.2` (required for native `.ts` execution and `net.client.socket` diagnostics channel)
- **Foundry (`forge`)**: optional, for Solidity contract tests
- **Install Order**: Always install `packages/nym-transport` first (CLI, MCP, and web import it from the monorepo).

Run all commands from the **repository root**:

```bash
# 1. Install & test @deadrop/nym-transport (72 tests across 8 files)
(cd packages/nym-transport && npm install && npm run typecheck && npm test)

# 2. Install & test @deadrop/cli (8 tests incl. deadrop proxy, opBNB 204 RO, Single-Account Multicall3)
(cd apps/cli && npm install && npm run typecheck && npm test)
node apps/cli/src/main.ts verify-bypass                  # Positive control (live Nym + real baseline)
node apps/cli/src/main.ts verify-bypass --negative-live  # Real remote negative control (guard off -> CAUGHT_FAIL)
node apps/cli/src/main.ts dual-check                     # Isolated Read + Broadcast dual-context check

# 3. Install & test @deadrop/mcp (5 tests covering 5 zero-key dual-isolated MCP tools + opBNB 204 RO)
(cd apps/mcp && npm install && npm run typecheck && npm test)

# 4. Install, build & audit the zero-external-asset web console (8 tests incl. dual-iframe /tunnel-frame.html)
(cd apps/web && npm install && npm run typecheck && npm run build && npm test)

# 5. Run Foundry smart contract tests (12 tests: 7 DeadropEnvelope + 5 DeadropPQAttestor BEP-736)
(cd contracts && forge test -vv)
```

---

## Shared Open-Source Transport Disclosure

Deadrop and our team's sibling Privacy Pools track submission (**Twofold**) share an MIT-licensed transport module developed during this hackathon (starting 2026-12-18). **Deadrop submits exclusively to the Nym track; Twofold submits exclusively to the Privacy Pools track.** Deadrop's distinct work for the Nym track includes: five-dimension Read vs Broadcast isolation (distinct OS processes / browser iframes, distinct `/24` & `node_id`, distinct DoH operators `9.9.9.10` vs `94.140.14.140`, distinct BNB RPC operators, and enforced `dapp`-mode role separation), `deadrop proxy` local wallet RPC proxy (per-account Read lanes, `--strict` Multicall3 blocker, Epoch-Pinned Pure-EOA `k`-Anonymous Decoy Rings, 2048B padding), `@deadrop/mcp` zero-key dual-channel MCP server, optional `docker/airlock/` OS-level container airlock, `DeadropPQAttestor.sol` BEP-736 (`0x71` ML-DSA-65) live 100%-Nym post-quantum routing attestation, dual-iframe browser execution, official 3-phase `net.client.socket` bypass verification with live remote negative control, 20-run reliability benchmark, and the 4-part Routing Report.

## License & Third-Party Dependencies

- **Deadrop**: MIT — see [`LICENSE`](LICENSE).
- **Key Third-Party Licenses**: `@nymproject/mix-fetch` (`3.1.2`), `@nymproject/mix-tunnel` (`0.3.7`), `@nymproject/mix-websocket` (`0.3.7`) — Apache-2.0 / Nym Technologies SA; `@noble/post-quantum` — MIT; `viem` — MIT; `ethers` — MIT; `react` / `vite` — MIT.

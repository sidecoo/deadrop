# Deadrop

**Dual-Context, Post-Quantum-Attested Nym Mixnet Transport for BNB Smart Chain & opBNB**  
Built for **BNB Chain Privacy Hackathon — Track: Nym (Network Privacy for Wallets, Apps and Agents)**.

> **The read/write split layer for BNB wallets, dApps & autonomous agents: the session that queries your balance and nonce, and the session that broadcasts your signed transaction, appear on the network as two unrelated strangers — and on BSC Testnet Hooke, its routing commitments are attested with native BEP-736 (`0x71` ML-DSA-65) post-quantum signatures over 100% Nym.**

Deadrop ships:
- **Live Web Console (`https://deadrop.sidecoo.com`)**: zero-external-asset browser console with **two isolated same-origin Nym WASM iframes** (`/tunnel-frame.html`), strict `wss://*:9001` CSP, live 4-chain browser audit (`BSC 97/56 RO` + `opBNB 5611/204 RO`), and interactive 4-part Routing Report.
- **Demo Video (`https://youtu.be/ixIzvJrNHV0`)**: end-to-end walkthrough of dual-context Nym mixnet routing, BEP-736 `0x71` ML-DSA-65 attestation, `deadrop proxy`, `@deadrop/mcp`, and OS container airlock verification.
- **`@deadrop/nym-transport`**: drop-in EIP-1193 / `viem` / `ethers v6` transport SDK covering **BSC 97/56 RO** & **opBNB 5611/204 RO**, five-dimension Read vs Broadcast isolation, single-RTT Single-Account `Multicall3` BEP-20 balance/allowance reads (`readAccountPortfolioOverNym`), optional 2048B fixed-size JSON-RPC padding, Epoch-Pinned Pure-EOA `k`-Anonymous Decoy Rings, and strict Cross-Account `Multicall3` anti-clustering.
- **`deadrop proxy` (`@deadrop/cli`)**: zero-modification local JSON-RPC proxy (`http://127.0.0.1:8545`) for **Noir Wallet 2.3.0**, **MetaMask**, **Rabby**, and Foundry `cast` — per-account isolated Read lanes, isolated Broadcast tunnel, `--strict` Single-Account `Multicall3` allow vs Cross-Account `Multicall3` block, `k`-anon decoy rings, 2048B padding, plus single-command `deadrop send`.
- **`@deadrop/mcp` + Verified `docker/airlock/`**: zero-key, dual-channel isolated **Model Context Protocol (MCP)** server (5 tools across BSC 97/56 + opBNB 5611/204 RO), plus live-audited **`docker/airlock/`** OS-level no-route container airlock (`11/11` agent + `11/11` offline signer PASS, dual-namespace `tcpdump`: `117` agent pkts / `0` clearnet egress, `10,515` exit pkts strictly `:9001` + `validator.nymtech.net:443` in [`evidence/airlock-escape-audit.json`](evidence/airlock-escape-audit.json)).
- **`DeadropEnvelope.sol` + `DeadropPQAttestor.sol`**: salted-commitment dual-chain anchor (`97` + `5611`) and **BSC Hooke BEP-736 (`0x71` ML-DSA-65, 9,000 gas)** post-quantum routing attestation verifier — **8 live 100%-Nym on-chain txs** with zero clearnet RPCs and 3× Sourcify `exact_match`.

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

| Chain | Contract | Sourcify Verification | 100%-Nym Live Txs (Zero Clearnet RPCs) |
|---|---|---|---|
| **BSC Testnet (97 · Hooke)** | **`DeadropPQAttestor.sol`** (BEP-736 `0x71` ML-DSA-65, 9k gas)<br>`0x6Eea3a2a9922c2FeA4E4eb3743Cd1Baf826346De` | [`exact_match` (#63232025)](https://repo.sourcify.dev/contracts/full_match/97/0x6Eea3a2a9922c2FeA4E4eb3743Cd1Baf826346De/) | Deploy `0x68e7e5...70b6326` (exit `#3347 CH`, `963,186` gas)<br>**ML-DSA-65 `attestPostQuantum` `0xdf0588...b847d916`** (exit `#2680 AT`, `554,820` gas, 3 logs incl. `DeadropEnvelope.RoutingAttested`, Read preflight exit `#2734 DE`) |
| **BSC Testnet (97)** | **`DeadropEnvelope.sol`**<br>`0x2Fb0fEB00C8B9cC8B65fb794fDb464dF4A764B21` | [`exact_match` (#62634280)](https://repo.sourcify.dev/contracts/full_match/97/0x2Fb0fEB00C8B9cC8B65fb794fDb464dF4A764B21/) | Deploy `0x3365a2...dec2538` · Attest `0xdbc179...c71a0` · Dispatch `0xce0d62...4401e` |
| **opBNB Testnet (5611)** | **`DeadropEnvelope.sol`**<br>`0xD67Efa74d1e3713230c37b77A4AaC78E9be3836B` | [`exact_match` (#62634281)](https://repo.sourcify.dev/contracts/full_match/5611/0xD67Efa74d1e3713230c37b77A4AaC78E9be3836B/) | Deploy `0x1feb1b...1a7f2aa` · Attest `0x892f5b...ab01b` · Dispatch `0x04753a...6fd71` |

Full verifiable BEP-736 proof JSON (1,952B FIPS 204 public key, 32B domain-separated digest, 3,309B signature, 3-country exit isolation proof DE/CH/AT): [`evidence/live-pq-attest-bsc97.json`](evidence/live-pq-attest-bsc97.json). *Honest scope*: `DeadropPQAttestor` verifies on-chain via native Hooke precompile `0x71` (9,000 gas) that the reporter's registered ML-DSA-65 key signed the salted routing commitments and forwards the anchor to `DeadropEnvelope`; it is a post-quantum signature-bound public commitment anchor, not a trustless zero-knowledge proof of off-chain network routing.

### Highlights from [`docs/ROUTING-REPORT.md`](docs/ROUTING-REPORT.md)
- **Live Direct vs Nym Echo**: Direct post-app echo (`114.36.0.0/16`, salted SHA-256 committed) strictly differs from Nym exit (`185.246.188.216`, `nym-node #3127`).
- **Official Node 3-Phase Bypass Verification**: Positive control **`PASS`** (0 bypass hosts, real non-empty `baselineHosts: ["api.ipify.org", "bsc-testnet-rpc.publicnode.com"]`) + Live Remote Negative Control **`CAUGHT_FAIL`** (guard off → caught real `api.ipify.org` & `bsc-testnet-rpc.publicnode.com`).
- **4 Real Workflows Direct vs Nym**: Account Read (`1.8 s` vs `0.86 s`), Signed Tx Broadcast + Receipt (`8` live txs across chains `97` & `5611`, incl. BEP-736 `0x71`), `MixWebSocket newHeads` (`4.2 s` vs `1.2 s`), and BSC Mainnet `56` Read-Only (`0.91 s` vs `0.58 s`).
- **20-Run Dual-DoH Reliability Benchmark**: **20/20 (100%)** success (15 first-attempt + 5 subprocess IPR failover), **20 distinct exit IPs** across **18 distinct `/24` subnets**, **20/20 PASS**.

---

## Zero-Modification Wallets, AI Agents & OS Airlock

### 1. Local Wallet RPC Proxy (`deadrop proxy` — Noir Wallet 2.3.0 / MetaMask / Rabby / `cast`)
Point any existing BNB wallet's custom RPC URL to **`http://127.0.0.1:8545`**:

```bash
node apps/cli/src/main.ts proxy --port 8545 --chain 97 --strict --k-anon 8 --pad-bytes 2048
```
- Separate isolated Nym OS-process Read lanes per account (`Quad9 9.9.9.10` + Read RPC) + per-account Broadcast lanes (`AdGuard 94.140.14.140` + Broadcast RPC + Poisson delay; receipt polling for locally broadcast txs stays on that exact Broadcast lane).
- Hardened local HTTP surface: anti-DNS-rebinding `Host` header check, extension/loopback-only CORS (no wildcard `*`), and redacted `/health` (never exposes wallet addresses or exit IPs).
- `--strict` allows verified **single-account `Multicall3`** (`0xcA11...CA11`) BEP-20/native reads (collapsing N reads into 1 RTT on that account's isolated Read lane) while hard-blocking **cross-account `Multicall3`**, unverified/nested multicalls, cross-account batches, mixed read+broadcast batches, mainnet (`56` / `204`) broadcasts, and key-bearing methods (`eth_accounts`, `personal_sign`).
- `--k-anon 8` wraps `eth_getBalance`/`eth_getTransactionCount` in a **secret-salted** Epoch-Pinned Decoy Ring (resistant to ring inversion and within-epoch `Batch_1 ∩ Batch_2` intersection; supports caller-supplied active-EOA `decoyPool` for stateful indistinguishability).
- `--pad-bytes 2048` normalizes outgoing JSON-RPC request payloads to exact 2048-byte buckets.

### 2. Zero-Key Dual-Channel MCP Server (`@deadrop/mcp`)
```bash
DEADROP_CHAIN_ID=97 DEADROP_PAD_BYTES=2048 node apps/mcp/src/main.ts
```
Exposes 5 tools over stdio MCP (`deadrop_read_balance`, `deadrop_read_contract`, `deadrop_broadcast_raw_tx`, `deadrop_audit_routing`, `deadrop_verify_isolation`), hard-rejects any `privateKey`/`mnemonic` parameter, enforces Read vs Broadcast isolation, and enforces strict Multicall3 protection.

### 3. Live-Audited Tier-3 OS Container Airlock (`docker/airlock/` + `evidence/airlock-escape-audit.json`)
For untrusted AI agents or multi-language subprocesses (`curl`, Python, Go, raw UDP) that could bypass an in-process Node guard, [`docker/airlock/`](docker/airlock/README.md) isolates the agent inside a zero-default-route Docker network (`internal: true`) — plus an offline signer profile (`network_mode: none`) — verified live with dual-namespace `tcpdump 4.99.5`: **11/11 agent PASS** (`117` packets, `0` clearnet IPv4/IPv6 egress), **11/11 offline signer PASS**, live BSC 97 block `#150,385,223` returned over Nym, and **`10,515` exit packets strictly to Nym gateway `:9001` + `validator.nymtech.net:443`** (`0` non-Nym clearnet packets; full audit JSON in [`evidence/airlock-escape-audit.json`](evidence/airlock-escape-audit.json)).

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

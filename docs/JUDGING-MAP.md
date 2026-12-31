# Deadrop — Nym Track Judging Map

Direct evidence index mapping every criterion of **Nym — Network Privacy for Wallets, Apps and Agents ($10,000)** to exact files, deployed contracts, SHA-256 verified artifacts, and reproducible commands.

**One-Command Verification (Zero `npm install`, Node >= 22):**
```bash
node scripts/verify-submission.mjs
```

## 1. Network Privacy Coverage (30%)

| Requirement | Deadrop Implementation | Verification / File |
|---|---|---|
| Per-Account Exit Isolation (Account A ≠ Account B on RPC) | Separate OS worker processes (`deadrop proxy`) and parallel `/tunnel-frame` browser iframes enforce disjoint IP, `/24`, and verified `node_id` across `eth_getBalance`, `eth_getTransactionCount`, `eth_getCode`, `eth_getStorageAt`, `eth_getProof`, `eth_call`, `eth_estimateGas` | `apps/cli/src/proxy.ts`, `packages/nym-transport/src/privacy-hardening.ts`, `apps/web/src/components/RpcPerspectivePanel.tsx` |
| Race-Safe, Fail-Closed Isolation & Pre-Dispatch Receipt Pinning | Concurrent worker startups re-verify `assertExitIsolated(..., { requireNodeId: true })` atomically at ready time and rotate on collision; missing validator directory/`node_id` fails closed; broadcast `keccak256(rawTx)` is registered BEFORE dispatch so post-timeout receipt polls stay on the Broadcast lane | `apps/cli/src/proxy.ts`, `apps/cli/src/proxy-worker.ts`, `packages/nym-transport/src/exit-isolation.ts`, `apps/cli/test/proxy.test.ts` (4 P0 regression counter-example tests) |
| Full Tri-Transport over Nym (`mixFetch` + `mixDNS` + `MixWebSocket`) + Mandatory Cover Traffic | Wraps `@nymproject/mix-fetch@3.1.2`, `@nymproject/mix-tunnel@0.3.7`, `@nymproject/mix-websocket@3.1.2/0.3.7` with hardcoded `forceTls: true`, `disableCoverTraffic: false`, `disablePoissonTraffic: false` | `packages/nym-transport/src/backend.ts`, `packages/nym-transport/test/context.test.ts` |
| Five-Dimension Dual-Context Isolation (Read ≠ Broadcast) + Disjoint Fallback RPCs | Distinct OS process/iframe, distinct `/24` & `node_id`, distinct non-Cloudflare DoH (`9.9.9.10` vs `94.140.14.140`), **completely disjoint primary + fallback RPC operators** across chains 56/97/5611, bounded Poisson broadcast delay, and 2048B request padding | `packages/nym-transport/src/provider.ts`, `egress.ts`, `evidence/mainnet-proof.json`, `results/live-dual-chain-deploy.json` |
| 3-Tier Leak Prevention + Live 16×4 `tcpdump` Airlock & Independent Blackhole Recovery | Tier 1: Browser **9-vector** guard (`syncVerifiedGateways()` + `SharedWorker`) + `wss://*:9001` CSP + parent-window `PerformanceResourceTiming` ledger + live `/tunnel-frame` Restore Route probe; Tier 2: `installNodeGuard()` + `deadrop wrap` + 3-phase bypass monitor; Tier 3: live 16×4 `docker/airlock/` (`15/16` Plain → `7/16` Node Guard → **`0/16` Deadrop Airlock** [`0` clearnet pkts, `12,801` exit pkts strictly `:9001` + `validator:443`] → `0/16` Offline Signer [`0` non-lo NICs, no `tcpdump`]), plus independent Resilience Check #17 `iptables DROP :9001` (`N/A` on non-Nym tiers; `RECOVERED` on Airlock `#2936 KR → #2638 DE` in `113s` after lifting block with `0` clearnet leaks) | `packages/nym-transport/src/guard-node.ts`, `guard-browser.ts`, `docker/airlock/run-escape-matrix.sh`, `evidence/airlock-escape-audit.json` |

## 2. Routing Report & Verification Quality (25%)

| Requirement | Deadrop Implementation | Verification / File |
|---|---|---|
| 4-Part Official Nym Routing Report + Peer-Reviewed Citations | Covers all 4 parts + BSC Mainnet (56) proof + 2048B padding table + packet accounting, citing **PoPETs 2026 (`10.56553/popets-2026-0055`)**, **Outfox WPES 2025 (`arXiv:2412.19937`)**, **TRAP ACM CCS 2025 (`arXiv:2508.21440`)**, and **NDSS 2020 (DoH)** | `docs/ROUTING-REPORT.md`, `packages/nym-transport/results/routing-report-live.json` |
| Cryptographic SHA-256 & Cross-File Consistency Verifier | Zero-dependency `scripts/verify-submission.mjs` checks every evidence file against `evidence/checksums.json` (1-byte tamper → FAIL), enforces cross-file metric consistency, verifies zero-redirect `/tunnel-frame` HTTP 200, all 9 live txs, and 3× Sourcify | `scripts/verify-submission.mjs`, `evidence/checksums.json` |
| Official Node `net.client.socket` 3-Phase Bypass + `blob:` Worker CSP | Positive control `PASS` (`baselineHosts` non-empty) + Live Remote Negative Control `CAUGHT_FAIL` + all 5 official limits + live `blob:` Worker CSP probe (`csp-probe.invalid`) | `packages/nym-transport/src/bypass-monitor.ts`, `results/bypass-3phase.json`, `apps/web/src/lib/nym-bridge.ts` |
| 20-Run Subprocess Reliability Benchmark & Submitted Upstream Nym Contributions | 20/20 (100%) isolated runs (75% first-attempt + 25% failover), 20 distinct exits, 18 `/24`s, 20/20 PASS; plus **submitted** `nymtech/nym` contributions: [`#7548` comment](https://github.com/nymtech/nym/issues/7548#issuecomment-8213594680) independently verified **10/10** by `@apeirs` ([reply](https://github.com/nymtech/nym/issues/7548#issuecomment-8214881641)) + [`#7570`](https://github.com/nymtech/nym/issues/7570) | `packages/nym-transport/results/benchmark-20.json`, `docs/UPSTREAM-NYM-CONTRIBUTIONS.md` |

## 3. End-to-End BNB Chain Execution (25%)

| Requirement | Deadrop Implementation | Verification / File |
|---|---|---|
| Live BSC Mainnet (Chain 56) Five-Dimension Dual-Context Tx | Confirmed live tx `0x28c36676088957b47310e9712d0033ea2f9d3374e7e25d2649a7168c7089db90` (block `#141,472,498`, `0.0000021 BNB`), Read `AU #2578` / Quad9 / PublicNode vs Broadcast `NL #3278` / AdGuard / BNB Official, `898 ms` Poisson delay, `2048B` pad, `0` bypasses; plus dry-run-verified dual-account USDT script | `evidence/mainnet-proof.json`, `scripts/mainnet-proof.mjs`, `scripts/dual-account-mainnet-usdt.mjs` |
| BEP-736 `0x71` Post-Quantum Attestation (`DeadropPQAttestor.sol`) over 100% Nym | Calls BSC Hooke native **`0x71` ML-DSA-65** precompile (`9,000` gas, 1,952B pk + 3,309B sig) and forwards to `DeadropEnvelope`; deployed (`0x6Eea3a2a...46De`, Sourcify `#63232025`) & verified live (`0xdf0588...b847d916`, `554,820` gas) across DE/CH/AT exits with 0 clearnet RPCs | `contracts/src/DeadropPQAttestor.sol`, `contracts/test/DeadropPQAttestor.t.sol`, `evidence/live-pq-attest-bsc97.json` |
| Salted-Commitment Dual-Chain Anchor (`DeadropEnvelope.sol`) | 100%-Nym deployed & exercised on **BSC Testnet (97)** (`0x2Fb0fEB0...4B21`, Sourcify `#62634280`) and **opBNB Testnet (5611)** (`0xD67Efa74...836B`, Sourcify `#62634281`) — total **9 live 100%-Nym txs**; Foundry `forge test` 12/12 PASS | `contracts/src/DeadropEnvelope.sol`, `packages/nym-transport/results/live-dual-chain-deploy.json` |
| Interactive Front-Row Browser Execution | Parallel Account A vs B `/tunnel-frame` split, 1-RTT Single-Account `Multicall3` BSC 56/opBNB 204 portfolio & PancakeSwap V2 quote, Test Connection Failure (Fail-Closed), and One-Click Judge Testnet Send (auto-switching public Chain-97 keys) | `apps/web/src/components/RpcPerspectivePanel.tsx`, `PortfolioInspectorPanel.tsx`, `LiveAuditPanel.tsx`, `apps/web/src/tunnel-frame.ts` |

## 4. BNB Stack Fit & Developer Ergonomics (20%)

| Requirement | Deadrop Implementation | Verification / File |
|---|---|---|
| One-Line Zero-Code-Change Wrapper (`deadrop wrap`) + Official `@bnb-chain/mcp` over Nym | `deadrop wrap -- <cmd>` injects `packages/nym-transport/src/register.ts` via `NODE_OPTIONS=--import=...`, transparently routing unmodified `viem` scripts and upstream `@bnb-chain/mcp@1.6.2` (49 tools) through dual-context Nym proxy while blocking non-RPC clearnet fetch fail-closed | `packages/nym-transport/src/register.ts`, `examples/unmodified-viem-agent.mjs`, `examples/official-bnb-chain-mcp/`, `evidence/deadrop-wrap-viem.json`, `evidence/official-bnb-mcp-over-nym.json` |
| Zero-Modification Local Wallet Proxy (`deadrop proxy`) + Opt-In Mainnet Broadcast | Drop-in `http://127.0.0.1:8545` proxy for MetaMask / Noir Wallet 2.3.0 / Rabby / `cast` across BSC 56/97 + opBNB 204/5611, 40s keepalive + auto-rotate, opt-in `--allow-mainnet-broadcast` (Chain 56 only), Single-Account `Multicall3` allow vs Cross-Account `Multicall3` block | `apps/cli/src/proxy.ts`, `packages/nym-transport/src/bnb-stack.ts`, `apps/cli/test/proxy.test.ts` |
| Zero-Key Dual-Channel Agent MCP (`@deadrop/mcp`) + EIP-1193 (`viem` & `ethers v6`) | 5-tool zero-key stdio MCP server refusing `privateKey`/`mnemonic` args, plus drop-in EIP-1193 provider tested on both `viem` and `ethers v6` `BrowserProvider` | `apps/mcp/src/server.ts`, `packages/nym-transport/src/provider.ts`, `apps/mcp/test/mcp.test.ts` |
| Deterministic CI | GitHub Actions running `@deadrop/nym-transport`, `@deadrop/cli`, `@deadrop/mcp`, `@deadrop/web` build + static dist/CSP/remnant audit, Foundry tests, Ubuntu Docker airlock smoke, and `verify-submission.mjs --offline` | `.github/workflows/ci.yml` |

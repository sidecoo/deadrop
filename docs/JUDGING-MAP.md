# Deadrop — Nym Track Judging Map

Direct evidence index mapping every criterion of **Nym — Network Privacy for Wallets, Apps and Agents ($10,000)** to exact files, deployed contracts, and reproducible commands.

## 1. Network Privacy Coverage (30%)

| Requirement | Deadrop Implementation | Verification / File |
|---|---|---|
| Full Tri-Transport over Nym (`mixFetch` + `mixDNS` + `MixWebSocket`) | `createNymBackend()` wraps `@nymproject/mix-fetch@3.1.2`, `@nymproject/mix-tunnel@0.3.7`, `@nymproject/mix-websocket@0.3.7` | `packages/nym-transport/src/backend.ts` |
| Explicit Cover Traffic, Poisson Sending & TLS | `forceTls: true`, `disableCoverTraffic: false`, `disablePoissonTraffic: false` hardcoded and unit-tested | `packages/nym-transport/src/backend.ts`, `packages/nym-transport/test/context.test.ts` |
| Five-Dimension Dual-Context Isolation (Read ≠ Broadcast) | Distinct OS processes / browser iframes, distinct `clientId`, distinct `/24` & `node_id` (`assertExitIsolated`), **distinct DoH operators (`9.9.9.10` vs `94.140.14.140`)**, **distinct BNB RPC operators (PublicNode vs BNB Chain Official)**, and `dapp`-mode role refusal on BOTH sides | `packages/nym-transport/src/egress.ts`, `provider.ts`, `exit-isolation.ts`, `results/live-dual-chain-deploy.json` |
| Anti-Clustering & Size-Fingerprinting Hardening (N1) | Optional **2048B fixed-size JSON-RPC padding**, **Epoch-Pinned Pure-EOA `k`-Anonymous Decoy Rings** (defeats `Batch_1 ∩ Batch_2`), per-account Read lanes, and `--strict` **Single-Account `Multicall3` allow vs Cross-Account `Multicall3` hard-block** | `packages/nym-transport/src/privacy-hardening.ts`, `bnb-stack.ts`, `test/privacy-hardening.test.ts`, `apps/cli/src/proxy.ts` |
| 3-Tier Leak Prevention + Live `tcpdump` Airlock Capture | Tier 1: Browser 7-vector guard + `wss://*:9001` CSP; Tier 2: Orchestrator + child `installNodeGuard()` + 3-phase bypass monitor; Tier 3: live-executed `docker/airlock/` (`11/11` agent + `11/11` offline signer, `117` agent pkts / `0` clearnet, `10,515` exit pkts strictly `:9001` + `validator.nymtech.net:443`) | `packages/nym-transport/src/guard-node.ts`, `guard-browser.ts`, `apps/web/index.html`, `docker/airlock/`, `evidence/airlock-escape-audit.json` |

## 2. Routing Report & Verification Quality (25%)

| Requirement | Deadrop Implementation | Verification / File |
|---|---|---|
| 4-Part Official Nym Routing Report Checklist + Academic Citations | Part 1 Outbound Flows, Part 2 Live Direct vs Mixnet Echo Comparison (masked `/16` + salted SHA-256), Part 3 3-Layer Bypass Checks, Part 4 Real BNB Workflows + 20-Run Benchmark, grounded in **ACM CCS 2025 / `arXiv:2508.21440` (TRAP)** and **NDSS 2020 (DoH traffic analysis)** | `docs/ROUTING-REPORT.md`, `packages/nym-transport/results/routing-report-live.json` |
| Official Node `net.client.socket` 3-Phase Bypass Check | Positive control **`PASS`** with real non-empty `baselineHosts` (`api.ipify.org`, `bsc-testnet-rpc.publicnode.com`) + Live Remote Negative Control **`CAUGHT_FAIL`** (guard off → caught real remote hosts) + all 5 official limits | `packages/nym-transport/src/bypass-monitor.ts`, `packages/nym-transport/results/bypass-3phase.json` |
| Unguarded `blob:` Web Worker CSP Proof | Live in-browser probe firing `https://csp-probe.invalid/rpc` and `wss://csp-probe.invalid/ws` inside a throwaway `blob:` Worker capturing real `securitypolicyviolation` events | `apps/web/src/lib/nym-bridge.ts`, `apps/web/src/components/LiveAuditPanel.tsx` |
| 20-Run Subprocess Reliability Benchmark | 20/20 (100%) isolated child-process runs (10 Read/Quad9 Unfiltered + 10 Broadcast/AdGuard Unfiltered), 20 distinct exits, 18 distinct `/24` subnets, 20/20 PASS | `packages/nym-transport/results/benchmark-20.json` |
| Engineering Honesty | Explicit "Considered & Intentionally Not Done (and Opt-In Hardening Tradeoffs)" section + residual risk disclosures (`wss://*:9001`, public EOA visibility, Node vs OS airlock boundary) | `docs/ROUTING-REPORT.md`, `THREAT-MODEL.md` |

## 3. End-to-End BNB Chain Execution (25%)

| Requirement | Deadrop Implementation | Verification / File |
|---|---|---|
| BEP-736 `0x71` Post-Quantum Attestation (`DeadropPQAttestor.sol`) over 100% Nym | Calls BSC Hooke native **`0x71` ML-DSA-65** precompile (`9,000` gas, 1,952B pk + 32B digest + 3,309B sig) and forwards to `DeadropEnvelope`; deployed (`0x6Eea3a2a...46De`, Sourcify `#63232025`) & verified live (`0xdf0588...b847d916`, `554,820` gas, 3 logs) across 3 distinct Nym exits (DE/CH/AT) with 0 clearnet RPCs | `contracts/src/DeadropPQAttestor.sol`, `contracts/test/DeadropPQAttestor.t.sol`, `evidence/live-pq-attest-bsc97.json` |
| Real Salted-Commitment Dual-Chain Anchor (`DeadropEnvelope.sol`) | Zero plaintext exit `node_id`s on-chain; reproducible `reportHash` + saved salt/preimage; 100%-Nym deployed & exercised on **BSC Testnet (97)** (`0x2Fb0fEB0...4B21`, Sourcify `#62634280`) and **opBNB Testnet (5611)** (`0xD67Efa74...836B`, Sourcify `#62634281`); Foundry `forge test` 12/12 PASS | `contracts/src/DeadropEnvelope.sol`, `contracts/test/DeadropEnvelope.t.sol`, `packages/nym-transport/results/live-dual-chain-deploy.json` |
| Interactive Dual-Iframe Browser Execution | Two independent same-origin `/tunnel-frame.html` Nym WASM iframes let judges run Read Context → Local Offline Sign / RawTx Paste → Broadcast Context + Receipt over Nym in one browser | `apps/web/src/tunnel-frame.ts`, `apps/web/src/components/LiveAuditPanel.tsx` |

## 4. BNB Stack Fit & Developer Ergonomics (20%)

| Requirement | Deadrop Implementation | Verification / File |
|---|---|---|
| Zero-Modification Local Wallet Proxy (`deadrop proxy`) + `opBNB 204 RO` + BEP-20 `Multicall3` | Drop-in `http://127.0.0.1:8545` JSON-RPC proxy for **Noir Wallet 2.3.0**, **MetaMask**, **Rabby**, and Foundry `cast` covering **BSC 97/56** + **opBNB 5611/204 RO**, single-RTT Single-Account `Multicall3` BEP-20 balances/allowances, cross-account `Multicall3` blocker, `k`-anon decoy rings, and 2048B padding | `apps/cli/src/proxy.ts`, `packages/nym-transport/src/bnb-stack.ts`, `apps/cli/test/proxy.test.ts` |
| Zero-Key Dual-Channel AI Agent MCP (`@deadrop/mcp`) | 5-tool stdio MCP server enforcing Read vs Broadcast separation, refusing `privateKey`/`mnemonic` parameters, and exposing `deadrop_audit_routing` + `deadrop_verify_isolation` | `apps/mcp/src/server.ts`, `apps/mcp/src/main.ts`, `apps/mcp/test/mcp.test.ts` |
| Zero-Boilerplate EIP-1193 Provider (`viem` + `ethers v6`) + Agent CLI (`deadrop send`) | `createTunnelContext({ role: 'read' })` defaults `egress` & `routeLog` automatically; tested directly with both `viem` and `ethers v6` `BrowserProvider`; `deadrop send` single-command Read → Sign → Broadcast | `packages/nym-transport/src/context.ts`, `provider.ts`, `test/v2-upgrades.test.ts`, `apps/cli/src/cli.ts` |
| Deterministic CI | GitHub Actions running `@deadrop/nym-transport`, `@deadrop/cli`, `@deadrop/mcp`, `@deadrop/web` build + static dist/remnant audit, and Foundry tests | `.github/workflows/ci.yml` |

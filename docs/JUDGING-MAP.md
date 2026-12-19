# Deadrop — Nym Track Judging Map

Direct evidence index mapping every criterion of **Nym — Network Privacy for Wallets, Apps and Agents ($10,000)** to exact files, deployed contracts, and reproducible commands.

## 1. Network Privacy Coverage (30%)

| Requirement | Deadrop Implementation | Verification / File |
|---|---|---|
| Full Tri-Transport over Nym (`mixFetch` + `mixDNS` + `MixWebSocket`) | `createNymBackend()` wraps all 3 official Nym SDK primitives (`@nymproject/mix-fetch`, `@nymproject/mix-tunnel`, `@nymproject/mix-websocket`) | `packages/nym-transport/src/backend.ts` |
| Explicit Cover Traffic, Poisson Sending & TLS | `forceTls: true`, `disableCoverTraffic: false`, `disablePoissonTraffic: false` hardcoded and verified by unit tests | `packages/nym-transport/src/backend.ts`, `packages/nym-transport/test/context.test.ts` |
| Dual-Context Isolation (Read ≠ Broadcast) | Distinct OS processes, distinct `clientId`, distinct entry gateways, distinct `/24` subnet & Nym `node_id` hard-refusal (`assertExitIsolated`), plus bounded Poisson broadcast delay | `packages/nym-transport/src/exit-isolation.ts`, `packages/nym-transport/results/live-dual-chain-deploy.json` |
| Role-Separated Non-Cloudflare DoH | `read`/`readonly` → **Quad9 Unfiltered (`9.9.9.10`)**; `broadcast` → **AdGuard Unfiltered (`94.140.14.140`)** — zero single-operator DNS correlation | `packages/nym-transport/src/backend.ts`, `packages/nym-transport/results/benchmark-20.json` |
| Hard Leak Prevention (Node + Browser) | Node `installNodeGuard()` pinned to verified `validator.nymtech.net` gateways; Browser 7-vector guard (`fetch`, `XHR`, `WebSocket`, `EventSource`, `sendBeacon`, `RTCPeerConnection`, `WebTransport`) + `wss://*:9001` CSP | `packages/nym-transport/src/guard-node.ts`, `packages/nym-transport/src/guard-browser.ts`, `apps/web/index.html`, `apps/web/public/_headers` |

## 2. Routing Report & Verification Quality (25%)

| Requirement | Deadrop Implementation | Verification / File |
|---|---|---|
| 4-Part Official Nym Routing Report Checklist | Part 1 Outbound Flows, Part 2 Source IP + Validator Node Attribution (RFC 5737 `203.0.113.7`), Part 3 3-Layer Bypass Checks, Part 4 20-Run Dual-DoH Latency & Post-App Direct Baselines | `docs/ROUTING-REPORT.md` |
| Official Node `net.client.socket` 3-Phase Bypass Check | `NodeBypassMonitor` (`setup` / `app` / `baseline`) + `udp.socket` on Node 24.22.1; **Positive Control `PASS`** (0 bypass hosts) + **Negative Control `CAUGHT_FAIL`** + all 5 official limits explicitly documented | `packages/nym-transport/src/bypass-monitor.ts`, `packages/nym-transport/results/bypass-3phase.json` |
| Unguarded `blob:` Web Worker CSP Proof | Live in-browser probe firing `https://csp-probe.invalid/rpc` and `wss://csp-probe.invalid/ws` inside a throwaway `blob:` Worker to capture real browser CSP `securitypolicyviolation` | `apps/web/src/lib/nym-bridge.ts`, `apps/web/src/components/LiveAuditPanel.tsx` |
| 20-Run Subprocess Reliability Benchmark | 20 isolated child-process runs (10 Read/Quad9 Unfiltered + 10 Broadcast/AdGuard Unfiltered) + post-app direct baselines defeating HTTP Keep-Alive masking | `packages/nym-transport/results/benchmark-20.json` |
| Engineering Honesty | Explicit "Considered & Intentionally Not Done" section explaining why 2048B JSON padding, SW caching, in-process WASM reloads, and 3-echo consensus were rejected | `docs/ROUTING-REPORT.md` |

## 3. End-to-End BNB Chain Execution (25%)

| Requirement | Deadrop Implementation | Verification / File |
|---|---|---|
| Real Deployed Contract (`DeadropEnvelope.sol`) | Minimal auditable Solidity contract recording salted exit-isolation attestations and forwarding ETH/BNB dispatches; Foundry `forge test` 6/6 PASS | `contracts/src/DeadropEnvelope.sol`, `contracts/test/DeadropEnvelope.t.sol` |
| Live Dual-Chain Deployment over Nym | Deployed + exercised (`deploy` + `recordAttestation` + `dispatch`) on **BOTH BSC Testnet (97)** and **opBNB Testnet (5611)** via isolated Read → Offline Sign → Broadcast Nym contexts | `packages/nym-transport/results/live-dual-chain-deploy.json` |
| Live Browser Demo (Real Nym WASM) | One-click in-browser audit connecting to live Nym mixnet, querying BSC 97 + opBNB 5611 + BSC 56 (read-only), running `mixDNS` & `MixWebSocket newHeads`, and wiping IndexedDB | `apps/web/src/components/LiveAuditPanel.tsx` |

## 4. BNB Stack Fit & Developer Ergonomics (20%)

| Requirement | Deadrop Implementation | Verification / File |
|---|---|---|
| Standard EIP-1193 Provider (`viem` + `ethers v6`) | `createNymProvider({ chainId, context })` tested directly with both `viem` and `ethers v6` `new BrowserProvider(provider)` | `packages/nym-transport/src/provider.ts`, `packages/nym-transport/test/v2-upgrades.test.ts` |
| Multi-Chain BNB Coverage | Pre-wired endpoints for BSC Testnet (`97`), opBNB Testnet (`5611`), and BSC Mainnet Read-Only (`56`) | `packages/nym-transport/src/provider.ts`, `packages/nym-transport/egress-manifest.json` |
| Operator & Agent CLI | `@deadrop/cli` with `probe`, `dual-check`, `verify-bypass [--negative]`, and `benchmark` | `apps/cli/src/cli.ts`, `apps/cli/test/cli.test.ts` |
| Deterministic CI | GitHub Actions running transport, CLI, web build + static dist audit, and Foundry tests | `.github/workflows/ci.yml` |

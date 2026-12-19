# Deadrop — Nym Track Judging Map

Direct evidence index mapping every criterion of **Nym — Network Privacy for Wallets, Apps and Agents ($10,000)** to exact files, deployed contracts, and reproducible commands.

## 1. Network Privacy Coverage (30%)

| Requirement | Deadrop Implementation | Verification / File |
|---|---|---|
| Full Tri-Transport over Nym (`mixFetch` + `mixDNS` + `MixWebSocket`) | `createNymBackend()` wraps `@nymproject/mix-fetch@3.1.2`, `@nymproject/mix-tunnel@0.3.7`, `@nymproject/mix-websocket@0.3.7` | `packages/nym-transport/src/backend.ts` |
| Explicit Cover Traffic, Poisson Sending & TLS | `forceTls: true`, `disableCoverTraffic: false`, `disablePoissonTraffic: false` hardcoded and unit-tested | `packages/nym-transport/src/backend.ts`, `packages/nym-transport/test/context.test.ts` |
| Five-Dimension Dual-Context Isolation (Read ≠ Broadcast) | Distinct OS processes / browser iframes, distinct `clientId`, distinct `/24` & `node_id` (`assertExitIsolated`), **distinct DoH operators (`9.9.9.10` vs `94.140.14.140`)**, **distinct BNB RPC operators (PublicNode vs BNB Chain Official)**, and `dapp`-mode role refusal on BOTH sides | `packages/nym-transport/src/egress.ts`, `provider.ts`, `exit-isolation.ts`, `results/live-dual-chain-deploy.json` |
| Hard Leak Prevention (Node + Browser) | Orchestrator + child `installNodeGuard()` pinned to live `validator.nymtech.net` gateways (`0` clearnet RPCs); Browser 7-vector guard + `wss://*:9001` CSP | `packages/nym-transport/src/guard-node.ts`, `guard-browser.ts`, `apps/web/index.html`, `apps/web/public/_headers` |

## 2. Routing Report & Verification Quality (25%)

| Requirement | Deadrop Implementation | Verification / File |
|---|---|---|
| 4-Part Official Nym Routing Report Checklist | Part 1 Outbound Flows, Part 2 Live Direct vs Mixnet Echo Comparison (masked `/16` + salted SHA-256), Part 3 3-Layer Bypass Checks, Part 4 4 Real BNB Workflows + 20-Run Dual-DoH Benchmark | `docs/ROUTING-REPORT.md`, `packages/nym-transport/results/routing-report-live.json` |
| Official Node `net.client.socket` 3-Phase Bypass Check | Positive control **`PASS`** with real non-empty `baselineHosts` (`api.ipify.org`, `bsc-testnet-rpc.publicnode.com`) + Live Remote Negative Control **`CAUGHT_FAIL`** (guard off → caught real remote hosts) + all 5 official limits | `packages/nym-transport/src/bypass-monitor.ts`, `packages/nym-transport/results/bypass-3phase.json` |
| Unguarded `blob:` Web Worker CSP Proof | Live in-browser probe firing `https://csp-probe.invalid/rpc` and `wss://csp-probe.invalid/ws` inside a throwaway `blob:` Worker capturing real `securitypolicyviolation` events | `apps/web/src/lib/nym-bridge.ts`, `apps/web/src/components/LiveAuditPanel.tsx` |
| 20-Run Subprocess Reliability Benchmark | 20/20 (100%) isolated child-process runs (10 Read/Quad9 Unfiltered + 10 Broadcast/AdGuard Unfiltered), 20 distinct exits, 18 distinct `/24` subnets, 20/20 PASS | `packages/nym-transport/results/benchmark-20.json` |
| Engineering Honesty | Explicit "Considered & Intentionally Not Done" section + residual risk disclosures (`wss://*:9001`, public EOA on-chain visibility) | `docs/ROUTING-REPORT.md`, `THREAT-MODEL.md` |

## 3. End-to-End BNB Chain Execution (25%)

| Requirement | Deadrop Implementation | Verification / File |
|---|---|---|
| Real Salted-Commitment Contract (`DeadropEnvelope.sol`) | Zero plaintext exit `node_id`s on-chain; reproducible `reportHash` + saved salt/preimage; Foundry `forge test` 7/7 PASS | `contracts/src/DeadropEnvelope.sol`, `contracts/test/DeadropEnvelope.t.sol` |
| 100%-Nym Dual-Chain Deployment & Execution | Balance reads, nonce/gas, deploy, `recordAttestation`, `dispatch`, and receipt polling all over Nym (`0` clearnet RPCs) on **BSC Testnet (97)** (`0x2Fb0fEB0...4B21`, Sourcify `#62634280`) and **opBNB Testnet (5611)** (`0xD67Efa74...836B`, Sourcify `#62634281`) | `packages/nym-transport/results/live-dual-chain-deploy.json` |
| Interactive Dual-Iframe Browser Execution | Two independent same-origin `/tunnel-frame.html` Nym WASM iframes let judges run Read Context → Local Offline Sign / RawTx Paste → Broadcast Context + Receipt over Nym in one browser | `apps/web/src/tunnel-frame.ts`, `apps/web/src/components/LiveAuditPanel.tsx` |

## 4. BNB Stack Fit & Developer Ergonomics (20%)

| Requirement | Deadrop Implementation | Verification / File |
|---|---|---|
| Zero-Boilerplate EIP-1193 Provider (`viem` + `ethers v6`) | `createTunnelContext({ role: 'read' })` defaults `egress` & `routeLog` automatically; tested directly with both `viem` and `ethers v6` `BrowserProvider` | `packages/nym-transport/src/context.ts`, `provider.ts`, `test/v2-upgrades.test.ts` |
| Agent & Operator CLI (`deadrop send`) | Single-command `deadrop send --chain <97\|5611> --to --value` + `probe`, `dual-check`, `verify-bypass [--negative\|--negative-live]`, `benchmark` | `apps/cli/src/cli.ts`, `apps/cli/test/cli.test.ts` |
| Multi-Chain BNB Coverage | Pre-wired dual-operator endpoints for BSC Testnet (`97`), opBNB Testnet (`5611`), and BSC Mainnet Read-Only (`56`) | `packages/nym-transport/src/provider.ts`, `egress-manifest.json` |
| Deterministic CI | GitHub Actions running transport, CLI, web build + static dist/remnant audit, and Foundry tests | `.github/workflows/ci.yml` |

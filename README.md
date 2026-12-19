# Deadrop

**Dual-Context Nym Mixnet Transport for BNB Smart Chain & opBNB**  
Built for **BNB Chain Privacy Hackathon — Track: Nym (Network Privacy for Wallets, Apps and Agents)**.

> **The read/write split layer for BNB wallets & autonomous agents: the session that queries your balance and nonce, and the session that broadcasts your signed transaction, appear on the network as two unrelated strangers.**

Deadrop ships a drop-in EIP-1193 transport library (`@deadrop/nym-transport`), an operator & agent CLI (`@deadrop/cli` including single-command `deadrop send`), a salted-commitment on-chain anchor (`DeadropEnvelope.sol`), and a zero-external-asset browser console (`@deadrop/web`) with **two isolated same-origin Nym WASM iframes** for real in-browser Read → Offline-Sign → Broadcast execution.

---

## Five-Dimension Read vs Broadcast Isolation

Routing all traffic through one Nym exit hides your home IP, but a single RPC provider, exit node, or DNS resolver still sees balance/nonce reads right before `eth_sendRawTransaction`. Deadrop separates Read and Broadcast across five dimensions:

```text
┌────────────────────────────────────────────────────────────────────────────┐
│  Context A · Read / Sync (OS Process A  or  Browser Iframe A)              │
│  • DoH: Quad9 Unfiltered (9.9.9.10) — non-Cloudflare, non-ECS              │
│  • RPC: PublicNode (BSC 97) / BNB Chain Official (opBNB 5611)              │
│  • Transports: mixFetch + mixDNS + MixWebSocket (newHeads)                 │
│  • Egress Policy (dapp & strict): eth_sendRawTransaction HARD-REFUSED      │
└───────────────────────────────┬────────────────────────────────────────────┘
                                │  nonce / gas / state (offline handoff)
                                ▼
                    [ Local Offline Signer (RAM) ]
                                │  signed rawTx + bounded Poisson delay
                                ▼
┌────────────────────────────────────────────────────────────────────────────┐
│  Context B · Broadcast (OS Process B  or  Browser Iframe B)                │
│  • DoH: AdGuard Unfiltered (94.140.14.140) — distinct DNS operator         │
│  • RPC: BNB Chain Official (BSC 97) / PublicNode (opBNB 5611) — DISTINCT   │
│  • Isolation: assertExitIsolated() enforces distinct IP, /24, & node_id    │
│  • Egress Policy (dapp & strict): balance/nonce/eth_call HARD-REFUSED      │
│  • Receipt polling: eth_getTransactionReceipt strictly over Nym (0 direct) │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## Verified 100%-Nym Dual-Chain Proof (Zero Clearnet RPCs)

Deployed and exercised end-to-end with `installNodeGuard()` sealed on **both** the orchestrator (`orchestratorGuardViolations: 0`) and every child process (`3/3 PASS`), across 3 distinct Nym exit nodes (`#2950 CA` → `#2894 FI` → `#37 NL`), 2 distinct DoH operators, and distinct Read vs Broadcast RPC operators. On-chain attestations store **salted commitments only** (no plaintext exit `node_id`s on-chain); salt & canonical preimage are published in [`packages/nym-transport/results/live-dual-chain-deploy.json`](packages/nym-transport/results/live-dual-chain-deploy.json) for independent recomputation.

| Chain | Contract (`DeadropEnvelope.sol`) | Sourcify Verification | Deploy / Attest / Dispatch Txs |
|---|---|---|---|
| **BSC Testnet (97)** | `0x2Fb0fEB00C8B9cC8B65fb794fDb464dF4A764B21` | [`exact_match` (#62634280)](https://repo.sourcify.dev/contracts/full_match/97/0x2Fb0fEB00C8B9cC8B65fb794fDb464dF4A764B21/) | Deploy `0x3365a2...dec2538` · Attest `0xdbc179...c71a0` · Dispatch `0xce0d62...4401e` |
| **opBNB Testnet (5611)** | `0xD67Efa74d1e3713230c37b77A4AaC78E9be3836B` | [`exact_match` (#62634281)](https://repo.sourcify.dev/contracts/full_match/5611/0xD67Efa74d1e3713230c37b77A4AaC78E9be3836B/) | Deploy `0x1feb1b...1a7f2aa` · Attest `0x892f5b...ab01b` · Dispatch `0x04753a...6fd71` |

### Highlights from [`docs/ROUTING-REPORT.md`](docs/ROUTING-REPORT.md)
- **Live Direct vs Nym Echo**: Direct post-app echo (`114.36.0.0/16`, salted SHA-256 committed) strictly differs from Nym exit (`185.246.188.216`, `nym-node #3127`).
- **Official Node 3-Phase Bypass Verification**: Positive control **`PASS`** (0 bypass hosts, real non-empty `baselineHosts: ["api.ipify.org", "bsc-testnet-rpc.publicnode.com"]`) + Live Remote Negative Control **`CAUGHT_FAIL`** (guard off → caught real `api.ipify.org` & `bsc-testnet-rpc.publicnode.com`).
- **4 Real Workflows Direct vs Nym**: Account Read (`1.8 s` vs `0.86 s`), Signed Tx Broadcast + Receipt (`6` live txs across chains `97` & `5611`), `MixWebSocket newHeads` (`4.2 s` vs `1.2 s`), and BSC Mainnet `56` Read-Only (`0.91 s` vs `0.58 s`).
- **20-Run Dual-DoH Reliability Benchmark**: **20/20 (100%)** success (15 first-attempt + 5 subprocess IPR failover), **20 distinct exit IPs** across **18 distinct `/24` subnets**, **20/20 PASS**.

---

## Drop-In EIP-1193 Usage (`viem` & `ethers v6`)

Both `egress` (default `dapp` mode with strict Read/Broadcast separation) and `routeLog` default automatically — zero boilerplate required:

### With `viem`
```ts
import { createPublicClient, custom } from 'viem';
import { bscTestnet } from 'viem/chains';
import { createTunnelContext, createNymProvider } from './packages/nym-transport/src/index.ts';

const readCtx = createTunnelContext({ role: 'read' }); // Quad9 Unfiltered 9.9.9.10 + PublicNode RPC
await readCtx.ready();

const client = createPublicClient({
  chain: bscTestnet,
  transport: custom(createNymProvider({ chainId: 97, context: readCtx })),
});

const blockNumber = await client.getBlockNumber();
await readCtx.close(true);
```

### With `ethers v6`
```ts
import { BrowserProvider } from 'ethers';
import { createTunnelContext, createNymProvider } from './packages/nym-transport/src/index.ts';

const readCtx = createTunnelContext({ role: 'read' });
await readCtx.ready();

const provider = new BrowserProvider(createNymProvider({ chainId: 97, context: readCtx }));
const blockNumber = await provider.getBlockNumber();
await readCtx.close(true);
```

### Agent One-Liner (Isolated Read → Offline Sign → Isolated Broadcast + Receipt over Nym)
```bash
# Prerequisites: Node.js >= 24.2 (native TypeScript execution + diagnostics_channel net.client.socket)
DEADROP_TESTNET_PK=0x... node apps/cli/src/main.ts send --chain 97 --to 0x000000000000000000000000000000000000dEaD --value 0.00005
```

---

## Prerequisites & Reproducible Verification Commands

- **Node.js**: `>= 24.2` (required for native `.ts` execution and `net.client.socket` diagnostics channel)
- **Foundry (`forge`)**: optional, for Solidity contract tests
- **Install Order**: Always install `packages/nym-transport` first (CLI and web import it from the monorepo).

Run all commands from the **repository root**:

```bash
# 1. Install & test @deadrop/nym-transport (65 tests, incl. ethers v6, dual-RPC split & README snippet)
(cd packages/nym-transport && npm install && npm run typecheck && npm test)

# 2. Install & test @deadrop/cli + live 3-phase bypass controls
(cd apps/cli && npm install && npm run typecheck && npm test)
node apps/cli/src/main.ts verify-bypass                  # Positive control (live Nym + real baseline)
node apps/cli/src/main.ts verify-bypass --negative-live  # Real remote negative control (guard off -> CAUGHT_FAIL)
node apps/cli/src/main.ts dual-check                     # Isolated Read + Broadcast dual-context check

# 3. Install, build & audit the zero-external-asset web console (incl. dual-iframe /tunnel-frame.html)
(cd apps/web && npm install && npm run typecheck && npm run build && npm test)

# 4. Run Foundry smart contract tests (7 tests)
(cd contracts && forge test -vv)
```

---

## Shared Open-Source Transport Disclosure

Deadrop and our team's sibling Privacy Pools track submission (**Twofold**) share an MIT-licensed transport module developed during this hackathon (starting 2026-12-18). **Deadrop submits exclusively to the Nym track; Twofold submits exclusively to the Privacy Pools track.** Deadrop's distinct work for the Nym track includes: five-dimension Read vs Broadcast isolation (distinct OS processes / browser iframes, distinct `/24` & `node_id`, distinct DoH operators `9.9.9.10` vs `94.140.14.140`, distinct BNB RPC operators, and enforced `dapp`-mode role separation), dual-iframe browser Read→Offline-Sign→Broadcast execution, official 3-phase `net.client.socket` bypass verification with live remote negative control, `deadrop send` agent CLI, 20-run reliability benchmark, salted-commitment dual-chain (`97` + `5611`) deployment with zero clearnet RPCs, and the 4-part Routing Report.

## License & Third-Party Dependencies

- **Deadrop**: MIT — see [`LICENSE`](LICENSE).
- **Key Third-Party Licenses**: `@nymproject/mix-fetch` (`3.1.2`), `@nymproject/mix-tunnel` (`0.3.7`), `@nymproject/mix-websocket` (`0.3.7`) — Apache-2.0 / Nym Technologies SA; `viem` — MIT; `ethers` — MIT; `react` / `vite` — MIT.

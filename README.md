# Deadrop

**Dual-Context Nym Mixnet Transport for BNB Smart Chain & opBNB**  
Built for **BNB Chain Privacy Hackathon — Track: Nym (Network Privacy for Wallets, Apps and Agents)**.

Deadrop is a drop-in EIP-1193 transport SDK (`@deadrop/nym-transport`), operator CLI (`@deadrop/cli`), auditable on-chain attestation contract (`DeadropEnvelope.sol`), and zero-external-asset browser audit console (`@deadrop/web`) that routes **100% of BNB Chain RPC, DNS, and WebSocket traffic through the Nym Mixnet** while enforcing strict **Read vs Broadcast context isolation**.

---

## Why Dual-Context Isolation Matters

Routing a wallet through a single Nym exit hides your home IP, but a single exit node or DNS resolver still observes your balance/nonce/gas queries seconds before your signed `eth_sendRawTransaction`. Deadrop breaks that link at the network layer:

```text
┌────────────────────────────────────────────────────────────────────────────┐
│  Context A · Read / Sync (OS Process A)                                    │
│  • DoH: Quad9 Unfiltered (9.9.9.10) — non-Cloudflare, non-ECS              │
│  • Transports: mixFetch + mixDNS + MixWebSocket (newHeads)                 │
│  • Policy: eth_sendRawTransaction HARD-REFUSED                             │
└───────────────────────────────┬────────────────────────────────────────────┘
                                │  nonce / gas / state (offline handoff)
                                ▼
                    [ Local Offline Signer ]
                                │  signed rawTx + bounded Poisson delay
                                ▼
┌────────────────────────────────────────────────────────────────────────────┐
│  Context B · Broadcast (OS Process B)                                      │
│  • DoH: AdGuard Unfiltered (94.140.14.140) — distinct DNS operator         │
│  • Isolation: assertExitIsolated() enforces distinct IP, /24, & node_id    │
│  • Policy: Read/nonce/balance queries HARD-REFUSED                         │
└────────────────────────────────────────────────────────────────────────────┘
```

### Core Security Guarantees
- **Tri-Transport over Nym**: Full `@nymproject/mix-fetch`, native `@nymproject/mix-tunnel` (`mixDNS`), and `@nymproject/mix-websocket` (`MixWebSocket newHeads`).
- **Explicit Mixnet Privacy Flags**: Every tunnel sets `forceTls: true`, `disableCoverTraffic: false`, and `disablePoissonTraffic: false`.
- **Dual Non-Cloudflare DoH**: Read uses **Quad9 Unfiltered (`9.9.9.10`)** (empirically avoiding `9.9.9.9`'s threat-intel NXDOMAIN false positive on `bsc-testnet-rpc.publicnode.com`); Broadcast uses **AdGuard Unfiltered (`94.140.14.140`)**.
- **3-Layer Leak Verification & Hard Blocking**:
  1. Official Node.js 3-phase `diagnostics_channel` (`net.client.socket` + `udp.socket`) bypass monitor — verified **PASS** (0 bypass hosts) and negative control **`CAUGHT_FAIL`**.
  2. Tightened browser CSP pinned to `wss://*:9001` (empirically verified: 580/580 WSS-enabled Nym entry gateways bind port 9001) + 7-vector main-thread guard (`fetch`, `XHR`, `WebSocket`, `EventSource`, `sendBeacon`, `RTCPeerConnection`, `WebTransport`) + live `blob:` Web Worker CSP verification.
  3. Subprocess-isolated retries with `selectAlternativeIpr()` (avoiding `@nymproject/mix-tunnel` singleton & `wasmtimer` leaks) and full `IndexedDB` wipe on `close(true)`.

---

## Verified Live Proof (BSC Testnet 97 & opBNB Testnet 5611)

Deployed and exercised end-to-end through 3 isolated Nym exit nodes (`#3243` Read → `#2694` Broadcast Deploy → `#3411` Broadcast Attest & Dispatch, 3 distinct `/24` subnets, 2 distinct DoH operators, 3/3 `PASS` 3-phase bypass verdicts):

| Chain | Contract (`DeadropEnvelope.sol`) | Sourcify Verification | Deploy / Attestation / Dispatch Txs |
|---|---|---|---|
| **BSC Testnet (97)** | `0xD67Efa74d1e3713230c37b77A4AaC78E9be3836B` | [`exact_match` (#62625889)](https://repo.sourcify.dev/contracts/full_match/97/0xD67Efa74d1e3713230c37b77A4AaC78E9be3836B/) | Deploy `0x668e65...666fbd` · Attest `0x63b1b3...87d499` · Dispatch `0xcb9236...8cab0f` |
| **opBNB Testnet (5611)** | `0x54Fba8Fb84841a1b7bE0E6F478AB1B44249f54Cf` | [`exact_match` (#62625892)](https://repo.sourcify.dev/contracts/full_match/5611/0x54Fba8Fb84841a1b7bE0E6F478AB1B44249f54Cf/) | Deploy `0xa6ec8d...279cdd` · Attest `0x0db63e...f1fe0` · Dispatch `0x9db8bd...0d1879` |

### 20-Run Dual-DoH Benchmark Summary (`packages/nym-transport/results/benchmark-20.json`)
- **20 / 20 (100%)** end-to-end success (15 first-attempt + 5 subprocess IPR failover recoveries)
- **20 distinct exit IPs** across **18 distinct `/24` subnets**
- **20 / 20 PASS** on official Node 3-phase `net.client.socket` + `udp.socket` bypass monitoring
- **Read (Quad9 Unfiltered `9.9.9.10`, BSC 97)**: median setup `14,426 ms`, `mixDNS` `3,641 ms`, RPC `4,354 ms`
- **Broadcast (AdGuard Unfiltered `94.140.14.140`, opBNB 5611)**: median setup `14,279 ms`, `mixDNS` `3,913 ms`, RPC `5,236 ms`

See [`docs/ROUTING-REPORT.md`](docs/ROUTING-REPORT.md) for the complete 4-part Routing Report and [`docs/JUDGING-MAP.md`](docs/JUDGING-MAP.md) for direct criterion-to-artifact mapping.

---

## Drop-In EIP-1193 Usage (`viem` & `ethers v6`)

### With `viem`
```ts
import { createPublicClient, custom } from 'viem';
import { bscTestnet } from 'viem/chains';
import { createTunnelContext, createNymProvider } from '@deadrop/nym-transport';

const readCtx = createTunnelContext({ role: 'read' }); // Quad9 Unfiltered 9.9.9.10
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
import { createTunnelContext, createNymProvider } from '@deadrop/nym-transport';

const readCtx = createTunnelContext({ role: 'read' });
await readCtx.ready();

const provider = new BrowserProvider(createNymProvider({ chainId: 97, context: readCtx }));
const blockNumber = await provider.getBlockNumber();
await readCtx.close(true);
```

---

## Reproducible Verification Commands

```bash
# 1. Run deterministic transport tests (64 tests, incl. ethers v6 interop & 7-vector guard)
cd packages/nym-transport && npm install && npm run typecheck && npm test

# 2. Run CLI tests & live Nym 3-phase bypass verification (positive PASS + negative CAUGHT_FAIL)
cd apps/cli && npm install && npm run typecheck && npm test
node src/main.ts verify-bypass
node src/main.ts verify-bypass --negative
node src/main.ts dual-check

# 3. Build & audit the zero-external-asset browser console
cd apps/web && npm install && npm run typecheck && npm run build && npm test

# 4. Run Foundry smart contract tests (6 tests)
cd contracts && forge test -vv
```

---

## Repository Structure

```text
packages/nym-transport/  # @deadrop/nym-transport: Tri-transport, dual-DoH, /24 + node_id isolation, guards, 3-phase monitor
apps/cli/                # @deadrop/cli: probe, dual-check, verify-bypass [--negative], benchmark
apps/web/                # @deadrop/web: Live Browser Nym WASM Audit, Dual-Context Proof, 4-Part Routing Report
contracts/               # DeadropEnvelope.sol + Foundry tests (deployed & Sourcify-verified on chains 97 & 5611)
docs/ROUTING-REPORT.md   # Complete 4-part Nym Routing Report Checklist
docs/JUDGING-MAP.md      # Criterion-by-criterion evidence map
THREAT-MODEL.md          # Adversaries, invariants & honest limits
visibility.json          # Network-layer selective visibility matrix
evidence.json            # Machine-verifiable evidence ledger
```

---

## Shared Open-Source Transport Disclosure

Deadrop is a standalone project exclusively targeting the **Nym — Network Privacy for Wallets, Apps and Agents** track. Its core transport module (`@deadrop/nym-transport`) shares open-source lineage with our sibling Privacy Pools track submission (**Twofold**), which concentrates on application-layer Privacy Pools v2 cryptography. Deadrop strips all Privacy Pools contracts, circuits, and UI to focus 100% on network-layer transport hardening, dual-context/dual-DoH isolation, multi-chain BNB/opBNB delivery, and verifiable routing audits.

## License

MIT — see [`LICENSE`](LICENSE).

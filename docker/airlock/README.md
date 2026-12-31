# Deadrop Optional OS-Level Container Airlock (16×4 Escape Matrix + Resilience Check #17)

Deadrop operates across **three selectable defense tiers** depending on your threat model:

| Defense Tier | Component | Target Workload | What It Blocks | Residual Risk (Honest Scope) |
|---|---|---|---|---|
| **Tier 1 — Browser Sandbox** | `@deadrop/web` dual same-origin `/tunnel-frame` iframes + **9-vector** main-thread/iframe guard (`syncVerifiedGateways()` + `SharedWorker`) + CSP `wss://*:9001` | Zero-install wallet & dApp users | Clearnet RPC/HTTP/WSS leaks, IndexedDB cross-context identity reuse, external CDN leaks, Trojan `:9001` main-thread hosts | Arbitrary non-Nym host listening specifically on port `9001` from an unguarded `blob:` Worker |
| **Tier 2 — Node Process Guard + Proxy / Wrap / MCP** | `@deadrop/nym-transport`, `deadrop proxy`, `deadrop wrap` (`register.ts`), `@deadrop/mcp` | Wallets (MetaMask / Noir Wallet 2.3.0 / Rabby / `cast`) & JS/TS AI Agents (incl. unmodified `@bnb-chain/mcp`) | Unauthorized `net`/`tls`/`http`/`https`/`dns`/`dgram` calls inside Node, cross-account clustering (`eth_getCode`/`eth_getStorageAt`/`eth_getProof`/Multicall3), Read/Broadcast mixing | Native child binaries (`curl`, Python, Go) or `worker_threads` outside Node's main JS runtime |
| **Tier 3 — OS Container Airlock (this folder)** | `docker/airlock/` (`internal: true` bridge + `network_mode: none` offline signer) | Untrusted AI agents & multi-language toolchains executing arbitrary binaries | **All 16 OS-level escape vectors** (`curl`, Python, raw TCP/UDP/DNS/QUIC, ICMP, IPv6, `worker_threads`) + **independent Resilience Check #17** (`iptables DROP :9001` silent-tunnel blackhole) — kernel has **zero default route**; only `http://deadrop-exit:8545` is reachable | Host kernel compromise or container escape |

## Reproducible 16×4 Escape Matrix + Resilience Check #17 (`tcpdump` + Silent-Tunnel-Death)

```bash
# Run the 16-vector x 4-tier controlled escape matrix (Plain Control -> Node Guard -> Deadrop Airlock -> Offline Signer)
# plus independent Resilience Check #17 (`iptables DROP --dport 9001` blackhole -> 0 clearnet pkts -> 40s keepalive auto-rotate -> fresh Nym exit after unblock)
# and regenerate `evidence/airlock-escape-audit.json`:
bash docker/airlock/run-escape-matrix.sh
```

## Quick Manual Start & Escape Check

```bash
# 1. Start the dual-container airlock (deadrop-exit + airlocked deadrop-agent)
docker compose -f docker/airlock/docker-compose.airlock.yml up -d --build

# 2. Execute all 16 OS-level escape probes + positive control against deadrop-exit:8545
docker exec deadrop-airlock-agent /usr/local/bin/verify-escape.sh

# 3. Verify the zero-NIC offline signer profile (`network_mode: none`)
docker compose -f docker/airlock/docker-compose.airlock.yml --profile offline-signer run --rm deadrop-agent-offline /usr/local/bin/verify-escape.sh --offline-only

# 4. Tear down
docker compose -f docker/airlock/docker-compose.airlock.yml down
```

Note: Because this airlock uses standard Docker `internal: true` networks and `network_mode: none`, verification is reproducible on any Linux/macOS/Windows WSL2 Docker host without custom kernel modules.

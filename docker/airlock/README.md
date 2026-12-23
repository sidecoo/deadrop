# Deadrop Optional OS-Level Container Airlock

Deadrop operates across **three selectable defense tiers** depending on your threat model:

| Defense Tier | Component | Target Workload | What It Blocks | Residual Risk (Honest Scope) |
|---|---|---|---|---|
| **Tier 1 — Browser Sandbox** | `@deadrop/web` dual same-origin `/tunnel-frame.html` iframes + CSP `wss://*:9001` | Zero-install wallet & dApp users | Clearnet RPC/HTTP/WSS leaks, IndexedDB cross-context identity reuse, external CDN leaks | Arbitrary non-Nym host listening specifically on port `9001` from an unguarded `blob:` Worker |
| **Tier 2 — Node Process Guard + Proxy / MCP** | `@deadrop/nym-transport`, `deadrop proxy`, `@deadrop/mcp` | Wallets (MetaMask / Noir Wallet 2.3.0 / `cast`) & JS/TS AI Agents | Unauthorized `net`/`tls`/`http`/`https`/`dns` calls inside the Node process, Read/Broadcast mixing, Multicall3 cross-account clustering | Native child processes (`curl`, Python, Go) or raw UDP outside Node's JS runtime |
| **Tier 3 — OS Container Airlock (this folder)** | `docker/airlock/` (`internal: true` bridge + `network_mode: none` offline signer) | Untrusted AI agents & multi-language toolchains executing arbitrary binaries | **All OS-level egress** (`curl`, Python, Go, raw TCP/UDP DNS, IPv6) — kernel has **zero default route**; only `http://deadrop-exit:8545` is reachable | Host kernel compromise or container escape |

## Quick Start & `tcpdump` Zero-Escape Verification

```bash
# 1. Start the dual-container airlock (deadrop-exit + airlocked deadrop-agent)
docker compose -f docker/airlock/docker-compose.airlock.yml up -d --build

# 2. (Optional, Linux host) Capture packets on the host external NIC while running escape probes
# sudo tcpdump -i any -nn "host 1.1.1.1 or host 8.8.8.8 or host 9.9.9.9" -w airlock-escape.pcap &

# 3. Execute all 10 OS-level escape probes + positive control against deadrop-exit:8545
docker exec deadrop-airlock-agent /usr/local/bin/verify-escape.sh

# 4. Verify the zero-NIC offline signer profile (`network_mode: none`)
docker compose -f docker/airlock/docker-compose.airlock.yml --profile offline-signer run --rm deadrop-agent-offline /usr/local/bin/verify-escape.sh --offline-only

# 5. Tear down
docker compose -f docker/airlock/docker-compose.airlock.yml down
```

Note: Because this airlock uses standard Docker `internal: true` networks and `network_mode: none`, verification is reproducible on any Linux/macOS/Windows Docker host without custom kernel modules.

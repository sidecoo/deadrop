# Running Unmodified Official `@bnb-chain/mcp` Over Deadrop Nym Mixnet

Deadrop supports two complementary agent architectures on BNB Chain:

1. **`@deadrop/mcp` (Zero-Key Dual-Channel Native MCP)** — built into this repository (`apps/mcp/src/main.ts`); refuses any private-key argument and separates Read vs Broadcast lanes natively.
2. **Official `@bnb-chain/mcp` (Zero-Code-Change Wrapping via `deadrop wrap`)** — wraps the upstream unmodified `@bnb-chain/mcp` server with Deadrop's preload hook (`packages/nym-transport/src/register.ts`) and local dual-context Nym proxy (`deadrop proxy`), transparently routing JSON-RPC calls over Nym mixnet exits (with 2048B padding & per-account Read lanes) while blocking unauthorized direct clearnet traffic fail-closed.

## Quick Run (Reproduces `evidence/official-bnb-mcp-over-nym.json`)

```bash
node examples/official-bnb-chain-mcp/run-over-deadrop.mjs
```

## MCP Client Configuration (`mcp-client-config.json`)

See [`mcp-client-config.json`](mcp-client-config.json) for drop-in stdio MCP client configuration launching either `deadrop wrap -- npx -y @bnb-chain/mcp` or `@deadrop/mcp`.

/**
 * Deadrop Zero-Code-Change Node.js Preload Hook (`node --import` / `deadrop wrap`)
 *
 * Automatically intercepts unmodified Node.js scripts & AI agents (`viem`, `ethers v6`, native `fetch`):
 *   1. Installs & seals `installNodeGuard({ allowLoopback: true })` so NO direct clearnet `fetch`, `net`,
 *      `tls`, `dns`, or `dgram` packet can ever leave the process.
 *   2. Transparently redirects any EVM JSON-RPC POST request (e.g. `https://bsc-rpc.publicnode.com` or
 *      `https://bsc-dataseed.bnbchain.org`) to the local `DEADROP_PROXY_URL` (default `http://127.0.0.1:8545`),
 *      automatically benefiting from Deadrop's per-account Read vs Broadcast dual-context Nym isolation
 *      and 2048-byte fixed-size padding with ZERO code changes in the target script.
 *   3. Blocks any non-RPC clearnet fetch/socket fail-closed with `EgressRefused` and prints a concise
 *      routing summary to stderr on exit.
 *
 * Usage:
 *   DEADROP_PROXY_URL=http://127.0.0.1:8545 node --import ./packages/nym-transport/src/register.ts my-agent.mjs
 *   # or simply:
 *   node apps/cli/src/main.ts wrap --chain 97 -- node my-agent.mjs
 */
import { installNodeGuard } from './guard-node.ts';
import { isLoopback } from './guard-common.ts';

export interface DeadropRegisterStats {
  proxyUrl: string;
  redirectedRpcCalls: number;
  redirectedBroadcastCalls: number;
  redirectedReadCalls: number;
  blockedDirectCalls: number;
  redirectedHosts: string[];
  blockedTargets: string[];
}

const KNOWN_RPC_HOST_RE =
  /(publicnode\.com|bnbchain\.org|binance\.org|drpc\.org|thirdweb\.com|defibit\.io|ninicoin\.io|ankr\.com|nodereal\.io|alchemy\.com|infura\.io)$/i;

function extractBodyString(input: unknown, init?: RequestInit): string | null {
  const body = init?.body;
  if (typeof body === 'string') return body;
  if (body instanceof Uint8Array) return new TextDecoder().decode(body);
  if (body instanceof ArrayBuffer) return new TextDecoder().decode(new Uint8Array(body));
  if (input && typeof input === 'object' && 'method' in input && typeof (input as Request).clone === 'function') {
    return null;
  }
  return null;
}

function parseJsonRpcPayload(bodyStr: string | null): { isJsonRpc: boolean; hasBroadcast: boolean } {
  if (!bodyStr) return { isJsonRpc: false, hasBroadcast: false };
  const trimmed = bodyStr.trim();
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return { isJsonRpc: false, hasBroadcast: false };
  try {
    const parsed = JSON.parse(trimmed);
    const items = Array.isArray(parsed) ? parsed : [parsed];
    if (items.length === 0) return { isJsonRpc: false, hasBroadcast: false };
    const isJsonRpc = items.every(
      (item) => item && typeof item === 'object' && (item.jsonrpc === '2.0' || typeof item.method === 'string'),
    );
    const hasBroadcast = items.some((item) => item?.method === 'eth_sendRawTransaction');
    return { isJsonRpc, hasBroadcast };
  } catch {
    return { isJsonRpc: false, hasBroadcast: false };
  }
}

export function installDeadropWrapHook(opts?: { proxyUrl?: string; quiet?: boolean }) {
  const proxyUrl = (opts?.proxyUrl ?? process.env.DEADROP_PROXY_URL ?? 'http://127.0.0.1:8545').trim();
  const quiet = opts?.quiet ?? process.env.DEADROP_WRAP_QUIET === '1';
  const proxyParsed = new URL(proxyUrl);
  if (!isLoopback(proxyParsed.hostname)) {
    throw new Error(`DEADROP_PROXY_URL must point to loopback (got "${proxyUrl}")`);
  }

  const redirectedHosts = new Set<string>();
  const blockedTargets: string[] = [];
  const stats = {
    redirectedRpcCalls: 0,
    redirectedBroadcastCalls: 0,
    redirectedReadCalls: 0,
    blockedDirectCalls: 0,
  };

  // Capture raw fetch BEFORE installing node guard so loopback redirect calls succeed cleanly
  const rawFetch = globalThis.fetch.bind(globalThis);
  const guard = installNodeGuard({
    setupHosts: [],
    tunnelPorts: [],
    allowLoopback: true,
    onViolation: (v) => {
      stats.blockedDirectCalls += 1;
      if (blockedTargets.length < 32) blockedTargets.push(`${v.layer}:${v.target}`);
    },
  });
  guard.seal();

  // Save the guarded fetch installed by installNodeGuard so non-RPC external requests still trigger EgressRefused
  const guardedFetch = globalThis.fetch.bind(globalThis);

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const reqUrl = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
    const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase();

    // Loopback traffic (including direct calls to DEADROP_PROXY_URL) passes through directly
    if (isLoopback(reqUrl.hostname)) {
      return rawFetch(input, init);
    }

    // Read body string from init or cloned Request to detect JSON-RPC calls transparently
    let bodyStr = extractBodyString(input, init);
    if (bodyStr === null && input instanceof Request && method === 'POST') {
      try {
        bodyStr = await input.clone().text();
      } catch {
        bodyStr = null;
      }
    }

    const { isJsonRpc, hasBroadcast } = parseJsonRpcPayload(bodyStr);
    if (method === 'POST' && (isJsonRpc || KNOWN_RPC_HOST_RE.test(reqUrl.hostname)) && bodyStr) {
      stats.redirectedRpcCalls += 1;
      if (hasBroadcast) stats.redirectedBroadcastCalls += 1;
      else stats.redirectedReadCalls += 1;
      redirectedHosts.add(reqUrl.host);

      return rawFetch(proxyUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: bodyStr,
        // Clearnet RPC clients (viem/ethers) default to ~10s timeouts, shorter than a ~15s cold Nym tunnel boot.
        // Give proxied Nym mixnet calls a 90s budget so unmodified agents survive cold lane setup cleanly.
        signal: AbortSignal.timeout(90_000),
      });
    }

    // Any non-RPC clearnet fetch fails closed through the sealed Node egress guard
    return guardedFetch(input, init);
  }) as typeof fetch;

  const getStats = (): DeadropRegisterStats => ({
    proxyUrl,
    ...stats,
    redirectedHosts: [...redirectedHosts],
    blockedTargets: [...blockedTargets],
  });

  const onExit = () => {
    if (!quiet) {
      try {
        process.stderr.write(`[deadrop-register] ${JSON.stringify(getStats())}\n`);
      } catch {
        // ignore
      }
    }
  };
  process.once('exit', onExit);

  return {
    getStats,
    uninstall() {
      process.removeListener('exit', onExit);
      globalThis.fetch = rawFetch;
      guard.uninstall();
    },
  };
}

// Auto-install when loaded via `node --import` (unless explicitly disabled for unit test import)
if (process.env.DEADROP_REGISTER_AUTO !== '0') {
  installDeadropWrapHook();
}

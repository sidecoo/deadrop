import type { ContextRole, MixBackend, MixWebSocketLike } from './types.ts';

/**
 * Role-separated DoH IP-literal resolvers (both non-Cloudflare, non-ECS, IP-literal TLS SAN verified).
 *
 * Separating DoH operators by context prevents a single DNS resolver from observing both the read/sync
 * context and the broadcast context (eliminating cross-context DNS correlation).
 * - `read` / `readonly`: Quad9 Unfiltered (9.9.9.10 — Swiss non-profit, non-Cloudflare, non-ECS; avoids 9.9.9.9 threat-intel NXDOMAIN on publicnode.com)
 * - `broadcast`: AdGuard Unfiltered (94.140.14.140 — independent operator from both Cloudflare Pages and Quad9)
 */
export const ROLE_DOH_ENDPOINTS: Record<ContextRole, { operator: string; endpoints: string[] }> = {
  read: {
    operator: 'Quad9 Unfiltered (9.9.9.10)',
    endpoints: ['https://9.9.9.10/dns-query'],
  },
  readonly: {
    operator: 'Quad9 Unfiltered (9.9.9.10)',
    endpoints: ['https://9.9.9.10/dns-query'],
  },
  broadcast: {
    operator: 'AdGuard Unfiltered (94.140.14.140)',
    endpoints: ['https://94.140.14.140/dns-query'],
  },
};

export const DEFAULT_DOH_ENDPOINTS: string[] = ROLE_DOH_ENDPOINTS.read.endpoints;

export function defaultDohForRole(role: ContextRole): { operator: string; endpoints: string[] } {
  const entry = ROLE_DOH_ENDPOINTS[role] ?? ROLE_DOH_ENDPOINTS.read;
  return { operator: entry.operator, endpoints: [...entry.endpoints] };
}

/**
 * The real Nym tunnel. `@nymproject/mix-tunnel` keeps one wasm instance per process (Node) or per
 * page (browser) and allows one `setupMixTunnel` call on it, so one process or page hosts one context.
 * Imports are lazy so that unit tests never load the 18 MB wasm bundle.
 *
 * Cover traffic and Poisson sending are ALWAYS explicitly enabled (`disableCoverTraffic: false`,
 * `disablePoissonTraffic: false`) and TLS is forced (`forceTls: true`).
 */
export function createNymBackend(): MixBackend {
  let fetchMod: typeof import('@nymproject/mix-fetch') | undefined;
  let tunnelMod: typeof import('@nymproject/mix-tunnel') | undefined;
  let wsMod: typeof import('@nymproject/mix-websocket') | undefined;
  return {
    async setup(o) {
      [fetchMod, tunnelMod, wsMod] = await Promise.all([
        import('@nymproject/mix-fetch'),
        import('@nymproject/mix-tunnel'),
        import('@nymproject/mix-websocket'),
      ]);
      await fetchMod.setupMixTunnel({
        clientId: o.clientId,
        preferredGateway: o.preferredGateway,
        preferredIpr: o.preferredIpr,
        dohEndpoints: o.dohEndpoints,
        iprAttemptTimeoutMs: o.iprAttemptTimeoutMs,
        iprMaxAttempts: o.iprMaxAttempts,
        connectTimeoutMs: o.connectTimeoutMs,
        forceTls: true,
        disableCoverTraffic: false,
        disablePoissonTraffic: false,
      });
    },
    fetch(url, init) {
      if (!fetchMod) throw new Error('backend not set up');
      return fetchMod.mixFetch(url, init);
    },
    async dns(hostname) {
      if (!tunnelMod) throw new Error('backend not set up');
      const handle = await tunnelMod.getMixTunnel();
      return handle.mixDNS(hostname);
    },
    webSocket(url) {
      if (!wsMod) throw new Error('backend not set up');
      return new wsMod.MixWebSocket(url) as unknown as MixWebSocketLike;
    },
    async state() {
      if (!fetchMod) return 'idle';
      return (await fetchMod.getTunnelState()).state;
    },
    async disconnect() {
      if (fetchMod) await fetchMod.disconnectMixTunnel();
    },
  };
}

export interface DirectTestBackendOptions {
  /** Custom underlying fetch (default: globalThis.fetch captured at creation time). */
  fetchFn?: typeof fetch;
  /** Simulated exit IP answered for `api.ipify.org` so unit tests never hit the public internet. */
  simulatedExitIp?: string;
  /** Simulated DNS answers for `dns(hostname)` in unit tests. */
  simulatedDns?: Record<string, string>;
}

/**
 * TEST-ONLY direct HTTP backend for deterministic offline unit tests.
 * Never use in production or against non-local endpoints.
 */
export function createDirectTestBackend(opts: DirectTestBackendOptions = {}): MixBackend {
  const baseFetch = opts.fetchFn ?? globalThis.fetch.bind(globalThis);
  let ready = false;
  return {
    async setup() {
      ready = true;
    },
    async fetch(url, init) {
      if (!ready) throw new Error('direct test backend not set up');
      if (opts.simulatedExitIp && new URL(url).hostname === 'api.ipify.org') {
        return new Response(JSON.stringify({ ip: opts.simulatedExitIp }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return baseFetch(url, init);
    },
    async dns(hostname) {
      if (!ready) throw new Error('direct test backend not set up');
      return opts.simulatedDns?.[hostname] ?? '198.51.100.10';
    },
    webSocket() {
      throw new Error('direct test backend does not support WebSockets');
    },
    async state() {
      return ready ? 'connected' : 'idle';
    },
    async disconnect() {
      ready = false;
    },
  };
}

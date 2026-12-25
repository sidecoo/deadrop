import { http } from 'viem';
import type { Transport } from 'viem';
import { createNymBackend, defaultDohForRole } from './backend.ts';
import { createEgressPolicy } from './egress.ts';
import { ContextBusy, EgressRefused, TunnelNotReady, TunnelSetupFailed } from './errors.ts';
import { assertExitIsolated, ipv4Subnet24, type ExitIdentity } from './exit-isolation.ts';
import { isLoopback } from './guard-common.ts';
import { MixHttpClient } from './http-client.ts';
import { padJsonRpcBody } from './privacy-hardening.ts';
import { MemoryRouteLog, describeUrl } from './routelog.ts';
import type {
  ContextRole,
  EgressPolicy,
  HttpClient,
  MixBackend,
  MixWebSocketLike,
  RouteLogEntry,
  RouteLogSink,
  TunnelContext,
  TunnelContextOptions,
  TunnelPrivacyConfig,
} from './types.ts';

/** Headers that may leave the context. Everything else is dropped: no cookies, no per-client headers. */
const ALLOWED_HEADERS = new Set(['accept', 'content-type']);

/** One live context per process or page: the wasm tunnel is a singleton. */
let liveContext: symbol | null = null;

const hex = (n: number) =>
  Array.from(globalThis.crypto.getRandomValues(new Uint8Array(n)), (b) => b.toString(16).padStart(2, '0')).join('');
const byteLen = (s: string) => new TextEncoder().encode(s).length;

async function listIdbNames(): Promise<Set<string>> {
  const idb = (globalThis as { indexedDB?: { databases?: () => Promise<{ name?: string }[]> } }).indexedDB;
  if (!idb?.databases) return new Set();
  try {
    return new Set((await idb.databases()).map((d) => d.name ?? '').filter(Boolean));
  } catch {
    return new Set();
  }
}

async function deleteIdb(name: string): Promise<void> {
  const idb = (
    globalThis as {
      indexedDB?: { deleteDatabase(n: string): { onsuccess: unknown; onerror: unknown; onblocked: unknown } };
    }
  ).indexedDB;
  if (!idb) return;
  await new Promise<void>((resolve) => {
    const req = idb.deleteDatabase(name);
    req.onsuccess = req.onerror = req.onblocked = () => resolve();
  });
}

type Meta = { kind?: RouteLogEntry['kind']; rpcMethod?: string };

export class NymTunnelContext implements TunnelContext {
  readonly id = 't-' + hex(6);
  readonly role: ContextRole;
  readonly clientId: string;
  readonly privacyConfig: TunnelPrivacyConfig;
  readonly #o: TunnelContextOptions;
  readonly #egress: EgressPolicy;
  readonly #routeLog: RouteLogSink;
  readonly #backend: MixBackend;
  readonly #token = Symbol('context');
  #readyPromise: Promise<void> | undefined;
  #state: 'new' | 'connecting' | 'ready' | 'failed' | 'closed' = 'new';
  #idbBefore = new Set<string>();
  #exit: string | undefined;

  constructor(o: TunnelContextOptions) {
    this.#o = o;
    this.role = o.role;
    this.clientId = o.clientId ?? `deadrop-${o.role}-${hex(12)}`;
    this.#egress = o.egress ?? createEgressPolicy({ mode: 'dapp', role: o.role });
    this.#routeLog = o.routeLog ?? new MemoryRouteLog();
    this.#backend = o.backend ?? createNymBackend();
    const roleDoh = defaultDohForRole(o.role);
    const dohEndpoints = o.dohEndpoints && o.dohEndpoints.length > 0 ? [...o.dohEndpoints] : roleDoh.endpoints;
    this.privacyConfig = {
      forceTls: true,
      disableCoverTraffic: false,
      disablePoissonTraffic: false,
      dohEndpoints,
      dohOperator: o.dohEndpoints ? `Custom (${dohEndpoints.join(', ')})` : roleDoh.operator,
    };
  }

  get state(): string {
    return this.#state;
  }

  ready(): Promise<void> {
    if (this.#state === 'closed') return Promise.reject(new TunnelNotReady('context is closed'));
    this.#readyPromise ??= this.#start().catch((e) => {
      if (e instanceof ContextBusy) this.#readyPromise = undefined;
      throw e;
    });
    return this.#readyPromise;
  }

  async #start(): Promise<void> {
    if (liveContext !== null && liveContext !== this.#token) throw new ContextBusy();
    liveContext = this.#token;
    this.#state = 'connecting';
    this.#idbBefore = await listIdbNames();
    try {
      await this.#backend.setup({
        clientId: this.clientId,
        preferredGateway: this.#o.preferredGateway,
        preferredIpr: this.#o.preferredIpr,
        dohEndpoints: [...this.privacyConfig.dohEndpoints],
        iprAttemptTimeoutMs: this.#o.iprAttemptTimeoutMs ?? 30_000,
        iprMaxAttempts: this.#o.iprMaxAttempts ?? 10,
        connectTimeoutMs: this.#o.connectTimeoutMs ?? 300_000,
        forceTls: true,
        disableCoverTraffic: false,
        disablePoissonTraffic: false,
      });
      this.#state = 'ready';
    } catch (e) {
      this.#state = 'failed';
      if (liveContext === this.#token) liveContext = null;
      // Fail closed: no direct fallback of any kind.
      throw new TunnelSetupFailed(String((e as Error)?.message ?? e));
    }
  }

  #assertReady(): void {
    if (this.#state !== 'ready') throw new TunnelNotReady(`state is ${this.#state}; call ready() first`);
  }

  async exitIp(): Promise<string> {
    if (this.#exit) return this.#exit;
    const res = await this.fetch('https://api.ipify.org?format=json', {
      method: 'GET',
      headers: { accept: 'application/json' },
    });
    if (!res.ok) throw new Error(`exit echo answered ${res.status}`);
    const ip = ((await res.json()) as { ip?: string }).ip;
    if (!ip) throw new Error('exit echo returned no ip');
    this.#exit = ip;
    return ip;
  }

  /**
   * Refuses to proceed if this context's exit matches a peer context by exact IP, `/24` IPv4 subnet,
   * or Nym `node_id`.
   */
  async assertExitDiffersFrom(other: string | ExitIdentity, myNodeId?: number): Promise<string> {
    const mine = await this.exitIp();
    const myIdentity: ExitIdentity = {
      ip: mine,
      subnet24: ipv4Subnet24(mine),
      nodeId: myNodeId,
      matchedDirectory: myNodeId !== undefined,
    };
    const peerIdentity: ExitIdentity =
      typeof other === 'string'
        ? { ip: other, subnet24: ipv4Subnet24(other), matchedDirectory: false }
        : other;
    assertExitIsolated(myIdentity, [peerIdentity]);
    return mine;
  }

  /** Resolves a hostname inside the Nym tunnel via `mixDNS` (DoH through exit IPR), logged as kind `dns`. */
  async dns(hostname: string): Promise<string> {
    this.#assertReady();
    const clean = hostname.trim().toLowerCase();
    if (!clean || clean.includes('/') || clean.includes(':')) {
      throw new EgressRefused(hostname, 'invalid DNS hostname');
    }
    this.#egress.checkHttp(clean, '/dns');
    if (!this.#backend.dns) throw new Error('backend does not implement mixDNS');
    const t0 = Date.now();
    const entry: RouteLogEntry = {
      t: new Date(t0).toISOString(),
      ctx: this.role,
      tunnelId: this.id,
      kind: 'dns',
      method: 'DOH',
      host: clean,
      pathClass: '/dns',
    };
    try {
      const ip = await this.#backend.dns(clean);
      entry.status = 200;
      entry.bytesIn = byteLen(ip);
      return ip;
    } finally {
      entry.ms = Date.now() - t0;
      this.#routeLog.write(entry);
    }
  }

  fetch(input: string, init?: RequestInit): Promise<Response> {
    return this.#send(input, init ?? {}, {});
  }

  async #send(input: string, init: RequestInit, meta: Meta): Promise<Response> {
    this.#assertReady();
    const u = describeUrl(input);
    const loopbackHttp = this.#o.allowLoopbackHttp === true && u.protocol === 'http:' && isLoopback(u.host);
    if (u.protocol !== 'https:' && !loopbackHttp) {
      throw new EgressRefused(u.host, `scheme ${u.protocol} is not allowed (https only)`);
    }
    this.#egress.checkHttp(u.host, u.pathClass, input);

    const headers: Record<string, string> = {};
    new Headers(init.headers).forEach((v, k) => {
      if (ALLOWED_HEADERS.has(k.toLowerCase())) headers[k.toLowerCase()] = v;
    });
    const body = init.body;
    const bytesOut =
      typeof body === 'string'
        ? byteLen(body)
        : body instanceof Uint8Array
          ? body.byteLength
          : body
            ? undefined
            : 0;
    const t0 = Date.now();
    const entry: RouteLogEntry = {
      t: new Date(t0).toISOString(),
      ctx: this.role,
      tunnelId: this.id,
      kind: meta.kind ?? 'http',
      method: (init.method ?? 'GET').toUpperCase(),
      host: u.host,
      pathClass: u.pathClass,
      rpcMethod: meta.rpcMethod,
      bytesOut,
    };
    try {
      // Never auto-follow HTTP redirects: an allowlisted host could 302 to an unallowlisted or http:// URL.
      const res = await this.#backend.fetch(input, {
        method: init.method,
        headers,
        body: init.body,
        signal: init.signal,
        redirect: 'manual',
      });
      entry.status = res.status;
      entry.bytesIn = Number(res.headers.get('content-length')) || undefined;
      if ((res.status >= 300 && res.status < 400) || res.type === 'opaqueredirect') {
        throw new EgressRefused(u.host, `HTTP redirect (${res.status}) refused to prevent allowlist/HTTPS bypass`);
      }
      return res;
    } finally {
      entry.ms = Date.now() - t0;
      this.#routeLog.write(entry);
    }
  }

  httpClient(): HttpClient {
    return new MixHttpClient({ fetchFn: (url, init) => this.fetch(url, init) });
  }

  /** viem `http` transport over this context. One JSON-RPC message per request; batches are refused. */
  viemTransport(url: string, opts?: { timeoutMs?: number; retries?: number }): Transport {
    const timeoutMs = opts?.timeoutMs ?? 120_000;
    const retriesOverride = opts?.retries;
    return http(url, {
      batch: false,
      retryCount: 0,
      timeout: timeoutMs,
      fetchFn: (async (input: unknown, init?: RequestInit) =>
        this.rpcFetch(String(input instanceof URL ? input.href : input), init ?? {}, retriesOverride)) as typeof fetch,
    });
  }

  /** The fetch behind viemTransport: one JSON-RPC message, egress-checked, logged as kind `rpc`. */
  async rpcFetch(url: string, init: RequestInit, retriesOverride?: number): Promise<Response> {
    let rawBody: string;
    if (typeof init.body === 'string') rawBody = init.body;
    else if (init.body instanceof Uint8Array) rawBody = new TextDecoder().decode(init.body);
    else rawBody = String(init.body ?? '');

    let msg: unknown;
    try {
      msg = JSON.parse(rawBody);
    } catch {
      throw new EgressRefused('rpc', 'request body is not JSON');
    }
    if (Array.isArray(msg)) throw new EgressRefused('rpc', 'JSON-RPC batches are not allowed');
    const { method, params } = msg as { method?: string; params?: unknown[] };
    this.#egress.checkRpc(String(method), params ?? []);
    const outboundBody = this.#o.padBytes && this.#o.padBytes >= 64 ? padJsonRpcBody(rawBody, this.#o.padBytes) : rawBody;
    const retries = method === 'eth_sendRawTransaction' ? 0 : (retriesOverride ?? 1);
    let last: unknown;
    for (let i = 0; i <= retries; i++) {
      try {
        return await this.#send(url, { ...init, body: outboundBody }, { kind: 'rpc', rpcMethod: method });
      } catch (e) {
        if (e instanceof EgressRefused || e instanceof TunnelNotReady) throw e;
        last = e;
      }
    }
    throw last;
  }

  webSocket(url: string): MixWebSocketLike {
    this.#assertReady();
    const u = describeUrl(url);
    if (u.protocol !== 'wss:') throw new EgressRefused(u.host, `scheme ${u.protocol} is not allowed (wss only)`);
    this.#egress.checkHttp(u.host, u.pathClass, url);
    const ws = this.#backend.webSocket(url);
    const t0 = Date.now();
    const log = (extra: Partial<RouteLogEntry>) =>
      this.#routeLog.write({
        t: new Date().toISOString(),
        ctx: this.role,
        tunnelId: this.id,
        kind: 'ws',
        host: u.host,
        pathClass: u.pathClass,
        ...extra,
      });
    ws.addEventListener('open', () => log({ method: 'OPEN', ms: Date.now() - t0 }));
    ws.addEventListener('close', () => log({ method: 'CLOSE', ms: Date.now() - t0 }));
    const send = ws.send.bind(ws);
    ws.send = async (data) => {
      if (typeof data === 'string') {
        let m: { method?: string; params?: unknown[] } | undefined;
        try {
          m = JSON.parse(data);
        } catch {
          throw new EgressRefused(u.host, 'websocket frame is not JSON');
        }
        this.#egress.checkRpc(String(m?.method), m?.params ?? []);
        log({ kind: 'rpc', method: 'WS', rpcMethod: m?.method, bytesOut: byteLen(data) });
      } else {
        throw new EgressRefused(u.host, 'binary websocket frames are not allowed');
      }
      return send(data);
    };
    return ws;
  }

  async close(wipeStorage: boolean): Promise<void> {
    if (this.#state === 'closed') return;
    const was = this.#state;
    this.#state = 'closed';
    try {
      if (was === 'ready' || was === 'connecting') await this.#backend.disconnect();
    } finally {
      if (liveContext === this.#token) liveContext = null;
    }
    if (wipeStorage) {
      const after = await listIdbNames();
      for (const name of after) {
        if (!this.#idbBefore.has(name) || name.includes(this.clientId)) await deleteIdb(name);
      }
    }
  }
}

export function createTunnelContext(o: TunnelContextOptions): NymTunnelContext {
  return new NymTunnelContext(o);
}

import type { Transport } from 'viem';

export type ContextRole = 'read' | 'broadcast' | 'readonly';

export interface HttpRequestOptions {
  timeout?: number;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  cache?: RequestCache;
}

export interface HttpClient {
  get<T>(url: string, options?: HttpRequestOptions): Promise<T>;
  post<T>(url: string, body: unknown, options?: HttpRequestOptions): Promise<T>;
  getBinary(url: string, options?: HttpRequestOptions): Promise<Uint8Array>;
}

export interface RouteLogEntry {
  t: string;
  ctx: ContextRole;
  tunnelId: string;
  kind: 'http' | 'ws' | 'rpc' | 'dns';
  method?: string;
  host: string;
  pathClass: string;
  rpcMethod?: string;
  status?: number;
  ms?: number;
  bytesOut?: number;
  bytesIn?: number;
}

export interface RouteLogSink {
  write(entry: RouteLogEntry): void;
}

export interface EgressPolicy {
  /** Throws EgressRefused for anything on the deny list or not on the allow list. */
  checkHttp(host: string, pathClass: string, rawUrl?: string): void;
  checkRpc(method: string, params: unknown[]): void;
}

/** The part of a WebSocket Deadrop uses. MixWebSocket satisfies it. */
export interface MixWebSocketLike extends EventTarget {
  readonly url: string;
  readonly readyState: number;
  opened(): Promise<void>;
  send(data: string | ArrayBuffer | Uint8Array): Promise<void>;
  close(code?: number, reason?: string): Promise<void>;
}

export interface TunnelPrivacyConfig {
  forceTls: true;
  disableCoverTraffic: false;
  disablePoissonTraffic: false;
  dohEndpoints: readonly string[];
  dohOperator: string;
}

export interface TunnelContextOptions {
  role: ContextRole;
  /** Default: random per context instance (`deadrop-<role>-<24-hex>`). */
  clientId?: string;
  preferredGateway?: string;
  preferredIpr?: string;
  /** Default: role-separated IP-literal DoH operator (Quad9 for read/readonly, AdGuard Unfiltered for broadcast). */
  dohEndpoints?: string[];
  /** Default 30_000. */
  iprAttemptTimeoutMs?: number;
  /** Default 10. */
  iprMaxAttempts?: number;
  /** Default 300_000. */
  connectTimeoutMs?: number;
  /** Optional route log sink (defaults to an internal `MemoryRouteLog`). */
  routeLog?: RouteLogSink;
  /** Optional egress policy (defaults to `createEgressPolicy({ mode: 'dapp', role })`). */
  egress?: EgressPolicy;
  /** Test seam: the mixnet. Default: the real Nym tunnel (one per process / page). */
  backend?: MixBackend;
  /**
   * Optional fixed-size JSON-RPC request padding bucket in UTF-8 bytes (e.g. `2048`).
   * Default: `0` (disabled). When set >= 64, outgoing JSON-RPC payloads are padded with
   * RFC 8259 trailing spaces to an exact multiple of `padBytes`.
   */
  padBytes?: number;
  /**
   * TEST-ONLY: permit plain `http:` / `ws:` to loopback hosts (`127.0.0.1`, `localhost`, `::1`).
   * Non-loopback hosts always require `https:`/`wss:`. Default: false.
   */
  allowLoopbackHttp?: boolean;
}

export interface TunnelContext {
  readonly id: string;
  readonly role: ContextRole;
  readonly clientId: string;
  readonly privacyConfig: TunnelPrivacyConfig;
  ready(): Promise<void>;
  exitIp(): Promise<string>;
  dns(hostname: string): Promise<string>;
  fetch(input: string, init?: RequestInit): Promise<Response>;
  httpClient(): HttpClient;
  viemTransport(url: string, opts?: { timeoutMs?: number; retries?: number }): Transport;
  webSocket(url: string): MixWebSocketLike;
  close(wipeStorage: boolean): Promise<void>;
}

/** What the context needs from the mixnet. The default implementation wraps @nymproject/mix-fetch & mix-tunnel. */
export interface MixBackend {
  setup(opts: {
    clientId: string;
    preferredGateway?: string;
    preferredIpr?: string;
    dohEndpoints: string[];
    iprAttemptTimeoutMs: number;
    iprMaxAttempts: number;
    connectTimeoutMs: number;
    forceTls: true;
    disableCoverTraffic: false;
    disablePoissonTraffic: false;
  }): Promise<void>;
  fetch(url: string, init: RequestInit): Promise<Response>;
  dns?(hostname: string): Promise<string>;
  webSocket(url: string): MixWebSocketLike;
  state(): Promise<string>;
  disconnect(): Promise<void>;
}

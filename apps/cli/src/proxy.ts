import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { dirname, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { keccak256, recoverTransactionAddress, type Hex, type TransactionSerialized } from 'viem';
import {
  CHAIN_BSC,
  CHAIN_OPBNB,
  DEFAULT_PAD_BYTES,
  ExitIsolationViolation,
  assertExitIsolated,
  defaultDohForRole,
  defaultRpcUrlsForRole,
  evaluateStrictLinkagePolicy,
  executeDecoyRead,
  generateLocalRingSalt,
  getEpochIndex,
  inspectRpcAccountLinkage,
  padJsonRpcBody,
  selectAlternativeIpr,
  type ContextRole,
  type ExitIdentity,
  type NymDescribedNodeRaw,
} from '../../../packages/nym-transport/src/index.ts';

export interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method: string;
  params?: unknown[];
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export interface LaneSnapshot {
  laneId: string;
  chainId?: number;
  role: ContextRole;
  pinnedAccount?: string;
  exit?: ExitIdentity;
  dohOperator: string;
  rpcOperator: string;
  requestsServed: number;
  keepalivesSent?: number;
  reconnections?: number;
}

export interface ProxyRouterBackend {
  /** Execute one JSON-RPC call on a role-isolated, chain-isolated & account-isolated lane. */
  dispatch(opts: {
    role: 'read' | 'broadcast';
    laneId: string;
    pinnedAccount?: string;
    chainId: number;
    method: string;
    params: unknown[];
    paddedBody: string;
    padBytes: number;
  }): Promise<unknown>;
  listLanes(): LaneSnapshot[];
  close(): Promise<void>;
}

export interface DeadropProxyOptions {
  host?: string;
  port?: number;
  chainId?: number;
  /** Allow binding a non-loopback address (e.g. `0.0.0.0` inside Docker airlock internal network). Default: false. */
  allowLan?: boolean;
  /** Explicit opt-in allowing `eth_sendRawTransaction` on BSC Mainnet (56) and opBNB Mainnet (204). Default: false (both stay read-only). */
  allowMainnetBroadcast?: boolean;
  /** Strict anti-clustering mode: allows verified single-account Multicall3 reads while blocking cross-account Multicall3, cross-account batches, and mixed read+broadcast batches. Default: true. */
  strict?: boolean;
  /** Experimental opt-in decoy ring size for balance/nonce reads (`0` disables, `2..64` enables). Default: 0 (disabled). */
  kAnon?: number;
  /** Fixed-size JSON-RPC padding bucket in bytes (`0` disables, integer >= 64 enables; default `2048`). */
  padBytes?: number;
  /** Idle tunnel keepalive interval in ms (defends against nymtech/nym#7558 >60s idle drop). Default: 40000 (`0` disables). */
  keepaliveMs?: number;
  /** Maximum distinct per-account Read lanes before rejecting new accounts in strict mode. Default: 4. */
  maxReadLanes?: number;
  /** Maximum distinct per-account Broadcast lanes before rejecting new senders in strict mode. Default: 4. */
  maxBroadcastLanes?: number;
  /** Optional explicit epoch for deterministic tests. */
  epoch?: number;
  /** Optional local secret salt for decoy ring (defaults to a fresh 256-bit CSPRNG secret per proxy instance). */
  ringSalt?: string;
  /** Optional pool of active chain EOAs to draw decoys from. */
  decoyPool?: readonly string[];
  /** Optional inter-decoy jitter max ms (default 0). */
  decoyJitterMaxMs?: number;
  /** Injectable router backend (defaults to isolated OS-process Nym workers). */
  router?: ProxyRouterBackend;
}

export interface ProxyStats {
  totalRequests: number;
  readRequests: number;
  broadcastRequests: number;
  blockedRequests: number;
  decoyQueriesEmitted: number;
  paddedPayloads: number;
}

export interface WorkerSpawnInit {
  role: 'read' | 'broadcast';
  chainId: number;
  padBytes: number;
  preferredIpr?: string;
  peerExits: ExitIdentity[];
  allowMainnetBroadcast: boolean;
}

export interface SpawnedWorkerProcess {
  stdin: { write(chunk: string): unknown };
  stdout: NodeJS.ReadableStream;
  stderr?: { resume(): void };
  kill(): unknown;
  on(event: 'exit', listener: (code: number | null) => void): unknown;
}

interface WorkerHandle {
  workerKey: string;
  laneId: string;
  chainId: number;
  role: 'read' | 'broadcast';
  pinnedAccount?: string;
  child: SpawnedWorkerProcess;
  spawnPromise?: Promise<WorkerHandle>;
  exit: ExitIdentity;
  dohOperator: string;
  rpcOperator: string;
  requestsServed: number;
  lastActivityAt: number;
  consecutiveFailures: number;
  keepalivesSent: number;
  reconnections: number;
  terminated: boolean;
  keepaliveTimer?: ReturnType<typeof setInterval>;
  pending: Map<string, { resolve: (v: unknown) => void; reject: (e: Error) => void; timer: ReturnType<typeof setTimeout> }>;
  reqSeq: number;
}

export const DEFAULT_KEEPALIVE_MS = 40_000;
const DISPATCH_TIMEOUT_MS = 45_000;
const KEEPALIVE_TIMEOUT_MS = 22_000;
const FAILED_EXIT_TTL_MS = 15 * 60_000;
const MAX_TX_LANE_MAP = 256;
const MAX_ISOLATION_RETRIES = 3;

export function isTransportOrTimeoutFailure(err: unknown): boolean {
  const e = err as { code?: number; message?: string };
  if (typeof e?.code === 'number' && e.code !== -32603) return false;
  const msg = String(e?.message ?? err).toLowerCase();
  if (msg.includes('proxy shutting down')) return false;
  return (
    msg.includes('timed out') ||
    msg.includes('timeout') ||
    msg.includes('exited') ||
    msg.includes('recycled') ||
    msg.includes('all rpc endpoints failed') ||
    msg.includes('tunnel') ||
    msg.includes('hyper error') ||
    msg.includes('connection error') ||
    msg.includes('connection closed') ||
    msg.includes('gateway client error') ||
    msg.includes('gateway selection error') ||
    msg.includes('socket') ||
    msg.includes('econn') ||
    msg.includes('epipe') ||
    msg.includes('fetch failed')
  );
}

/**
 * Live Nym router spawning one isolated OS child process (`proxy-worker.ts`) per `(chainId, laneId)`:
 * - Separate WASM tunnel, `installNodeGuard()`, DoH operator, RPC operator, `/24` subnet & `node_id`
 *   between Read lane(s) and Broadcast lane(s), across chains, AND across distinct accounts.
 * - 40-second account-free `eth_chainId` keepalive heartbeat (defends against `nymtech/nym#7558` >60s idle drop).
 * - Automatic dead-tunnel detection, teardown, and exit rotation (fail-closed: never falls back to clearnet).
 */
export class SubprocessNymProxyRouter implements ProxyRouterBackend {
  readonly #padBytes: number;
  readonly #keepaliveMs: number;
  readonly #dispatchTimeoutMs: number;
  readonly #startupTimeoutMs: number;
  readonly #allowMainnetBroadcast: boolean;
  readonly #loadDirectoryFn?: () => Promise<NymDescribedNodeRaw[]>;
  readonly #spawnWorkerFn?: (init: WorkerSpawnInit) => SpawnedWorkerProcess;
  readonly #workers = new Map<string, Promise<WorkerHandle>>();
  readonly #readyWorkers = new Map<string, WorkerHandle>();
  readonly #spawningChildren = new Set<SpawnedWorkerProcess>();
  readonly #liveChildren = new Set<SpawnedWorkerProcess>();
  readonly #failedExits: Array<{ ip: string; nodeId?: number; failedAt: number }> = [];
  readonly #laneReconnections = new Map<string, number>();
  #directoryCache: NymDescribedNodeRaw[] | null = null;
  #closed = false;

  constructor(opts: {
    chainId?: number;
    padBytes: number;
    keepaliveMs?: number;
    dispatchTimeoutMs?: number;
    startupTimeoutMs?: number;
    allowMainnetBroadcast?: boolean;
    loadDirectory?: () => Promise<NymDescribedNodeRaw[]>;
    spawnWorker?: (init: WorkerSpawnInit) => SpawnedWorkerProcess;
  }) {
    this.#padBytes = opts.padBytes;
    this.#keepaliveMs = opts.keepaliveMs ?? DEFAULT_KEEPALIVE_MS;
    this.#dispatchTimeoutMs = opts.dispatchTimeoutMs ?? DISPATCH_TIMEOUT_MS;
    this.#startupTimeoutMs = opts.startupTimeoutMs ?? 120_000;
    this.#allowMainnetBroadcast = opts.allowMainnetBroadcast === true;
    this.#loadDirectoryFn = opts.loadDirectory;
    this.#spawnWorkerFn = opts.spawnWorker;
  }

  #emitLaneEvent(event: Record<string, unknown>): void {
    try {
      process.stderr.write(`[deadrop-proxy] ${JSON.stringify({ ts: new Date().toISOString(), ...event })}\n`);
    } catch {
      // ignore
    }
  }

  #pruneFailedExits(): void {
    const cutoff = Date.now() - FAILED_EXIT_TTL_MS;
    while (this.#failedExits.length > 0 && this.#failedExits[0]!.failedAt < cutoff) {
      this.#failedExits.shift();
    }
  }

  #recordFailedExit(exit?: ExitIdentity): void {
    if (!exit?.ip) return;
    this.#failedExits.push({ ip: exit.ip, nodeId: exit.nodeId, failedAt: Date.now() });
    if (this.#failedExits.length > 32) this.#failedExits.shift();
  }

  #terminateHandle(handle: WorkerHandle, reason: string): void {
    if (handle.terminated) return;
    handle.terminated = true;
    if (handle.keepaliveTimer) {
      clearInterval(handle.keepaliveTimer);
      handle.keepaliveTimer = undefined;
    }
    for (const [, p] of handle.pending) {
      clearTimeout(p.timer);
      p.reject(new Error(`Nym worker lane "${handle.workerKey}" recycled (${reason})`));
    }
    handle.pending.clear();
    try {
      handle.child.stdin.write(JSON.stringify({ type: 'shutdown' }) + '\n');
    } catch {
      // ignore
    }
    try {
      handle.child.kill();
    } catch {
      // ignore
    }
    this.#liveChildren.delete(handle.child);
  }

  #recycleWorker(workerKey: string, reason: string, expectedWorker?: WorkerHandle, failedExit?: ExitIdentity): void {
    const activeReady = this.#readyWorkers.get(workerKey);
    const target = expectedWorker ?? activeReady;

    // Always ensure the failing worker instance itself is cleanly terminated so no orphan survives.
    if (target) {
      this.#terminateHandle(target, reason);
    }

    // Identity-checked map eviction: NEVER evict a newer replacement worker/spawnPromise created by
    // another concurrent caller after `expectedWorker` already crashed or was recycled.
    const matchesReady = expectedWorker ? activeReady === expectedWorker : Boolean(activeReady);
    const matchesSpawnPromise = expectedWorker
      ? Boolean(expectedWorker.spawnPromise && this.#workers.get(workerKey) === expectedWorker.spawnPromise)
      : this.#workers.has(workerKey);

    if (!matchesReady && !matchesSpawnPromise) {
      return;
    }

    this.#recordFailedExit(failedExit ?? target?.exit);
    if (matchesReady) {
      this.#readyWorkers.delete(workerKey);
    }
    if (matchesSpawnPromise) {
      this.#workers.delete(workerKey);
    }
    const reconnections = (this.#laneReconnections.get(workerKey) ?? 0) + 1;
    this.#laneReconnections.set(workerKey, reconnections);
    this.#emitLaneEvent({
      event: 'lane_recycled',
      role: target?.role,
      chainId: target?.chainId,
      reason,
      previousNodeId: (failedExit ?? target?.exit)?.nodeId ?? null,
      previousSubnet24: (failedExit ?? target?.exit)?.subnet24 ?? null,
      reconnections,
    });
  }

  #startKeepalive(handle: WorkerHandle): void {
    if (this.#keepaliveMs <= 0 || this.#closed) return;
    const interval = setInterval(() => {
      if (this.#closed || this.#readyWorkers.get(handle.workerKey) !== handle) {
        clearInterval(interval);
        return;
      }
      if (handle.pending.size > 0) return;
      if (Date.now() - handle.lastActivityAt < this.#keepaliveMs - 1_000) return;

      const id = `ka-${++handle.reqSeq}`;
      const timer = setTimeout(() => {
        handle.pending.delete(id);
        handle.consecutiveFailures += 1;
        this.#recycleWorker(handle.workerKey, 'keepalive timeout (nymtech/nym#7558 defense)', handle, handle.exit);
      }, KEEPALIVE_TIMEOUT_MS);
      timer.unref?.();

      handle.pending.set(id, {
        resolve: () => {
          handle.lastActivityAt = Date.now();
          handle.consecutiveFailures = 0;
          handle.keepalivesSent += 1;
        },
        reject: () => {
          handle.consecutiveFailures += 1;
          this.#recycleWorker(handle.workerKey, 'keepalive failure (exit rotated)', handle, handle.exit);
        },
        timer,
      });
      try {
        handle.child.stdin.write(JSON.stringify({ id, type: 'keepalive' }) + '\n');
      } catch {
        clearTimeout(timer);
        handle.pending.delete(id);
        this.#recycleWorker(handle.workerKey, 'keepalive stdin closed', handle, handle.exit);
      }
    }, Math.max(5_000, Math.min(this.#keepaliveMs, 20_000)));
    interval.unref?.();
    handle.keepaliveTimer = interval;
  }

  async #loadDirectory(): Promise<NymDescribedNodeRaw[]> {
    if (this.#directoryCache && this.#directoryCache.length > 0) return this.#directoryCache;
    if (this.#loadDirectoryFn) {
      const nodes = await this.#loadDirectoryFn();
      if (nodes.length > 0) this.#directoryCache = nodes;
      return nodes;
    }
    try {
      const res = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described', {
        signal: AbortSignal.timeout(20_000),
      });
      if (res.ok) {
        const j = (await res.json()) as { data?: NymDescribedNodeRaw[] };
        if (j.data && j.data.length > 0) {
          this.#directoryCache = j.data;
          return this.#directoryCache;
        }
      }
    } catch {
      // fall through to fail-closed check
    }
    return [];
  }

  async #spawnSingleAttempt(
    workerKey: string,
    chainId: number,
    laneId: string,
    role: 'read' | 'broadcast',
    pinnedAccount: string | undefined,
    nodes: readonly NymDescribedNodeRaw[],
    promiseRef: () => Promise<WorkerHandle>,
  ): Promise<WorkerHandle> {
    this.#pruneFailedExits();
    const peerExits = [...this.#readyWorkers.values()]
      .filter((w) => w.workerKey !== workerKey)
      .map((w) => w.exit);
    const excludeIps = [...peerExits.map((e) => e.ip), ...this.#failedExits.map((e) => e.ip)];
    const excludeNodeIds = [
      ...peerExits.map((e) => e.nodeId),
      ...this.#failedExits.map((e) => e.nodeId),
    ].filter((n): n is number => n !== undefined);
    const preferredIpr =
      excludeIps.length > 0 || excludeNodeIds.length > 0
        ? selectAlternativeIpr(nodes, { ips: excludeIps, nodeIds: excludeNodeIds })?.iprAddress
        : undefined;

    const initObj: WorkerSpawnInit = {
      role,
      chainId,
      padBytes: this.#padBytes,
      preferredIpr,
      peerExits,
      allowMainnetBroadcast:
        this.#allowMainnetBroadcast && role === 'broadcast' && (chainId === CHAIN_BSC || chainId === CHAIN_OPBNB),
    };

    const child: SpawnedWorkerProcess = this.#spawnWorkerFn
      ? this.#spawnWorkerFn(initObj)
      : spawn(process.execPath, [resolve(dirname(fileURLToPath(import.meta.url)), 'proxy-worker.ts'), JSON.stringify(initObj)], {
          stdio: ['pipe', 'pipe', 'pipe'],
          windowsHide: true,
        });
    this.#spawningChildren.add(child);
    this.#liveChildren.add(child);
    // Drain stderr continuously so verbose Nym WASM logs can never fill the pipe buffer and deadlock the child
    child.stderr?.resume();

    const pending = new Map<
      string,
      { resolve: (v: unknown) => void; reject: (e: Error) => void; timer: ReturnType<typeof setTimeout> }
    >();
    const rl = createInterface({ input: child.stdout, crlfDelay: Infinity });

    return new Promise<WorkerHandle>((resolveReady, rejectReady) => {
      let settled = false;
      const failStartup = (err: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        this.#spawningChildren.delete(child);
        this.#liveChildren.delete(child);
        try {
          rl.close();
        } catch {
          // ignore
        }
        try {
          child.kill();
        } catch {
          // ignore
        }
        rejectReady(err);
      };

      const timer = setTimeout(() => {
        failStartup(new Error(`Nym worker lane "${workerKey}" (${role}) timed out during tunnel setup`));
      }, this.#startupTimeoutMs);

      rl.on('line', (line) => {
        if (!line.trim()) return;
        let msg: Record<string, unknown>;
        try {
          msg = JSON.parse(line);
        } catch {
          return;
        }
        if (msg.type === 'ready' && !settled) {
          if (this.#closed) {
            failStartup(new Error('Proxy shutting down'));
            return;
          }
          const candidateExit = msg.exit as ExitIdentity | undefined;
          // Race-condition defense: re-verify isolation against ALL currently ready peer workers
          // atomically right before registering this worker!
          const livePeers = [...this.#readyWorkers.values()]
            .filter((w) => w.workerKey !== workerKey)
            .map((w) => w.exit);
          try {
            if (!candidateExit || typeof candidateExit.ip !== 'string') {
              throw new ExitIsolationViolation('missing-node-id', 'worker ready payload missing exit identity');
            }
            assertExitIsolated(candidateExit, livePeers, { requireNodeId: true });
          } catch (isoErr) {
            this.#recordFailedExit(candidateExit);
            try {
              child.stdin.write(JSON.stringify({ type: 'shutdown' }) + '\n');
            } catch {
              // ignore
            }
            failStartup(isoErr instanceof Error ? isoErr : new Error(String(isoErr)));
            return;
          }

          settled = true;
          clearTimeout(timer);
          this.#spawningChildren.delete(child);
          const handle: WorkerHandle = {
            workerKey,
            laneId,
            chainId,
            role,
            pinnedAccount,
            child,
            spawnPromise: promiseRef(),
            exit: candidateExit,
            dohOperator: String(msg.dohOperator ?? defaultDohForRole(role).operator),
            rpcOperator: String(msg.rpcOperator ?? ''),
            requestsServed: 0,
            lastActivityAt: Date.now(),
            consecutiveFailures: 0,
            keepalivesSent: 0,
            reconnections: this.#laneReconnections.get(workerKey) ?? 0,
            terminated: false,
            pending,
            reqSeq: 0,
          };
          this.#readyWorkers.set(workerKey, handle);
          this.#startKeepalive(handle);
          this.#emitLaneEvent({
            event: 'lane_ready',
            role,
            chainId,
            nodeId: handle.exit.nodeId ?? null,
            subnet24: handle.exit.subnet24 ?? null,
            location: handle.exit.location ?? null,
            reconnections: handle.reconnections,
          });
          resolveReady(handle);
          return;
        }
        if (msg.type === 'fatal') {
          failStartup(new Error(String(msg.error ?? 'worker fatal error')));
          return;
        }
        if ((msg.type === 'rpc_result' || msg.type === 'keepalive_result') && typeof msg.id === 'string') {
          const p = pending.get(msg.id);
          if (!p) return;
          clearTimeout(p.timer);
          pending.delete(msg.id);
          if (msg.ok) {
            p.resolve(msg.result ?? msg.chainId);
          } else {
            const err = new Error(String(msg.message ?? 'RPC worker error')) as Error & { code?: number; data?: unknown };
            err.code = typeof msg.code === 'number' ? msg.code : -32603;
            err.data = msg.data;
            p.reject(err);
          }
        }
      });

      child.on('exit', (code) => {
        clearTimeout(timer);
        this.#spawningChildren.delete(child);
        this.#liveChildren.delete(child);
        try {
          rl.close();
        } catch {
          // ignore
        }
        const current = this.#readyWorkers.get(workerKey);
        if (current?.child === child) {
          current.terminated = true;
          if (current.keepaliveTimer) {
            clearInterval(current.keepaliveTimer);
            current.keepaliveTimer = undefined;
          }
          this.#readyWorkers.delete(workerKey);
        }
        if (this.#workers.get(workerKey) === promiseRef()) {
          this.#workers.delete(workerKey);
        }
        if (!settled) {
          failStartup(new Error(`Nym worker lane "${workerKey}" exited before ready (code=${code})`));
        }
        for (const [, p] of pending) {
          clearTimeout(p.timer);
          p.reject(new Error(`Nym worker lane "${workerKey}" exited unexpectedly (code=${code})`));
        }
        pending.clear();
      });
    });
  }

  async #getOrSpawnWorker(
    chainId: number,
    laneId: string,
    role: 'read' | 'broadcast',
    pinnedAccount?: string,
  ): Promise<WorkerHandle> {
    if (this.#closed) {
      throw new Error('Proxy shutting down');
    }
    const workerKey = `${chainId}:${laneId}`;
    const existing = this.#workers.get(workerKey);
    if (existing) return existing;

    let promise!: Promise<WorkerHandle>;
    promise = (async () => {
      const nodes = await this.#loadDirectory();
      if (nodes.length === 0) {
        throw new ExitIsolationViolation(
          'missing-node-id',
          'Nym validator directory unavailable; refusing fail-open worker startup without node_id verification',
        );
      }
      let lastErr: unknown;
      for (let attempt = 0; attempt < MAX_ISOLATION_RETRIES; attempt++) {
        try {
          return await this.#spawnSingleAttempt(workerKey, chainId, laneId, role, pinnedAccount, nodes, () => promise);
        } catch (err) {
          lastErr = err;
          if (err instanceof ExitIsolationViolation && err.reasonKind !== 'missing-node-id' && attempt + 1 < MAX_ISOLATION_RETRIES) {
            this.#emitLaneEvent({
              event: 'exit_collision_rotated',
              role,
              chainId,
              reason: err.reasonKind,
              attempt: attempt + 1,
            });
            continue;
          }
          throw err;
        }
      }
      throw lastErr instanceof Error ? lastErr : new Error(String(lastErr));
    })();

    this.#workers.set(workerKey, promise);
    promise.catch(() => {
      if (this.#workers.get(workerKey) === promise) {
        this.#workers.delete(workerKey);
      }
    });
    return promise;
  }

  async #sendToWorker(worker: WorkerHandle, method: string, params: unknown[]): Promise<unknown> {
    const id = `r-${++worker.reqSeq}`;
    worker.requestsServed += 1;
    return new Promise((resolveReq, rejectReq) => {
      const timer = setTimeout(() => {
        worker.pending.delete(id);
        rejectReq(new Error(`Nym worker lane "${worker.workerKey}" timed out servicing ${method}`));
      }, this.#dispatchTimeoutMs);
      worker.pending.set(id, {
        resolve: (val) => {
          worker.lastActivityAt = Date.now();
          worker.consecutiveFailures = 0;
          resolveReq(val);
        },
        reject: (err) => {
          rejectReq(err);
        },
        timer,
      });
      worker.child.stdin.write(JSON.stringify({ id, type: 'rpc', method, params }) + '\n');
    });
  }

  async dispatch(opts: {
    role: 'read' | 'broadcast';
    laneId: string;
    pinnedAccount?: string;
    chainId: number;
    method: string;
    params: unknown[];
    paddedBody: string;
    padBytes: number;
  }): Promise<unknown> {
    if (
      opts.role === 'broadcast' &&
      opts.method === 'eth_sendRawTransaction' &&
      (opts.chainId === CHAIN_BSC || opts.chainId === CHAIN_OPBNB) &&
      !this.#allowMainnetBroadcast
    ) {
      throw Object.assign(
        new Error(
          `Mainnet chain ${opts.chainId} is read-only by default; pass --allow-mainnet-broadcast to opt in`,
        ),
        { code: 4200 },
      );
    }
    const workerKey = `${opts.chainId}:${opts.laneId}`;
    const canRetryAfterRotate = opts.method !== 'eth_sendRawTransaction';

    for (let attempt = 0; attempt <= (canRetryAfterRotate ? 1 : 0); attempt++) {
      const worker = await this.#getOrSpawnWorker(opts.chainId, opts.laneId, opts.role, opts.pinnedAccount);
      try {
        return await this.#sendToWorker(worker, opts.method, opts.params);
      } catch (err) {
        if (!isTransportOrTimeoutFailure(err)) {
          throw err;
        }
        worker.consecutiveFailures += 1;
        this.#recycleWorker(workerKey, `transport failure on ${opts.method}`, worker, worker.exit);
        if (attempt >= (canRetryAfterRotate ? 1 : 0)) {
          throw err;
        }
      }
    }
    throw new Error(`Nym worker lane "${workerKey}" failed servicing ${opts.method}`);
  }

  listLanes(): LaneSnapshot[] {
    return [...this.#readyWorkers.values()].map((w) => ({
      laneId: w.laneId,
      chainId: w.chainId,
      role: w.role,
      pinnedAccount: w.pinnedAccount,
      exit: w.exit,
      dohOperator: w.dohOperator,
      rpcOperator: w.rpcOperator,
      requestsServed: w.requestsServed,
      keepalivesSent: w.keepalivesSent,
      reconnections: w.reconnections,
    }));
  }

  async close(): Promise<void> {
    this.#closed = true;
    for (const child of this.#spawningChildren) {
      try {
        child.kill();
      } catch {
        // ignore
      }
    }
    this.#spawningChildren.clear();
    for (const w of this.#readyWorkers.values()) {
      w.terminated = true;
      if (w.keepaliveTimer) {
        clearInterval(w.keepaliveTimer);
        w.keepaliveTimer = undefined;
      }
      for (const [, p] of w.pending) {
        clearTimeout(p.timer);
        p.reject(new Error('Proxy shutting down'));
      }
      w.pending.clear();
      try {
        w.child.stdin.write(JSON.stringify({ type: 'shutdown' }) + '\n');
        w.child.kill();
      } catch {
        // ignore
      }
      this.#liveChildren.delete(w.child);
    }
    for (const child of this.#liveChildren) {
      try {
        child.kill();
      } catch {
        // ignore
      }
    }
    this.#liveChildren.clear();
    this.#workers.clear();
    this.#readyWorkers.clear();
  }
}

export interface RunningDeadropProxy {
  url: string;
  host: string;
  port: number;
  chainId: number;
  strict: boolean;
  allowMainnetBroadcast: boolean;
  kAnon: number;
  padBytes: number;
  stats(): ProxyStats;
  lanes(): LaneSnapshot[];
  close(): Promise<void>;
}

const DECOY_ELIGIBLE_METHODS = new Set(['eth_getBalance', 'eth_getTransactionCount']);
const RECEIPT_LOOKUP_METHODS = new Set(['eth_getTransactionReceipt', 'eth_getTransactionByHash']);

function isLoopbackHost(host: string): boolean {
  const h = host.toLowerCase();
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

function isAllowedRequestHostHeader(hostHeader: string | undefined, allowLan: boolean): boolean {
  if (!hostHeader) return true; // direct non-browser CLI client without Host
  const h = hostHeader.trim().toLowerCase();
  // Strip optional :port (handling bracketed IPv6 [::1]:8545)
  const hostOnly = h.startsWith('[') ? h.slice(1, h.indexOf(']')) : h.replace(/:\d+$/, '');
  if (isLoopbackHost(hostOnly)) return true;
  if (allowLan && (hostOnly === 'deadrop-exit' || hostOnly === 'deadrop-airlock-exit' || /^172\.\d+\.\d+\.\d+$|^10\.\d+\.\d+\.\d+$|^192\.168\.\d+\.\d+$/.test(hostOnly))) {
    return true;
  }
  return false;
}

function isAllowedCorsOrigin(origin: string | undefined): string | null {
  if (!origin) return null;
  if (/^(chrome-extension|moz-extension):\/\/[a-z0-9_-]+$/i.test(origin)) return origin;
  if (/^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/i.test(origin)) return origin;
  return null;
}

function makeRpcError(id: string | number | null, code: number, message: string, data?: unknown): JsonRpcResponse {
  return { jsonrpc: '2.0', id, error: data !== undefined ? { code, message, data } : { code, message } };
}

async function tryRecoverSenderFromRawTx(rawTx: unknown): Promise<string | undefined> {
  if (typeof rawTx !== 'string' || !/^0x[0-9a-fA-F]+$/.test(rawTx)) return undefined;
  try {
    const addr = await recoverTransactionAddress({ serializedTransaction: rawTx as TransactionSerialized });
    return addr.toLowerCase();
  } catch {
    return undefined;
  }
}

/**
 * Starts the local zero-modification wallet RPC proxy (`deadrop proxy`):
 * - Drop-in JSON-RPC endpoint (`http://127.0.0.1:8545`) for MetaMask, Noir Wallet 2.3.0, Rabby, and Foundry `cast`.
 * - Enforces Read vs Broadcast dual-tunnel separation, per-account Read & Broadcast lane partitioning,
 *   broadcast-lane receipt routing (preventing cross-account receipt correlation), `--strict` Multicall3
 *   & cross-account batch blocking, secret-salted Epoch-Pinned Decoy Rings, 2048B fixed-size padding,
 *   Host-header DNS-rebinding protection, and extension/loopback-only CORS.
 */
export async function startDeadropProxy(opts: DeadropProxyOptions = {}): Promise<RunningDeadropProxy> {
  const host = opts.host ?? '127.0.0.1';
  const allowLan = opts.allowLan ?? false;
  if (!allowLan && !isLoopbackHost(host)) {
    throw new Error(`Refusing non-loopback proxy bind "${host}" without --allow-lan`);
  }
  const chainId = opts.chainId ?? 97;
  const allowMainnetBroadcast =
    opts.allowMainnetBroadcast === true && (chainId === CHAIN_BSC || chainId === CHAIN_OPBNB);
  const strict = opts.strict ?? true;
  const kAnon = opts.kAnon ?? 0;
  if (!Number.isInteger(kAnon) || (kAnon !== 0 && (kAnon < 2 || kAnon > 64))) {
    throw new RangeError(`kAnon must be 0 or an integer in [2, 64] (got ${kAnon})`);
  }
  const padBytes = opts.padBytes ?? DEFAULT_PAD_BYTES;
  if (!Number.isInteger(padBytes) || (padBytes !== 0 && padBytes < 64)) {
    throw new RangeError(`padBytes must be 0 or an integer >= 64 (got ${padBytes})`);
  }
  const keepaliveMs = opts.keepaliveMs ?? DEFAULT_KEEPALIVE_MS;
  if (!Number.isInteger(keepaliveMs) || keepaliveMs < 0) {
    throw new RangeError(`keepaliveMs must be an integer >= 0 (got ${keepaliveMs})`);
  }
  const maxReadLanes = Math.max(1, opts.maxReadLanes ?? 4);
  const maxBroadcastLanes = Math.max(1, opts.maxBroadcastLanes ?? 4);
  const ringSalt = opts.ringSalt ?? generateLocalRingSalt();
  const router =
    opts.router ??
    new SubprocessNymProxyRouter({ chainId, padBytes, keepaliveMs, allowMainnetBroadcast });

  const accountReadLanes = new Map<string, string>();
  const accountBroadcastLanes = new Map<string, string>();
  const txHashToBroadcastLane = new Map<string, { laneId: string; pinnedAccount?: string }>();
  const stats: ProxyStats = {
    totalRequests: 0,
    readRequests: 0,
    broadcastRequests: 0,
    blockedRequests: 0,
    decoyQueriesEmitted: 0,
    paddedPayloads: 0,
  };

  const resolveReadLane = (account?: string, isPublicContractRead = false): { laneId: string; pinnedAccount?: string } => {
    if (isPublicContractRead && !account) return { laneId: 'read:public-contracts' };
    if (!account) return { laneId: 'read:global' };
    const norm = account.toLowerCase();
    const existing = accountReadLanes.get(norm);
    if (existing) return { laneId: existing, pinnedAccount: norm };
    if (strict && accountReadLanes.size >= maxReadLanes) {
      throw Object.assign(
        new Error(`Maximum isolated per-account Read lanes (${maxReadLanes}) reached; refusing cross-account sharing`),
        { code: -32010 },
      );
    }
    const laneId = `read:acct-${accountReadLanes.size + 1}-${norm.slice(2, 10)}`;
    accountReadLanes.set(norm, laneId);
    return { laneId, pinnedAccount: norm };
  };

  const resolveBroadcastLane = (sender?: string): { laneId: string; pinnedAccount?: string } => {
    if (!sender) return { laneId: 'broadcast:primary' };
    const norm = sender.toLowerCase();
    const existing = accountBroadcastLanes.get(norm);
    if (existing) return { laneId: existing, pinnedAccount: norm };
    if (strict && accountBroadcastLanes.size >= maxBroadcastLanes) {
      throw Object.assign(
        new Error(`Maximum isolated per-account Broadcast lanes (${maxBroadcastLanes}) reached; refusing cross-account sharing`),
        { code: -32010 },
      );
    }
    const laneId = `broadcast:acct-${accountBroadcastLanes.size + 1}-${norm.slice(2, 10)}`;
    accountBroadcastLanes.set(norm, laneId);
    return { laneId, pinnedAccount: norm };
  };

  const rememberBroadcastTx = (txHash: unknown, lane: { laneId: string; pinnedAccount?: string }) => {
    if (typeof txHash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(txHash)) return;
    const key = txHash.toLowerCase();
    if (txHashToBroadcastLane.size >= MAX_TX_LANE_MAP) {
      const oldest = txHashToBroadcastLane.keys().next().value;
      if (oldest) txHashToBroadcastLane.delete(oldest);
    }
    txHashToBroadcastLane.set(key, lane);
  };

  const executeSingleRpc = async (req: JsonRpcRequest, headerAccountHint?: string): Promise<JsonRpcResponse> => {
    const id = req.id ?? null;
    if (!req || typeof req.method !== 'string' || req.method.length === 0) {
      stats.blockedRequests += 1;
      return makeRpcError(id, -32600, 'Invalid JSON-RPC request');
    }
    const params = Array.isArray(req.params) ? req.params : [];
    const inspection = inspectRpcAccountLinkage(req.method, params);

    if (inspection.isKeyBearing) {
      stats.blockedRequests += 1;
      return makeRpcError(id, 4200, `Key-bearing method "${req.method}" is refused (Deadrop proxy holds no keys)`);
    }

    if (strict) {
      const verdict = evaluateStrictLinkagePolicy([{ method: req.method, params }]);
      if (!verdict.allowed) {
        stats.blockedRequests += 1;
        return makeRpcError(id, -32010, verdict.reason ?? 'Blocked by --strict privacy policy', { code: verdict.code });
      }
      if (
        headerAccountHint &&
        inspection.accounts.length === 1 &&
        inspection.accounts[0] !== headerAccountHint
      ) {
        stats.blockedRequests += 1;
        return makeRpcError(
          id,
          -32010,
          `X-Deadrop-Account header (${headerAccountHint}) conflicts with RPC account (${inspection.accounts[0]})`,
          { code: 'cross_account_lane' },
        );
      }
    }

    // Broadcast path: enforce mainnet read-only guard by default (explicit opt-in --allow-mainnet-broadcast for BSC 56 & opBNB 204)
    if (inspection.isBroadcast) {
      if ((chainId === CHAIN_BSC || chainId === CHAIN_OPBNB) && !allowMainnetBroadcast) {
        stats.blockedRequests += 1;
        return makeRpcError(
          id,
          4200,
          `Mainnet chain ${chainId} is read-only by default in Deadrop proxy; pass --allow-mainnet-broadcast to opt in`,
        );
      }
      stats.broadcastRequests += 1;
      const rawTxParam = params[0];
      const recoveredSender = await tryRecoverSenderFromRawTx(rawTxParam);
      let bcastLane: { laneId: string; pinnedAccount?: string };
      try {
        bcastLane = resolveBroadcastLane(recoveredSender);
      } catch (e) {
        stats.blockedRequests += 1;
        const err = e as { code?: number; message?: string };
        return makeRpcError(id, err.code ?? -32010, String(err.message ?? e));
      }
      // Pre-compute and register the deterministic txHash BEFORE dispatch so even if eth_sendRawTransaction
      // times out after entering the mempool, subsequent receipt polls NEVER fall back to a Read lane!
      if (typeof rawTxParam === 'string' && /^0x[0-9a-fA-F]+$/.test(rawTxParam) && rawTxParam.length % 2 === 0) {
        try {
          rememberBroadcastTx(keccak256(rawTxParam as Hex), bcastLane);
        } catch {
          // ignore malformed hex
        }
      }
      const rawBody = JSON.stringify({ jsonrpc: '2.0', id: 1, method: req.method, params });
      const paddedBody = padBytes >= 64 ? padJsonRpcBody(rawBody, padBytes) : rawBody;
      if (padBytes >= 64) stats.paddedPayloads += 1;
      try {
        const result = await router.dispatch({
          role: 'broadcast',
          laneId: bcastLane.laneId,
          pinnedAccount: bcastLane.pinnedAccount,
          chainId,
          method: req.method,
          params,
          paddedBody,
          padBytes,
        });
        rememberBroadcastTx(result, bcastLane);
        return { jsonrpc: '2.0', id, result };
      } catch (e) {
        const err = e as { code?: number; message?: string; data?: unknown };
        return makeRpcError(id, typeof err.code === 'number' ? err.code : -32603, String(err.message ?? e), err.data);
      }
    }

    // Receipt / tx-hash polling for locally broadcast txs stays on that exact Broadcast lane
    // (never leaks the just-broadcast txHash to the Read RPC operator or merges accounts on read:global!)
    if (RECEIPT_LOOKUP_METHODS.has(req.method) && typeof params[0] === 'string') {
      const mapped = txHashToBroadcastLane.get(params[0].toLowerCase());
      if (mapped) {
        stats.broadcastRequests += 1;
        const rawBody = JSON.stringify({ jsonrpc: '2.0', id: 1, method: req.method, params });
        const paddedBody = padBytes >= 64 ? padJsonRpcBody(rawBody, padBytes) : rawBody;
        if (padBytes >= 64) stats.paddedPayloads += 1;
        try {
          const result = await router.dispatch({
            role: 'broadcast',
            laneId: mapped.laneId,
            pinnedAccount: mapped.pinnedAccount,
            chainId,
            method: req.method,
            params,
            paddedBody,
            padBytes,
          });
          return { jsonrpc: '2.0', id, result };
        } catch (e) {
          const err = e as { code?: number; message?: string; data?: unknown };
          return makeRpcError(id, typeof err.code === 'number' ? err.code : -32603, String(err.message ?? e), err.data);
        }
      }
    }

    // Read path
    stats.readRequests += 1;
    let lane: { laneId: string; pinnedAccount?: string };
    try {
      // Optional `X-Deadrop-Account` lets account-scoped clients route account-free reads (e.g. `eth_gasPrice`)
      // through that account's existing isolated Read lane instead of spawning an extra `read:global` exit.
      const effectiveAccount = inspection.accounts[0] ?? (inspection.isPublicContractRead ? undefined : headerAccountHint);
      lane = resolveReadLane(effectiveAccount, inspection.isPublicContractRead);
    } catch (e) {
      stats.blockedRequests += 1;
      const err = e as { code?: number; message?: string };
      return makeRpcError(id, err.code ?? -32010, String(err.message ?? e));
    }

    const sendRead = async (method: string, callParams: unknown[]): Promise<unknown> => {
      const rawBody = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: callParams });
      const paddedBody = padBytes >= 64 ? padJsonRpcBody(rawBody, padBytes) : rawBody;
      if (padBytes >= 64) stats.paddedPayloads += 1;
      return router.dispatch({
        role: 'read',
        laneId: lane.laneId,
        pinnedAccount: lane.pinnedAccount,
        chainId,
        method,
        params: callParams,
        paddedBody,
        padBytes,
      });
    };

    try {
      if (kAnon >= 2 && DECOY_ELIGIBLE_METHODS.has(req.method) && typeof params[0] === 'string') {
        const targetAddr = params[0];
        const restParams = params.slice(1);
        const outcome = await executeDecoyRead({
          chainId,
          targetAddress: targetAddr,
          k: kAnon,
          epoch: opts.epoch ?? getEpochIndex(),
          salt: ringSalt,
          decoyPool: opts.decoyPool,
          jitterMaxMs: opts.decoyJitterMaxMs ?? 0,
          fetchAddress: (addr) => sendRead(req.method, [addr, ...restParams]),
        });
        stats.decoyQueriesEmitted += outcome.ringSize - 1;
        return { jsonrpc: '2.0', id, result: outcome.result };
      }
      const result = await sendRead(req.method, params);
      return { jsonrpc: '2.0', id, result };
    } catch (e) {
      const err = e as { code?: number; message?: string; data?: unknown };
      return makeRpcError(id, typeof err.code === 'number' ? err.code : -32603, String(err.message ?? e), err.data);
    }
  };

  const handleHttp = async (req: IncomingMessage, res: ServerResponse) => {
    // Anti-DNS-rebinding Host validation
    if (!isAllowedRequestHostHeader(req.headers.host, allowLan)) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end(JSON.stringify(makeRpcError(null, -32010, 'Forbidden Host header (DNS rebinding protection)')));
      return;
    }

    // Never emit wildcard CORS (*); only allow local browser extensions or loopback origins
    const allowedOrigin = isAllowedCorsOrigin(req.headers.origin);
    if (allowedOrigin) {
      res.setHeader('Access-Control-Allow-Origin', allowedOrigin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Methods', 'POST, GET, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Deadrop-Account');
    } else if (req.headers.origin) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end(JSON.stringify(makeRpcError(null, -32010, 'Cross-origin browser access is blocked by Deadrop proxy')));
      return;
    }
    res.setHeader('X-Deadrop-Proxy', 'dual-context-nym');

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    // Redacted health endpoint: NEVER exposes user wallet addresses or raw exit IPs to local HTTP callers
    if (req.method === 'GET' && (req.url === '/health' || req.url === '/status')) {
      const readRpc = defaultRpcUrlsForRole(chainId, 'read')[0] ?? '';
      const bcastRpc = defaultRpcUrlsForRole(chainId, 'broadcast')[0] ?? '';
      const lanes = router.listLanes();
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          status: 'ok',
          chainId,
          strict,
          allowMainnetBroadcast,
          kAnon,
          padBytes,
          keepaliveMs,
          defaults: {
            readDoh: defaultDohForRole('read').operator,
            broadcastDoh: defaultDohForRole('broadcast').operator,
            readRpcOperator: readRpc ? new URL(readRpc).hostname : '',
            broadcastRpcOperator: bcastRpc ? new URL(bcastRpc).hostname : '',
          },
          stats,
          laneSummary: {
            totalActiveLanes: lanes.length,
            readLanes: lanes.filter((l) => l.role === 'read').length,
            broadcastLanes: lanes.filter((l) => l.role === 'broadcast').length,
            keepalivesSent: lanes.reduce((sum, l) => sum + (l.keepalivesSent ?? 0), 0),
            reconnections: lanes.reduce((sum, l) => sum + (l.reconnections ?? 0), 0),
          },
        }),
      );
      return;
    }

    if (req.method !== 'POST') {
      res.writeHead(405, { 'content-type': 'application/json' });
      res.end(JSON.stringify(makeRpcError(null, -32600, 'Method not allowed; use POST for JSON-RPC')));
      return;
    }

    const chunks: Buffer[] = [];
    let totalBytes = 0;
    const MAX_BODY = 1024 * 1024; // 1 MiB cap
    for await (const chunk of req) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.length;
      if (totalBytes > MAX_BODY) {
        res.writeHead(413, { 'content-type': 'application/json' });
        res.end(JSON.stringify(makeRpcError(null, -32600, 'Payload too large')));
        return;
      }
      chunks.push(buf);
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    } catch {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end(JSON.stringify(makeRpcError(null, -32700, 'Parse error')));
      return;
    }

    const rawAccountHeader = req.headers['x-deadrop-account'];
    const accountHeaderVal = Array.isArray(rawAccountHeader) ? rawAccountHeader[0] : rawAccountHeader;
    const headerAccountHint =
      typeof accountHeaderVal === 'string' && /^0x[0-9a-fA-F]{40}$/.test(accountHeaderVal.trim())
        ? accountHeaderVal.trim().toLowerCase()
        : undefined;

    if (Array.isArray(parsed)) {
      stats.totalRequests += parsed.length;
      if (parsed.length === 0) {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify(makeRpcError(null, -32600, 'Empty JSON-RPC batch')));
        return;
      }
      if (strict) {
        const batchVerdict = evaluateStrictLinkagePolicy(
          parsed.map((item) => ({
            method: String((item as JsonRpcRequest)?.method ?? ''),
            params: Array.isArray((item as JsonRpcRequest)?.params) ? (item as JsonRpcRequest).params : [],
          })),
        );
        if (!batchVerdict.allowed) {
          stats.blockedRequests += parsed.length;
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify(
              parsed.map((item) =>
                makeRpcError((item as JsonRpcRequest)?.id ?? null, -32010, batchVerdict.reason ?? 'Batch blocked in --strict mode', {
                  code: batchVerdict.code,
                }),
              ),
            ),
          );
          return;
        }
      }
      const results: JsonRpcResponse[] = [];
      for (const item of parsed) {
        results.push(await executeSingleRpc(item as JsonRpcRequest, headerAccountHint));
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(results));
      return;
    }

    stats.totalRequests += 1;
    const response = await executeSingleRpc(parsed as JsonRpcRequest, headerAccountHint);
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(response));
  };

  const server: Server = createServer((req, res) => {
    void handleHttp(req, res).catch((e) => {
      if (!res.headersSent) {
        res.writeHead(500, { 'content-type': 'application/json' });
        res.end(JSON.stringify(makeRpcError(null, -32603, String((e as Error)?.message ?? e))));
      }
    });
  });

  await new Promise<void>((resolveListen, rejectListen) => {
    server.once('error', rejectListen);
    server.listen(opts.port ?? 8545, host, () => {
      server.removeListener('error', rejectListen);
      resolveListen();
    });
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : opts.port ?? 8545;

  return {
    url: `http://${host}:${actualPort}`,
    host,
    port: actualPort,
    chainId,
    strict,
    allowMainnetBroadcast,
    kAnon,
    padBytes,
    stats: () => ({ ...stats }),
    lanes: () => router.listLanes(),
    async close() {
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
      await router.close();
    },
  };
}

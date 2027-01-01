/**
 * @deadrop/exit-hotswap
 *
 * Reload-free Nym mixnet exit rotation, probe-before-forward health checks,
 * dual-lane exit isolation, and IndexedDB cleanup for browsers.
 *
 * Application-level workaround for `nymtech/nym#7548`:
 * `@nymproject/mix-fetch` binds to a module-level singleton inside `@nymproject/mix-tunnel`'s
 * WASM runtime, so calling `disconnectMixTunnel()` and re-running `setupMixTunnel()` in the
 * same realm cannot cleanly switch exits. Running each ephemeral tunnel inside a disposable
 * same-origin hidden iframe (and calling `iframe.remove()` + deleting `wasm-client-storage-*`)
 * reclaims the WASM linear memory and singleton cleanly without reloading the parent page.
 */

export interface HotSwapExitInfo {
  ip: string;
  subnet24?: string | null;
  nodeId?: number;
  hostname?: string;
  location?: string;
  matchedDirectory?: boolean;
}

export interface HotSwapExclusions {
  excludeExitIps: string[];
  excludeSubnets24: string[];
  excludeNodeIds: number[];
}

export interface HotSwapAttemptContext extends HotSwapExclusions {
  attempt: number;
  maxAttempts: number;
}

export interface HotSwapAttemptOutcome<T> {
  ok: boolean;
  value?: T;
  exit?: HotSwapExitInfo;
  /** True when an actual forwarding probe (e.g. exitIp + target HTTP/RPC request) succeeded. */
  forwardingVerified?: boolean;
  error?: string;
  setupMs?: number;
}

export interface HotSwapAttemptRecord {
  attempt: number;
  ok: boolean;
  exitIp?: string;
  subnet24?: string | null;
  nodeId?: number;
  setupMs?: number;
  error?: string;
}

export interface HotSwapOptions<T> {
  /** Maximum distinct exits to try before failing closed. Default: 3. */
  maxAttempts?: number;
  /** Initial exits to avoid (e.g. a peer lane's exit or prior dead exits). */
  initialExcludeExits?: readonly HotSwapExitInfo[];
  /** Peer exits this lane MUST remain disjoint from (IP, /24, and optionally nodeId). */
  peerExits?: readonly HotSwapExitInfo[];
  /** Require verified validator `nodeId` attribution before accepting an exit. Default: true. */
  requireNodeId?: boolean;
  /**
   * Optional forwarding verifier invoked on successful attempts (e.g., verify exit actually
   * forwarded an HTTP/RPC payload rather than only reporting `setupMixTunnel()` ready).
   */
  verifyForwarding?: (outcome: HotSwapAttemptOutcome<T>) => boolean;
  /** Optional progress callback invoked on retries/rotations. */
  onProgress?: (message: string, attempt: number, maxAttempts: number) => void;
  /** Human-readable lane label for progress/error messages. */
  laneLabel?: string;
}

export interface HotSwapResult<T> {
  ok: boolean;
  value?: T;
  exit?: HotSwapExitInfo;
  attempts: number;
  maxAttempts: number;
  attemptsLog: HotSwapAttemptRecord[];
  error?: string;
}

export interface DualLaneHotSwapOptions<T> {
  /** Maximum independent attempts per lane (Account A and Account B each get this budget). Default: 3. */
  maxAttemptsPerLane?: number;
  /** Extra collision-rotation attempts for Lane B if both lanes land on the same IP / /24 / nodeId. Default: 2. */
  collisionRetries?: number;
  /** Require verified validator `nodeId` attribution on both lanes. Default: true. */
  requireNodeId?: boolean;
  /** Optional forwarding verifier per lane. */
  verifyForwarding?: (outcome: HotSwapAttemptOutcome<T>) => boolean;
  /** Progress callback for UI or telemetry logs. */
  onProgress?: (message: string) => void;
  /** Labels for lanes A and B. */
  labelA?: string;
  labelB?: string;
}

export interface DualLaneHotSwapResult<T> {
  laneA: HotSwapResult<T>;
  laneB: HotSwapResult<T>;
  distinctIp: boolean;
  distinctSubnet24: boolean;
  distinctNodeId: boolean;
  isolated: boolean;
  collisionRotations: number;
  verdict: 'ISOLATED' | 'COLLISION_DETECTED' | 'INCOMPLETE';
}

export interface IsolatedIframeOptions {
  /** Same-origin URL hosting the ephemeral tunnel frame (e.g. `/tunnel-frame`). */
  frameUrl: string;
  /** Overall iframe timeout in ms before aborting and destroying the frame. Default: 95000. */
  timeoutMs?: number;
  /** Message type sent by the iframe when ready to receive its command. Default: `deadrop:frame-ready`. */
  readyMessageType?: string;
  /** Message type sent by the iframe for progress updates. Default: `deadrop:frame-progress`. */
  progressMessageType?: string;
  /** Message type sent by the iframe with the final result. Default: `deadrop:frame-result`. */
  resultMessageType?: string;
  /** Progress callback for step messages from the iframe. */
  onProgress?: (step: string) => void;
}

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

/** Computes canonical `/24` IPv4 subnet prefix (e.g. `185.55.241.0/24`), or null for non-IPv4. */
export function ipv4Subnet24(ip: string | undefined | null): string | null {
  if (!ip) return null;
  const m = IPV4_RE.exec(ip.trim());
  if (!m) return null;
  const parts = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (parts.some((n) => n < 0 || n > 255)) return null;
  return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
}

/**
 * Checks whether `candidate` is strictly disjoint from `peers` across IP, `/24` subnet,
 * and (when `requireNodeId` is true) verified Nym validator `nodeId`.
 */
export function checkExitDisjoint(
  candidate: HotSwapExitInfo | undefined,
  peers: readonly HotSwapExitInfo[],
  opts?: { requireNodeId?: boolean },
): { ok: true } | { ok: false; reason: string } {
  const requireNodeId = opts?.requireNodeId !== false;
  if (!candidate || !candidate.ip) {
    return { ok: false, reason: 'missing exit IP identity' };
  }
  const candIp = candidate.ip.trim();
  const candSub = candidate.subnet24 ?? ipv4Subnet24(candIp);
  if (requireNodeId && candidate.nodeId === undefined) {
    return { ok: false, reason: `exit ${candIp} lacks verified Nym validator node_id attribution` };
  }
  for (const peer of peers) {
    if (!peer.ip) continue;
    const peerIp = peer.ip.trim();
    if (candIp === peerIp) {
      return { ok: false, reason: `exit IP ${candIp} collides with peer exit` };
    }
    const peerSub = peer.subnet24 ?? ipv4Subnet24(peerIp);
    if (candSub && peerSub && candSub === peerSub) {
      return { ok: false, reason: `exit ${candIp} (${candSub}) shares /24 subnet with peer exit ${peerIp}` };
    }
    if (requireNodeId && peer.nodeId === undefined) {
      return { ok: false, reason: `peer exit ${peerIp} lacks verified Nym validator node_id attribution` };
    }
    if (candidate.nodeId !== undefined && peer.nodeId !== undefined && candidate.nodeId === peer.nodeId) {
      return { ok: false, reason: `exit node_id #${candidate.nodeId} collides with peer exit #${peer.nodeId}` };
    }
  }
  return { ok: true };
}

function addExitToExclusions(
  exit: HotSwapExitInfo | undefined,
  ips: Set<string>,
  subnets: Set<string>,
  nodeIds: Set<number>,
): void {
  if (!exit) return;
  if (exit.ip) {
    const clean = exit.ip.trim();
    if (clean) {
      ips.add(clean);
      const sub = exit.subnet24 ?? ipv4Subnet24(clean);
      if (sub) subnets.add(sub);
    }
  }
  if (exit.nodeId !== undefined) {
    nodeIds.add(exit.nodeId);
  }
}

/**
 * Runs a tunnel operation with reload-free exit hot-swap retry across up to `maxAttempts`
 * distinct Nym exits (default 3). Every failed, non-forwarding, or colliding exit has its
 * IP, `/24` subnet, and `nodeId` added to the exclusion list before the next attempt.
 */
export async function runWithExitHotSwap<T>(
  attemptFn: (ctx: HotSwapAttemptContext) => Promise<HotSwapAttemptOutcome<T>>,
  opts: HotSwapOptions<T> = {},
): Promise<HotSwapResult<T>> {
  const maxAttempts = Math.max(1, opts.maxAttempts ?? 3);
  const requireNodeId = opts.requireNodeId !== false;
  const peerExits = opts.peerExits ?? [];
  const label = opts.laneLabel ?? 'Lane';

  const excludedIps = new Set<string>();
  const excludedSubnets = new Set<string>();
  const excludedNodeIds = new Set<number>();

  for (const ex of [...(opts.initialExcludeExits ?? []), ...peerExits]) {
    addExitToExclusions(ex, excludedIps, excludedSubnets, excludedNodeIds);
  }

  const attemptsLog: HotSwapAttemptRecord[] = [];
  let lastError = `${label} failed across ${maxAttempts} exit attempts`;
  let lastValue: T | undefined;
  let lastExit: HotSwapExitInfo | undefined;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    let outcome: HotSwapAttemptOutcome<T>;
    try {
      outcome = await attemptFn({
        attempt,
        maxAttempts,
        excludeExitIps: [...excludedIps],
        excludeSubnets24: [...excludedSubnets],
        excludeNodeIds: [...excludedNodeIds],
      });
    } catch (err) {
      outcome = {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }

    lastValue = outcome.value;
    lastExit = outcome.exit;

    let effectiveOk = outcome.ok;
    let effectiveError = outcome.error;

    if (effectiveOk && outcome.forwardingVerified === false) {
      effectiveOk = false;
      effectiveError = effectiveError ?? 'exit reported ready but failed live forwarding probe';
    }
    if (effectiveOk && opts.verifyForwarding && !opts.verifyForwarding(outcome)) {
      effectiveOk = false;
      effectiveError = effectiveError ?? 'exit failed forwarding verification predicate';
    }
    if (effectiveOk && (peerExits.length > 0 || requireNodeId)) {
      const disjoint = checkExitDisjoint(outcome.exit, peerExits, { requireNodeId });
      if (!disjoint.ok) {
        effectiveOk = false;
        effectiveError = disjoint.reason;
      }
    }

    attemptsLog.push({
      attempt,
      ok: effectiveOk,
      exitIp: outcome.exit?.ip,
      subnet24: outcome.exit ? outcome.exit.subnet24 ?? ipv4Subnet24(outcome.exit.ip) : null,
      nodeId: outcome.exit?.nodeId,
      setupMs: outcome.setupMs,
      error: effectiveOk ? undefined : effectiveError ?? 'exit attempt failed',
    });

    if (effectiveOk) {
      return {
        ok: true,
        value: outcome.value,
        exit: outcome.exit,
        attempts: attempt,
        maxAttempts,
        attemptsLog,
      };
    }

    lastError = effectiveError ?? `${label} attempt ${attempt}/${maxAttempts} failed`;
    addExitToExclusions(outcome.exit, excludedIps, excludedSubnets, excludedNodeIds);

    if (attempt < maxAttempts) {
      opts.onProgress?.(
        `${label} exit attempt ${attempt}/${maxAttempts} failed (${lastError}); hot-swapping to a fresh Nym exit (${attempt + 1}/${maxAttempts})…`,
        attempt + 1,
        maxAttempts,
      );
    }
  }

  return {
    ok: false,
    value: lastValue,
    exit: lastExit,
    attempts: maxAttempts,
    maxAttempts,
    attemptsLog,
    error: lastError,
  };
}

/**
 * Runs two independent lanes (e.g. Account A & Account B, or Read & Broadcast) concurrently.
 * BOTH Lane A AND Lane B independently retry up to `maxAttemptsPerLane` (default 3) distinct exits.
 * If both succeed on the same exit IP, `/24`, or `nodeId`, Lane B automatically hot-swaps onto a
 * fresh disjoint exit excluding Lane A's exit and all previously tried exits.
 */
export async function runDualIsolatedLanes<T>(
  laneAFn: (ctx: HotSwapAttemptContext) => Promise<HotSwapAttemptOutcome<T>>,
  laneBFn: (ctx: HotSwapAttemptContext) => Promise<HotSwapAttemptOutcome<T>>,
  opts: DualLaneHotSwapOptions<T> = {},
): Promise<DualLaneHotSwapResult<T>> {
  const maxAttemptsPerLane = Math.max(1, opts.maxAttemptsPerLane ?? 3);
  const collisionRetries = Math.max(0, opts.collisionRetries ?? 2);
  const requireNodeId = opts.requireNodeId !== false;
  const labelA = opts.labelA ?? 'Account A';
  const labelB = opts.labelB ?? 'Account B';

  opts.onProgress?.(`Booting 2 parallel isolated lanes (${labelA} & ${labelB}, up to ${maxAttemptsPerLane} exits each)…`);

  const [laneA, initialLaneB] = await Promise.all([
    runWithExitHotSwap(laneAFn, {
      maxAttempts: maxAttemptsPerLane,
      requireNodeId,
      verifyForwarding: opts.verifyForwarding,
      laneLabel: labelA,
      onProgress: (msg) => opts.onProgress?.(msg),
    }),
    runWithExitHotSwap(laneBFn, {
      maxAttempts: maxAttemptsPerLane,
      requireNodeId,
      verifyForwarding: opts.verifyForwarding,
      laneLabel: labelB,
      onProgress: (msg) => opts.onProgress?.(msg),
    }),
  ]);

  let laneB = initialLaneB;
  let collisionRotations = 0;

  // If both lanes succeeded, verify pairwise isolation; rotate Lane B on IP / /24 / nodeId collision
  if (laneA.ok && laneA.exit && laneB.ok && laneB.exit && collisionRetries > 0) {
    const initialCheck = checkExitDisjoint(laneB.exit, [laneA.exit], { requireNodeId });
    if (!initialCheck.ok) {
      opts.onProgress?.(
        `Exit collision detected (${initialCheck.reason}); hot-swapping ${labelB} to a disjoint Nym exit…`,
      );
      const priorExits: HotSwapExitInfo[] = [
        laneA.exit,
        ...laneB.attemptsLog
          .filter((r) => Boolean(r.exitIp))
          .map((r) => ({ ip: r.exitIp!, subnet24: r.subnet24, nodeId: r.nodeId })),
      ];
      const rotated = await runWithExitHotSwap(laneBFn, {
        maxAttempts: collisionRetries,
        initialExcludeExits: priorExits,
        peerExits: [laneA.exit],
        requireNodeId,
        verifyForwarding: opts.verifyForwarding,
        laneLabel: `${labelB} (disjoint rotate)`,
        onProgress: (msg) => opts.onProgress?.(msg),
      });
      collisionRotations = rotated.attempts;
      laneB = {
        ...rotated,
        attempts: initialLaneB.attempts + rotated.attempts,
        maxAttempts: maxAttemptsPerLane + collisionRetries,
        attemptsLog: [
          ...initialLaneB.attemptsLog,
          ...rotated.attemptsLog.map((r) => ({ ...r, attempt: initialLaneB.attempts + r.attempt })),
        ],
      };
    }
  }

  const exitA = laneA.exit;
  const exitB = laneB.exit;
  const subA = exitA ? exitA.subnet24 ?? ipv4Subnet24(exitA.ip) : null;
  const subB = exitB ? exitB.subnet24 ?? ipv4Subnet24(exitB.ip) : null;

  const distinctIp = Boolean(laneA.ok && laneB.ok && exitA && exitB && exitA.ip !== exitB.ip);
  const distinctSubnet24 = Boolean(laneA.ok && laneB.ok && subA && subB && subA !== subB);
  const distinctNodeId = Boolean(
    laneA.ok &&
      laneB.ok &&
      exitA?.nodeId !== undefined &&
      exitB?.nodeId !== undefined &&
      exitA.nodeId !== exitB.nodeId,
  );

  const isolated =
    laneA.ok &&
    laneB.ok &&
    Boolean(exitA) &&
    Boolean(exitB) &&
    checkExitDisjoint(exitB, [exitA!], { requireNodeId }).ok;

  const verdict: DualLaneHotSwapResult<T>['verdict'] =
    !laneA.ok || !laneB.ok ? 'INCOMPLETE' : isolated ? 'ISOLATED' : 'COLLISION_DETECTED';

  return {
    laneA,
    laneB,
    distinctIp,
    distinctSubnet24,
    distinctNodeId,
    isolated,
    collisionRotations,
    verdict,
  };
}

/**
 * Launches a disposable hidden same-origin iframe, sends `command` after the frame announces ready,
 * enforces strict `event.origin === window.location.origin` and `event.source === iframe.contentWindow`,
 * and removes the iframe unconditionally on result or timeout to release the Nym WASM singleton.
 */
export function runIsolatedIframe<T>(
  command: Record<string, unknown>,
  options: IsolatedIframeOptions,
): Promise<T> {
  const timeoutMs = options.timeoutMs ?? 95_000;
  const readyType = options.readyMessageType ?? 'deadrop:frame-ready';
  const progressType = options.progressMessageType ?? 'deadrop:frame-progress';
  const resultType = options.resultMessageType ?? 'deadrop:frame-result';

  return new Promise<T>((resolve, reject) => {
    const requestId = `req-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const iframe = document.createElement('iframe');
    iframe.src = options.frameUrl;
    iframe.setAttribute('aria-hidden', 'true');
    iframe.style.display = 'none';

    const cleanup = () => {
      clearTimeout(timer);
      window.removeEventListener('message', onMsg);
      iframe.remove();
    };

    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`Isolated Nym iframe timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    const onMsg = (ev: MessageEvent) => {
      if (ev.origin !== window.location.origin) return;
      if (ev.source !== iframe.contentWindow) return;
      const d = ev.data as { type?: string; requestId?: string; step?: string } | null;
      if (!d || typeof d !== 'object') return;
      if (d.type === readyType) {
        iframe.contentWindow?.postMessage({ ...command, requestId }, window.location.origin);
        return;
      }
      if (d.type === progressType && d.requestId === requestId && typeof d.step === 'string') {
        options.onProgress?.(d.step);
        return;
      }
      if (d.type === resultType && d.requestId === requestId) {
        cleanup();
        resolve(d as unknown as T);
      }
    };

    window.addEventListener('message', onMsg);
    document.body.appendChild(iframe);
  });
}

/**
 * Deletes the ephemeral `wasm-client-storage-<clientId>` IndexedDB store created by
 * `@nymproject/mix-tunnel` and verifies removal when `indexedDB.databases()` is supported.
 */
export async function wipeNymIndexedDb(clientId: string): Promise<boolean> {
  const idb = (
    globalThis as {
      indexedDB?: {
        deleteDatabase?: (name: string) => { onsuccess?: (() => void) | null; onerror?: (() => void) | null; onblocked?: (() => void) | null };
        databases?: () => Promise<Array<{ name?: string }>>;
      };
    }
  ).indexedDB;
  if (!idb) return false;

  const targetNames = new Set<string>([`wasm-client-storage-${clientId}`]);
  if (typeof idb.databases === 'function') {
    try {
      const existing = await idb.databases();
      for (const db of existing) {
        if (db.name && db.name.includes(clientId)) targetNames.add(db.name);
      }
    } catch {
      // fall back to canonical name
    }
  }

  if (typeof idb.deleteDatabase === 'function') {
    await Promise.all(
      [...targetNames].map(
        (name) =>
          new Promise<void>((res) => {
            try {
              const req = idb.deleteDatabase!(name);
              const done = () => res();
              req.onsuccess = done;
              req.onerror = done;
              req.onblocked = done;
            } catch {
              res();
            }
          }),
      ),
    );
  }

  if (typeof idb.databases === 'function') {
    try {
      const after = await idb.databases();
      return !after.some((d) => (d.name ?? '').includes(clientId));
    } catch {
      return false;
    }
  }
  return true;
}

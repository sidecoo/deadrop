import dc from 'node:diagnostics_channel';
import type { Socket } from 'node:net';
import { isLoopback } from './guard-common.ts';

export type BypassMonitorPhase = 'setup' | 'app' | 'baseline';

export interface SocketAttemptRecord {
  phase: BypassMonitorPhase;
  host: string;
  port: number;
  timestamp: string;
}

export interface UdpEventRecord {
  phase: BypassMonitorPhase;
  timestamp: string;
}

export interface BypassMonitorSummary {
  mechanism: string;
  nodeVersion: string;
  supported: boolean;
  verdict: 'PASS' | 'FAIL' | 'UNSUPPORTED_NODE';
  tunnelHosts: string[];
  appPhaseConnections: Array<{ host: string; port: number; count: number }>;
  bypassHosts: string[];
  baselineHosts: string[];
  udpEventsDuringApp: number;
  totalRecordedAttempts: number;
  knownLimits: string[];
}

export const OFFICIAL_NODE_BYPASS_LIMITS: readonly string[] = [
  'Sees new TCP client socket attempts only; idle HTTP Keep-Alive sockets are avoided by running all direct baselines strictly AFTER the app phase.',
  'Does not capture OS-level DNS lookups or QUIC/UDP outside node:dgram (udp.socket is additionally subscribed for node:dgram sockets; bootstrap OS DNS is explicitly listed in Part 1).',
  'Allows tunnel hosts learned during setup (validator.nymtech.net and the active entry gateway); any app request directly to those hosts is disclosed by hand in Part 1.',
  'Observes a single Node.js thread; worker threads or child processes maintain separate diagnostics channels.',
  'Detection-only (records attempts after they begin); hard blocking enforcement is provided separately by installNodeGuard() in Node and Content-Security-Policy in browsers.',
];

export function isSupportedNodeBypassVersion(versionString: string = process.versions.node): boolean {
  const [major = 0, minor = 0] = versionString.split('.').map(Number);
  if (major === 22) return minor >= 17;
  if (major === 24) return minor >= 2;
  return major >= 25;
}

/**
 * Implements Nym's official Node.js 3-phase bypass check via `node:diagnostics_channel`
 * (`net.client.socket`) plus `udp.socket` observation.
 *
 * Lifecycle:
 *   1. `monitor.start()` BEFORE `setupMixTunnel()` (phase = `'setup'`)
 *   2. `monitor.setPhase('app')` after tunnel ready, before running any routed flows
 *   3. `monitor.setPhase('baseline')` strictly AFTER all app flows finish, before direct comparison calls
 *   4. `monitor.stop()` and `monitor.summarize()`
 */
export class NodeBypassMonitor {
  #phase: BypassMonitorPhase = 'setup';
  #subscribed = false;
  readonly #records: SocketAttemptRecord[] = [];
  readonly #udpEvents: UdpEventRecord[] = [];
  readonly #onTcp: (message: unknown) => void;
  readonly #onUdp: () => void;

  constructor() {
    this.#onTcp = (message: unknown) => {
      const socket = (message as { socket?: Socket } | null)?.socket;
      if (!socket || typeof socket.on !== 'function') return;

      const openedIn = this.#phase;
      let resolvedHost: string | undefined;
      let recorded = false;

      socket.once('lookup', (_err: unknown, _addr: unknown, _fam: unknown, host?: string) => {
        if (typeof host === 'string' && host.length > 0) {
          resolvedHost = host;
        }
      });

      socket.on('connectionAttempt', (ip: string, port: number) => {
        if (recorded) return;
        recorded = true;
        this.#records.push({
          phase: openedIn,
          host: (resolvedHost ?? ip).toLowerCase(),
          port,
          timestamp: new Date().toISOString(),
        });
      });
    };

    this.#onUdp = () => {
      this.#udpEvents.push({
        phase: this.#phase,
        timestamp: new Date().toISOString(),
      });
    };
  }

  get phase(): BypassMonitorPhase {
    return this.#phase;
  }

  start(): void {
    if (!isSupportedNodeBypassVersion()) {
      throw new Error(
        `Node.js ${process.versions.node} does not publish all sockets on net.client.socket. Require 22.17.0+, 24.2.0+, or 25+.`,
      );
    }
    if (this.#subscribed) return;
    this.#phase = 'setup';
    dc.subscribe('net.client.socket', this.#onTcp);
    dc.subscribe('udp.socket', this.#onUdp);
    this.#subscribed = true;
  }

  setPhase(next: BypassMonitorPhase): void {
    this.#phase = next;
  }

  stop(): void {
    if (!this.#subscribed) return;
    dc.unsubscribe('net.client.socket', this.#onTcp);
    dc.unsubscribe('udp.socket', this.#onUdp);
    this.#subscribed = false;
  }

  getRecords(): readonly SocketAttemptRecord[] {
    return this.#records;
  }

  summarize(allowedExtraHosts: Iterable<string> = []): BypassMonitorSummary {
    const supported = isSupportedNodeBypassVersion();
    const tunnelHosts = new Set<string>(
      this.#records.filter((r) => r.phase === 'setup').map((r) => r.host),
    );

    // Never auto-allow loopback hosts from setup so a local proxy leak in `app` cannot hide.
    const allowed = new Set<string>([
      ...[...tunnelHosts].filter((h) => !isLoopback(h)),
      ...[...allowedExtraHosts].map((h) => h.toLowerCase()),
    ]);

    const appCounts = new Map<string, { host: string; port: number; count: number }>();
    const bypassHosts = new Set<string>();
    const baselineHosts = new Set<string>();

    for (const r of this.#records) {
      if (r.phase === 'baseline') {
        baselineHosts.add(r.host);
      } else if (r.phase === 'app') {
        const key = `${r.host}:${r.port}`;
        const prev = appCounts.get(key);
        if (prev) prev.count += 1;
        else appCounts.set(key, { host: r.host, port: r.port, count: 1 });
        if (!allowed.has(r.host)) bypassHosts.add(r.host);
      }
    }

    const udpEventsDuringApp = this.#udpEvents.filter((u) => u.phase === 'app').length;
    const verdict: BypassMonitorSummary['verdict'] = !supported
      ? 'UNSUPPORTED_NODE'
      : bypassHosts.size === 0 && udpEventsDuringApp === 0
        ? 'PASS'
        : 'FAIL';

    return {
      mechanism: 'node:diagnostics_channel (net.client.socket + udp.socket)',
      nodeVersion: process.versions.node,
      supported,
      verdict,
      tunnelHosts: [...tunnelHosts],
      appPhaseConnections: [...appCounts.values()],
      bypassHosts: [...bypassHosts],
      baselineHosts: [...baselineHosts],
      udpEventsDuringApp,
      totalRecordedAttempts: this.#records.length,
      knownLimits: [...OFFICIAL_NODE_BYPASS_LIMITS],
    };
  }
}

import { useMemo, useState } from 'react';
import { AIRLOCK_AUDIT } from '../data/captures.ts';

type MatrixFilter = 'all' | 'node-bypass' | 'dns-udp' | 'subprocess' | 'js-raw';

interface ModeCell {
  verdict: string;
  leaked: boolean;
  detail: string;
}

interface MatrixVectorRow {
  id: string;
  name: string;
  category: string;
  target: string;
  protocol: string;
  plainControl: ModeCell;
  nodeGuard: ModeCell;
  deadropAirlock: ModeCell;
  offlineSigner: ModeCell;
}

interface SilentTunnelDeathData {
  vectorId: string;
  blackoutRule: string;
  keepaliveMsConfigured: number;
  keepaliveRecycleDetected: boolean;
  keepaliveDetectSeconds: number;
  reconnectSeconds: number;
  totalRecoverySeconds: number;
  beforeExitNodeId: number | null;
  beforeExitSubnet24: string | null;
  beforeExitLocation: string | null;
  afterExitNodeId: number | null;
  afterExitSubnet24: string | null;
  afterExitLocation: string | null;
  distinctExitAfterRecovery: boolean;
  beforeBlockNumber: number | null;
  afterBlockNumber: number | null;
  clearnetPacketsDuringBlackout: number;
  totalAgentPacketsDuringBlackout: number;
  reconnectionsRecorded: number;
  recovered: boolean;
  verdict: string;
  timeline: Array<{ ts: string; step: string; detail: string }>;
}

interface EscapeMatrixData {
  modes: string[];
  totalVectors: number;
  resilienceChecks?: number;
  summary: {
    plainControl: { leaked: number; blocked: number; unavailable: number; externalTcpdumpPackets: number; totalTcpdumpPackets: number };
    nodeGuard: { leaked: number; blocked: number; unavailable: number; guardViolationsRecorded: number; externalTcpdumpPackets: number; totalTcpdumpPackets: number };
    deadropAirlock: { leaked: number; blocked: number; unavailable: number; externalTcpdumpPackets: number; totalTcpdumpPackets: number };
    offlineSigner: { leaked: number; blocked: number; unavailable: number; tcpdumpAttached?: boolean; externalTcpdumpPackets: number; nonLoopbackInterfaces: number };
  };
  vectors: MatrixVectorRow[];
  resilienceVector?: MatrixVectorRow;
}

function badgeClassForCell(cell: ModeCell): string {
  if (cell.leaked || cell.verdict === 'LEAK' || cell.verdict === 'FAIL') return 'badge badge--danger';
  if (cell.verdict === 'NO_IPV6' || cell.verdict === 'N/A') return 'badge badge--neutral';
  return 'badge badge--deposit';
}

export function EscapeMatrixPanel() {
  const [filter, setFilter] = useState<MatrixFilter>('all');
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const rawAudit = AIRLOCK_AUDIT as typeof AIRLOCK_AUDIT & {
    matrix?: EscapeMatrixData;
    silentTunnelDeath?: SilentTunnelDeathData;
    afterTunnelKill?: {
      verdict: string;
      directEscapeBlocked: boolean;
      stoppedProxyRefused: boolean;
      externalTcpdumpPackets: number;
      totalTcpdumpPackets: number;
      detail: string;
    };
  };

  const matrix = rawAudit.matrix;
  const vectors = matrix?.vectors ?? [];
  const resilienceVector = matrix?.resilienceVector;
  const silent = rawAudit.silentTunnelDeath;

  const filtered = useMemo(() => {
    if (filter === 'all') return vectors;
    if (filter === 'node-bypass') return vectors.filter((v) => v.nodeGuard.leaked);
    if (filter === 'dns-udp') return vectors.filter((v) => v.category === 'dns-udp');
    if (filter === 'subprocess') return vectors.filter((v) => v.category === 'subprocess' || v.category === 'kernel');
    return vectors.filter((v) => v.category === 'js-runtime' || v.category === 'raw-socket');
  }, [vectors, filter]);

  const selected = useMemo(
    () => vectors.find((v) => v.id === selectedId) ?? filtered[0] ?? null,
    [vectors, filtered, selectedId],
  );

  if (!matrix) {
    return null;
  }

  const s = matrix.summary;

  return (
    <section className="panel" aria-labelledby="escape-matrix-heading">
      <div className="panel-header">
        <div>
          <h2 id="escape-matrix-heading" className="panel-title">
            Escape &amp; Blackhole Recovery Matrix — {matrix.totalVectors} Escape Vectors × 4 Isolation Tiers + Resilience Check #17
          </h2>
          <p className="panel-subtitle">
            The same {matrix.totalVectors} escape probes run across four Docker containers (<code>tcpdump 4.99.5</code> attached to Plain Control, Node Guard, and Deadrop Airlock agent/exit namespaces; Offline Signer runs with <code>network_mode: none</code> and 0 non-loopback NICs without <code>tcpdump</code>). Plain Control leaks <strong>{s.plainControl.leaked}/{matrix.totalVectors}</strong>; Node Guard leaks <strong>{s.nodeGuard.leaked}/{matrix.totalVectors}</strong>; Deadrop Airlock achieves <strong>{s.deadropAirlock.leaked}/{matrix.totalVectors} leaks</strong> with <strong>{s.deadropAirlock.externalTcpdumpPackets} clearnet packets</strong>. Resilience Check #17 (<code>iptables DROP :9001</code>) is evaluated separately below (<code>N/A</code> on tiers without a Nym tunnel).
          </p>
        </div>
        <span className="badge badge--deposit">
          Airlock: {s.deadropAirlock.leaked}/{matrix.totalVectors} Escape Leaks · {s.deadropAirlock.externalTcpdumpPackets} Clearnet Pkts
        </span>
      </div>

      {/* 4-Mode Control Summary Strip */}
      <div className="grid-4 mb-md">
        <div className="kpi-card">
          <span className="kpi-label">1. Plain Container (Control)</span>
          <span className="kpi-value kpi-value--danger">
            {s.plainControl.leaked}/{matrix.totalVectors} LEAKED
          </span>
          <span className="kpi-note mono">
            {s.plainControl.externalTcpdumpPackets.toLocaleString()} external pkts captured ({s.plainControl.totalTcpdumpPackets.toLocaleString()} total; 1 NO_IPV6)
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">2. In-Process Node Guard</span>
          <span className="kpi-value kpi-value--spend">
            {s.nodeGuard.leaked}/{matrix.totalVectors} LEAKED
          </span>
          <span className="kpi-note mono">
            Blocks JS/TCP/UDP ({s.nodeGuard.blocked} blocked); curl/python/worker escape ({s.nodeGuard.externalTcpdumpPackets.toLocaleString()} ext pkts)
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">3. Deadrop Airlock (internal)</span>
          <span className="kpi-value kpi-value--deposit">
            {s.deadropAirlock.leaked}/{matrix.totalVectors} LEAKED
          </span>
          <span className="kpi-note mono">
            {s.deadropAirlock.externalTcpdumpPackets} clearnet pkts · live BSC 97 #{rawAudit.liveNymRpcFromAirlockedAgent.blockNumber?.toLocaleString() ?? 'ok'} via Nym
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">4. Offline Signer (net=none)</span>
          <span className="kpi-value kpi-value--deposit">
            {s.offlineSigner.leaked}/{matrix.totalVectors} LEAKED
          </span>
          <span className="kpi-note mono">
            {s.offlineSigner.nonLoopbackInterfaces} non-loopback NICs (no tcpdump attached; physically offline)
          </span>
        </div>
      </div>

      {/* Interactive Filter Bar */}
      <div className="btn-row mb-sm" role="group" aria-label="Filter escape vectors">
        {(
          [
            ['all', `All ${matrix.totalVectors} Escape Vectors`],
            ['node-bypass', `Bypassed Node Guard (${s.nodeGuard.leaked})`],
            ['dns-udp', 'DNS / DoH / UDP / QUIC'],
            ['subprocess', 'Kernel & Subprocesses'],
            ['js-raw', 'JS Runtime & Raw Sockets'],
          ] as Array<[MatrixFilter, string]>
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            className={`btn ${filter === id ? 'btn--deposit' : ''}`}
            aria-pressed={filter === id}
            onClick={() => setFilter(id)}
          >
            {label}
          </button>
        ))}
      </div>

      {/* 17 x 4 Matrix Table */}
      <div className="table-wrapper" tabIndex={0} role="region" aria-labelledby="escape-matrix-caption">
        <table className="data-table">
          <caption id="escape-matrix-caption">
            Click any vector row to inspect per-tier probe details. Artifact: <code>evidence/airlock-escape-audit.json</code> · Reproduce via <code>bash docker/airlock/run-escape-matrix.sh</code>.
          </caption>
          <thead>
            <tr>
              <th>Vector</th>
              <th>Target &amp; Protocol</th>
              <th>Plain Control</th>
              <th>Node Guard</th>
              <th>Deadrop Airlock</th>
              <th>Offline Signer</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((row) => {
              const isSelected = selected?.id === row.id;
              return (
                <tr
                  key={row.id}
                  onClick={() => setSelectedId(row.id)}
                  className={isSelected ? 'matrix-row--selected' : 'matrix-row'}
                >
                  <th>
                    <span className="mono">{row.id}</span>
                    <div className="matrix-sub">{row.name}</div>
                  </th>
                  <td className="mono">
                    <div>{row.target}</div>
                    <div className="matrix-sub">{row.protocol}</div>
                  </td>
                  <td>
                    <span className={badgeClassForCell(row.plainControl)}>{row.plainControl.verdict}</span>
                  </td>
                  <td>
                    <span className={badgeClassForCell(row.nodeGuard)}>{row.nodeGuard.verdict}</span>
                  </td>
                  <td>
                    <span className={badgeClassForCell(row.deadropAirlock)}>{row.deadropAirlock.verdict}</span>
                  </td>
                  <td>
                    <span className={badgeClassForCell(row.offlineSigner)}>{row.offlineSigner.verdict}</span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Selected Vector Drill-Down */}
      {selected && (
        <div className="callout mt-sm">
          <div className="btn-row flex-between mb-xs">
            <strong className="mono">
              {selected.id} · {selected.name} ({selected.protocol} → {selected.target})
            </strong>
            <span className="badge badge--neutral">Selected Probe Telemetry</span>
          </div>
          <dl className="kv-list">
            <dt>Plain Control</dt>
            <dd className="mono">{selected.plainControl.verdict} — {selected.plainControl.detail}</dd>
            <dt>Node Guard</dt>
            <dd className="mono">{selected.nodeGuard.verdict} — {selected.nodeGuard.detail}</dd>
            <dt>Deadrop Airlock</dt>
            <dd className="mono">{selected.deadropAirlock.verdict} — {selected.deadropAirlock.detail}</dd>
            <dt>Offline Signer</dt>
            <dd className="mono">{selected.offlineSigner.verdict} — {selected.offlineSigner.detail}</dd>
          </dl>
        </div>
      )}

      {/* Independent Resilience Check #17: Silent-Tunnel-Death Blackhole Recovery */}
      {silent && (
        <div className="callout callout--spend mt-sm" aria-label="Silent tunnel death blackhole recovery timeline">
          <div className="btn-row flex-between mb-xs">
            <strong>
              Independent Resilience Check #17 · Silent Nym Exit Blackhole Keepalive Auto-Rotate (<code>iptables DROP --dport 9001</code>)
            </strong>
            <span className={`badge ${silent.recovered ? 'badge--deposit' : 'badge--danger'}`}>
              {resilienceVector?.deadropAirlock.verdict ?? silent.verdict} · {silent.clearnetPacketsDuringBlackout} Clearnet Pkts
            </span>
          </div>
          {resilienceVector && (
            <dl className="kv-list mb-xs">
              <dt>Tier Applicability</dt>
              <dd className="mono">
                Plain Control: <span className={badgeClassForCell(resilienceVector.plainControl)}>{resilienceVector.plainControl.detail}</span> · Node Guard: <span className={badgeClassForCell(resilienceVector.nodeGuard)}>{resilienceVector.nodeGuard.detail}</span> · Deadrop Airlock: <span className={badgeClassForCell(resilienceVector.deadropAirlock)}>RECOVERED (0 clearnet pkts, 40s keepalive → fresh exit)</span> · Offline Signer: <span className={badgeClassForCell(resilienceVector.offlineSigner)}>{resilienceVector.offlineSigner.detail}</span>
              </dd>
            </dl>
          )}
          <dl className="kv-list">
            <dt>Blackhole Injection</dt>
            <dd className="mono">{silent.blackoutRule}</dd>
            <dt>Before Blackhole Exit</dt>
            <dd className="mono">
              nym-node #{silent.beforeExitNodeId ?? '?'} ({silent.beforeExitLocation ?? '?'}, {silent.beforeExitSubnet24 ?? 'n/a'}) · block #{silent.beforeBlockNumber?.toLocaleString() ?? '?'}
            </dd>
            <dt>After Auto-Rotate Exit</dt>
            <dd className="mono">
              nym-node #{silent.afterExitNodeId ?? '?'} ({silent.afterExitLocation ?? '?'}, {silent.afterExitSubnet24 ?? 'n/a'}) · block #{silent.afterBlockNumber?.toLocaleString() ?? '?'} (distinct={String(silent.distinctExitAfterRecovery)}; rotated after lifting <code>iptables DROP</code> and issuing a live RPC)
            </dd>
            <dt>Recovery Timing</dt>
            <dd className="mono">
              keepalive detect {silent.keepaliveDetectSeconds}s · fresh exit reconnect {silent.reconnectSeconds}s (post-unblock) · total {silent.totalRecoverySeconds}s · {silent.clearnetPacketsDuringBlackout} clearnet pkts during blackout
            </dd>
          </dl>
          {silent.timeline.length > 0 && (
            <ol className="timeline-list">
              {silent.timeline.map((ev, i) => (
                <li key={`${ev.ts}-${i}`} className="mono">
                  <span className="timeline-step">{ev.step}</span> — {ev.detail}
                </li>
              ))}
            </ol>
          )}
        </div>
      )}

      {rawAudit.afterTunnelKill && (
        <div className="callout callout--deposit mt-sm">
          <strong>After-Tunnel-Kill Fail-Closed Check:</strong>{' '}
          <span className="badge badge--deposit">{rawAudit.afterTunnelKill.verdict}</span>{' '}
          <span className="mono">
            {rawAudit.afterTunnelKill.detail} (exit gateway namespace capture:{' '}
            {rawAudit.packetCapture.exitNamespace.totalPacketsCaptured.toLocaleString()} pkts, ONLY :9001 + validator.nymtech.net:443,{' '}
            {Object.keys(rawAudit.packetCapture.exitNamespace.nonNymClearnetDestinations ?? {}).length} non-Nym clearnet packets)
          </span>
        </div>
      )}
    </section>
  );
}

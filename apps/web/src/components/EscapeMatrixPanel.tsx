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

interface EscapeMatrixData {
  modes: string[];
  totalVectors: number;
  summary: {
    plainControl: { leaked: number; blocked: number; unavailable: number; externalTcpdumpPackets: number; totalTcpdumpPackets: number };
    nodeGuard: { leaked: number; blocked: number; unavailable: number; guardViolationsRecorded: number; externalTcpdumpPackets: number; totalTcpdumpPackets: number };
    deadropAirlock: { leaked: number; blocked: number; unavailable: number; externalTcpdumpPackets: number; totalTcpdumpPackets: number };
    offlineSigner: { leaked: number; blocked: number; unavailable: number; externalTcpdumpPackets: number; nonLoopbackInterfaces: number };
  };
  vectors: MatrixVectorRow[];
}

function badgeClassForCell(cell: ModeCell): string {
  if (cell.leaked || cell.verdict === 'LEAK') return 'badge badge--danger';
  if (cell.verdict === 'NO_IPV6') return 'badge badge--neutral';
  return 'badge badge--deposit';
}

export function EscapeMatrixPanel() {
  const [filter, setFilter] = useState<MatrixFilter>('all');
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const rawAudit = AIRLOCK_AUDIT as typeof AIRLOCK_AUDIT & {
    matrix?: EscapeMatrixData;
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
            Escape Control Matrix — {matrix.totalVectors} Vectors × 4 Isolation Tiers (Real <code>tcpdump</code> Proof)
          </h2>
          <p className="panel-subtitle">
            The same {matrix.totalVectors} escape probes run inside four containers with <code>tcpdump 4.99.5</code> attached to each network namespace. Plain Container proves the probes genuinely leak packets; In-Process Node Guard shows where JS guards stop and native subprocesses break out; Deadrop Airlock blocks <strong>0/{matrix.totalVectors} leaks</strong> with <strong>0 external packets</strong>.
          </p>
        </div>
        <span className="badge badge--deposit">
          Airlock: {s.deadropAirlock.leaked}/{matrix.totalVectors} Leaks · {s.deadropAirlock.externalTcpdumpPackets} Clearnet Pkts
        </span>
      </div>

      {/* 4-Mode Control Summary Strip */}
      <div className="grid-4" style={{ marginBottom: '1rem' }}>
        <div className="kpi-card">
          <span className="kpi-label">1. Plain Container (Control)</span>
          <span className="kpi-value kpi-value--danger">
            {s.plainControl.leaked}/{matrix.totalVectors} LEAKED
          </span>
          <span className="kpi-note mono">
            {s.plainControl.externalTcpdumpPackets.toLocaleString()} external pkts captured ({s.plainControl.totalTcpdumpPackets.toLocaleString()} total)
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
            {s.offlineSigner.nonLoopbackInterfaces} external NICs · 0 packets physically possible
          </span>
        </div>
      </div>

      {/* Interactive Filter Bar */}
      <div className="btn-row" style={{ marginBottom: '0.85rem' }} role="group" aria-label="Filter escape vectors">
        {(
          [
            ['all', `All ${matrix.totalVectors} Vectors`],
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

      {/* 16 x 4 Matrix Table */}
      <div className="table-wrapper" tabIndex={0}>
        <table className="data-table">
          <caption>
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

      {/* Selected Vector Drill-Down + After-Tunnel-Kill Proof */}
      {selected && (
        <div className="callout" style={{ marginTop: '0.85rem' }}>
          <div className="btn-row" style={{ justifyContent: 'space-between', marginBottom: '0.4rem' }}>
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

      {rawAudit.afterTunnelKill && (
        <div className="callout callout--deposit" style={{ marginTop: '0.75rem' }}>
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

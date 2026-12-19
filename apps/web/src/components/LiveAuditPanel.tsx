import { useState } from 'react';
import {
  hasTunnelBeenUsedInPage,
  runBlobWorkerCspProbe,
  runEgressPolicyProbes,
  runLiveBrowserNymAudit,
  runMainThreadGuardProbes,
  type BrowserGuardProbeResult,
  type ContextRole,
  type CspWorkerProbeResult,
  type LiveBrowserAuditResult,
  type PlantedPolicyProbe,
} from '../lib/nym-bridge.ts';
import { BENCHMARK_SUMMARY, BYPASS_3PHASE, DEPLOYMENT_PROOF } from '../data/captures.ts';

interface LiveAuditPanelProps {
  onAuditComplete?: (res: LiveBrowserAuditResult) => void;
}

export function LiveAuditPanel({ onAuditComplete }: LiveAuditPanelProps) {
  const [role, setRole] = useState<ContextRole>('read');
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState<string | null>(null);
  const [auditResult, setAuditResult] = useState<LiveBrowserAuditResult | null>(null);
  const [auditError, setAuditError] = useState<string | null>(null);

  const [cspResult, setCspResult] = useState<CspWorkerProbeResult | null>(null);
  const [guardResults, setGuardResults] = useState<BrowserGuardProbeResult[] | null>(null);
  const [policyResults, setPolicyResults] = useState<PlantedPolicyProbe[] | null>(null);

  const handleRunLiveAudit = async () => {
    setRunning(true);
    setAuditError(null);
    setProgress('Starting ephemeral Nym WASM tunnel…');
    try {
      const res = await runLiveBrowserNymAudit(role, (step) => setProgress(step));
      setAuditResult(res);
      setCspResult(res.cspProbe);
      setGuardResults(res.guardProbes);
      setProgress('6/6 Live Nym audit complete — ephemeral tunnel closed and IndexedDB wiped.');
      onAuditComplete?.(res);
    } catch (err) {
      setAuditError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
    }
  };

  const handleRunOfflineProbes = async () => {
    setGuardResults(await runMainThreadGuardProbes());
    setCspResult(await runBlobWorkerCspProbe());
    setPolicyResults(runEgressPolicyProbes(role));
  };

  return (
    <div className="tabpanel-inner">
      {/* KPI Overview Strip */}
      <section className="grid-4" aria-label="Verified network privacy metrics">
        <div className="kpi-card">
          <span className="kpi-label">20-Run Dual-DoH Benchmark</span>
          <span className="kpi-value kpi-value--deposit">
            {BENCHMARK_SUMMARY.succeeded}/{BENCHMARK_SUMMARY.totalRuns} ({BENCHMARK_SUMMARY.successRatePct}%)
          </span>
          <span className="kpi-note">
            {BENCHMARK_SUMMARY.distinctExitIps} distinct exits · {BENCHMARK_SUMMARY.distinctSubnets24} /24 subnets
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">3-Phase Node Bypass Check</span>
          <span className="kpi-value kpi-value--deposit">{BYPASS_3PHASE.positiveVerdict}</span>
          <span className="kpi-note">
            0 bypass hosts · Negative control: {BYPASS_3PHASE.negativeResult}
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Live On-Chain Testnets</span>
          <span className="kpi-value kpi-value--spend">{DEPLOYMENT_PROOF.chains.length} Chains</span>
          <span className="kpi-note">
            {DEPLOYMENT_PROOF.totalOnChainTxs} txs broadcast via isolated Nym exit
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Browser Enforcement</span>
          <span className="kpi-value">7 Vectors + CSP</span>
          <span className="kpi-note">wss://*:9001 pinned · 0 external CDNs</span>
        </div>
      </section>

      {/* Live Browser Nym WASM Audit */}
      <section className="panel" aria-labelledby="live-audit-heading">
        <div className="panel-header">
          <div>
            <h2 id="live-audit-heading" className="panel-title">
              Live In-Browser Nym Mixnet Audit (Real WASM · Real BNB Chain RPC · Zero Direct Clearnet)
            </h2>
            <p className="panel-subtitle">
              Page load emits <strong>zero</strong> external network requests. Clicking <strong>Run Live Nym Audit</strong> boots an ephemeral <code>@nymproject/mix-tunnel</code> WASM context with explicit cover traffic &amp; Poisson sending, attributes the exit node, queries BSC Testnet (97), opBNB Testnet (5611), and BSC Mainnet (56 read-only), runs native <code>mixDNS</code> and <code>MixWebSocket newHeads</code>, verifies CSP inside a <code>blob:</code> Worker, and wipes IndexedDB on close.
            </p>
          </div>
          <div className="btn-row">
            <label htmlFor="audit-role-select" className="visually-hidden">
              Context Role
            </label>
            <select
              id="audit-role-select"
              value={role}
              onChange={(e) => setRole(e.target.value as ContextRole)}
              disabled={running}
              className="btn"
            >
              <option value="read">read · Quad9 Unfiltered (9.9.9.10)</option>
              <option value="broadcast">broadcast · AdGuard Unfiltered (94.140.14.140)</option>
              <option value="readonly">readonly · Quad9 Unfiltered (9.9.9.10)</option>
            </select>
            <button
              type="button"
              className="btn btn--deposit"
              onClick={handleRunLiveAudit}
              disabled={running || hasTunnelBeenUsedInPage()}
            >
              {running
                ? 'Running Live Nym Audit…'
                : hasTunnelBeenUsedInPage()
                  ? 'Tunnel Used (Reload Page for Fresh Context)'
                  : 'Run Live Nym Audit'}
            </button>
            <button
              type="button"
              className="btn btn--spend"
              onClick={handleRunOfflineProbes}
              disabled={running}
            >
              Run Offline Guard + CSP + Policy Probes (0 Packets)
            </button>
          </div>
        </div>

        {progress && (
          <div className="callout callout--deposit" role="status">
            <span className="mono">{progress}</span>
          </div>
        )}

        {auditError && (
          <div className="callout callout--danger" role="alert">
            <strong>Audit notice:</strong> {auditError}
          </div>
        )}

        {auditResult && (
          <div className="grid-2" style={{ marginTop: '1rem' }}>
            <div className="ctx-card ctx-card--deposit">
              <div className="btn-row" style={{ justifyContent: 'space-between' }}>
                <strong>Live Ephemeral Tunnel Result</strong>
                <span className="badge badge--deposit">IndexedDB Wiped</span>
              </div>
              <dl className="kv-list">
                <dt>Client ID</dt>
                <dd className="mono">{auditResult.clientId}</dd>
                <dt>DoH Operator</dt>
                <dd className="mono">{auditResult.privacyConfig.dohOperator}</dd>
                <dt>Setup Time</dt>
                <dd className="mono">{auditResult.setupMs} ms</dd>
                <dt>Exit IP &amp; /24</dt>
                <dd className="mono">
                  {auditResult.exit.ip} ({auditResult.exit.subnet24 ?? 'n/a'})
                </dd>
                <dt>Validator Node</dt>
                <dd className="mono">
                  {auditResult.exit.nodeId !== undefined
                    ? `nym-node #${auditResult.exit.nodeId} (${auditResult.exit.location ?? '?'})`
                    : 'Unmatched'}
                </dd>
                <dt>Privacy Flags</dt>
                <dd className="mono">
                  forceTls={String(auditResult.privacyConfig.forceTls)} · coverTraffic=ON · poisson=ON
                </dd>
              </dl>
            </div>

            <div className="ctx-card ctx-card--spend">
              <div className="btn-row" style={{ justifyContent: 'space-between' }}>
                <strong>Tri-Transport Proof (mixFetch + mixDNS + MixWebSocket)</strong>
                <span className="badge badge--spend">{auditResult.routeEntries} Route Logs</span>
              </div>
              <dl className="kv-list">
                <dt>BSC Testnet (97)</dt>
                <dd className="mono">
                  {auditResult.chains.bscTestnet97
                    ? `block #${auditResult.chains.bscTestnet97.blockNumber} (${auditResult.chains.bscTestnet97.ms} ms)`
                    : 'n/a'}
                </dd>
                <dt>opBNB Testnet (5611)</dt>
                <dd className="mono">
                  {auditResult.chains.opBnbTestnet5611
                    ? `block #${auditResult.chains.opBnbTestnet5611.blockNumber} (${auditResult.chains.opBnbTestnet5611.ms} ms)`
                    : 'n/a'}
                </dd>
                <dt>BSC Mainnet (56 RO)</dt>
                <dd className="mono">
                  {auditResult.chains.bscMainnet56ReadOnly
                    ? `block #${auditResult.chains.bscMainnet56ReadOnly.blockNumber} (${auditResult.chains.bscMainnet56ReadOnly.ms} ms)`
                    : 'n/a'}
                </dd>
                <dt>mixDNS</dt>
                <dd className="mono">
                  {auditResult.mixDns
                    ? `${auditResult.mixDns.hostname} → ${auditResult.mixDns.resolvedIp} (${auditResult.mixDns.ms} ms)`
                    : 'n/a'}
                </dd>
                <dt>MixWebSocket</dt>
                <dd className="mono">
                  {auditResult.mixWebSocket
                    ? `newHeads [${auditResult.mixWebSocket.heads.join(', ')}] (${auditResult.mixWebSocket.ms} ms)`
                    : 'n/a'}
                </dd>
              </dl>
            </div>
          </div>
        )}
      </section>

      {/* Zero-Packet Browser Guard + Blob Worker CSP + EgressPolicy Verification */}
      {(guardResults || cspResult || policyResults) && (
        <section className="panel" aria-labelledby="probe-results-heading">
          <div className="panel-header">
            <div>
              <h2 id="probe-results-heading" className="panel-title">
                Live In-Browser Enforcement Proof (0 Packets Left Device)
              </h2>
              <p className="panel-subtitle">
                Every probe below targets RFC 2606 <code>csp-probe.invalid</code> or runs offline policy checks — proving both the 7-vector main-thread guard and browser-kernel CSP inheritance inside an unguarded <code>blob:</code> Web Worker.
              </p>
            </div>
          </div>

          <div className="grid-2">
            {guardResults && (
              <div className="ctx-card ctx-card--deposit">
                <strong>7-Vector Main-Thread Browser Guard</strong>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Vector</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {guardResults.map((g) => (
                      <tr key={g.vector}>
                        <td className="mono">{g.vector}</td>
                        <td>
                          <span className={`badge ${g.blocked ? 'badge--deposit' : 'badge--danger'}`}>
                            {g.blocked ? 'BLOCKED' : 'LEAKED'}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {cspResult && (
              <div className="ctx-card ctx-card--spend">
                <strong>Unguarded blob: Web Worker CSP Proof (wss://*:9001)</strong>
                <dl className="kv-list">
                  <dt>Worker clearnet fetch</dt>
                  <dd>
                    <span className={`badge ${cspResult.fetchBlocked ? 'badge--deposit' : 'badge--danger'}`}>
                      {cspResult.fetchBlocked ? 'BLOCKED BY CSP' : 'ALLOWED'}
                    </span>{' '}
                    <span className="mono">{cspResult.fetchError}</span>
                  </dd>
                  <dt>Worker wss:443 bypass</dt>
                  <dd>
                    <span className={`badge ${cspResult.ws443Blocked ? 'badge--deposit' : 'badge--danger'}`}>
                      {cspResult.ws443Blocked ? 'BLOCKED BY CSP' : 'ALLOWED'}
                    </span>{' '}
                    <span className="mono">{cspResult.ws443Error}</span>
                  </dd>
                  <dt>CSP Violations Fired</dt>
                  <dd className="mono">
                    {cspResult.violations.length > 0
                      ? cspResult.violations
                          .map((v) => `${v.effectiveDirective || v.violatedDirective} -> ${v.blockedURI || 'blocked'}`)
                          .join(' | ')
                      : 'Blocked before network dispatch (jsdom/dev runtime may omit event)'}
                  </dd>
                </dl>
              </div>
            )}
          </div>

          {policyResults && (
            <div style={{ marginTop: '1rem' }}>
              <table className="data-table">
                <caption>Strict EgressPolicy Probes (role={role})</caption>
                <thead>
                  <tr>
                    <th>Planted Leak</th>
                    <th>Method</th>
                    <th>Target</th>
                    <th>Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {policyResults.map((p) => (
                    <tr key={p.id}>
                      <td>{p.label}</td>
                      <td className="mono">{p.method}</td>
                      <td className="mono">{p.target}</td>
                      <td>
                        <span className={`badge ${p.refused ? 'badge--deposit' : 'badge--danger'}`}>
                          {p.refused ? 'REFUSED' : 'ALLOWED'}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  );
}

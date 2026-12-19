import { useState, type KeyboardEvent } from 'react';
import {
  BENCHMARK_SUMMARY,
  BYPASS_3PHASE,
  CONSIDERED_NOT_DONE,
  DEPLOYMENT_PROOF,
  DIRECT_BASELINES,
  OUTBOUND_FLOWS,
  SOURCE_IP_PROOF,
} from '../data/captures.ts';

type ReportTab = 'part1' | 'part2' | 'part3' | 'part4' | 'tradeoffs';

const TABS: ReadonlyArray<{ id: ReportTab; label: string }> = [
  { id: 'part1', label: 'Part 1 · Outbound Flows' },
  { id: 'part2', label: 'Part 2 · Source IP & Node Attribution' },
  { id: 'part3', label: 'Part 3 · 3-Layer Bypass Checks' },
  { id: 'part4', label: 'Part 4 · 20-Run Dual-DoH Latency' },
  { id: 'tradeoffs', label: 'Considered & Intentionally Not Done' },
];

export function RoutingReportPanel() {
  const [tab, setTab] = useState<ReportTab>('part1');

  const handleKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const idx = TABS.findIndex((t) => t.id === tab);
    if (e.key === 'ArrowRight') {
      e.preventDefault();
      setTab(TABS[(idx + 1) % TABS.length]!.id);
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      setTab(TABS[(idx - 1 + TABS.length) % TABS.length]!.id);
    }
  };

  return (
    <div className="tabpanel-inner">
      <section className="panel" aria-labelledby="rr-heading">
        <div className="panel-header">
          <div>
            <h2 id="rr-heading" className="panel-title">
              Nym Routing Report — 4-Part Verification Checklist (<code>docs/ROUTING-REPORT.md</code>)
            </h2>
            <p className="panel-subtitle">
              Structured 1:1 against Nym&apos;s official hackathon Routing Report checklist: outbound inventory, redacted RFC 5737 client IP vs validator-attributed Nym exits, 3-layer bypass verification (including negative control &amp; official limits), and 20-run Dual-DoH benchmark with post-app direct baselines.
            </p>
          </div>
          <span className="badge badge--deposit">Client IP Redacted: 203.0.113.7 (RFC 5737)</span>
        </div>

        <div className="tablist" role="tablist" aria-label="Routing report parts" onKeyDown={handleKeyDown}>
          {TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              role="tab"
              className="tab-btn"
              aria-selected={tab === t.id}
              onClick={() => setTab(t.id)}
            >
              {t.label}
            </button>
          ))}
        </div>

        {tab === 'part1' && (
          <div className="table-wrapper" tabIndex={0}>
            <table className="data-table">
              <caption>Part 1 — Complete Inventory of Outbound Network Flows (App Traffic + Declared Clearnet Bootstrap)</caption>
              <thead>
                <tr>
                  <th>Flow</th>
                  <th>Endpoint / Host</th>
                  <th>Transport</th>
                  <th>Route</th>
                  <th>Context / Notes</th>
                </tr>
              </thead>
              <tbody>
                {OUTBOUND_FLOWS.map((f) => (
                  <tr key={`${f.flow}-${f.endpoint}`}>
                    <th>{f.flow}</th>
                    <td className="mono">{f.endpoint}</td>
                    <td className="mono">{f.transport}</td>
                    <td>
                      <span className={`badge ${f.route === 'NYM_MIXNET' ? 'badge--deposit' : 'badge--spend'}`}>
                        {f.route}
                      </span>
                    </td>
                    <td>{f.notes}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === 'part2' && (
          <div className="tabpanel-inner">
            <div className="callout callout--deposit">
              <strong>Real Client Origin IP Redaction:</strong> Per RFC 5737 privacy hygiene, the real operator ISP IP is redacted everywhere in code, logs, and docs to <code>{SOURCE_IP_PROOF.redactedClientIp}</code>. Every BNB Chain RPC, DoH resolver, and IP echo observed an authenticated Nym IPR exit IP below, strictly distinct from the client IP and isolated by both <code>/24</code> subnet and Nym <code>node_id</code> across Read vs Broadcast contexts.
            </div>
            <div className="table-wrapper" tabIndex={0}>
              <table className="data-table">
                <caption>Part 2 — Source IP Observation &amp; Nym Validator Directory Attribution</caption>
                <thead>
                  <tr>
                    <th>Context</th>
                    <th>Observed IP</th>
                    <th>/24 Subnet</th>
                    <th>Nym Validator Node</th>
                    <th>DoH Operator</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <th>Direct Baseline (Redacted)</th>
                    <td className="mono">{SOURCE_IP_PROOF.redactedClientIp}</td>
                    <td className="mono">203.0.113.0/24</td>
                    <td>None (Clearnet Baseline — run strictly AFTER app phase)</td>
                    <td className="mono">OS Resolver</td>
                  </tr>
                  <tr>
                    <th>Read Context (Live Deploy)</th>
                    <td className="mono">{DEPLOYMENT_PROOF.readExit.ip}</td>
                    <td className="mono">{DEPLOYMENT_PROOF.readExit.subnet24}</td>
                    <td className="mono">
                      nym-node #{DEPLOYMENT_PROOF.readExit.nodeId} ({DEPLOYMENT_PROOF.readExit.location ?? '?'})
                    </td>
                    <td className="mono">{DEPLOYMENT_PROOF.readDoh}</td>
                  </tr>
                  <tr>
                    <th>Broadcast Deploy Context</th>
                    <td className="mono">{DEPLOYMENT_PROOF.broadcastDeployExit.ip}</td>
                    <td className="mono">{DEPLOYMENT_PROOF.broadcastDeployExit.subnet24}</td>
                    <td className="mono">
                      nym-node #{DEPLOYMENT_PROOF.broadcastDeployExit.nodeId} ({DEPLOYMENT_PROOF.broadcastDeployExit.location ?? '?'})
                    </td>
                    <td className="mono">{DEPLOYMENT_PROOF.broadcastDoh}</td>
                  </tr>
                  <tr>
                    <th>Broadcast Follow-Up Context</th>
                    <td className="mono">{DEPLOYMENT_PROOF.broadcastTxExit.ip}</td>
                    <td className="mono">{DEPLOYMENT_PROOF.broadcastTxExit.subnet24}</td>
                    <td className="mono">
                      nym-node #{DEPLOYMENT_PROOF.broadcastTxExit.nodeId} ({DEPLOYMENT_PROOF.broadcastTxExit.location ?? '?'})
                    </td>
                    <td className="mono">{DEPLOYMENT_PROOF.broadcastDoh}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === 'part3' && (
          <div className="tabpanel-inner">
            <div className="grid-3">
              <div className="ctx-card ctx-card--deposit">
                <strong>Layer 1 · Node 3-Phase Diagnostics Channel</strong>
                <p className="panel-subtitle">
                  Official Nym <code>net.client.socket</code> + <code>udp.socket</code> hook on Node {BYPASS_3PHASE.nodeVersion}. Direct baselines run strictly AFTER app phase to defeat HTTP Keep-Alive masking.
                </p>
                <dl className="kv-list">
                  <dt>Positive Control</dt>
                  <dd>
                    <span className="badge badge--deposit">{BYPASS_3PHASE.positiveVerdict}</span> (0 bypass hosts, 0 UDP)
                  </dd>
                  <dt>Negative Control</dt>
                  <dd>
                    <span className="badge badge--spend">{BYPASS_3PHASE.negativeResult}</span> (planted TCP + UDP caught)
                  </dd>
                  <dt>Tunnel Hosts Learned</dt>
                  <dd className="mono">{BYPASS_3PHASE.tunnelHosts.join(', ')}</dd>
                </dl>
              </div>

              <div className="ctx-card ctx-card--spend">
                <strong>Layer 2 · Browser CSP + 7-Vector Guard</strong>
                <p className="panel-subtitle">
                  CSP <code>connect-src</code> pinned to <code>&apos;self&apos; https://validator.nymtech.net wss://*:9001</code> (empirically verified: 580/580 WSS-enabled Nym entry gateways use port 9001). Closes port-443 clearnet WebSocket leaks even inside <code>blob:</code> Web Workers.
                </p>
                <dl className="kv-list">
                  <dt>Vectors Blocked</dt>
                  <dd>fetch, XHR, WebSocket (non-9001 / ws:), EventSource, sendBeacon, RTCPeerConnection, WebTransport</dd>
                  <dt>blob: Worker CSP</dt>
                  <dd>Verified live via RFC 2606 <code>csp-probe.invalid</code></dd>
                </dl>
              </div>

              <div className="ctx-card ctx-card--deposit">
                <strong>Layer 3 · Egress Policy &amp; Fail-Closed Guard</strong>
                <p className="panel-subtitle">
                  <code>installNodeGuard()</code> pins allowed tunnel endpoints against live <code>validator.nymtech.net</code> gateway inventory; <code>EgressPolicy</code> enforces strict role separation (Read cannot broadcast; Broadcast cannot read balances/nonces).
                </p>
                <dl className="kv-list">
                  <dt>Planted Direct Fetch</dt>
                  <dd className="mono">EgressRefused (0 packets sent)</dd>
                  <dt>DoH Operator Split</dt>
                  <dd>Quad9 Unfiltered vs AdGuard Unfiltered</dd>
                </dl>
              </div>
            </div>

            <div className="callout">
              <strong>Explicitly Disclosed Official Limits of Node Diagnostics Channel (5/5):</strong>
              <ul style={{ margin: '0.5rem 0 0', paddingLeft: '1.25rem' }}>
                {BYPASS_3PHASE.knownLimits.map((lim) => (
                  <li key={lim} style={{ marginBottom: '0.25rem' }}>
                    {lim}
                  </li>
                ))}
              </ul>
            </div>
          </div>
        )}

        {tab === 'part4' && (
          <div className="tabpanel-inner">
            <div className="callout callout--spend">
              <strong>Empirical DNS Finding (Quad9 9.9.9.9 vs 9.9.9.10):</strong> Live HTTP/2 RFC 8484 testing revealed that Quad9&apos;s default threat-filtered resolver (<code>9.9.9.9</code>) returns <code>RCODE 3 (NXDOMAIN, ANCOUNT 0)</code> for <code>bsc-testnet-rpc.publicnode.com</code>. Switching Read/Read-Only contexts to <strong>Quad9 Unfiltered (<code>9.9.9.10</code>)</strong> — still Swiss non-profit, non-Cloudflare, non-ECS — and Broadcast contexts to <strong>AdGuard Unfiltered (<code>94.140.14.140</code>)</strong> eliminated false-positive NXDOMAIN failures while keeping both DNS operators completely independent.
            </div>

            <div className="grid-2">
              <div className="ctx-card ctx-card--deposit">
                <strong>Nym Mixnet — 20 Isolated Child-Process Runs</strong>
                <dl className="kv-list">
                  <dt>Overall Success</dt>
                  <dd className="mono">
                    {BENCHMARK_SUMMARY.succeeded}/{BENCHMARK_SUMMARY.totalRuns} ({BENCHMARK_SUMMARY.successRatePct}%) · {BENCHMARK_SUMMARY.firstAttemptSucceeded} first-attempt
                  </dd>
                  <dt>Distinct Exits</dt>
                  <dd className="mono">
                    {BENCHMARK_SUMMARY.distinctExitIps} IPs across {BENCHMARK_SUMMARY.distinctSubnets24} distinct /24 subnets
                  </dd>
                  <dt>Read (Quad9 9.9.9.10)</dt>
                  <dd className="mono">
                    {BENCHMARK_SUMMARY.readQuad9.succeeded}/{BENCHMARK_SUMMARY.readQuad9.runs} · setup {BENCHMARK_SUMMARY.readQuad9.medianSetupMs} ms · dns {BENCHMARK_SUMMARY.readQuad9.medianDnsMs} ms · rpc {BENCHMARK_SUMMARY.readQuad9.medianRpcMs} ms
                  </dd>
                  <dt>Broadcast (AdGuard)</dt>
                  <dd className="mono">
                    {BENCHMARK_SUMMARY.broadcastAdGuard.succeeded}/{BENCHMARK_SUMMARY.broadcastAdGuard.runs} · setup {BENCHMARK_SUMMARY.broadcastAdGuard.medianSetupMs} ms · dns {BENCHMARK_SUMMARY.broadcastAdGuard.medianDnsMs} ms · rpc {BENCHMARK_SUMMARY.broadcastAdGuard.medianRpcMs} ms
                  </dd>
                  <dt>Bypass Verdict</dt>
                  <dd>
                    <span className="badge badge--deposit">
                      {BENCHMARK_SUMMARY.allBypassPassed ? '100% PASS (0 Bypass Hosts)' : 'CHECK'}
                    </span>
                  </dd>
                </dl>
              </div>

              <div className="ctx-card ctx-card--spend">
                <strong>Direct Clearnet Baselines (Run Strictly Post-App)</strong>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Endpoint</th>
                      <th>Min</th>
                      <th>Median</th>
                      <th>Max</th>
                    </tr>
                  </thead>
                  <tbody>
                    {DIRECT_BASELINES.map((b) => (
                      <tr key={b.flow}>
                        <td>{b.flow}</td>
                        <td className="mono">{b.minMs} ms</td>
                        <td className="mono">{b.medianMs} ms</td>
                        <td className="mono">{b.maxMs} ms</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {tab === 'tradeoffs' && (
          <div className="table-wrapper" tabIndex={0}>
            <table className="data-table">
              <caption>Engineering Decisions — Features Explicitly Evaluated and Intentionally Not Implemented</caption>
              <thead>
                <tr>
                  <th>Pattern Considered</th>
                  <th>Why Intentionally Omitted</th>
                </tr>
              </thead>
              <tbody>
                {CONSIDERED_NOT_DONE.map((item) => (
                  <tr key={item.pattern}>
                    <th>{item.pattern}</th>
                    <td>{item.rationale}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

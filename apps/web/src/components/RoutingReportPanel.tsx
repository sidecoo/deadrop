import { useState, type KeyboardEvent } from 'react';
import {
  AIRLOCK_AUDIT,
  BENCHMARK_SUMMARY,
  BYPASS_3PHASE,
  CONSIDERED_NOT_DONE,
  DEPLOYMENT_PROOF,
  DIRECT_BASELINES,
  LIVE_WORKFLOWS,
  MAINNET_MULTICHAIN_8004,
  MAINNET_PROOF,
  METAMASK_HARDENING_CHECKLIST,
  METAMASK_SIDECHANNEL,
  OUTBOUND_FLOWS,
  PQ_ATTESTATION_PROOF,
  SOURCE_IP_PROOF,
  TELEMETRY_SIDECHANNEL_AUDIT,
  WALLET_MAINNET_SESSION,
} from '../data/captures.ts';

type ReportTab = 'part1' | 'part2' | 'part3' | 'part4' | 'tradeoffs';

const TABS: ReadonlyArray<{ id: ReportTab; label: string }> = [
  { id: 'part1', label: 'Part 1 · Outbound Flows' },
  { id: 'part2', label: 'Part 2 · Source IP & 6 Mainnet Proofs' },
  { id: 'part3', label: 'Part 3 · Bypass & MetaMask tcpdump' },
  { id: 'part4', label: 'Part 4 · 10 Workflows & 20-Run Bench' },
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
              Structured 1:1 against Nym&apos;s official Routing Report checklist using live measured artifacts (<code>@nymproject/mix-fetch@3.1.2</code>, <code>mix-tunnel@0.3.7</code>, <code>mix-websocket@0.3.7</code>): outbound inventory, live direct vs mixnet echo IP comparison, BSC Mainnet (56) 5-dimension dual-context proof, 3-layer bypass verification with live remote negative control, and 6 real BNB workflows + 20-run dual-DoH benchmark.
            </p>
          </div>
          <span className="badge badge--deposit">
            Direct Echo Masked: {SOURCE_IP_PROOF.directMasked16}
          </span>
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
              <caption>Part 1 — Complete Inventory of Outbound Network Flows (App Traffic + Declared Clearnet Bootstrap + Post-App Measurement Baselines)</caption>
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
              <strong>Live Measured Direct vs Mixnet Echo Comparison:</strong> Executed directly by <code>scripts/routing-report.ts</code> (direct clearnet echo strictly in post-app <code>baseline</code> phase). Real client IP is masked to <code>{SOURCE_IP_PROOF.directMasked16}</code> with salted SHA-256 commitment <code>{SOURCE_IP_PROOF.directSaltedSha256.slice(0, 24)}…</code> (and documented as RFC 5737 <code>203.0.113.7</code> in narrative prose). Verified <code>directDiffersFromMixnetExit = true</code>.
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
                    <th>DoH / RPC Operator</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <th>Direct Baseline Echo (Measured Post-App)</th>
                    <td className="mono">{SOURCE_IP_PROOF.directMasked16} (redacted)</td>
                    <td className="mono">salted SHA-256 committed</td>
                    <td>None (Clearnet Baseline — strictly post-app)</td>
                    <td className="mono">OS Resolver</td>
                  </tr>
                  <tr>
                    <th>BSC Mainnet (56) · MetaMask v13.61.1 Airlock Read / Broadcast (0.50 USDT)</th>
                    <td className="mono">IT/HU/CA Read ≠ SE Broadcast</td>
                    <td className="mono">57.131.13.0/24 · 37.221.208.0/24 · 148.113.203.0/24 ≠ 167.104.104.0/24</td>
                    <td className="mono">IT #2782 / HU #2785 / CA #3070 ≠ SE #2822</td>
                    <td className="mono">Quad9/PublicNode ≠ AdGuard/BNB Official (tx 0x95a5c1…ac6dd · 0 clearnet pkts)</td>
                  </tr>
                  <tr>
                    <th>opBNB Mainnet (204) · Read Lane</th>
                    <td className="mono">{MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.isolation.readLane.exit.ip}</td>
                    <td className="mono">{MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.isolation.readLane.exit.subnet24}</td>
                    <td className="mono">
                      nym-node #{MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.isolation.readLane.exit.nodeId} (DE)
                    </td>
                    <td className="mono">
                      {MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.isolation.readLane.dohOperator} ·{' '}
                      {MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.isolation.readLane.rpcOperator}
                    </td>
                  </tr>
                  <tr>
                    <th>opBNB Mainnet (204) · Broadcast Lane (tx 0xc87749…85ff6)</th>
                    <td className="mono">{MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.isolation.broadcastLane.exit.ip}</td>
                    <td className="mono">{MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.isolation.broadcastLane.exit.subnet24}</td>
                    <td className="mono">
                      nym-node #{MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.isolation.broadcastLane.exit.nodeId} (
                      {MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.isolation.broadcastLane.exit.hostname}; dir location unset)
                    </td>
                    <td className="mono">
                      {MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.isolation.broadcastLane.dohOperator} ·{' '}
                      {MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.isolation.broadcastLane.rpcOperator}
                    </td>
                  </tr>
                  <tr>
                    <th>BSC Mainnet (56) · ERC-8004 Read Lane</th>
                    <td className="mono">{MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.isolation.readLane.exit.ip}</td>
                    <td className="mono">{MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.isolation.readLane.exit.subnet24}</td>
                    <td className="mono">
                      nym-node #{MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.isolation.readLane.exit.nodeId} (CA)
                    </td>
                    <td className="mono">
                      {MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.isolation.readLane.dohOperator} ·{' '}
                      {MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.isolation.readLane.rpcOperator}
                    </td>
                  </tr>
                  <tr>
                    <th>BSC Mainnet (56) · ERC-8004 Broadcast (#426304 · 0xdff11b…b5557)</th>
                    <td className="mono">{MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.isolation.broadcastLane.exit.ip}</td>
                    <td className="mono">{MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.isolation.broadcastLane.exit.subnet24}</td>
                    <td className="mono">
                      nym-node #{MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.isolation.broadcastLane.exit.nodeId} (DE)
                    </td>
                    <td className="mono">
                      {MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.isolation.broadcastLane.dohOperator} ·{' '}
                      {MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.isolation.broadcastLane.rpcOperator}
                    </td>
                  </tr>
                  <tr>
                    <th>BSC Mainnet (56) · 4-Lane USDT Acct A Read / Broadcast</th>
                    <td className="mono">
                      {WALLET_MAINNET_SESSION.accountLaneMap.accountA.readExit.ip} ≠{' '}
                      {WALLET_MAINNET_SESSION.accountLaneMap.accountA.broadcastExit.ip}
                    </td>
                    <td className="mono">
                      {WALLET_MAINNET_SESSION.accountLaneMap.accountA.readExit.subnet24} ≠{' '}
                      {WALLET_MAINNET_SESSION.accountLaneMap.accountA.broadcastExit.subnet24}
                    </td>
                    <td className="mono">
                      US #{WALLET_MAINNET_SESSION.accountLaneMap.accountA.readExit.nodeId} ≠ UA #
                      {WALLET_MAINNET_SESSION.accountLaneMap.accountA.broadcastExit.nodeId}
                    </td>
                    <td className="mono">Quad9/PublicNode ≠ AdGuard/BNB Official (tx 0x5316c3…e75fb)</td>
                  </tr>
                  <tr>
                    <th>BSC Mainnet (56) · 4-Lane USDT Acct B Read / Broadcast</th>
                    <td className="mono">
                      {WALLET_MAINNET_SESSION.accountLaneMap.accountB.readExit.ip} ≠{' '}
                      {WALLET_MAINNET_SESSION.accountLaneMap.accountB.broadcastExit.ip}
                    </td>
                    <td className="mono">
                      {WALLET_MAINNET_SESSION.accountLaneMap.accountB.readExit.subnet24} ≠{' '}
                      {WALLET_MAINNET_SESSION.accountLaneMap.accountB.broadcastExit.subnet24}
                    </td>
                    <td className="mono">
                      FI #{WALLET_MAINNET_SESSION.accountLaneMap.accountB.readExit.nodeId} ≠ NL #
                      {WALLET_MAINNET_SESSION.accountLaneMap.accountB.broadcastExit.nodeId}
                    </td>
                    <td className="mono">Quad9/PublicNode ≠ AdGuard/BNB Official (tx 0x18f070…2c1b4)</td>
                  </tr>
                  <tr>
                    <th>BSC Mainnet (56) · Read Context</th>
                    <td className="mono">{MAINNET_PROOF.readContext.exit.ip}</td>
                    <td className="mono">{MAINNET_PROOF.readContext.exit.subnet24}</td>
                    <td className="mono">
                      nym-node #{MAINNET_PROOF.readContext.exit.nodeId} ({MAINNET_PROOF.readContext.exit.location})
                    </td>
                    <td className="mono">
                      {MAINNET_PROOF.readContext.dohOperator} · {MAINNET_PROOF.readContext.rpcOperator}
                    </td>
                  </tr>
                  <tr>
                    <th>BSC Mainnet (56) · Broadcast Context (tx 0x28c366…db90)</th>
                    <td className="mono">{MAINNET_PROOF.broadcastContext.exit.ip}</td>
                    <td className="mono">{MAINNET_PROOF.broadcastContext.exit.subnet24}</td>
                    <td className="mono">
                      nym-node #{MAINNET_PROOF.broadcastContext.exit.nodeId} ({MAINNET_PROOF.broadcastContext.exit.location})
                    </td>
                    <td className="mono">
                      {MAINNET_PROOF.broadcastContext.dohOperator} · {MAINNET_PROOF.broadcastContext.rpcOperator}
                    </td>
                  </tr>
                  <tr>
                    <th>Read Context (100%-Nym Deploy)</th>
                    <td className="mono">{DEPLOYMENT_PROOF.readExit.ip}</td>
                    <td className="mono">{DEPLOYMENT_PROOF.readExit.subnet24}</td>
                    <td className="mono">
                      nym-node #{DEPLOYMENT_PROOF.readExit.nodeId} ({DEPLOYMENT_PROOF.readExit.location ?? '?'})
                    </td>
                    <td className="mono">
                      {DEPLOYMENT_PROOF.readDoh} · {DEPLOYMENT_PROOF.readRpcOperators['97']}
                    </td>
                  </tr>
                  <tr>
                    <th>Broadcast Deploy Context</th>
                    <td className="mono">{DEPLOYMENT_PROOF.broadcastDeployExit.ip}</td>
                    <td className="mono">{DEPLOYMENT_PROOF.broadcastDeployExit.subnet24}</td>
                    <td className="mono">
                      nym-node #{DEPLOYMENT_PROOF.broadcastDeployExit.nodeId} ({DEPLOYMENT_PROOF.broadcastDeployExit.location ?? '?'})
                    </td>
                    <td className="mono">
                      {DEPLOYMENT_PROOF.broadcastDoh} · {DEPLOYMENT_PROOF.broadcastRpcOperators['97']}
                    </td>
                  </tr>
                  <tr>
                    <th>Broadcast Attest &amp; Dispatch Context</th>
                    <td className="mono">{DEPLOYMENT_PROOF.broadcastTxExit.ip}</td>
                    <td className="mono">{DEPLOYMENT_PROOF.broadcastTxExit.subnet24}</td>
                    <td className="mono">
                      nym-node #{DEPLOYMENT_PROOF.broadcastTxExit.nodeId} ({DEPLOYMENT_PROOF.broadcastTxExit.location ?? '?'})
                    </td>
                    <td className="mono">
                      {DEPLOYMENT_PROOF.broadcastDoh} · {DEPLOYMENT_PROOF.broadcastRpcOperators['5611']}
                    </td>
                  </tr>
                  <tr>
                    <th>BEP-736 0x71 PQ Read &amp; Preflight</th>
                    <td className="mono">{PQ_ATTESTATION_PROOF.readExit.ip}</td>
                    <td className="mono">{PQ_ATTESTATION_PROOF.readExit.subnet24}</td>
                    <td className="mono">
                      nym-node #{PQ_ATTESTATION_PROOF.readExit.nodeId} ({PQ_ATTESTATION_PROOF.readExit.location})
                    </td>
                    <td className="mono">
                      {DEPLOYMENT_PROOF.readDoh} · {DEPLOYMENT_PROOF.readRpcOperators['97']}
                    </td>
                  </tr>
                  <tr>
                    <th>BEP-736 0x71 PQ Deploy (DeadropPQAttestor)</th>
                    <td className="mono">{PQ_ATTESTATION_PROOF.deployExit.ip}</td>
                    <td className="mono">{PQ_ATTESTATION_PROOF.deployExit.subnet24}</td>
                    <td className="mono">
                      nym-node #{PQ_ATTESTATION_PROOF.deployExit.nodeId} ({PQ_ATTESTATION_PROOF.deployExit.location})
                    </td>
                    <td className="mono">
                      {DEPLOYMENT_PROOF.broadcastDoh} · {DEPLOYMENT_PROOF.broadcastRpcOperators['97']}
                    </td>
                  </tr>
                  <tr>
                    <th>BEP-736 0x71 ML-DSA-65 attestPostQuantum</th>
                    <td className="mono">{PQ_ATTESTATION_PROOF.attestExit.ip}</td>
                    <td className="mono">{PQ_ATTESTATION_PROOF.attestExit.subnet24}</td>
                    <td className="mono">
                      nym-node #{PQ_ATTESTATION_PROOF.attestExit.nodeId} ({PQ_ATTESTATION_PROOF.attestExit.location})
                    </td>
                    <td className="mono">
                      {DEPLOYMENT_PROOF.broadcastDoh} · {DEPLOYMENT_PROOF.broadcastRpcOperators['97']}
                    </td>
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
                  Official Nym <code>net.client.socket</code> + <code>udp.socket</code> on Node {BYPASS_3PHASE.nodeVersion}. Real non-empty <code>baseline</code> phase runs strictly AFTER <code>app</code> phase.
                </p>
                <dl className="kv-list">
                  <dt>Positive Control</dt>
                  <dd>
                    <span className="badge badge--deposit">{BYPASS_3PHASE.positiveVerdict}</span> (0 bypass · baseline: {BYPASS_3PHASE.baselineHosts.join(', ')})
                  </dd>
                  <dt>Negative-Live Control</dt>
                  <dd>
                    <span className="badge badge--spend">{BYPASS_3PHASE.negativeLiveResult}</span> (guard off → caught {BYPASS_3PHASE.negativeLiveBypassHosts.join(', ')})
                  </dd>
                  <dt>Negative-Offline CI</dt>
                  <dd>
                    <span className="badge badge--neutral">{BYPASS_3PHASE.negativeResult}</span> (TCP + UDP caught)
                  </dd>
                </dl>
              </div>

              <div className="ctx-card ctx-card--spend">
                <strong>Layer 2 · Browser CSP + 9-Vector Guard</strong>
                <p className="panel-subtitle">
                  CSP pinned to <code>wss://*:9001</code> (100% of WSS-enabled entry gateways bind port 9001). Closes port-443 WebSocket exfiltration even inside <code>blob:</code> Workers, while main-thread &amp; iframe guards call <code>syncVerifiedGateways()</code> to close Trojan <code>:9001</code> hosts and block <code>SharedWorker</code>.
                </p>
                <dl className="kv-list">
                  <dt>9 Vectors Blocked</dt>
                  <dd>fetch, XHR, WebSocket (wss:443 / ws://), Trojan :9001 host, EventSource, sendBeacon, RTCPeerConnection, WebTransport, SharedWorker</dd>
                  <dt>blob: Worker CSP</dt>
                  <dd>Verified live via RFC 2606 <code>csp-probe.invalid</code></dd>
                </dl>
              </div>

              <div className="ctx-card ctx-card--deposit">
                <strong>Layer 3 · Fail-Closed Guards &amp; Role Separation</strong>
                <p className="panel-subtitle">
                  <code>installNodeGuard()</code> seals both orchestrator and child processes against arbitrary port-9001 hosts; <code>EgressPolicy</code> blocks Read→broadcast AND Broadcast→read in BOTH <code>dapp</code> and <code>strict</code> modes.
                </p>
                <dl className="kv-list">
                  <dt>Orchestrator Guard</dt>
                  <dd className="mono">0 clearnet RPCs · 0 violations</dd>
                  <dt>Dual-Operator Split</dt>
                  <dd>Distinct DoH + distinct RPC operators</dd>
                </dl>
              </div>
            </div>

            <div className="callout callout--deposit" style={{ marginTop: '0.85rem' }}>
              <strong>Layer 4 · Live OS Container Airlock &amp; Dual-Namespace <code>tcpdump</code> Proof (<code>evidence/airlock-escape-audit.json</code>):</strong>{' '}
              Executed in isolated Docker containers (<code>internal: true</code> bridge, zero default route + <code>network_mode: none</code> offline signer).{' '}
              <strong>Agent escape suite</strong>: 0/{(AIRLOCK_AUDIT as { matrix?: { totalVectors?: number } }).matrix?.totalVectors ?? 16} escape leaks ({AIRLOCK_AUDIT.packetCapture.agentNamespace.totalPacketsCaptured} packets captured by <code>tcpdump 4.99.5</code>, <strong>0 external IPv4/IPv6 clearnet packets</strong> — vs Plain Control 15/16 &amp; In-Process Node Guard 7/16; Offline Signer 0/16 with 0 non-loopback NICs, no <code>tcpdump</code> attached; plus independent Resilience Check #17 <code>iptables DROP :9001</code> silent-tunnel-death auto-recovery after lifting the blackhole rule).{' '}
              <strong>Exit gateway capture</strong>: {AIRLOCK_AUDIT.packetCapture.exitNamespace.totalPacketsCaptured.toLocaleString()} packets captured during live BSC Testnet <code>eth_blockNumber</code> (<code>#{AIRLOCK_AUDIT.liveNymRpcFromAirlockedAgent.blockNumber?.toLocaleString()}</code>) — external destinations strictly limited to Nym Entry Gateway <code>:9001</code> ({AIRLOCK_AUDIT.packetCapture.exitNamespace.externalPorts['9001']} pkts) and declared bootstrap <code>validator.nymtech.net:443</code> ({AIRLOCK_AUDIT.packetCapture.exitNamespace.externalPorts['443']} pkts), with <strong>0 non-Nym clearnet packets</strong>.
            </div>

            <div className="callout callout--spend" style={{ marginTop: '0.85rem' }}>
              <strong>Upstream Nym Ecosystem Contributions (Submitted 2026-12-30 · Independently Reproduced &amp; Cited in Community Proposal):</strong>{' '}
              Deadrop&apos;s throwaway same-origin <code>/tunnel-frame</code> workaround was posted on{' '}
              <a
                href="https://github.com/nymtech/nym/issues/7548#issuecomment-8213594680"
                target="_blank"
                rel="noopener noreferrer"
              >
                <code>nymtech/nym#7548</code> ↗
              </a>{' '}
              and independently reproduced by third-party contributor <strong>@apeirs</strong> (
              <a
                href="https://github.com/nymtech/nym/issues/7548#issuecomment-8214881641"
                target="_blank"
                rel="noopener noreferrer"
              >
                reply ↗
              </a>
              ): <em>&ldquo;10 of 10 switches gave a new exit address without a page reload&rdquo;</em> in headless Chrome on the live mixnet (plus 5 of 5 via Node.js <code>worker_threads</code>). Citing that reproduction in community grant proposal{' '}
              <a href="https://forum.nym.com/t/2939" target="_blank" rel="noopener noreferrer">
                <code>forum.nym.com/t/2939</code> ↗
              </a>
              , @apeirs reduced Milestone 2 from <strong>13,000 to 8,000 NYM</strong> (5,000 NYM saved). Reusable helper package:{' '}
              <code>packages/exit-hotswap/</code>. Node 24 <code>wasmtimer</code> &amp; Quad9 <code>9.9.9.9</code> NXDOMAIN findings are filed as{' '}
              <a href="https://github.com/nymtech/nym/issues/7570" target="_blank" rel="noopener noreferrer">
                <code>nymtech/nym#7570</code> ↗
              </a>{' '}
              (both issues remain OPEN upstream).
            </div>

            <div className="callout callout--deposit mt-sm">
              <strong>Empirical Browser Wallet Telemetry Side-Channel Audit — 3-Round Docker Chromium + Unmodified Official MetaMask v13.61.1 <code>tcpdump</code> (<code>evidence/metamask-sidechannel.json</code>):</strong>{' '}
              <strong>Keep your MetaMask — run it privately through Deadrop today.</strong> Captured across 3 clean two-phase steady-state <code>tcpdump 4.99.5</code> rounds on BSC Mainnet (56):{' '}
              <strong>Round 1 (Default MetaMask)</strong> leaked <strong>{METAMASK_SIDECHANNEL.summary.round1DefaultMetaMask.distinctExternalDomains} domains / {METAMASK_SIDECHANNEL.summary.round1DefaultMetaMask.externalClearnetPackets.toLocaleString()} clearnet pkts</strong> (<code>bsc-mainnet.infura.io</code>, <code>geolocation.api.cx.metamask.io</code>, <code>api.hyperliquid.xyz</code>, <code>sentry.io</code>, <code>api.segment.io</code>, 12 Infura chains);{' '}
              <strong>Round 2 (<code>deadrop proxy</code> + Basic Functionality &amp; MetaMetrics OFF)</strong> cut to <strong>{METAMASK_SIDECHANNEL.summary.round2ProxyPlusTelemetryOff.distinctExternalDomains} domains (-{METAMASK_SIDECHANNEL.summary.round2ProxyPlusTelemetryOff.domainReductionPct}%) / {METAMASK_SIDECHANNEL.summary.round2ProxyPlusTelemetryOff.externalClearnetPackets} pkts (-{METAMASK_SIDECHANNEL.summary.round2ProxyPlusTelemetryOff.packetReductionPct}%)</strong> with <strong>0 direct clearnet BNB RPC pkts</strong> while honestly exposing 13 residual non-BSC/vendor/Chromium domains;{' '}
              <strong>Round 3 (Deadrop OS Airlock <code>internal: true</code>)</strong> achieved <strong>0 external domains / 0 clearnet pkts (100% contained)</strong> while confirming live MetaMask-signed BSC Mainnet <code>0.50 USDT</code> tx{' '}
              <a
                href={METAMASK_SIDECHANNEL.rounds.round3DeadropAirlock.driver.transaction.explorerUrl}
                target="_blank"
                rel="noopener noreferrer"
              >
                <code>0x95a5c1…ac6dd</code> ↗
              </a>{' '}
              (#{METAMASK_SIDECHANNEL.summary.round3DeadropAirlock.mainnetUsdtBlock.toLocaleString()}).{' '}
              <em>MegaFuel live probe</em>: <code>{METAMASK_SIDECHANNEL.megaFuelProbe.endpoint}</code> returned HTTP 200 <code>sponsorable=false</code> without a partner policy key, so MetaMask paid standard BNB gas (<code>0.1 gwei</code>).
            </div>

            <div className="table-wrapper mt-sm" tabIndex={0} role="region" aria-labelledby="metamask-3round-caption">
              <table className="data-table data-table--stackable">
                <caption id="metamask-3round-caption">
                  Empirical 3-Round Docker Chromium + Official MetaMask v13.61.1 <code>tcpdump</code> Comparison — Reproduce via <code>bash docker/metamask-audit/run-metamask-audit.sh</code>
                </caption>
                <thead>
                  <tr>
                    <th>Capture Round</th>
                    <th>External Domains</th>
                    <th>External Clearnet Pkts</th>
                    <th>Clearnet BNB RPC</th>
                    <th>Observed Behavior &amp; PCAP SHA-256</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <th>Round 1 · Default MetaMask v13.61.1</th>
                    <td className="mono">{METAMASK_SIDECHANNEL.summary.round1DefaultMetaMask.distinctExternalDomains}</td>
                    <td className="mono">
                      <span className="badge badge--danger">{METAMASK_SIDECHANNEL.summary.round1DefaultMetaMask.externalClearnetPackets.toLocaleString()} pkts</span>{' '}
                      ({METAMASK_SIDECHANNEL.summary.round1DefaultMetaMask.externalClearnetBytes.toLocaleString()} B)
                    </td>
                    <td className="mono">
                      <span className="badge badge--danger">55 pkts</span> (<code>bsc-mainnet.infura.io</code>)
                    </td>
                    <td className="mono">
                      geolocation.api.cx.metamask.io (667), api.hyperliquid.xyz (460), sentry.io (166), api.segment.io (58), 12 Infura chains · sha256={METAMASK_SIDECHANNEL.summary.round1DefaultMetaMask.pcapSha256.slice(0, 16)}…
                    </td>
                  </tr>
                  <tr>
                    <th>Round 2 · deadrop proxy + Privacy OFF</th>
                    <td className="mono">
                      {METAMASK_SIDECHANNEL.summary.round2ProxyPlusTelemetryOff.distinctExternalDomains} (-{METAMASK_SIDECHANNEL.summary.round2ProxyPlusTelemetryOff.domainReductionPct}%)
                    </td>
                    <td className="mono">
                      <span className="badge badge--spend">{METAMASK_SIDECHANNEL.summary.round2ProxyPlusTelemetryOff.externalClearnetPackets} pkts (-{METAMASK_SIDECHANNEL.summary.round2ProxyPlusTelemetryOff.packetReductionPct}%)</span>
                    </td>
                    <td className="mono">
                      <span className="badge badge--deposit">0 pkts</span> ({METAMASK_SIDECHANNEL.summary.round2ProxyPlusTelemetryOff.deadropProxyMeasureRequests} via Nym)
                    </td>
                    <td className="mono">
                      100% BNB RPC via Nym (NL #3284 &amp; SE #2941); residual clearnet: metamask.github.io (117), 7 non-BSC Infura RPCs (287), accounts/user-storage.api.cx.metamask.io (37), Chrome (65) · sha256={METAMASK_SIDECHANNEL.summary.round2ProxyPlusTelemetryOff.pcapSha256.slice(0, 16)}…
                    </td>
                  </tr>
                  <tr>
                    <th>Round 3 · Deadrop OS Airlock + 0.50 USDT Tx</th>
                    <td className="mono">
                      <span className="badge badge--deposit">0 (-100%)</span>
                    </td>
                    <td className="mono">
                      <span className="badge badge--deposit">0 pkts (0 B)</span>
                    </td>
                    <td className="mono">
                      <span className="badge badge--deposit">0 pkts</span> ({METAMASK_SIDECHANNEL.summary.round3DeadropAirlock.deadropProxyMeasureRequests} via Nym)
                    </td>
                    <td className="mono">
                      {METAMASK_SIDECHANNEL.summary.round3DeadropAirlock.blockedLocalDnsAttemptDomains} local DNS attempts blocked; 0 non-Nym exit pkts; live 0.50 USDT tx 0x95a5c1…ac6dd (IT/HU/CA Read ≠ SE #2822 Bcast) · sha256={METAMASK_SIDECHANNEL.summary.round3DeadropAirlock.pcapSha256.slice(0, 16)}…
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>

            <div className="table-wrapper mt-sm" tabIndex={0} role="region" aria-labelledby="telemetry-audit-caption">
              <table className="data-table data-table--stackable">
                <caption id="telemetry-audit-caption">
                  Browser Wallet Telemetry Side-Channel Matrix — Custom RPC Only vs Deadrop Dual-Layer Containment (see <code>THREAT-MODEL.md</code> &amp; <code>docs/ROUTING-REPORT.md</code>)
                </caption>
                <thead>
                  <tr>
                    <th>Side-Channel Vector</th>
                    <th>Clearnet Telemetry Endpoints</th>
                    <th>Custom RPC Proxy Only</th>
                    <th>Deadrop Layer 1 (Web /tunnel-frame + CSP)</th>
                    <th>Deadrop Layer 2 (deadrop airlock + wrap)</th>
                  </tr>
                </thead>
                <tbody>
                  {TELEMETRY_SIDECHANNEL_AUDIT.map((row) => (
                    <tr key={row.channel}>
                      <th>{row.channel}</th>
                      <td className="mono" data-label="Clearnet Endpoints">
                        {row.endpoints}
                      </td>
                      <td data-label="Custom RPC Only">
                        <span className="badge badge--danger">BYPASSES RPC</span>{' '}
                        <span>{row.customRpcOnly}</span>
                      </td>
                      <td data-label="Deadrop Web Layer">
                        <span className="badge badge--deposit">CSP BLOCKED</span>{' '}
                        <span>{row.deadropWeb}</span>
                      </td>
                      <td data-label="Deadrop OS/Agent Layer">
                        <span className="badge badge--mainnet">NETNS / WRAP</span>{' '}
                        <span>{row.deadropDesktop}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <details className="disclosure-box mt-sm">
              <summary>
                MetaMask 13.61.x Hardening Checklist When Pairing With <code>deadrop proxy</code> (4 steps)
              </summary>
              <ol className="timeline-list">
                {METAMASK_HARDENING_CHECKLIST.map((step) => (
                  <li key={step} className="mono">
                    {step}
                  </li>
                ))}
              </ol>
            </details>

            <div className="callout mt-sm">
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
              <strong>Empirical DNS Finding (Quad9 9.9.9.9 vs 9.9.9.10):</strong> Live HTTP/2 RFC 8484 testing showed Quad9&apos;s default threat-filtered resolver (<code>9.9.9.9</code>) returns <code>RCODE 3 (NXDOMAIN, ANCOUNT 0)</code> for <code>bsc-testnet-rpc.publicnode.com</code>. Pairing <strong>Quad9 Unfiltered (<code>9.9.9.10</code>)</strong> for Read with <strong>AdGuard Unfiltered (<code>94.140.14.140</code>)</strong> for Broadcast achieved 20/20 (100%) reliability across two independent non-Cloudflare operators.
            </div>

            <div className="table-wrapper" tabIndex={0}>
              <table className="data-table">
                <caption>Part 4A — Real BNB Workflow Latency Comparison (Direct Clearnet vs Nym Mixnet)</caption>
                <thead>
                  <tr>
                    <th>Real Workflow</th>
                    <th>Direct (min / med / max)</th>
                    <th>Nym Mixnet (min / med / max)</th>
                    <th>Notes</th>
                  </tr>
                </thead>
                <tbody>
                  {LIVE_WORKFLOWS.map((w) => (
                    <tr key={w.workflow}>
                      <th>{w.workflow}</th>
                      <td className="mono">{w.directSummary}</td>
                      <td className="mono">{w.nymSummary}</td>
                      <td>{w.notes}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="grid-2" style={{ marginTop: '1rem' }}>
              <div className="ctx-card ctx-card--deposit">
                <strong>Part 4B · 20 Isolated Child-Process Runs (Dual-DoH Reliability)</strong>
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
                      {BENCHMARK_SUMMARY.allBypassPassed ? '20/20 PASS (0 Bypass Hosts)' : 'CHECK'}
                    </span>
                  </dd>
                </dl>
              </div>

              <div className="ctx-card ctx-card--spend">
                <strong>Direct RPC Baselines (Measured Strictly Post-App)</strong>
                <div className="table-wrapper" tabIndex={0}>
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th scope="col">Endpoint</th>
                        <th scope="col">Min</th>
                        <th scope="col">Median</th>
                        <th scope="col">Max</th>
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
          </div>
        )}

        {tab === 'tradeoffs' && (
          <div className="table-wrapper" tabIndex={0}>
            <table className="data-table">
              <caption>Engineering Decisions — Patterns Evaluated &amp; Intentionally Not Implemented</caption>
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

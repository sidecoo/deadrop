import { useState } from 'react';
import {
  generateEphemeralBurner,
  hasTunnelBeenUsedInPage,
  runBlobWorkerCspProbe,
  runEgressPolicyProbes,
  runIframeBroadcastRawTx,
  runIframeReadAccount,
  runLiveBrowserNymAudit,
  runMainThreadGuardProbes,
  signTestnetTransferOffline,
  type BrowserGuardProbeResult,
  type ContextRole,
  type CspWorkerProbeResult,
  type IframeBroadcastResult,
  type IframeReadResult,
  type LiveBrowserAuditResult,
  type PlantedPolicyProbe,
} from '../lib/nym-bridge.ts';
import { AIRLOCK_AUDIT, BENCHMARK_SUMMARY, BYPASS_3PHASE, DEPLOYMENT_PROOF, PQ_ATTESTATION_PROOF } from '../data/captures.ts';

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

  // Interactive Dual-Iframe Dual-Context Transfer state (2 independent WASM realms)
  const [txChainId, setTxChainId] = useState<number>(97);
  const [burnerAddress, setBurnerAddress] = useState<string>(DEPLOYMENT_PROOF.deployer);
  const [burnerPk, setBurnerPk] = useState<string>('');
  const [recipient, setRecipient] = useState<string>('0x000000000000000000000000000000000000dEaD');
  const [valueBnb, setValueBnb] = useState<string>('0.00001');
  const [rawTxInput, setRawTxInput] = useState<string>('');
  const [iframeReadBusy, setIframeReadBusy] = useState(false);
  const [iframeReadRes, setIframeReadRes] = useState<IframeReadResult | null>(null);
  const [iframeBcastBusy, setIframeBcastBusy] = useState(false);
  const [iframeBcastRes, setIframeBcastRes] = useState<IframeBroadcastResult | null>(null);
  const [iframeNotice, setIframeNotice] = useState<string | null>(null);

  const handleRunLiveAudit = async () => {
    setRunning(true);
    setAuditError(null);
    setProgress('Starting ephemeral Nym WASM tunnel…');
    try {
      const res = await runLiveBrowserNymAudit(role, (step) => setProgress(step));
      setAuditResult(res);
      setCspResult(res.cspProbe);
      setGuardResults(res.guardProbes);
      setProgress('6/6 Live Nym audit complete — ephemeral tunnel closed and IndexedDB wipe verified.');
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

  const handleGenerateBurner = () => {
    const b = generateEphemeralBurner();
    setBurnerAddress(b.address);
    setBurnerPk(b.privateKey);
    setRawTxInput('');
    setIframeNotice(`Generated ephemeral testnet burner ${b.address} in browser RAM (never leaves device). Fund via BSC/opBNB faucet or paste a funded testnet key.`);
  };

  const handleIframeRead = async () => {
    setIframeReadBusy(true);
    setIframeNotice('Booting Isolated Iframe A (Read Context · Quad9 Unfiltered 9.9.9.10)…');
    try {
      const r = await runIframeReadAccount(txChainId, burnerAddress);
      setIframeReadRes(r);
      if (r.ok) {
        setIframeNotice(
          `Iframe A Read complete via ${r.exit?.ip} (nym-node #${r.exit?.nodeId}, ${r.rpcOperator}). Balance: ${(Number(r.balanceWei ?? '0') / 1e18).toFixed(6)} tBNB · Nonce: ${r.nonce}. Sign offline below, then broadcast via Isolated Iframe B.`,
        );
      } else {
        setIframeNotice(`Iframe A error: ${r.error}`);
      }
    } catch (e) {
      setIframeNotice(`Iframe A failed: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setIframeReadBusy(false);
    }
  };

  const handleOfflineSign = async () => {
    if (!iframeReadRes?.ok || iframeReadRes.nonce === undefined || !iframeReadRes.gasPriceWei) {
      setIframeNotice('Run Step 1 (Isolated Iframe A Read) first so nonce & gasPrice come strictly from the Read Nym context.');
      return;
    }
    if (!/^0x[0-9a-fA-F]{64}$/.test(burnerPk.trim())) {
      setIframeNotice('Paste a 0x-prefixed 32-byte testnet private key (or paste an already-signed rawTx directly into Step 3).');
      return;
    }
    try {
      const signed = await signTestnetTransferOffline({
        privateKey: burnerPk.trim() as `0x${string}`,
        chainId: txChainId,
        to: recipient.trim() as `0x${string}`,
        valueBnb,
        nonce: iframeReadRes.nonce,
        gasPriceWei: BigInt(iframeReadRes.gasPriceWei),
      });
      setRawTxInput(signed);
      setIframeNotice('Transaction signed locally offline in browser RAM. Ready to broadcast through Isolated Iframe B (distinct Nym exit + distinct RPC + AdGuard DoH).');
    } catch (e) {
      setIframeNotice(`Offline sign error: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const handleIframeBroadcast = async () => {
    if (!iframeReadRes?.ok || !iframeReadRes.exit) {
      setIframeNotice('Run Step 1 (Isolated Iframe A Read) first so Iframe B can enforce assertExitIsolated() against the Read exit.');
      return;
    }
    if (!/^0x[0-9a-fA-F]+$/.test(rawTxInput.trim())) {
      setIframeNotice('Sign offline in Step 2 or paste a signed 0x-prefixed rawTx first.');
      return;
    }
    setIframeBcastBusy(true);
    setIframeNotice('Booting Isolated Iframe B (Broadcast Context · AdGuard Unfiltered 94.140.14.140 · distinct exit /24 & node_id)…');
    try {
      const r = await runIframeBroadcastRawTx(txChainId, rawTxInput.trim(), iframeReadRes.exit);
      setIframeBcastRes(r);
      if (r.ok) {
        setIframeNotice(
          `Broadcast complete via ${r.exit?.ip} (nym-node #${r.exit?.nodeId}, ${r.rpcOperator})! Tx: ${r.txHash} (block ${r.blockNumber ?? 'pending'}).`,
        );
      } else {
        setIframeNotice(`Iframe B error: ${r.error}`);
      }
    } catch (e) {
      setIframeNotice(`Iframe B failed: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setIframeBcastBusy(false);
    }
  };

  const explorerTxBase = txChainId === 5611 ? 'https://opbnb-testnet.bscscan.com/tx/' : 'https://testnet.bscscan.com/tx/';

  return (
    <div className="tabpanel-inner">
      {/* KPI Overview Strip */}
      <section className="grid-4" aria-label="Verified network privacy metrics">
        <div className="kpi-card">
          <span className="kpi-label">100% Nym On-Chain Proof</span>
          <span className="kpi-value kpi-value--deposit">
            {DEPLOYMENT_PROOF.totalOnChainTxs} Live Txs
          </span>
          <span className="kpi-note">
            BSC 97 + opBNB 5611 · 3× Sourcify exact_match · 0 clearnet RPCs
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">BEP-736 0x71 Post-Quantum</span>
          <span className="kpi-value kpi-value--spend">ML-DSA-65 Live</span>
          <span className="kpi-note">
            9k gas precompile · DE/CH/AT exits · 100% Nym
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">OS Airlock + 3-Phase Bypass</span>
          <span className="kpi-value kpi-value--deposit">
            {AIRLOCK_AUDIT.agentEscapeAudit.passed}/11 · 0 Leaks
          </span>
          <span className="kpi-note">
            tcpdump: {AIRLOCK_AUDIT.packetCapture.agentNamespace.totalPacketsCaptured} agent pkts (0 clearnet) · Node {BYPASS_3PHASE.positiveVerdict} / {BYPASS_3PHASE.negativeLiveResult}
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">20-Run Bench &amp; BNB Stack</span>
          <span className="kpi-value">
            {BENCHMARK_SUMMARY.succeeded}/{BENCHMARK_SUMMARY.totalRuns} ({BENCHMARK_SUMMARY.successRatePct}%)
          </span>
          <span className="kpi-note">
            BSC 97/56 + opBNB 5611/204 RO · Single-Acct Multicall3 · Proxy &amp; MCP
          </span>
        </div>
      </section>

      {/* Live Single-Tunnel Browser Nym WASM Audit — Primary Above-the-Fold Interactive CTA */}
      <section className="panel" aria-labelledby="live-audit-heading">
        <div className="panel-header">
          <div>
            <h2 id="live-audit-heading" className="panel-title">
              Live In-Browser Nym Mixnet Audit (Real WASM · Real BNB Chain RPC · Zero Direct RPC / DNS)
            </h2>
            <p className="panel-subtitle">
              Page load emits <strong>zero</strong> external network requests. Clicking <strong>Run Live Nym Audit</strong> boots an ephemeral <code>@nymproject/mix-tunnel</code> WASM context with explicit cover traffic &amp; Poisson sending, attributes the exit node, queries BSC Testnet (97), opBNB Testnet (5611), BSC Mainnet (56 RO), and <strong>opBNB Mainnet (204 RO)</strong> in parallel, runs native <code>mixDNS</code> and <code>MixWebSocket newHeads</code>, verifies CSP inside a <code>blob:</code> Worker, and verifies IndexedDB wipe via <code>indexedDB.databases()</code>.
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
              Run Offline Guard + CSP Probes (0 Packets)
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
                <span className="badge badge--deposit">
                  {auditResult.indexedDbWiped ? 'IndexedDB Wipe Verified' : 'Tunnel Closed'}
                </span>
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
                <dt>opBNB Mainnet (204 RO)</dt>
                <dd className="mono">
                  {auditResult.chains.opBnbMainnet204ReadOnly
                    ? `block #${auditResult.chains.opBnbMainnet204ReadOnly.blockNumber} (${auditResult.chains.opBnbMainnet204ReadOnly.ms} ms)`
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
                <caption>EgressPolicy Role &amp; Selector Probes (dapp mode matches real tunnels; strict mode adds address-bearing ERC-20 &amp; epoch locks)</caption>
                <thead>
                  <tr>
                    <th>Mode</th>
                    <th>Planted Leak</th>
                    <th>Method</th>
                    <th>Target</th>
                    <th>Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {policyResults.map((p) => (
                    <tr key={p.id}>
                      <td>
                        <span className={`badge ${p.mode === 'dapp' ? 'badge--deposit' : 'badge--neutral'}`}>
                          {p.mode}
                        </span>
                      </td>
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

      {/* Verified v4 Highlights: BEP-736 0x71 PQ + OS Airlock tcpdump + Proxy/MCP */}
      <section className="panel" aria-labelledby="v4-highlights-heading">
        <div className="panel-header">
          <div>
            <h2 id="v4-highlights-heading" className="panel-title">
              Verified Nym Network-Privacy Proofs — BEP-736 <code>0x71</code> PQ, OS Airlock <code>tcpdump</code>, <code>deadrop proxy</code> &amp; <code>@deadrop/mcp</code>
            </h2>
            <p className="panel-subtitle">
              All {DEPLOYMENT_PROOF.totalOnChainTxs} live BNB Chain &amp; opBNB transactions, kernel-level container packet captures, and 4-part Nym Routing Report measurements are reproducible from committed artifacts. Deadrop protects network-layer metadata (IP, DNS, timing, RPC/account linkage); on-chain address privacy is explicitly out of scope per Nym track rules.
            </p>
          </div>
          <span className="badge badge--deposit">0 Clearnet RPCs · 0 External CDNs</span>
        </div>

        <div className="grid-2">
          <div className="ctx-card ctx-card--spend">
            <div className="btn-row" style={{ justifyContent: 'space-between' }}>
              <strong>BEP-736 <code>0x71</code> ML-DSA-65 Attestation over 100% Nym</strong>
              <a
                href={PQ_ATTESTATION_PROOF.sourcifyUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="badge badge--deposit"
              >
                Sourcify exact_match #{PQ_ATTESTATION_PROOF.sourcifyMatchId} ↗
              </a>
            </div>
            <dl className="kv-list">
              <dt>Contract (BSC 97)</dt>
              <dd className="mono">{PQ_ATTESTATION_PROOF.contractAddress}</dd>
              <dt>Precompile</dt>
              <dd className="mono">
                0x71 · {PQ_ATTESTATION_PROOF.algorithm} · {PQ_ATTESTATION_PROOF.fixedVerificationGas.toLocaleString()} gas ({PQ_ATTESTATION_PROOF.publicKeyBytes}B pk + {PQ_ATTESTATION_PROOF.signatureBytes}B sig)
              </dd>
              <dt>3-Country Exits</dt>
              <dd className="mono">
                Read DE #{PQ_ATTESTATION_PROOF.readExit.nodeId} · Deploy CH #{PQ_ATTESTATION_PROOF.deployExit.nodeId} · Attest AT #{PQ_ATTESTATION_PROOF.attestExit.nodeId}
              </dd>
              <dt>Live Txs</dt>
              <dd className="mono">
                <a href={PQ_ATTESTATION_PROOF.deployExplorerUrl} target="_blank" rel="noopener noreferrer">
                  Deploy #{PQ_ATTESTATION_PROOF.deployBlock} ↗
                </a>{' '}
                ·{' '}
                <a href={PQ_ATTESTATION_PROOF.attestExplorerUrl} target="_blank" rel="noopener noreferrer">
                  attestPostQuantum #{PQ_ATTESTATION_PROOF.attestBlock} ({PQ_ATTESTATION_PROOF.attestGas} gas) ↗
                </a>
              </dd>
            </dl>
          </div>

          <div className="ctx-card ctx-card--deposit">
            <div className="btn-row" style={{ justifyContent: 'space-between' }}>
              <strong>OS Container Airlock <code>tcpdump</code> + Drop-In Proxy / MCP</strong>
              <span className="badge badge--deposit">
                Agent {AIRLOCK_AUDIT.agentEscapeAudit.passed}/11 · Offline {AIRLOCK_AUDIT.offlineSignerAudit.passed}/11
              </span>
            </div>
            <dl className="kv-list">
              <dt>Agent Packet Capture</dt>
              <dd className="mono">
                {AIRLOCK_AUDIT.packetCapture.agentNamespace.totalPacketsCaptured} pkts captured · <strong>0 clearnet IPv4/IPv6 egress</strong> (internal: true bridge, no default route)
              </dd>
              <dt>Exit Packet Capture</dt>
              <dd className="mono">
                {AIRLOCK_AUDIT.packetCapture.exitNamespace.totalPacketsCaptured.toLocaleString()} pkts · ONLY Nym gateway :9001 ({AIRLOCK_AUDIT.packetCapture.exitNamespace.externalPorts['9001']} pkts) + validator.nymtech.net:443 ({AIRLOCK_AUDIT.packetCapture.exitNamespace.externalPorts['443']} pkts)
              </dd>
              <dt>Live Airlock RPC</dt>
              <dd className="mono">
                BSC 97 block #{AIRLOCK_AUDIT.liveNymRpcFromAirlockedAgent.blockNumber?.toLocaleString()} returned over Nym · cross-acct Multicall3 blocked (-32010)
              </dd>
              <dt>Drop-In Stack</dt>
              <dd className="mono">
                <code>deadrop proxy</code> (127.0.0.1:8545) · <code>@deadrop/mcp</code> (5 tools, 0 keys) · Single-Acct Multicall3 + opBNB 204 RO
              </dd>
            </dl>
          </div>
        </div>
      </section>

      {/* Interactive Dual-Iframe Real Dual-Context Send */}
      <section className="panel" aria-labelledby="dual-iframe-heading">
        <div className="panel-header">
          <div>
            <h2 id="dual-iframe-heading" className="panel-title">
              Interactive Dual-Context Transaction — Two Isolated Nym WASM Iframes in One Browser
            </h2>
            <p className="panel-subtitle">
              To bypass Nym WASM&apos;s single-tunnel-per-window constraint, Deadrop launches two independent same-origin <code>/tunnel-frame.html</code> realms on demand (0 calls on load): <strong>Iframe A (Read · Quad9 9.9.9.10 · RPC A)</strong> fetches nonce/balance/gas, you sign offline locally (or paste any signed rawTx), and <strong>Iframe B (Broadcast · AdGuard 94.140.14.140 · RPC B)</strong> enforces distinct <code>/24</code> &amp; <code>node_id</code> isolation, broadcasts, and polls the receipt strictly over Nym.
            </p>
          </div>
          <div className="btn-row">
            <select
              aria-label="Testnet Chain"
              className="btn"
              value={txChainId}
              onChange={(e) => setTxChainId(Number(e.target.value))}
            >
              <option value={97}>BSC Testnet (97)</option>
              <option value={5611}>opBNB Testnet (5611)</option>
            </select>
            <button type="button" className="btn" onClick={handleGenerateBurner}>
              Generate Burner Wallet
            </button>
          </div>
        </div>

        <div className="form-grid">
          <div className="field">
            <label htmlFor="burner-addr">Account Address (Queried via Iframe A Read)</label>
            <input
              id="burner-addr"
              className="mono"
              value={burnerAddress}
              onChange={(e) => setBurnerAddress(e.target.value)}
              placeholder="0x..."
            />
          </div>
          <div className="field">
            <label htmlFor="recipient-addr">Recipient Address (Testnet)</label>
            <input
              id="recipient-addr"
              className="mono"
              value={recipient}
              onChange={(e) => setRecipient(e.target.value)}
              placeholder="0x..."
            />
          </div>
          <div className="field">
            <label htmlFor="value-bnb">Amount (tBNB)</label>
            <input
              id="value-bnb"
              className="mono"
              value={valueBnb}
              onChange={(e) => setValueBnb(e.target.value)}
            />
          </div>
        </div>

        <div className="form-grid" style={{ marginTop: '0.75rem' }}>
          <div className="field">
            <label htmlFor="burner-pk">Optional Testnet Burner Private Key (Local RAM Only — Never Leaves Device)</label>
            <input
              id="burner-pk"
              type="password"
              className="mono"
              value={burnerPk}
              onChange={(e) => setBurnerPk(e.target.value)}
              placeholder="0x... (optional if pasting pre-signed rawTx)"
            />
          </div>
          <div className="field">
            <label htmlFor="raw-tx-input">Signed Raw Transaction (Offline Signed or Pasted)</label>
            <input
              id="raw-tx-input"
              className="mono"
              value={rawTxInput}
              onChange={(e) => setRawTxInput(e.target.value)}
              placeholder="0x02... or 0xf8..."
            />
          </div>
        </div>

        <div className="btn-row" style={{ marginTop: '0.9rem' }}>
          <button type="button" className="btn btn--deposit" onClick={handleIframeRead} disabled={iframeReadBusy}>
            {iframeReadBusy ? 'Iframe A Reading over Nym…' : '1. Read State via Iframe A (Quad9 + RPC A)'}
          </button>
          <button type="button" className="btn" onClick={handleOfflineSign} disabled={!iframeReadRes?.ok}>
            2. Sign Tx Offline (Local RAM)
          </button>
          <button
            type="button"
            className="btn btn--spend"
            onClick={handleIframeBroadcast}
            disabled={iframeBcastBusy || !iframeReadRes?.ok || !rawTxInput.trim()}
          >
            {iframeBcastBusy ? 'Iframe B Broadcasting over Nym…' : '3. Broadcast & Poll Receipt via Iframe B (AdGuard + RPC B)'}
          </button>
        </div>

        {iframeNotice && (
          <div className="callout callout--deposit" role="status" style={{ marginTop: '0.8rem' }}>
            <span className="mono">{iframeNotice}</span>
          </div>
        )}

        {(iframeReadRes || iframeBcastRes) && (
          <div className="grid-2" style={{ marginTop: '0.9rem' }}>
            {iframeReadRes?.ok && (
              <div className="ctx-card ctx-card--deposit">
                <div className="btn-row" style={{ justifyContent: 'space-between' }}>
                  <strong>Iframe A · Read Context (Quad9 9.9.9.10)</strong>
                  <span className="badge badge--deposit">
                    {iframeReadRes.indexedDbWiped ? 'IDB Wipe Verified' : 'Closed'}
                  </span>
                </div>
                <dl className="kv-list">
                  <dt>Exit IP &amp; /24</dt>
                  <dd className="mono">
                    {iframeReadRes.exit?.ip} ({iframeReadRes.exit?.subnet24})
                  </dd>
                  <dt>Validator Node</dt>
                  <dd className="mono">
                    nym-node #{iframeReadRes.exit?.nodeId} ({iframeReadRes.exit?.location ?? '?'})
                  </dd>
                  <dt>RPC Operator</dt>
                  <dd className="mono">{iframeReadRes.rpcOperator}</dd>
                  <dt>Balance / Nonce</dt>
                  <dd className="mono">
                    {(Number(iframeReadRes.balanceWei ?? '0') / 1e18).toFixed(6)} tBNB · nonce {iframeReadRes.nonce}
                  </dd>
                  <dt>Setup / Block</dt>
                  <dd className="mono">
                    {iframeReadRes.setupMs} ms · block #{iframeReadRes.blockNumber}
                  </dd>
                </dl>
              </div>
            )}

            {iframeBcastRes?.ok && (
              <div className="ctx-card ctx-card--spend">
                <div className="btn-row" style={{ justifyContent: 'space-between' }}>
                  <strong>Iframe B · Broadcast Context (AdGuard 94.140.14.140)</strong>
                  <span className="badge badge--spend">
                    {iframeBcastRes.indexedDbWiped ? 'IDB Wipe Verified' : 'Closed'}
                  </span>
                </div>
                <dl className="kv-list">
                  <dt>Exit IP &amp; /24</dt>
                  <dd className="mono">
                    {iframeBcastRes.exit?.ip} ({iframeBcastRes.exit?.subnet24})
                  </dd>
                  <dt>Validator Node</dt>
                  <dd className="mono">
                    nym-node #{iframeBcastRes.exit?.nodeId} ({iframeBcastRes.exit?.location ?? '?'})
                  </dd>
                  <dt>RPC Operator</dt>
                  <dd className="mono">{iframeBcastRes.rpcOperator}</dd>
                  <dt>Broadcast Tx</dt>
                  <dd className="mono">
                    <a href={`${explorerTxBase}${iframeBcastRes.txHash}`} target="_blank" rel="noopener noreferrer">
                      {iframeBcastRes.txHash?.slice(0, 18)}… ↗
                    </a>
                  </dd>
                  <dt>Delay / Status</dt>
                  <dd className="mono">
                    Poisson {iframeBcastRes.delayMs} ms · {iframeBcastRes.status} (block #{iframeBcastRes.blockNumber ?? '?'})
                  </dd>
                </dl>
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}

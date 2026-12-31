import { useEffect, useState } from 'react';
import {
  collectBrowserResourceLedger,
  runControlledFailureDrill,
  runDualAccountSplitDemo,
  runIframeHealthProbe,
  type BrowserResourceLedger,
  type ControlledFailureDrillResult,
  type DualAccountSplitResult,
  type ExitIdentity,
  type IframeHealthProbeResult,
} from '../lib/nym-bridge.ts';
import { DEPLOYMENT_PROOF, MAINNET_PROOF } from '../data/captures.ts';

interface RpcPerspectivePanelProps {
  onLedgerChange?: (ledger: BrowserResourceLedger) => void;
  onSplitComplete?: (res: DualAccountSplitResult) => void;
}

const DEFAULT_ACCOUNT_A = MAINNET_PROOF.account;
const DEFAULT_ACCOUNT_B = DEPLOYMENT_PROOF.deployer;

function shortAddr(addr: string): string {
  return `${addr.slice(0, 8)}…${addr.slice(-6)}`;
}

function formatBnb(weiStr?: string): string {
  if (!weiStr) return '—';
  const n = Number(weiStr) / 1e18;
  return Number.isFinite(n) ? `${n.toFixed(6)} BNB` : '—';
}

export function RpcPerspectivePanel({ onLedgerChange, onSplitComplete }: RpcPerspectivePanelProps) {
  const [chainId, setChainId] = useState<number>(56);
  const [accountA, setAccountA] = useState<string>(DEFAULT_ACCOUNT_A);
  const [accountB, setAccountB] = useState<string>(DEFAULT_ACCOUNT_B);
  const [splitBusy, setSplitBusy] = useState(false);
  const [splitProgress, setSplitProgress] = useState<string | null>(null);
  const [splitResult, setSplitResult] = useState<DualAccountSplitResult | null>(null);
  const [splitError, setSplitError] = useState<string | null>(null);

  const [drillBusy, setDrillBusy] = useState(false);
  const [drillResult, setDrillResult] = useState<ControlledFailureDrillResult | null>(null);
  const [restoreBusy, setRestoreBusy] = useState(false);
  const [restoreResult, setRestoreResult] = useState<IframeHealthProbeResult | null>(null);
  const [restoreError, setRestoreError] = useState<string | null>(null);

  const [ledger, setLedger] = useState<BrowserResourceLedger>(() => collectBrowserResourceLedger());
  const [showLedgerRows, setShowLedgerRows] = useState(false);

  const refreshLedger = () => {
    const next = collectBrowserResourceLedger();
    setLedger(next);
    onLedgerChange?.(next);
  };

  useEffect(() => {
    refreshLedger();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleRunDualAccountSplit = async () => {
    setSplitBusy(true);
    setSplitError(null);
    setSplitProgress('Launching 2 parallel isolated /tunnel-frame WASM realms (Account A & Account B)…');
    try {
      const res = await runDualAccountSplitDemo(chainId, accountA.trim(), accountB.trim(), (step) =>
        setSplitProgress(step),
      );
      setSplitResult(res);
      onSplitComplete?.(res);
      refreshLedger();
      if (res.verdict === 'UNLINKABLE_AT_NETWORK_LAYER') {
        setSplitProgress(
          `Verified live: Account A exited ${res.resultA.exit?.ip} (#${res.resultA.exit?.nodeId}, ${res.resultA.exit?.location ?? '?'}) and Account B exited ${res.resultB.exit?.ip} (#${res.resultB.exit?.nodeId}, ${res.resultB.exit?.location ?? '?'}) — distinct IP, /24, and node_id.`,
        );
      } else if (res.verdict === 'COLLISION_DETECTED') {
        setSplitProgress('Both exits matched on IP, /24, or node_id — click again to rotate.');
      } else {
        setSplitProgress(
          `Partial result: A=${res.resultA.ok ? 'OK' : res.resultA.error ?? 'failed'} · B=${res.resultB.ok ? 'OK' : res.resultB.error ?? 'failed'}.`,
        );
      }
    } catch (e) {
      setSplitError(e instanceof Error ? e.message : String(e));
      setSplitProgress(null);
    } finally {
      setSplitBusy(false);
    }
  };

  const handleFailureDrill = async () => {
    setDrillBusy(true);
    setRestoreResult(null);
    setRestoreError(null);
    try {
      const res = await runControlledFailureDrill();
      setDrillResult(res);
      refreshLedger();
    } finally {
      setDrillBusy(false);
    }
  };

  /**
   * Real live recovery probe: launches an independent isolated `/tunnel-frame` WASM realm,
   * fetches a fresh Nym exit (excluding prior observed exits if any) with `requireNodeId: true`,
   * and executes a live `eth_blockNumber` RPC call over Nym before reporting recovery.
   */
  const handleRestoreRoute = async () => {
    setRestoreBusy(true);
    setRestoreResult(null);
    setRestoreError(null);
    try {
      const excludeExits: ExitIdentity[] = [
        splitResult?.resultA.exit,
        splitResult?.resultB.exit,
        restoreResult?.exit,
      ].filter((e): e is ExitIdentity => Boolean(e && e.ip));
      const res = await runIframeHealthProbe(chainId, { excludeExits });
      refreshLedger();
      if (res.ok && res.exit && res.blockNumber !== undefined) {
        setRestoreResult(res);
      } else {
        setRestoreError(res.error ?? 'Live /tunnel-frame Nym recovery probe failed to retrieve a verified exit and blockNumber.');
      }
    } catch (e) {
      setRestoreError(e instanceof Error ? e.message : String(e));
      refreshLedger();
    } finally {
      setRestoreBusy(false);
    }
  };

  const handleResetDrill = () => {
    setDrillResult(null);
    setRestoreResult(null);
    setRestoreError(null);
    refreshLedger();
  };

  const liveRouteVerified = Boolean(restoreResult?.ok && restoreResult.exit && restoreResult.blockNumber !== undefined);

  const deadropVerdictBadge = !splitResult
    ? { cls: 'badge--deposit', text: 'UNLINKABLE BY DESIGN (CLICK TO PROVE LIVE)' }
    : splitResult.verdict === 'UNLINKABLE_AT_NETWORK_LAYER'
      ? { cls: 'badge--deposit', text: 'VERIFIED LIVE: UNLINKABLE AT NETWORK LAYER' }
      : splitResult.verdict === 'COLLISION_DETECTED'
        ? { cls: 'badge--danger', text: 'COLLISION DETECTED (ROTATE)' }
        : { cls: 'badge--spend', text: 'PARTIAL — RETRY FOR BOTH EXITS' };

  return (
    <section className="panel" aria-labelledby="rpc-perspective-heading">
      <div className="panel-header">
        <div>
          <h2 id="rpc-perspective-heading" className="panel-title">
            What Your RPC Sees — Account A vs Account B (15-Second Network Comparison)
          </h2>
          <p className="panel-subtitle">
            Even a single Nym tunnel lets your RPC cluster Wallet A and Wallet B together because both arrive from the{' '}
            <strong>same exit IP</strong>. Deadrop assigns each wallet an independent isolated <code>/tunnel-frame</code>{' '}
            WASM realm (or OS worker process) with a disjoint Nym exit IP, <code>/24</code> subnet, and verified{' '}
            <code>node_id</code> — plus separate Read vs Broadcast exits, DNS operators, and RPC providers.
          </p>
        </div>
        <div className="btn-row">
          <label htmlFor="split-chain-select" className="visually-hidden">
            Chain for Account A vs B live split
          </label>
          <select
            id="split-chain-select"
            className="btn"
            value={chainId}
            onChange={(e) => setChainId(Number(e.target.value))}
            disabled={splitBusy}
          >
            <option value={56}>BSC Mainnet (56 RO)</option>
            <option value={97}>BSC Testnet (97)</option>
            <option value={204}>opBNB Mainnet (204 RO)</option>
            <option value={5611}>opBNB Testnet (5611)</option>
          </select>
          <button
            type="button"
            className="btn btn--deposit"
            onClick={handleRunDualAccountSplit}
            disabled={splitBusy}
          >
            {splitBusy ? 'Running 2 Parallel Nym Iframes…' : 'Run Live Account A vs B Split (2 Iframes)'}
          </button>
          <button
            type="button"
            className="btn btn--spend"
            onClick={handleFailureDrill}
            disabled={drillBusy}
          >
            {drillBusy ? 'Testing Fail-Closed…' : 'Test Connection Failure (Fail-Closed)'}
          </button>
        </div>
      </div>

      {/* 3-Column Comparison Cards (<article> cards with container-type: inline-size) */}
      <div className="compare-grid" aria-label="Three-tier RPC wallet clustering comparison">
        <article className="compare-card compare-card--danger">
          <header className="compare-card-head">
            <span className="kpi-label">1. Standard Wallet (Clearnet)</span>
            <span className="badge badge--danger">LINKED · SAME PERSON</span>
          </header>
          <dl className="kv-list">
            <dt>Account A</dt>
            <dd className="mono">{shortAddr(accountA)} → Real IP (e.g. 203.0.113.7)</dd>
            <dt>Account B</dt>
            <dd className="mono">{shortAddr(accountB)} → Real IP (e.g. 203.0.113.7)</dd>
            <dt>RPC Observation</dt>
            <dd>Identical residential IP &amp; TLS session link both wallets to one human.</dd>
          </dl>
          <footer className="compare-card-foot">
            <span className="mono">Network Clustering: 100% Trivial</span>
          </footer>
        </article>

        <article className="compare-card compare-card--spend">
          <header className="compare-card-head">
            <span className="kpi-label">2. Single Nym Tunnel</span>
            <span className="badge badge--spend">STILL LINKABLE ON RPC</span>
          </header>
          <dl className="kv-list">
            <dt>Account A</dt>
            <dd className="mono">{shortAddr(accountA)} → Single Exit (e.g. #3127)</dd>
            <dt>Account B</dt>
            <dd className="mono">{shortAddr(accountB)} → Same Exit (#3127)</dd>
            <dt>RPC Observation</dt>
            <dd>Your home IP is hidden, yet both addresses arrive from one exit IP &amp; session.</dd>
          </dl>
          <footer className="compare-card-foot">
            <span className="mono">Why 1 Tunnel Is Not Enough</span>
          </footer>
        </article>

        <article className="compare-card compare-card--deposit">
          <header className="compare-card-head">
            <span className="kpi-label">3. Deadrop (Per-Account Exits)</span>
            <span className={`badge ${deadropVerdictBadge.cls}`}>{deadropVerdictBadge.text}</span>
          </header>
          <dl className="kv-list">
            <dt>Account A (Iframe 1)</dt>
            <dd className="mono">
              {splitResult?.resultA.ok && splitResult.resultA.exit
                ? `${splitResult.resultA.exit.ip} (#${splitResult.resultA.exit.nodeId}, ${splitResult.resultA.exit.location ?? '?'}) · ${formatBnb(splitResult.resultA.balanceWei)}`
                : `${shortAddr(accountA)} → Disjoint Nym Exit A (/24 & node_id)`}
            </dd>
            <dt>Account B (Iframe 2)</dt>
            <dd className="mono">
              {splitResult?.resultB.ok && splitResult.resultB.exit
                ? `${splitResult.resultB.exit.ip} (#${splitResult.resultB.exit.nodeId}, ${splitResult.resultB.exit.location ?? '?'}) · ${formatBnb(splitResult.resultB.balanceWei)}`
                : `${shortAddr(accountB)} → Disjoint Nym Exit B (/24 & node_id)`}
            </dd>
            <dt>Computed Isolation</dt>
            <dd className="mono">
              {splitResult
                ? `IP≠${splitResult.distinctIp ? 'YES' : 'NO'} · /24≠${splitResult.distinctSubnet24 ? 'YES' : 'NO'} · nodeId≠${splitResult.distinctNodeId ? 'YES' : 'NO'} (2 Read lanes)`
                : 'Parallel WASM iframes + assertExitIsolated(requireNodeId: true)'}
            </dd>
          </dl>
          <footer className="compare-card-foot">
            <span className="mono">
              {splitResult
                ? `Measured: A ${splitResult.resultA.setupMs ?? 0}ms / B ${splitResult.resultB.setupMs ?? 0}ms · ${
                    splitResult.resultA.indexedDbWiped && splitResult.resultB.indexedDbWiped
                      ? 'IDB wipe verified'
                      : 'iframes destroyed'
                  }`
                : 'Zero clearnet requests on page load'}
            </span>
          </footer>
        </article>
      </div>

      {/* Optional Account Address Inputs */}
      <div className="form-grid mt-sm">
        <div className="field">
          <label htmlFor="split-acct-a">Account A (Isolated Iframe 1)</label>
          <input
            id="split-acct-a"
            className="mono"
            value={accountA}
            onChange={(e) => setAccountA(e.target.value)}
            placeholder="0x..."
          />
        </div>
        <div className="field">
          <label htmlFor="split-acct-b">Account B (Isolated Iframe 2)</label>
          <input
            id="split-acct-b"
            className="mono"
            value={accountB}
            onChange={(e) => setAccountB(e.target.value)}
            placeholder="0x..."
          />
        </div>
      </div>

      {splitProgress && (
        <div
          className={`callout mt-sm ${
            splitResult?.verdict === 'COLLISION_DETECTED' ? 'callout--danger' : 'callout--deposit'
          }`}
          role="status"
        >
          <span className="mono">{splitProgress}</span>
        </div>
      )}

      {splitError && (
        <div className="callout callout--danger mt-sm" role="alert">
          <strong>Dual-account split error:</strong> {splitError}
        </div>
      )}

      {/* Controlled Fail-Closed Outage Verification Panel */}
      {drillResult && (
        <div className="failure-panel" role="region" aria-label="Fail-closed connection failure verification">
          <div className="btn-row flex-between mb-sm">
            <strong>Controlled Connection Failure Drill — In-Tab Fail-Closed Check (0 Packets Left Device)</strong>
            <div className="btn-row">
              <span
                className={`badge ${
                  restoreError
                    ? 'badge--danger'
                    : liveRouteVerified || drillResult.verdict === 'FAIL_CLOSED_VERIFIED'
                      ? 'badge--deposit'
                      : 'badge--danger'
                }`}
              >
                {restoreError
                  ? 'RESTORE PROBE FAILED'
                  : liveRouteVerified
                    ? 'ROUTE RESTORED · LIVE EXIT RE-VERIFIED'
                    : drillResult.verdict}
              </span>
              <button
                type="button"
                className="btn btn--deposit"
                onClick={handleRestoreRoute}
                disabled={restoreBusy}
              >
                {restoreBusy ? 'Probing Fresh Nym Exit…' : liveRouteVerified ? 'Re-Verify Fresh Exit' : 'Restore Route (Live Nym Probe)'}
              </button>
              <button type="button" className="btn" onClick={handleResetDrill} disabled={restoreBusy}>
                Reset Drill
              </button>
            </div>
          </div>

          {restoreError && (
            <div className="callout callout--danger mb-sm" role="alert">
              <strong>Live /tunnel-frame Nym probe failed (route NOT marked restored):</strong> {restoreError}
            </div>
          )}

          <div className="grid-2">
            <div className="ctx-card ctx-card--deposit">
              <strong>Nym Route Status (Measured)</strong>
              <dl className="kv-list">
                <dt>Before Drill</dt>
                <dd className="mono">
                  {splitResult?.resultA.ok && splitResult.resultA.exit
                    ? `PRIOR LIVE SPLIT OBSERVED (#${splitResult.resultA.exit.nodeId} / #${splitResult.resultB.exit?.nodeId ?? '?'})`
                    : 'ON-DEMAND IDLE (0 packets until a live probe runs)'}
                </dd>
                <dt>Live Restore Probe</dt>
                <dd className="mono">
                  {restoreBusy
                    ? 'RUNNING ISOLATED /tunnel-frame PROBE…'
                    : liveRouteVerified && restoreResult?.exit
                      ? `LIVE EXIT ${restoreResult.exit.ip} (#${restoreResult.exit.nodeId}, ${restoreResult.exit.location ?? '?'}) · block #${restoreResult.blockNumber?.toLocaleString()} (${restoreResult.setupMs ?? 0}ms setup, ${restoreResult.rpcMs ?? 0}ms RPC, ${restoreResult.indexedDbWiped ? 'IDB wipe verified' : 'iframe closed'})`
                      : restoreError
                        ? 'PROBE FAILED — NOT RESTORED'
                        : 'NOT YET PROBED (click Restore Route to run real /tunnel-frame RPC)'}
                </dd>
                <dt>Parent Tab Direct RPCs</dt>
                <dd className="mono">
                  {ledger.directExternalCount} observed (parent-window PerformanceResourceTiming only; excludes iframes &amp; WebSockets)
                </dd>
                <dt>Funds at Risk</dt>
                <dd className="mono">None (Zero-Key Transport)</dd>
              </dl>
            </div>
            <div className="ctx-card ctx-card--spend">
              <strong>During Interruption (Controlled Guard Check)</strong>
              <dl className="kv-list">
                <dt>Simulated Cut State</dt>
                <dd className="mono">
                  {liveRouteVerified && restoreResult?.exit
                    ? `LIVE PROBE PASSED (#${restoreResult.exit.nodeId}, block #${restoreResult.blockNumber?.toLocaleString()})`
                    : 'UNAVAILABLE (Simulated Cut — Fail-Closed Enforced)'}
                </dd>
                <dt>Direct RPC Fallback</dt>
                <dd className="mono">
                  {drillResult.directFetchBlocked ? 'BLOCKED' : 'LEAKED'} ({drillResult.directFetchError.slice(0, 60)})
                </dd>
                <dt>Direct WSS:443 Bypass</dt>
                <dd className="mono">{drillResult.ws443Blocked ? 'BLOCKED' : 'LEAKED'}</dd>
                <dt>Role Cross-Fallback</dt>
                <dd className="mono">
                  {drillResult.roleRefusalVerified ? 'REFUSED (Read ≠ Broadcast)' : 'LEAKED'}
                </dd>
                <dt>Parent Tab Clearnet RPCs</dt>
                <dd className="mono">
                  <strong>{drillResult.observedDirectClearnetRpcs} observed</strong> (parent-window ResourceTiming; excludes iframes &amp; WS)
                </dd>
              </dl>
            </div>
          </div>
          <p className="panel-subtitle mt-sm">
            Scope note: This drill verifies in-tab guard enforcement &amp; parent-window <code>PerformanceResourceTiming</code> (which does not record iframe internals or WebSockets); clicking <strong>Restore Route</strong> runs a real isolated <code>/tunnel-frame</code> Nym RPC health probe. For kernel-level <code>iptables DROP :9001</code> blackhole recovery with <code>tcpdump</code>, see Resilience Check #17 below.
          </p>
        </div>
      )}

      {/* Native Browser PerformanceResourceTiming 0-Direct-RPC Connection Ledger */}
      <div className="ledger-bar" aria-label="Browser native PerformanceResourceTiming connection ledger">
        <div className="ribbon-group">
          <strong>Parent-Window ResourceTiming Ledger (HTTP/Fetch Only; Excludes Iframes &amp; WebSockets):</strong>
          <span className="badge badge--neutral">Same-Origin: {ledger.sameOriginCount}</span>
          <span className="badge badge--spend">Nym Bootstrap: {ledger.bootstrapCount}</span>
          <span
            className={`badge ${ledger.directExternalCount === 0 ? 'badge--deposit' : 'badge--danger'}`}
          >
            Direct External RPCs / Echoes: {ledger.directExternalCount}
          </span>
        </div>
        <div className="btn-row">
          <button type="button" className="btn" onClick={refreshLedger}>
            Refresh Ledger
          </button>
          <button
            type="button"
            className="btn"
            aria-expanded={showLedgerRows}
            onClick={() => setShowLedgerRows((v) => !v)}
          >
            {showLedgerRows ? 'Hide Entries' : `Inspect ${ledger.totalEntries} Entries`}
          </button>
        </div>
      </div>

      {showLedgerRows && (
        <div className="table-wrapper mt-sm" tabIndex={0} role="region" aria-label="PerformanceResourceTiming entries">
          <table className="data-table">
            <caption>
              Live output of <code>performance.getEntriesByType(&apos;resource&apos;)</code> in the parent window (scopes to top-level HTTP/fetch entries only — does not inspect inside <code>/tunnel-frame</code> iframes or WebSocket frames)
            </caption>
            <thead>
              <tr>
                <th>Category</th>
                <th>Initiator</th>
                <th>Resource URL</th>
                <th>Duration</th>
              </tr>
            </thead>
            <tbody>
              {ledger.entries.length === 0 ? (
                <tr>
                  <td colSpan={4} className="mono">
                    0 external resources recorded in PerformanceResourceTiming buffer.
                  </td>
                </tr>
              ) : (
                ledger.entries.map((entry, idx) => (
                  <tr key={`${entry.name}-${idx}`}>
                    <td>
                      <span
                        className={`badge ${
                          entry.category === 'direct-external'
                            ? 'badge--danger'
                            : entry.category === 'nym-bootstrap'
                              ? 'badge--spend'
                              : 'badge--deposit'
                        }`}
                      >
                        {entry.category}
                      </span>
                    </td>
                    <td className="mono">{entry.initiatorType}</td>
                    <td className="mono">{entry.name}</td>
                    <td className="mono">{entry.durationMs} ms</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

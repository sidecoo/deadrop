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
import { WALLET_MAINNET_SESSION } from '../data/captures.ts';

interface RpcPerspectivePanelProps {
  onLedgerChange?: (ledger: BrowserResourceLedger) => void;
  onSplitComplete?: (res: DualAccountSplitResult) => void;
}

const DEFAULT_ACCOUNT_A = WALLET_MAINNET_SESSION.accountLaneMap.accountA.address;
const DEFAULT_ACCOUNT_B = WALLET_MAINNET_SESSION.accountLaneMap.accountB.address;
const PROOF_DATE_LABEL = WALLET_MAINNET_SESSION.generatedAt.slice(0, 10);
const PROOF_ACCT_A = WALLET_MAINNET_SESSION.accountLaneMap.accountA;
const PROOF_ACCT_B = WALLET_MAINNET_SESSION.accountLaneMap.accountB;
const PROOF_TX_A = WALLET_MAINNET_SESSION.transactions[0]!;
const PROOF_TX_B = WALLET_MAINNET_SESSION.transactions[1]!;

function shortAddr(addr: string): string {
  return `${addr.slice(0, 8)}…${addr.slice(-6)}`;
}

function formatBnb(weiStr?: string): string {
  if (!weiStr) return '—';
  const n = Number(weiStr) / 1e18;
  return Number.isFinite(n) ? `${n.toFixed(6)} BNB` : '—';
}

function formatLaneTiming(
  label: string,
  res: DualAccountSplitResult['resultA'],
  attempts: number,
): string {
  if (res.ok && typeof res.setupMs === 'number' && res.setupMs > 0) {
    return `${label} ${res.setupMs}ms${attempts > 1 ? ` (exit ${attempts}/3)` : ''}`;
  }
  if (res.ok) {
    return `${label} OK${attempts > 1 ? ` (exit ${attempts}/3)` : ''}`;
  }
  return `${label} failed after ${attempts} exit${attempts === 1 ? '' : 's'}`;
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
    setSplitProgress(
      'Launching 2 parallel isolated /tunnel-frame WASM realms (Account A & Account B — each retries up to 3 distinct Nym exits)…',
    );
    try {
      const res = await runDualAccountSplitDemo(chainId, accountA.trim(), accountB.trim(), (step) =>
        setSplitProgress(step),
      );
      setSplitResult(res);
      onSplitComplete?.(res);
      refreshLedger();
      if (res.verdict === 'UNLINKABLE_AT_NETWORK_LAYER') {
        setSplitProgress(
          `Verified live: Account A exited ${res.resultA.exit?.ip} (#${res.resultA.exit?.nodeId}, ${res.resultA.exit?.location ?? '?'}) [${res.attemptsA}/3] and Account B exited ${res.resultB.exit?.ip} (#${res.resultB.exit?.nodeId}, ${res.resultB.exit?.location ?? '?'}) [${res.attemptsB}/3] — distinct IP, /24, and node_id.`,
        );
      } else if (res.verdict === 'COLLISION_DETECTED') {
        setSplitProgress('Both exits matched on IP, /24, or node_id — click Retry Split to rotate onto fresh exits.');
      } else {
        const partA = res.resultA.ok
          ? `A OK (#${res.resultA.exit?.nodeId}, ${res.resultA.setupMs}ms)`
          : `A failed after ${res.attemptsA} exits (${res.resultA.error ?? 'exit error'})`;
        const partB = res.resultB.ok
          ? `B OK (#${res.resultB.exit?.nodeId}, ${res.resultB.setupMs}ms)`
          : `B failed after ${res.attemptsB} exits (${res.resultB.error ?? 'exit error'})`;
        setSplitProgress(`Incomplete live mixnet run — ${partA} · ${partB}. Click Retry Live Split to test fresh exits.`);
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
   * Real live recovery probe: launches an independent isolated `/tunnel-frame` WASM realm
   * (auto-retrying up to 3 distinct Nym exits excluding prior observed exits), requires
   * verified `node_id` attribution, and executes a live `eth_blockNumber` RPC over Nym.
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
      const res = await runIframeHealthProbe(chainId, { excludeExits, maxAttempts: 3 });
      refreshLedger();
      if (res.ok && res.exit && res.blockNumber !== undefined) {
        setRestoreResult(res);
      } else {
        setRestoreError(
          res.error ?? 'Live /tunnel-frame Nym recovery probe failed to retrieve a verified exit and blockNumber.',
        );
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
  const splitBothOk = Boolean(splitResult && splitResult.resultA.ok && splitResult.resultB.ok);

  const deadropVerdictBadge = !splitResult
    ? { cls: 'badge--deposit', text: `MAINNET PROOF (${PROOF_DATE_LABEL}) · CLICK FOR LIVE` }
    : splitResult.verdict === 'UNLINKABLE_AT_NETWORK_LAYER'
      ? { cls: 'badge--deposit', text: 'VERIFIED LIVE: UNLINKABLE AT NETWORK LAYER' }
      : splitResult.verdict === 'COLLISION_DETECTED'
        ? { cls: 'badge--danger', text: 'COLLISION DETECTED — RETRY TO ROTATE' }
        : { cls: 'badge--spend', text: 'RETRY REQUIRED — LIVE EXIT TIMEOUT/REFUSAL' };

  return (
    <section className="panel" aria-labelledby="rpc-perspective-heading">
      <div className="panel-header">
        <div>
          <h2 id="rpc-perspective-heading" className="panel-title">
            What Your RPC Sees — Account A vs Account B (Live Dual-Exit Nym Split)
          </h2>
          <p className="panel-subtitle">
            Even a single Nym tunnel lets your RPC cluster Wallet A and Wallet B together because both arrive from the{' '}
            <strong>same exit IP</strong>. Deadrop gives each wallet its own isolated <code>/tunnel-frame</code> WASM
            realm (or OS worker process) with a disjoint Nym exit IP, <code>/24</code> subnet, and verified{' '}
            <code>node_id</code> — pre-loaded with our verified <strong>{PROOF_DATE_LABEL} BSC Mainnet (56)</strong>{' '}
            4-country proof (US / UA / FI / NL) while live mixnet exits connect.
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
            {splitBusy
              ? 'Probing 2 Live Nym Exits…'
              : splitResult && !splitBothOk
                ? 'Retry Live Account A vs B Split'
                : 'Run Live Account A vs B Split (2 Iframes)'}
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

      {/* 3-Column RPC's-Eye View Comparison (<article> cards with container-type: inline-size) */}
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
            <dd>Identical residential IP &amp; TLS session link both wallets to one person.</dd>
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
            <dt>Account A ({splitResult ? 'Live Iframe 1' : `${PROOF_DATE_LABEL} Proof`})</dt>
            <dd className="mono">
              {splitResult ? (
                splitResult.resultA.ok && splitResult.resultA.exit ? (
                  `${splitResult.resultA.exit.ip} (#${splitResult.resultA.exit.nodeId}, ${splitResult.resultA.exit.location ?? '?'}) · ${formatBnb(splitResult.resultA.balanceWei)}`
                ) : (
                  <span className="text-danger">
                    Retry failed ({splitResult.attemptsA}/3 exits): {splitResult.resultA.error ?? 'exit unreachable'}
                  </span>
                )
              ) : (
                <>
                  {shortAddr(PROOF_ACCT_A.address)} · Read US #{PROOF_ACCT_A.readExit.nodeId} ≠ Bcast UA #
                  {PROOF_ACCT_A.broadcastExit.nodeId} ·{' '}
                  <a href={PROOF_TX_A.explorerUrl} target="_blank" rel="noopener noreferrer">
                    BscScan #{PROOF_TX_A.blockNumber.toLocaleString()} ↗
                  </a>
                </>
              )}
            </dd>
            <dt>Account B ({splitResult ? 'Live Iframe 2' : `${PROOF_DATE_LABEL} Proof`})</dt>
            <dd className="mono">
              {splitResult ? (
                splitResult.resultB.ok && splitResult.resultB.exit ? (
                  `${splitResult.resultB.exit.ip} (#${splitResult.resultB.exit.nodeId}, ${splitResult.resultB.exit.location ?? '?'}) · ${formatBnb(splitResult.resultB.balanceWei)}`
                ) : (
                  <span className="text-danger">
                    Retry failed ({splitResult.attemptsB}/3 exits): {splitResult.resultB.error ?? 'exit unreachable'}
                  </span>
                )
              ) : (
                <>
                  {shortAddr(PROOF_ACCT_B.address)} · Read FI #{PROOF_ACCT_B.readExit.nodeId} ≠ Bcast NL #
                  {PROOF_ACCT_B.broadcastExit.nodeId} ·{' '}
                  <a href={PROOF_TX_B.explorerUrl} target="_blank" rel="noopener noreferrer">
                    BscScan #{PROOF_TX_B.blockNumber.toLocaleString()} ↗
                  </a>
                </>
              )}
            </dd>
            <dt>{splitResult ? 'Live Isolation Check' : 'Mainnet Isolation'}</dt>
            <dd className="mono">
              {splitResult
                ? splitBothOk
                  ? `IP≠${splitResult.distinctIp ? 'YES' : 'NO'} · /24≠${splitResult.distinctSubnet24 ? 'YES' : 'NO'} · nodeId≠${splitResult.distinctNodeId ? 'YES' : 'NO'} (2 parallel Read lanes)`
                  : 'Incomplete — both lanes independently retry up to 3 distinct exits; click Retry Live Split'
                : '4 countries (US/UA/FI/NL) · 4 pairwise-distinct /24s & node_ids · 14/14 2048B padded'}
            </dd>
          </dl>
          <footer className="compare-card-foot">
            <span className="mono">
              {splitResult ? (
                splitBothOk ? (
                  `Live: ${formatLaneTiming('A', splitResult.resultA, splitResult.attemptsA)} / ${formatLaneTiming('B', splitResult.resultB, splitResult.attemptsB)} · ${
                    splitResult.resultA.indexedDbWiped && splitResult.resultB.indexedDbWiped
                      ? 'IDB wipe verified'
                      : 'iframes destroyed'
                  }`
                ) : (
                  `Status: ${formatLaneTiming('A', splitResult.resultA, splitResult.attemptsA)} · ${formatLaneTiming('B', splitResult.resultB, splitResult.attemptsB)} — zero clearnet fallback`
                )
              ) : (
                <>
                  Verified {PROOF_DATE_LABEL} on BSC 56 (0 clearnet requests on page load) ·{' '}
                  <a href={PROOF_TX_A.explorerUrl} target="_blank" rel="noopener noreferrer">
                    Tx A ↗
                  </a>{' '}
                  ·{' '}
                  <a href={PROOF_TX_B.explorerUrl} target="_blank" rel="noopener noreferrer">
                    Tx B ↗
                  </a>
                </>
              )}
            </span>
          </footer>
        </article>
      </div>

      {/* Optional Account Address Inputs */}
      <div className="form-grid mt-sm">
        <div className="field">
          <label htmlFor="split-acct-a">Account A (Isolated Iframe 1 · Wave C2 Mainnet Wallet A)</label>
          <input
            id="split-acct-a"
            className="mono"
            value={accountA}
            onChange={(e) => setAccountA(e.target.value)}
            placeholder="0x..."
          />
        </div>
        <div className="field">
          <label htmlFor="split-acct-b">Account B (Isolated Iframe 2 · Wave C2 Mainnet Wallet B)</label>
          <input
            id="split-acct-b"
            className="mono"
            value={accountB}
            onChange={(e) => setAccountB(e.target.value)}
            placeholder="0x..."
          />
        </div>
      </div>

      {splitBusy && (
        <div className="callout callout--deposit mt-sm">
          <div className="btn-row flex-between mb-xs">
            <strong>Probing Live Nym Mixnet Exits (Account A &amp; Account B in Parallel)</strong>
            <span className="badge badge--neutral">Up to 3 Exits / Lane</span>
          </div>
          <progress className="live-progress" aria-label="Connecting isolated Nym mixnet iframes" />
          {splitProgress && <p className="panel-subtitle mono mt-sm">{splitProgress}</p>}
        </div>
      )}

      {!splitBusy && splitProgress && (
        <div
          className={`callout mt-sm ${
            splitResult?.verdict === 'COLLISION_DETECTED' || splitResult?.verdict === 'INCOMPLETE'
              ? 'callout--danger'
              : 'callout--deposit'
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
                {restoreBusy
                  ? 'Probing Fresh Nym Exit…'
                  : liveRouteVerified
                    ? 'Re-Verify Fresh Exit'
                    : 'Restore Route (Live Nym Probe)'}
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
                <dt>Direct RPC / IP Leaks</dt>
                <dd className="mono">
                  {ledger.directExternalCount} observed (parent-window PerformanceResourceTiming only; excludes iframes &amp; WebSockets)
                </dd>
                {ledger.browserInjectedCount > 0 && (
                  <>
                    <dt>Browser / Local Software</dt>
                    <dd className="mono">
                      {ledger.browserInjectedCount} injected resource(s) ({ledger.browserInjectedHosts.join(', ')}) — not RPC traffic
                    </dd>
                  </>
                )}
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
                <dt>Parent Tab Direct RPCs</dt>
                <dd className="mono">
                  <strong>{drillResult.observedDirectClearnetRpcs} observed</strong> (parent-window ResourceTiming; excludes iframes &amp; WS)
                </dd>
              </dl>
            </div>
          </div>
          <p className="panel-subtitle mt-sm">
            Scope note: This drill verifies in-tab guard enforcement &amp; parent-window{' '}
            <code>PerformanceResourceTiming</code> (which does not record iframe internals or WebSockets); clicking{' '}
            <strong>Restore Route</strong> runs a real isolated <code>/tunnel-frame</code> Nym RPC health probe (auto-retrying
            up to 3 exits). For kernel-level <code>iptables DROP :9001</code> blackhole recovery with <code>tcpdump</code>,
            see Resilience Check #17 below.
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
            Direct RPC / IP Leaks: {ledger.directExternalCount}
          </span>
          {ledger.browserInjectedCount > 0 && (
            <span className="badge badge--neutral">
              Injected by your browser/software ({ledger.browserInjectedHosts.join(', ')}): {ledger.browserInjectedCount}
            </span>
          )}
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
              Live output of <code>performance.getEntriesByType(&apos;resource&apos;)</code> in the parent window (scopes
              to top-level HTTP/fetch entries only — non-RPC browser/filter injections such as{' '}
              <code>local.adguard.org</code> are labeled neutrally and never flagged as RPC leaks)
            </caption>
            <thead>
              <tr>
                <th scope="col">Category</th>
                <th scope="col">Initiator</th>
                <th scope="col">Resource URL</th>
                <th scope="col">Duration</th>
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
                          entry.category === 'direct-rpc'
                            ? 'badge--danger'
                            : entry.category === 'nym-bootstrap'
                              ? 'badge--spend'
                              : entry.category === 'browser-injected'
                                ? 'badge--neutral'
                                : 'badge--deposit'
                        }`}
                      >
                        {entry.category === 'browser-injected'
                          ? entry.label ?? `Injected by your browser/software (${entry.hostname ?? 'extension'})`
                          : entry.category}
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

import { useState } from 'react';
import {
  runIframePortfolioCheck,
  type IframePortfolioResult,
} from '../lib/nym-bridge.ts';
import { MAINNET_PROOF } from '../data/captures.ts';

interface PortfolioInspectorPanelProps {
  onPortfolioComplete?: (res: IframePortfolioResult) => void;
}

const PRESET_ADDRESSES: ReadonlyArray<{ label: string; address: string }> = [
  { label: 'Deadrop Mainnet Proof Account', address: MAINNET_PROOF.account },
  { label: 'BNB Foundation / Public Address', address: '0x8894E0a0c962CB723c1976a4421c95949bE2D4E3' },
  { label: 'Zero Burn Address', address: '0x000000000000000000000000000000000000dEaD' },
];

export function PortfolioInspectorPanel({ onPortfolioComplete }: PortfolioInspectorPanelProps) {
  const [chainId, setChainId] = useState<number>(56);
  const [address, setAddress] = useState<string>(MAINNET_PROOF.account);
  const [includeAllowances, setIncludeAllowances] = useState<boolean>(true);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<string | null>(null);
  const [result, setResult] = useState<IframePortfolioResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleCheck = async () => {
    const addr = address.trim();
    if (!/^0x[0-9a-fA-F]{40}$/.test(addr)) {
      setError('Enter a valid 0x-prefixed 40-hex EVM address.');
      return;
    }
    setBusy(true);
    setError(null);
    setProgress('Launching isolated /tunnel-frame WASM realm for 1-RTT Single-Account Multicall3…');
    try {
      const res = await runIframePortfolioCheck(
        chainId,
        addr,
        { includeAllowances, includePancakeQuote: chainId === 56 },
        (step) => setProgress(step),
      );
      if (!res.ok) {
        setError(res.error ?? 'Portfolio Multicall3 check failed');
        setProgress(null);
      } else {
        setResult(res);
        setProgress(
          `1-RTT Multicall3 complete via Nym exit ${res.exit?.ip} (#${res.exit?.nodeId}, ${res.exit?.location ?? '?'}) — ${res.portfolio?.subcallCount ?? 0} reads collapsed into 1 aggregated RPC in ${res.portfolioMs ?? 0} ms.`,
        );
        onPortfolioComplete?.(res);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setProgress(null);
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="panel" aria-labelledby="portfolio-inspector-heading">
      <div className="panel-header">
        <div>
          <h2 id="portfolio-inspector-heading" className="panel-title">
            Private BNB Portfolio &amp; Allowance Inspector — 1-RTT Single-Account <code>Multicall3</code> over Nym
          </h2>
          <p className="panel-subtitle">
            Inspect any public <strong>BSC Mainnet (56)</strong> or <strong>opBNB Mainnet (204)</strong> wallet&apos;s native BNB, BEP-20 balances (WBNB/USDT/USDC/CAKE), PancakeSwap &amp; Permit2 allowances, plus live <strong>PancakeSwap V2 1 BNB → USDT</strong> quote — in <strong>1 single Nym RPC round-trip</strong> (powered by <code>packages/nym-transport/src/bnb-stack.ts</code>). Zero keys, zero clearnet RPCs.
          </p>
        </div>
        <div className="btn-row">
          <label htmlFor="portfolio-chain-select" className="visually-hidden">
            Mainnet chain
          </label>
          <select
            id="portfolio-chain-select"
            className="btn"
            value={chainId}
            onChange={(e) => setChainId(Number(e.target.value))}
            disabled={busy}
          >
            <option value={56}>BSC Mainnet (56 RO) + PancakeSwap V2 Quote</option>
            <option value={204}>opBNB Mainnet (204 RO)</option>
          </select>
          <button
            type="button"
            className="btn btn--deposit"
            onClick={handleCheck}
            disabled={busy}
          >
            {busy ? 'Reading 1-RTT Multicall3 over Nym…' : 'Check Private Portfolio (1-RTT Nym)'}
          </button>
        </div>
      </div>

      <div className="form-grid">
        <div className="field">
          <label htmlFor="portfolio-addr-input">Public BSC / opBNB Address (Read-Only · Zero Keys)</label>
          <input
            id="portfolio-addr-input"
            className="mono"
            value={address}
            onChange={(e) => setAddress(e.target.value)}
            placeholder="0x..."
          />
        </div>
        <div className="field">
          <label>Quick Presets &amp; Allowance Scope</label>
          <div className="btn-row">
            {PRESET_ADDRESSES.map((p) => (
              <button
                key={p.address}
                type="button"
                className="btn"
                onClick={() => setAddress(p.address)}
                disabled={busy}
              >
                {p.label}
              </button>
            ))}
            <label className="btn" htmlFor="include-allowances-toggle">
              <input
                id="include-allowances-toggle"
                type="checkbox"
                checked={includeAllowances}
                onChange={(e) => setIncludeAllowances(e.target.checked)}
              />
              <span>Scan PancakeSwap / Permit2 Allowances</span>
            </label>
          </div>
        </div>
      </div>

      {progress && (
        <div className="callout callout--deposit mt-sm" role="status">
          <span className="mono">{progress}</span>
        </div>
      )}

      {error && (
        <div className="callout callout--danger mt-sm" role="alert">
          <strong>Portfolio check error:</strong> {error}
        </div>
      )}

      {result?.ok && result.portfolio && (
        <div className="tabpanel-inner mt-md">
          <div className="grid-2">
            <div className="ctx-card ctx-card--deposit">
              <div className="btn-row flex-between">
                <strong>Network Observer View (What RPC Saw)</strong>
                <span className="badge badge--deposit">
                  {result.portfolio.subcallCount} Reads → 1 RPC RTT
                </span>
              </div>
              <dl className="kv-list">
                <dt>Client IP Seen by RPC</dt>
                <dd className="mono">
                  <strong>{result.exit?.ip}</strong> (nym-node #{result.exit?.nodeId ?? '?'}, {result.exit?.location ?? '?'}) — never your IP
                </dd>
                <dt>RPC &amp; DoH Operator</dt>
                <dd className="mono">
                  {result.rpcOperator} · {result.privacyConfig?.dohOperator}
                </dd>
                <dt>Burst Reduction</dt>
                <dd className="mono">
                  1 single Multicall3.aggregate3 call replaced {result.portfolio.subcallCount} separate RPC lookups ({result.portfolioMs} ms)
                </dd>
                <dt>Ephemeral Wipe</dt>
                <dd className="mono">
                  Iframe destroyed · IndexedDB wipe {result.indexedDbWiped ? 'verified' : 'requested'}
                </dd>
              </dl>
            </div>

            <div className="ctx-card ctx-card--spend">
              <div className="btn-row flex-between">
                <strong>On-Chain Balances (Chain {result.portfolio.chainId})</strong>
                {result.pancakeQuote && (
                  <span className="badge badge--mainnet">
                    PancakeSwap V2: 1 BNB ≈ {result.pancakeQuote.amountOutUsdt} USDT
                  </span>
                )}
              </div>
              <dl className="kv-list">
                <dt>Native BNB</dt>
                <dd className="mono">{Number(result.portfolio.nativeBalanceFormatted).toFixed(6)} BNB</dd>
                {result.portfolio.tokens.map((t) => (
                  <div key={t.symbol} className="kv-contents">
                    <dt>{t.symbol}</dt>
                    <dd className="mono">
                      {t.ok ? Number(t.formatted).toFixed(4) : 'n/a'} {t.symbol}
                    </dd>
                  </div>
                ))}
              </dl>
            </div>
          </div>

          {result.portfolio.allowances.length > 0 && (
            <div className="table-wrapper" tabIndex={0} role="region" aria-label="BEP-20 spender allowances">
              <table className="data-table">
                <caption>
                  Single-RTT BEP-20 Spender Allowance Audit (PancakeSwap &amp; Permit2 — Chain {result.portfolio.chainId})
                </caption>
                <thead>
                  <tr>
                    <th>Token</th>
                    <th>Spender</th>
                    <th>Allowance</th>
                    <th>Risk Status</th>
                  </tr>
                </thead>
                <tbody>
                  {result.portfolio.allowances.map((a) => {
                    const raw = BigInt(a.rawAllowance || '0');
                    const unlimited = raw > 10n ** 30n;
                    return (
                      <tr key={`${a.symbol}-${a.spenderAddress}`}>
                        <th className="mono">{a.symbol}</th>
                        <td>{a.spenderLabel}</td>
                        <td className="mono">
                          {unlimited ? 'UNLIMITED (MaxUint256)' : Number(a.formatted).toFixed(4)}
                        </td>
                        <td>
                          <span
                            className={`badge ${
                              unlimited ? 'badge--danger' : raw > 0n ? 'badge--spend' : 'badge--deposit'
                            }`}
                          >
                            {unlimited ? 'UNLIMITED APPROVAL' : raw > 0n ? 'ACTIVE' : '0 · SAFE'}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </section>
  );
}

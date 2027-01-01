import { useMemo, useState } from 'react';
import {
  EVIDENCE,
  METAMASK_HARDENING_CHECKLIST,
  VISIBILITY,
  type EvidenceEntry,
  type VisibilityFact,
} from '../data/captures.ts';

const ACTOR_LABELS: Record<string, string> = {
  public: 'Public Chain',
  rpc_read: 'Read RPC',
  rpc_broadcast: 'Broadcast RPC',
  nym_exit_read: 'Nym Exit (Read)',
  nym_exit_broadcast: 'Nym Exit (Bcast)',
  doh_quad9: 'Quad9 9.9.9.10',
  doh_adguard: 'AdGuard 94.140.14.140',
  nym_bootstrap: 'Nym Gateway / API',
  app_origin: 'Static Origin',
};

const VIEM_SNIPPET = `import { createPublicClient, custom } from 'viem';
import { bscTestnet } from 'viem/chains';
import { createTunnelContext, createNymProvider } from './packages/nym-transport/src/index.ts';

const readCtx = createTunnelContext({ role: 'read' }); // Quad9 9.9.9.10 + PublicNode RPC
await readCtx.ready();

const client = createPublicClient({
  chain: bscTestnet,
  transport: custom(createNymProvider({ chainId: 97, context: readCtx })),
});
const blockNumber = await client.getBlockNumber();
await readCtx.close(true);`;

const ETHERS_SNIPPET = `import { BrowserProvider } from 'ethers';
import { createTunnelContext, createNymProvider, readAccountPortfolioOverNym } from './packages/nym-transport/src/index.ts';

const readCtx = createTunnelContext({ role: 'read', padBytes: 2048 });
await readCtx.ready();

const nymProvider = createNymProvider({ chainId: 204, context: readCtx }); // opBNB Mainnet (204 RO)
const provider = new BrowserProvider(createNymProvider({ chainId: 97, context: readCtx }));
const blockNumber = await provider.getBlockNumber();
// Single-account Multicall3 (native BNB + BEP-20 balances + allowances in 1 RTT)
const portfolio = await readAccountPortfolioOverNym(nymProvider, {
  chainId: 204,
  account: '0x1996DF38B51d2976e6D10Eb0cB92b6C6a6426C45',
  includeAllowances: true,
});
await readCtx.close(true);`;

const PROXY_MCP_SNIPPET = `# 1. Zero-code-change wrapper for ANY unmodified viem/ethers agent or official @bnb-chain/mcp
node apps/cli/src/main.ts wrap --chain 97 -- node examples/unmodified-viem-agent.mjs

# 2. Zero-modification local wallet proxy (MetaMask / Noir Wallet 2.3.0 / Rabby / cast)
#    Both BSC (56) & opBNB (204) are read-only by default; pass --allow-mainnet-broadcast to opt in
node apps/cli/src/main.ts proxy --port 8545 --chain 56 --strict --pad-bytes 2048 --allow-mainnet-broadcast

# 3. Zero-key dual-channel MCP server for autonomous agents (5 tools, BSC 97/56 + opBNB 5611/204 RO)
DEADROP_CHAIN_ID=97 DEADROP_PAD_BYTES=2048 node apps/mcp/src/main.ts

# 4. Dual-mainnet opBNB (204) + BSC (56) ERC-8004 workflow (proven live in evidence/mainnet-v6-multichain-and-8004.json; --dry-run default)
node scripts/mainnet-v6-multichain-and-8004.mjs --dry-run

# 5. Tier-3 OS Container Airlock (Linux netns 16x4 tcpdump escape matrix + Resilience Check #17)
bash docker/airlock/run-escape-matrix.sh`;

export function VisibilitySdkPanel() {
  const [selectedFact, setSelectedFact] = useState<{ fact: VisibilityFact; actor: string } | null>(null);
  const [kindFilter, setKindFilter] = useState<'all' | EvidenceEntry['kind']>('all');
  const [query, setQuery] = useState('');

  const filteredEvidence = useMemo(() => {
    const q = query.trim().toLowerCase();
    return EVIDENCE.filter((e) => {
      if (kindFilter !== 'all' && e.kind !== kindFilter) return false;
      if (!q) return true;
      return e.what.toLowerCase().includes(q) || e.ref.toLowerCase().includes(q) || (e.chain ?? '').toLowerCase().includes(q);
    });
  }, [kindFilter, query]);

  return (
    <div className="tabpanel-inner">
      {/* Drop-in viem + ethers v6 SDK Integration */}
      <section className="panel" aria-labelledby="sdk-heading">
        <div className="panel-header">
          <div>
            <h2 id="sdk-heading" className="panel-title">
              Drop-In EIP-1193 Provider — Works With Both <code>viem</code> &amp; <code>ethers v6</code>
            </h2>
            <p className="panel-subtitle">
              <code>@deadrop/nym-transport</code> exposes a standard EIP-1193 <code>request(&#123; method, params &#125;)</code> provider supporting BSC Testnet (97), opBNB Testnet (5611), BSC Mainnet (56 RO), and <strong>opBNB Mainnet (204 RO)</strong> with Single-Account <code>Multicall3</code> BEP-20 portfolio reads and zero direct clearnet fallback.
            </p>
          </div>
          <span className="badge badge--deposit">126 Tests · Exit-HotSwap + Ethers v6 + Proxy + Wrap + MCP + Foundry</span>
        </div>

        <div className="grid-2">
          <div>
            <h3 className="panel-title" style={{ marginBottom: '0.5rem' }}>
              viem Integration
            </h3>
            <pre className="code-block">{VIEM_SNIPPET}</pre>
          </div>
          <div>
            <h3 className="panel-title" style={{ marginBottom: '0.5rem' }}>
              ethers v6 + opBNB (204 RO) Single-RTT Multicall3
            </h3>
            <pre className="code-block">{ETHERS_SNIPPET}</pre>
          </div>
        </div>

        <div className="mt-md">
          <h3 className="panel-title mb-xs">
            Drop-In Wallet Proxy (<code>deadrop proxy</code>), Zero-Key MCP (<code>@deadrop/mcp</code>) &amp; OS Airlock
          </h3>
          <pre className="code-block">{PROXY_MCP_SNIPPET}</pre>
          <details className="disclosure-box mt-sm">
            <summary>
              Browser Wallet Telemetry Side-Channel Hardening (Closing <code>api.cx.metamask.io</code> &amp; Infura Default Leaks)
            </summary>
            <p className="panel-subtitle mb-xs">
              Changing a browser wallet&apos;s custom RPC URL alone does not stop vendor extension telemetry. Use zero-install <code>/tunnel-frame</code> + CSP on web, <code>deadrop airlock</code> (Linux netns) / <code>deadrop wrap</code> for agents, or apply this checklist when using MetaMask 13.61.x with <code>deadrop proxy</code>:
            </p>
            <ol className="timeline-list">
              {METAMASK_HARDENING_CHECKLIST.map((step) => (
                <li key={step} className="mono">
                  {step}
                </li>
              ))}
            </ol>
          </details>
        </div>
      </section>

      {/* Selective Visibility Matrix */}
      <section className="panel" aria-labelledby="vis-heading">
        <div className="panel-header">
          <div>
            <h2 id="vis-heading" className="panel-title">
              Network Visibility Matrix — Who Sees What (<code>visibility.json</code>)
            </h2>
            <p className="panel-subtitle">{VISIBILITY.notes}</p>
          </div>
          <div className="btn-row">
            <span className="badge badge--danger">● Visible</span>
            <span className="badge badge--deposit">○ Hidden</span>
          </div>
        </div>

        <div className="table-wrapper" tabIndex={0}>
          <table className="data-table">
            <caption>Click any cell to inspect the network-layer enforcement mechanism</caption>
            <thead>
              <tr>
                <th>Metadata / Fact ({VISIBILITY.facts.length})</th>
                {VISIBILITY.actors.map((a) => (
                  <th key={a}>{ACTOR_LABELS[a] ?? a}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {VISIBILITY.facts.map((fact) => {
                const isPublic = fact.visible_to.includes('public');
                return (
                  <tr key={fact.fact}>
                    <th>{fact.fact}</th>
                    {VISIBILITY.actors.map((actor) => {
                      const visible = isPublic || fact.visible_to.includes(actor);
                      return (
                        <td key={actor}>
                          <button
                            type="button"
                            className={`vis-cell-btn ${visible ? 'vis-cell--visible' : 'vis-cell--hidden'}`}
                            onClick={() => setSelectedFact({ fact, actor })}
                          >
                            {visible ? '● Visible' : '○ Hidden'}
                          </button>
                        </td>
                      );
                    })}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {selectedFact && (
          <div className="callout" role="status" style={{ marginTop: '0.75rem' }}>
            <strong>{selectedFact.fact.fact}</strong> ({ACTOR_LABELS[selectedFact.actor] ?? selectedFact.actor}):{' '}
            {selectedFact.fact.how}
          </div>
        )}
      </section>

      {/* Evidence Ledger */}
      <section className="panel" aria-labelledby="ev-heading">
        <div className="panel-header">
          <div>
            <h2 id="ev-heading" className="panel-title">
              Reproducible Evidence Ledger (<code>evidence.json</code>)
            </h2>
            <p className="panel-subtitle">
              Every claim in Deadrop maps to a verifiable artifact, test suite, or live BNB Chain transaction hash.
            </p>
          </div>
          <div className="btn-row">
            {(['all', 'tx', 'route', 'benchmark', 'audit', 'test'] as const).map((k) => (
              <button
                key={k}
                type="button"
                className={`btn ${kindFilter === k ? 'btn--deposit' : ''}`}
                onClick={() => setKindFilter(k)}
              >
                {k}
              </button>
            ))}
            <input
              type="search"
              aria-label="Filter evidence"
              placeholder="Filter evidence…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              style={{
                padding: '0.45rem 0.7rem',
                borderRadius: '4px',
                border: '1px solid var(--border-strong)',
                background: 'var(--bg-inset)',
              }}
            />
          </div>
        </div>

        <div className="table-wrapper" tabIndex={0}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Kind</th>
                <th>Description</th>
                <th>Chain / Scope</th>
                <th>Reference</th>
              </tr>
            </thead>
            <tbody>
              {filteredEvidence.map((item) => (
                <tr key={`${item.kind}-${item.ref}`}>
                  <td>
                    <span className="badge badge--neutral">{item.kind}</span>
                  </td>
                  <td>{item.what}</td>
                  <td className="mono">{item.chain ?? 'local / nym'}</td>
                  <td className="mono">{item.ref}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

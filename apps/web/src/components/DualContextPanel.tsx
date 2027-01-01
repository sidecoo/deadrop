import { useState } from 'react';
import { assertExitIsolated, ipv4Subnet24, type ExitIdentity } from '../lib/nym-bridge.ts';
import { DEPLOYMENT_PROOF, PQ_ATTESTATION_PROOF } from '../data/captures.ts';

interface DualContextPanelProps {
  activeRole: 'read' | 'broadcast';
  onSelectRole: (role: 'read' | 'broadcast') => void;
}

export function DualContextPanel({ activeRole, onSelectRole }: DualContextPanelProps) {
  const [isolationCheckMsg, setIsolationCheckMsg] = useState<string | null>(null);
  const [isolationCheckOk, setIsolationCheckOk] = useState<boolean>(true);

  const readExit: ExitIdentity = DEPLOYMENT_PROOF.readExit;
  const bcastExit: ExitIdentity = DEPLOYMENT_PROOF.broadcastDeployExit;

  const testVerifiedDistinct = () => {
    try {
      assertExitIsolated(bcastExit, [readExit], { requireNodeId: true });
      setIsolationCheckOk(true);
      setIsolationCheckMsg(
        `PASS — Read exit ${readExit.ip} (${readExit.subnet24}, nym-node #${readExit.nodeId}) vs Broadcast exit ${bcastExit.ip} (${bcastExit.subnet24}, nym-node #${bcastExit.nodeId}) pass IP, /24 subnet, and node_id isolation.`,
      );
    } catch (e) {
      setIsolationCheckOk(false);
      setIsolationCheckMsg(e instanceof Error ? e.message : String(e));
    }
  };

  const testSameSubnetRefusal = () => {
    const sameSubnetPeer: ExitIdentity = {
      ...bcastExit,
      ip: readExit.ip.replace(/\.\d+$/, '.250'),
      subnet24: ipv4Subnet24(readExit.ip),
      nodeId: (readExit.nodeId ?? 100) + 1,
    };
    try {
      assertExitIsolated(sameSubnetPeer, [readExit], { requireNodeId: true });
      setIsolationCheckOk(false);
      setIsolationCheckMsg('UNEXPECTED ALLOW');
    } catch (e) {
      setIsolationCheckOk(true);
      setIsolationCheckMsg(`HARD REFUSED (Expected) — ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const testSameNodeRefusal = () => {
    const sameNodePeer: ExitIdentity = {
      ...bcastExit,
      nodeId: readExit.nodeId,
    };
    try {
      assertExitIsolated(sameNodePeer, [readExit], { requireNodeId: true });
      setIsolationCheckOk(false);
      setIsolationCheckMsg('UNEXPECTED ALLOW');
    } catch (e) {
      setIsolationCheckOk(true);
      setIsolationCheckMsg(`HARD REFUSED (Expected) — ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  return (
    <div className="tabpanel-inner">
      <section className="panel" aria-labelledby="dual-ctx-heading">
        <div className="panel-header">
          <div>
            <h2 id="dual-ctx-heading" className="panel-title">
              Dual-Context Network Isolation (Read Context ≠ Broadcast Context)
            </h2>
            <p className="panel-subtitle">
              Deadrop isolates account reads from transaction broadcasts across <strong>five independent dimensions</strong>: distinct OS processes / browser iframes, distinct DoH operators (<code>9.9.9.10</code> vs <code>94.140.14.140</code>), <strong>distinct BNB RPC operators</strong> (PublicNode vs BNB Chain Official), distinct Nym exit <code>/24</code> subnets &amp; <code>node_id</code>s, and a bounded Poisson broadcast delay (reducing exact timing correlation). Orchestrator clearnet RPC calls: <strong>0</strong>.
            </p>
          </div>
          <div className="btn-row">
            <button
              type="button"
              className={`btn ${activeRole === 'read' ? 'btn--deposit' : ''}`}
              onClick={() => onSelectRole('read')}
            >
              Inspect Read Context
            </button>
            <button
              type="button"
              className={`btn ${activeRole === 'broadcast' ? 'btn--spend' : ''}`}
              onClick={() => onSelectRole('broadcast')}
            >
              Inspect Broadcast Context
            </button>
          </div>
        </div>

        <div className="grid-2">
          <div className={`ctx-card ctx-card--deposit ${activeRole === 'read' ? 'ctx-card--active' : ''}`}>
            <div className="btn-row" style={{ justifyContent: 'space-between' }}>
              <strong>Context A · Read / Sync Process</strong>
              <span className="badge badge--deposit">eth_sendRawTransaction REFUSED (dapp)</span>
            </div>
            <dl className="kv-list">
              <dt>DoH Resolver</dt>
              <dd className="mono">{DEPLOYMENT_PROOF.readDoh}</dd>
              <dt>RPC Operators</dt>
              <dd className="mono">
                97: {DEPLOYMENT_PROOF.readRpcOperators['97']} · 5611: {DEPLOYMENT_PROOF.readRpcOperators['5611']}
              </dd>
              <dt>Exit IP &amp; /24</dt>
              <dd className="mono">
                {readExit.ip} ({readExit.subnet24})
              </dd>
              <dt>Validator Node</dt>
              <dd className="mono">
                nym-node #{readExit.nodeId} ({readExit.location ?? '?'}) · {readExit.hostname ?? 'verified'}
              </dd>
              <dt>mixDNS Proof</dt>
              <dd className="mono">bsc-testnet-rpc.publicnode.com → {DEPLOYMENT_PROOF.readDnsIp}</dd>
              <dt>3-Phase Bypass</dt>
              <dd>
                <span className="badge badge--deposit">{DEPLOYMENT_PROOF.readBypassVerdict}</span> (0 clearnet bypass hosts)
              </dd>
            </dl>
          </div>

          <div className={`ctx-card ctx-card--spend ${activeRole === 'broadcast' ? 'ctx-card--active' : ''}`}>
            <div className="btn-row" style={{ justifyContent: 'space-between' }}>
              <strong>Context B · Broadcast Process</strong>
              <span className="badge badge--spend">Balance / Nonce / Call REFUSED (dapp)</span>
            </div>
            <dl className="kv-list">
              <dt>DoH Resolver</dt>
              <dd className="mono">{DEPLOYMENT_PROOF.broadcastDoh}</dd>
              <dt>RPC Operators</dt>
              <dd className="mono">
                97: {DEPLOYMENT_PROOF.broadcastRpcOperators['97']} · 5611: {DEPLOYMENT_PROOF.broadcastRpcOperators['5611']}
              </dd>
              <dt>Exit IP &amp; /24</dt>
              <dd className="mono">
                {bcastExit.ip} ({bcastExit.subnet24})
              </dd>
              <dt>Validator Node</dt>
              <dd className="mono">
                nym-node #{bcastExit.nodeId} ({bcastExit.location ?? '?'}) · {bcastExit.hostname ?? 'verified'}
              </dd>
              <dt>mixDNS Proof</dt>
              <dd className="mono">data-seed-prebsc-1-s1.bnbchain.org → {DEPLOYMENT_PROOF.broadcastDnsIp}</dd>
              <dt>Broadcast Jitter</dt>
              <dd className="mono">Poisson delay {DEPLOYMENT_PROOF.broadcastDelayMs} ms (reduces exact timing correlation)</dd>
              <dt>3-Phase Bypass</dt>
              <dd>
                <span className="badge badge--deposit">{DEPLOYMENT_PROOF.broadcastDeployBypassVerdict}</span> (0 clearnet bypass hosts)
              </dd>
            </dl>
          </div>
        </div>

        <div className="btn-row" style={{ marginTop: '1rem' }}>
          <button type="button" className="btn btn--deposit" onClick={testVerifiedDistinct}>
            Verify Captured Exits Distinct
          </button>
          <button type="button" className="btn btn--danger" onClick={testSameSubnetRefusal}>
            Simulate Same-/24 Subnet Collision (Must Refuse)
          </button>
          <button type="button" className="btn btn--danger" onClick={testSameNodeRefusal}>
            Simulate Same node_id Collision (Must Refuse)
          </button>
        </div>

        {isolationCheckMsg && (
          <div className={`callout ${isolationCheckOk ? 'callout--deposit' : 'callout--danger'}`} role="status" style={{ marginTop: '0.85rem' }}>
            <span className="mono">{isolationCheckMsg}</span>
          </div>
        )}
      </section>

      {/* Live 100%-Nym On-Chain Deployments & Salted Commitment Anchor */}
      <section className="panel" aria-labelledby="onchain-proof-heading">
        <div className="panel-header">
          <div>
            <h2 id="onchain-proof-heading" className="panel-title">
              100% Nym-Routed On-Chain Proof ({DEPLOYMENT_PROOF.totalOnChainTxs} Live Txs) — MetaMask Airlock <code>0.50 USDT</code>, BSC Mainnet (56), opBNB Mainnet (204), ERC-8004 <code>#426304</code>, <code>DeadropPQAttestor.sol</code> &amp; <code>DeadropEnvelope.sol</code>
            </h2>
            <p className="panel-subtitle">
              All {DEPLOYMENT_PROOF.totalOnChainTxs} transactions across <strong>BSC Mainnet (56)</strong>, <strong>opBNB Mainnet (204)</strong>, BSC Testnet (97 · Hooke), and opBNB Testnet (5611) — including the live <strong>unmodified MetaMask v13.61.1 inside zero-internet Deadrop Airlock</strong> BSC Mainnet <code>0.50 USDT</code> transfer (<code>0x95a5c1…ac6dd</code>, <code>IT #2782 / HU #2785 / CA #3070 ≠ SE #2822</code>, <code>0</code> clearnet browser pkts), opBNB Mainnet dual-context tx (<code>DE #2233 ≠ #2193 nym-jap.turquoiselab.io</code>), official BSC Mainnet <strong>ERC-8004 AgentIdentity <code>#426304</code></strong> (<code>CA #1500 ≠ DE #2679</code>), <strong>4-Lane Dual-Account BSC Mainnet USDT</strong> across 4 countries (<code>US #2989 / UA #3484 / FI #2927 / NL #3116</code>), BSC Mainnet self-transfer (<code>AU #2578 ≠ NL #3278</code>), and <strong>BEP-736 <code>0x71</code> ML-DSA-65</strong> post-quantum attestation (<code>DE #{PQ_ATTESTATION_PROOF.readExit.nodeId}</code> / <code>CH #{PQ_ATTESTATION_PROOF.deployExit.nodeId}</code> / <code>AT #{PQ_ATTESTATION_PROOF.attestExit.nodeId}</code>) — ran 100% inside Nym mixnet tunnels with <strong>0 orchestrator clearnet RPCs</strong> and <strong>3× Sourcify <code>exact_match</code></strong>.
            </p>
          </div>
          <span className="badge badge--spend">Orchestrator Clearnet RPCs: 0</span>
        </div>

        <div className="table-wrapper" tabIndex={0}>
          <table className="data-table">
            <caption>
              Verified DeadropEnvelope deployments &amp; Nym-broadcast transactions (click explorer links to independently confirm on-chain)
            </caption>
            <thead>
              <tr>
                <th>Chain</th>
                <th>Action</th>
                <th>RPC Operator</th>
                <th>Contract / Tx Hash</th>
                <th>Block</th>
                <th>Gas</th>
                <th>Verification</th>
              </tr>
            </thead>
            <tbody>
              {DEPLOYMENT_PROOF.rows.map((row) => (
                <tr key={row.txHash}>
                  <td>
                    <span className={`badge ${row.chainId === 56 || row.chainId === 204 ? 'badge--mainnet' : row.chainId === 97 ? 'badge--deposit' : 'badge--spend'}`}>
                      {row.chainLabel}
                    </span>
                  </td>
                  <td className="mono">{row.action}</td>
                  <td className="mono">{row.rpcOperator}</td>
                  <td className="mono">
                    <a href={row.explorerUrl} target="_blank" rel="noopener noreferrer">
                      {row.txHash.slice(0, 16)}…{row.txHash.slice(-6)} ↗
                    </a>
                    {row.contractAddress && (
                      <div style={{ fontSize: '0.75rem', color: 'var(--fg-secondary)' }}>
                        Contract: {row.contractAddress}
                      </div>
                    )}
                  </td>
                  <td className="mono">{row.blockNumber}</td>
                  <td className="mono">{row.gasUsed}</td>
                  <td>
                    <span className="badge badge--deposit">{row.status}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

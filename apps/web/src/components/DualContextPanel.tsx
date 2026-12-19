import { useState } from 'react';
import { assertExitIsolated, ipv4Subnet24, type ExitIdentity } from '../lib/nym-bridge.ts';
import { DEPLOYMENT_PROOF } from '../data/captures.ts';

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
      assertExitIsolated(bcastExit, [readExit]);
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
      assertExitIsolated(sameSubnetPeer, [readExit]);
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
      assertExitIsolated(sameNodePeer, [readExit]);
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
              Routing all traffic through a single Nym exit still allows an exit node or DoH resolver to link balance/nonce reads to a subsequent signed transaction broadcast. Deadrop enforces two completely isolated OS-process contexts with distinct clientIds, distinct non-Cloudflare DoH operators, distinct entry gateways, distinct exit <code>/24</code> subnets, distinct Nym <code>node_id</code>s, and a bounded Poisson broadcast delay.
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
              <span className="badge badge--deposit">eth_sendRawTransaction REFUSED</span>
            </div>
            <dl className="kv-list">
              <dt>DoH Resolver</dt>
              <dd className="mono">{DEPLOYMENT_PROOF.readDoh}</dd>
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
              <dt>Permitted RPCs</dt>
              <dd>Nonce, balance, gasPrice, blockNumber, eth_call, newHeads</dd>
            </dl>
          </div>

          <div className={`ctx-card ctx-card--spend ${activeRole === 'broadcast' ? 'ctx-card--active' : ''}`}>
            <div className="btn-row" style={{ justifyContent: 'space-between' }}>
              <strong>Context B · Broadcast Process</strong>
              <span className="badge badge--spend">Read/Nonce Queries REFUSED</span>
            </div>
            <dl className="kv-list">
              <dt>DoH Resolver</dt>
              <dd className="mono">{DEPLOYMENT_PROOF.broadcastDoh}</dd>
              <dt>Exit IP &amp; /24</dt>
              <dd className="mono">
                {bcastExit.ip} ({bcastExit.subnet24})
              </dd>
              <dt>Validator Node</dt>
              <dd className="mono">
                nym-node #{bcastExit.nodeId} ({bcastExit.location ?? '?'}) · {bcastExit.hostname ?? 'verified'}
              </dd>
              <dt>mixDNS Proof</dt>
              <dd className="mono">opbnb-testnet-rpc.bnbchain.org → {DEPLOYMENT_PROOF.broadcastDnsIp}</dd>
              <dt>Broadcast Jitter</dt>
              <dd className="mono">Poisson delay {DEPLOYMENT_PROOF.broadcastDelayMs} ms before eth_sendRawTransaction</dd>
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

      {/* Live On-Chain Deployments & Transactions */}
      <section className="panel" aria-labelledby="onchain-proof-heading">
        <div className="panel-header">
          <div>
            <h2 id="onchain-proof-heading" className="panel-title">
              Live Dual-Chain On-Chain Proof — <code>DeadropEnvelope.sol</code>
            </h2>
            <p className="panel-subtitle">
              Deployed and exercised over live Nym mixnet on BNB Chain testnets using Read Context (nonce/gas) → Offline Signing → Broadcast Context (distinct exit node &amp; DoH operator). Commit hashes bind the salted exit identities on-chain without exposing raw client IPs.
            </p>
          </div>
          <span className="badge badge--spend">Deployer: {DEPLOYMENT_PROOF.deployer.slice(0, 10)}…</span>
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
                <th>Contract / Tx Hash</th>
                <th>Block</th>
                <th>Gas Used</th>
                <th>Verification</th>
              </tr>
            </thead>
            <tbody>
              {DEPLOYMENT_PROOF.rows.map((row) => (
                <tr key={row.txHash}>
                  <td>
                    <span className={`badge ${row.chainId === 97 ? 'badge--deposit' : 'badge--spend'}`}>
                      {row.chainLabel}
                    </span>
                  </td>
                  <td className="mono">{row.action}</td>
                  <td className="mono">
                    <a href={row.explorerUrl} target="_blank" rel="noopener noreferrer">
                      {row.txHash.slice(0, 18)}…{row.txHash.slice(-8)} ↗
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

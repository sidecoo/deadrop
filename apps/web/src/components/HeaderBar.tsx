import type { ContextRole } from '../lib/nym-bridge.ts';

export type PrimarySection = 'live-audit' | 'dual-context' | 'routing-report' | 'visibility-sdk';

export interface ActiveContextBanner {
  isLive: boolean;
  role: ContextRole;
  clientId: string;
  dohOperator: string;
  gateway: string;
  exitIp: string;
  exitNodeLabel: string;
  guardViolations: number;
  observedDirectLeaks: number;
}

interface HeaderBarProps {
  section: PrimarySection;
  onSectionChange: (section: PrimarySection) => void;
  activeContext: ActiveContextBanner;
}

const NAV_ITEMS: ReadonlyArray<{ id: PrimarySection; label: string }> = [
  { id: 'live-audit', label: 'Live Privacy Console' },
  { id: 'dual-context', label: 'Dual-Context & 14 On-Chain Txs' },
  { id: 'routing-report', label: '4-Part Routing Report' },
  { id: 'visibility-sdk', label: 'Threat Model, SDK & Evidence' },
];

export function HeaderBar({ section, onSectionChange, activeContext }: HeaderBarProps) {
  const ribbonClass =
    activeContext.role === 'readonly'
      ? 'context-ribbon context-ribbon--readonly'
      : activeContext.role === 'read'
        ? 'context-ribbon context-ribbon--deposit'
        : 'context-ribbon context-ribbon--spend';

  return (
    <header>
      <div className={ribbonClass} role="status" aria-live="polite">
        <div className="ribbon-group">
          {activeContext.role === 'readonly' ? (
            <span className="badge badge--mainnet">● Mainnet Read-Only · Chain 56 / 204</span>
          ) : activeContext.role === 'read' ? (
            <span className="badge badge--deposit">◆ Read Context · Quad9 Unfiltered</span>
          ) : (
            <span className="badge badge--spend">▲ Broadcast Context · AdGuard Unfiltered</span>
          )}
          <span className="ribbon-kv">
            <span>DoH</span>
            <strong className="mono">{activeContext.dohOperator}</strong>
          </span>
          <span className="ribbon-kv">
            <span>Gateway</span>
            <strong className="mono">{activeContext.gateway}</strong>
          </span>
          <span className="ribbon-kv">
            <span>Exit</span>
            <strong className="mono">
              {activeContext.isLive
                ? `${activeContext.exitIp} (${activeContext.exitNodeLabel})`
                : 'Idle · 0 Packets Sent (Click Run Live Split or Audit)'}
            </strong>
          </span>
        </div>
        <div className="ribbon-group">
          <span className="badge badge--deposit">CSP wss://*:9001 · 0 CDNs</span>
          <span
            className={`badge ${
              activeContext.observedDirectLeaks === 0 ? 'badge--neutral' : 'badge--danger'
            }`}
          >
            Guard: {activeContext.guardViolations} Blocked · {activeContext.observedDirectLeaks} Direct RPCs
          </span>
          <a
            href="https://youtu.be/m35TuQCFzs4"
            target="_blank"
            rel="noopener noreferrer"
            className="badge badge--neutral"
          >
            Demo Video ↗
          </a>
          <a
            href="https://github.com/sidecoo/deadrop"
            target="_blank"
            rel="noopener noreferrer"
            className="badge badge--neutral"
          >
            GitHub ↗
          </a>
        </div>
      </div>

      <div className="topbar">
        <div className="topbar-inner">
          <div className="brand">
            <div className="brand-mark" aria-hidden="true">
              <svg width="20" height="20" viewBox="0 0 20 20" fill="none">
                <rect x="2" y="3" width="6.5" height="14" stroke="#10b981" strokeWidth="1.6" />
                <rect x="11.5" y="3" width="6.5" height="14" stroke="#f59e0b" strokeWidth="1.6" />
                <line x1="10" y1="2" x2="10" y2="18" stroke="#6c7a91" strokeWidth="1" strokeDasharray="2 2" />
              </svg>
            </div>
            <div>
              <h1 className="brand-title">Deadrop</h1>
              <p className="brand-sub">
                Per-Account &amp; Dual-Context Nym Mixnet Privacy for BNB Chain &amp; opBNB
              </p>
            </div>
          </div>

          <div className="btn-row" aria-label="Transport Invariants">
            <span className="badge badge--mainnet">BSC 56 + opBNB 204 Live</span>
            <span className="badge badge--deposit">Cover Traffic ON</span>
            <span className="badge badge--deposit">Poisson ON</span>
            <span className="badge badge--spend">forceTls: true</span>
          </div>
        </div>
      </div>

      <nav className="primary-nav" aria-label="Primary sections">
        <div className="primary-nav-inner">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              className="nav-link"
              aria-current={section === item.id ? 'page' : undefined}
              onClick={() => onSectionChange(item.id)}
            >
              {item.label}
            </button>
          ))}
        </div>
      </nav>
    </header>
  );
}

import { useEffect, useMemo, useState } from 'react';
import { HeaderBar, type ActiveContextBanner, type PrimarySection } from './components/HeaderBar.tsx';
import { LiveAuditPanel } from './components/LiveAuditPanel.tsx';
import { DualContextPanel } from './components/DualContextPanel.tsx';
import { RoutingReportPanel } from './components/RoutingReportPanel.tsx';
import { VisibilitySdkPanel } from './components/VisibilitySdkPanel.tsx';
import {
  armBrowserLeakGuard,
  collectBrowserResourceLedger,
  disarmBrowserLeakGuard,
  type BrowserResourceLedger,
  type GuardViolation,
  type LiveBrowserAuditResult,
} from './lib/nym-bridge.ts';
import { installFormValidationA11y } from './lib/form-a11y.ts';
import { DEPLOYMENT_PROOF } from './data/captures.ts';

export function App() {
  const [section, setSection] = useState<PrimarySection>('live-audit');
  const [inspectedRole, setInspectedRole] = useState<'read' | 'broadcast'>('read');
  const [liveAudit, setLiveAudit] = useState<LiveBrowserAuditResult | null>(null);
  const [guardViolations, setGuardViolations] = useState<GuardViolation[]>([]);
  const [resourceLedger, setResourceLedger] = useState<BrowserResourceLedger>(() =>
    collectBrowserResourceLedger(),
  );

  useEffect(() => {
    armBrowserLeakGuard((v) => {
      setGuardViolations((prev) => [...prev, v]);
    });
    const cleanupForms = installFormValidationA11y(document);
    setResourceLedger(collectBrowserResourceLedger());
    return () => {
      disarmBrowserLeakGuard();
      cleanupForms();
    };
  }, []);

  const activeContext: ActiveContextBanner = useMemo(() => {
    const observedDirectLeaks = resourceLedger.directExternalCount;
    if (liveAudit) {
      return {
        isLive: true,
        role: liveAudit.role,
        clientId: liveAudit.clientId,
        dohOperator: liveAudit.privacyConfig.dohOperator,
        gateway:
          liveAudit.verifiedGatewayCount > 0
            ? `${liveAudit.verifiedGatewayCount} pinned :9001 gateways`
            : liveAudit.exit.hostname
              ? `${liveAudit.exit.hostname}:9001`
              : 'verified :9001',
        exitIp: liveAudit.exit.ip,
        exitNodeLabel:
          liveAudit.exit.nodeId !== undefined
            ? `nym-node #${liveAudit.exit.nodeId} (${liveAudit.exit.location ?? '?'})`
            : 'verified',
        guardViolations: guardViolations.length,
        observedDirectLeaks,
      };
    }
    if (inspectedRole === 'broadcast') {
      return {
        isLive: false,
        role: 'broadcast',
        clientId: 'deadrop-broadcast-idle',
        dohOperator: DEPLOYMENT_PROOF.broadcastDoh,
        gateway: 'idle (0 packets)',
        exitIp: 'Idle · 0 Packets Sent',
        exitNodeLabel: 'Click Run Live Split or Audit',
        guardViolations: guardViolations.length,
        observedDirectLeaks,
      };
    }
    return {
      isLive: false,
      role: 'read',
      clientId: 'deadrop-read-idle',
      dohOperator: DEPLOYMENT_PROOF.readDoh,
      gateway: 'idle (0 packets)',
      exitIp: 'Idle · 0 Packets Sent',
      exitNodeLabel: 'Click Run Live Split or Audit',
      guardViolations: guardViolations.length,
      observedDirectLeaks,
    };
  }, [liveAudit, inspectedRole, guardViolations.length, resourceLedger.directExternalCount]);

  return (
    <div className="app-shell">
      <HeaderBar section={section} onSectionChange={setSection} activeContext={activeContext} />

      <main className="main-content">
        <section className="hero-card" aria-label="Product overview">
          <h2 className="hero-headline">
            Your RPC knows which wallets are yours. Deadrop makes each one a stranger.
          </h2>
          <p className="hero-lead">
            Standard wallets — and even a single Nym tunnel — send every address through one IP, letting RPCs cluster your accounts. Deadrop gives each wallet its own isolated Nym exit (<code>/24</code> &amp; <code>node_id</code>) and splits balance reads from transaction broadcasts across separate Nym exits, separate DNS resolvers, and disjoint BNB Chain RPC providers — in your browser, local wallet proxy, <code>deadrop wrap</code>, or zero-internet container.
          </p>
          <div className="btn-row">
            <span className="badge badge--mainnet">
              {DEPLOYMENT_PROOF.totalOnChainTxs} Live Txs (BSC 56 + opBNB 204 Mainnet)
            </span>
            <span className="badge badge--deposit">ERC-8004 #426304 · 4-Lane USDT (US/UA/FI/NL)</span>
            <span className="badge badge--spend">1-RTT Single-Account Multicall3</span>
            <span className="badge badge--neutral">16×4 Airlock + Blackhole Recovery</span>
          </div>
          <div className="hero-proof-strip" aria-label="Independent upstream verification and five-dimension isolation summary">
            <a
              href="https://github.com/nymtech/nym/issues/7548#issuecomment-8214881641"
              target="_blank"
              rel="noopener noreferrer"
              className="badge badge--deposit"
            >
              nymtech/nym#7548 · @apeirs 10/10 Independent Repro ↗
            </a>
            <span className="badge badge--spend">
              5-Dim Isolation: Read ≠ Broadcast · IP · /24 · node_id · Dual Non-CF DoH
            </span>
            <span className="badge badge--mainnet">2048B Padding + Poisson Anti-TRAP</span>
            <span className="badge badge--neutral">0-Telemetry CSP + deadrop wrap / airlock</span>
          </div>
        </section>

        {section === 'live-audit' && (
          <LiveAuditPanel
            onAuditComplete={(res) => {
              setLiveAudit(res);
              setResourceLedger(collectBrowserResourceLedger());
            }}
            onLedgerChange={setResourceLedger}
          />
        )}
        {section === 'dual-context' && (
          <DualContextPanel activeRole={inspectedRole} onSelectRole={setInspectedRole} />
        )}
        {section === 'routing-report' && <RoutingReportPanel />}
        {section === 'visibility-sdk' && <VisibilitySdkPanel />}
      </main>

      <footer className="app-footer">
        <div className="app-footer-inner">
          <span>
            Deadrop · Network Privacy for BNB Chain &amp; opBNB Wallets, Apps &amp; Agents ·{' '}
            <a href="https://youtu.be/JQ-FSk4iGnQ" target="_blank" rel="noopener noreferrer">
              Demo Video ↗
            </a>{' '}
            ·{' '}
            <a href="https://github.com/sidecoo/deadrop" target="_blank" rel="noopener noreferrer">
              github.com/sidecoo/deadrop
            </a>
          </span>
          <span className="mono">
            Read DoH=9.9.9.10 · Broadcast DoH=94.140.14.140 · CSP=wss://*:9001 · 0 External Assets
          </span>
        </div>
      </footer>
    </div>
  );
}

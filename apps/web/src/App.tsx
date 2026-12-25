import { useEffect, useMemo, useState } from 'react';
import { HeaderBar, type ActiveContextBanner, type PrimarySection } from './components/HeaderBar.tsx';
import { LiveAuditPanel } from './components/LiveAuditPanel.tsx';
import { DualContextPanel } from './components/DualContextPanel.tsx';
import { RoutingReportPanel } from './components/RoutingReportPanel.tsx';
import { VisibilitySdkPanel } from './components/VisibilitySdkPanel.tsx';
import {
  armBrowserLeakGuard,
  disarmBrowserLeakGuard,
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

  useEffect(() => {
    armBrowserLeakGuard((v) => {
      setGuardViolations((prev) => [...prev, v]);
    });
    const cleanupForms = installFormValidationA11y(document);
    return () => {
      disarmBrowserLeakGuard();
      cleanupForms();
    };
  }, []);

  const activeContext: ActiveContextBanner = useMemo(() => {
    if (liveAudit) {
      return {
        isLive: true,
        role: liveAudit.role,
        clientId: liveAudit.clientId,
        dohOperator: liveAudit.privacyConfig.dohOperator,
        gateway: 'nym-gateway:9001',
        exitIp: liveAudit.exit.ip,
        exitNodeLabel: liveAudit.exit.nodeId !== undefined ? `nym-node #${liveAudit.exit.nodeId}` : 'verified',
        guardViolations: guardViolations.length,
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
        exitNodeLabel: 'Click Run Live Audit',
        guardViolations: guardViolations.length,
      };
    }
    return {
      isLive: false,
      role: 'read',
      clientId: 'deadrop-read-idle',
      dohOperator: DEPLOYMENT_PROOF.readDoh,
      gateway: 'idle (0 packets)',
      exitIp: 'Idle · 0 Packets Sent',
      exitNodeLabel: 'Click Run Live Audit',
      guardViolations: guardViolations.length,
    };
  }, [liveAudit, inspectedRole, guardViolations.length]);

  return (
    <div className="app-shell">
      <HeaderBar section={section} onSectionChange={setSection} activeContext={activeContext} />

      <main className="main-content">
        <section className="hero-card" aria-label="Product overview">
          <h2 className="hero-headline">
            When you check your balance and when you send a transaction, the network sees two strangers.
          </h2>
          <p className="hero-lead">
            Wallets normally send balance lookups and signed transactions from the same IP, DNS resolver, and RPC server. Deadrop splits reads and broadcasts across separate Nym mixnet exits, separate DNS operators, and separate BNB Chain RPCs — in your browser, local wallet proxy, or zero-internet container.
          </p>
          <div className="btn-row">
            <span className="badge badge--deposit">0 Direct RPCs</span>
            <span className="badge badge--deposit">BSC &amp; opBNB Live</span>
            <span className="badge badge--spend">Reload-Free Exit Hot-Swap</span>
            <span className="badge badge--neutral">16-Vector Airlock Verified</span>
          </div>
        </section>

        {section === 'live-audit' && <LiveAuditPanel onAuditComplete={setLiveAudit} />}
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

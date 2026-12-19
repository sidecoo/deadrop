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
        role: 'broadcast',
        clientId: 'deadrop-broadcast-isolated',
        dohOperator: DEPLOYMENT_PROOF.broadcastDoh,
        gateway: 'nym-gateway:9001',
        exitIp: DEPLOYMENT_PROOF.broadcastDeployExit.ip,
        exitNodeLabel: `nym-node #${DEPLOYMENT_PROOF.broadcastDeployExit.nodeId}`,
        guardViolations: guardViolations.length,
      };
    }
    return {
      role: 'read',
      clientId: 'deadrop-read-isolated',
      dohOperator: DEPLOYMENT_PROOF.readDoh,
      gateway: 'nym-gateway:9001',
      exitIp: DEPLOYMENT_PROOF.readExit.ip,
      exitNodeLabel: `nym-node #${DEPLOYMENT_PROOF.readExit.nodeId}`,
      guardViolations: guardViolations.length,
    };
  }, [liveAudit, inspectedRole, guardViolations.length]);

  return (
    <div className="app-shell">
      <HeaderBar section={section} onSectionChange={setSection} activeContext={activeContext} />

      <main className="main-content">
        <div className="mode-banner mode-banner--testnet" role="note">
          <span>
            <strong>Deadrop · Nym Mixnet Network Privacy for BNB Chain:</strong> Dual-Context Read (Quad9 Unfiltered <code>9.9.9.10</code>) vs Broadcast (AdGuard Unfiltered <code>94.140.14.140</code>) isolation, Tri-Transport (<code>mixFetch</code> + <code>mixDNS</code> + <code>MixWebSocket</code>), and zero external assets on load.
          </span>
          <span className="badge badge--deposit">Testnet Live · Mainnet Read-Only</span>
        </div>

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
            Deadrop · Dual-Context Nym Mixnet Transport for BNB Chain &amp; opBNB ·{' '}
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

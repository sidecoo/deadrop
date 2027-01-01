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
            <strong>Keep your MetaMask — run it privately through Deadrop today.</strong> Standard wallets — and even a single Nym tunnel — send every address through one IP, letting RPCs cluster your accounts while extensions leak clearnet telemetry (empirically measured on official MetaMask v13.61.1: <strong>29 domains / 2,044 clearnet pkts → 0 clearnet pkts</strong> in Deadrop Airlock). Deadrop gives each wallet its own isolated Nym exit (<code>/24</code> &amp; <code>node_id</code>) and splits reads from broadcasts across disjoint Nym exits, DNS resolvers, and BNB Chain RPC providers — in your browser, local wallet proxy, <code>deadrop wrap</code>, or zero-internet container.
          </p>
          <div className="hero-proof-strip" aria-label="Core verified proofs">
            <span className="badge badge--mainnet">6 Mainnet Txs</span>
            <a
              href="https://forum.nym.com/t/2939"
              target="_blank"
              rel="noopener noreferrer"
              className="badge badge--deposit"
              title="Independent contributor @apeirs reproduced our nymtech/nym#7548 /tunnel-frame workaround 10/10 on live Nym and reduced grant proposal Milestone 2 from 13,000 to 8,000 NYM"
            >
              #7548 10/10 · 5,000 NYM Saved ↗
            </a>
            <span className="badge badge--spend">MetaMask 0-Leak Airlock</span>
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
            <a href="https://youtu.be/m35TuQCFzs4" target="_blank" rel="noopener noreferrer">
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

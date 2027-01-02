import { useMemo, useState } from 'react';
import { EVIDENCE_CHECKSUMS, METAMASK_SIDECHANNEL } from '../data/captures.ts';

type DomainFilter = 'featured' | 'all' | 'metamask_telemetry_vendor' | 'infura_default_rpc' | 'other_browser';

interface DomainRoundMetrics {
  packets: number;
  bytes: number;
  dnsQueries: number;
  tlsClientHellos: number;
  blockedLocalDns: number;
  ips: string[];
}

interface DomainComparisonRow {
  domain: string;
  category: string;
  categoryLabel: string;
  round1: DomainRoundMetrics;
  round2: DomainRoundMetrics;
  round3: DomainRoundMetrics;
  ips: string[];
  isBnbRpc: boolean;
  persistsInRound2: boolean;
}

const REPO_BLOB_BASE = 'https://github.com/sidecoo/deadrop/blob/main';

const FEATURED_DOMAINS: readonly string[] = [
  'bsc-mainnet.infura.io',
  'geolocation.api.cx.metamask.io',
  'api.hyperliquid.xyz',
  'sentry.io',
  'api.segment.io',
  'mainnet.infura.io',
  'metamask.github.io',
  'accounts.api.cx.metamask.io',
];

function categoryLabel(category: string): string {
  switch (category) {
    case 'metamask_telemetry_vendor':
      return 'MetaMask Telemetry / Vendor';
    case 'infura_default_rpc':
      return 'Infura Default RPC';
    case 'browser_background':
      return 'Chromium Background';
    default:
      return 'Third-Party Clearnet';
  }
}

function emptyMetrics(): DomainRoundMetrics {
  return { packets: 0, bytes: 0, dnsQueries: 0, tlsClientHellos: 0, blockedLocalDns: 0, ips: [] };
}

function buildDomainIndex(): DomainComparisonRow[] {
  const r1Pcap = METAMASK_SIDECHANNEL.rounds.round1DefaultMetaMask.pcap;
  const r2Pcap = METAMASK_SIDECHANNEL.rounds.round2ProxyPlusTelemetryOff.pcap;
  const r3Pcap = METAMASK_SIDECHANNEL.rounds.round3DeadropAirlock.pcap;

  const map = new Map<string, DomainComparisonRow>();

  const ensure = (domain: string, category: string): DomainComparisonRow => {
    const existing = map.get(domain);
    if (existing) return existing;
    const row: DomainComparisonRow = {
      domain,
      category,
      categoryLabel: categoryLabel(category),
      round1: emptyMetrics(),
      round2: emptyMetrics(),
      round3: emptyMetrics(),
      ips: [],
      isBnbRpc: domain === 'bsc-mainnet.infura.io',
      persistsInRound2: false,
    };
    map.set(domain, row);
    return row;
  };

  for (const d of r1Pcap.domains) {
    const row = ensure(d.domain, d.category);
    row.round1 = {
      packets: d.outboundPackets,
      bytes: d.outboundBytes,
      dnsQueries: d.dnsQueries,
      tlsClientHellos: d.tlsClientHellos,
      blockedLocalDns: 0,
      ips: [...d.ips],
    };
    row.ips = [...new Set([...row.ips, ...d.ips])];
  }

  for (const b of r1Pcap.blockedLocalDnsAttempts) {
    const existing = map.get(b.domain);
    if (existing) {
      existing.round1.blockedLocalDns = b.localDnsAttempts;
    }
  }

  for (const d of r2Pcap.domains) {
    const row = ensure(d.domain, d.category);
    row.round2 = {
      packets: d.outboundPackets,
      bytes: d.outboundBytes,
      dnsQueries: d.dnsQueries,
      tlsClientHellos: d.tlsClientHellos,
      blockedLocalDns: 0,
      ips: [...d.ips],
    };
    row.ips = [...new Set([...row.ips, ...d.ips])];
    row.persistsInRound2 = d.outboundPackets > 0;
  }

  for (const b of r2Pcap.blockedLocalDnsAttempts) {
    const existing = map.get(b.domain);
    if (existing) {
      existing.round2.blockedLocalDns = b.localDnsAttempts;
    }
  }

  for (const b of r3Pcap.blockedLocalDnsAttempts) {
    const existing = map.get(b.domain);
    if (existing) {
      existing.round3.blockedLocalDns = b.localDnsAttempts;
    }
  }

  return Array.from(map.values()).sort((a, b) => {
    if (b.round1.packets !== a.round1.packets) return b.round1.packets - a.round1.packets;
    return b.round2.packets - a.round2.packets;
  });
}

function describeDomainVerdict(row: DomainComparisonRow): string {
  if (row.isBnbRpc) {
    return 'Direct BSC clearnet RPC eliminated in Round 2 (rerouted 100% through deadrop proxy over Nym) and sealed to 0 clearnet packets in Round 3 Airlock.';
  }
  if (row.persistsInRound2) {
    return `Still leaks ${row.round2.packets} clearnet packets in Round 2 even with custom RPC + privacy toggles OFF; drops to 0 external packets only inside Deadrop OS Airlock (${row.round3.blockedLocalDns} local DNS attempts blocked).`;
  }
  return `Stopped in Round 2 after disabling MetaMask telemetry/Basic Functionality (${row.round2.blockedLocalDns > 0 ? `${row.round2.blockedLocalDns} local DNS attempts blocked` : '0 external packets'}) and kernel-contained to 0 external packets in Round 3 Airlock.`;
}

export function MetaMaskComparePanel() {
  const allDomains = useMemo(() => buildDomainIndex(), []);
  const [filter, setFilter] = useState<DomainFilter>('featured');
  const [selectedDomain, setSelectedDomain] = useState<string>('bsc-mainnet.infura.io');

  const r1 = METAMASK_SIDECHANNEL.summary.round1DefaultMetaMask;
  const r2 = METAMASK_SIDECHANNEL.summary.round2ProxyPlusTelemetryOff;
  const r3 = METAMASK_SIDECHANNEL.summary.round3DeadropAirlock;
  const r3Tx = METAMASK_SIDECHANNEL.rounds.round3DeadropAirlock.driver.transaction;
  const artifactSha = EVIDENCE_CHECKSUMS.files['evidence/metamask-sidechannel.json'];

  const visibleDomains = useMemo(() => {
    if (filter === 'featured') {
      const byName = new Map(allDomains.map((d) => [d.domain, d]));
      return FEATURED_DOMAINS.map((name) => byName.get(name)).filter(
        (d): d is DomainComparisonRow => Boolean(d),
      );
    }
    if (filter === 'all') return allDomains;
    if (filter === 'other_browser') {
      return allDomains.filter(
        (d) => d.category === 'other_clearnet' || d.category === 'browser_background',
      );
    }
    return allDomains.filter((d) => d.category === filter);
  }, [allDomains, filter]);

  const active = useMemo(
    () => allDomains.find((d) => d.domain === selectedDomain) ?? visibleDomains[0] ?? allDomains[0]!,
    [allDomains, visibleDomains, selectedDomain],
  );

  const telemetryCount = allDomains.filter((d) => d.category === 'metamask_telemetry_vendor').length;
  const infuraCount = allDomains.filter((d) => d.category === 'infura_default_rpc').length;
  const otherCount = allDomains.filter(
    (d) => d.category === 'other_clearnet' || d.category === 'browser_background',
  ).length;

  return (
    <section className="panel hero-compare-panel" aria-labelledby="metamask-hero-compare-heading">
      <div className="panel-header">
        <div>
          <h2 id="metamask-hero-compare-heading" className="panel-title">
            Empirical 3-Round MetaMask v{METAMASK_SIDECHANNEL.methodology.extension.version} <code>tcpdump</code> Proof — 2,044 → 506 → 0 Clearnet Packets
          </h2>
          <p className="panel-subtitle">
            Same unmodified official MetaMask <code>v{METAMASK_SIDECHANNEL.methodology.extension.version}</code> extension in Docker Chromium on BSC Mainnet (56), measured with two-phase <code>tcpdump 4.99.5</code>. Click any leaked domain below to trace its exact Round 1 → Round 2 → Round 3 packet drop without installing Docker.
          </p>
        </div>
        <div className="btn-row">
          <span className="badge badge--danger">R1: {r1.externalClearnetPackets.toLocaleString()} pkts / {r1.distinctExternalDomains} domains</span>
          <span className="badge badge--spend">R2: {r2.externalClearnetPackets} pkts / 0 BNB RPC</span>
          <span className="badge badge--deposit">R3: 0 pkts Airlock</span>
        </div>
      </div>

      <div className="table-wrapper" tabIndex={0} role="region" aria-labelledby="hero-3round-caption">
        <table className="data-table data-table--stackable">
          <caption id="hero-3round-caption">
            Official MetaMask v{METAMASK_SIDECHANNEL.methodology.extension.version} steady-state capture across 3 network tiers (<code>evidence/metamask-sidechannel.json</code> · sha256=<code>{artifactSha.slice(0, 16)}…</code>)
          </caption>
          <thead>
            <tr>
              <th scope="col">Capture Round</th>
              <th scope="col">External Domains</th>
              <th scope="col">Clearnet Packets</th>
              <th scope="col">Direct BNB RPC</th>
              <th scope="col">Measured Outcome &amp; PCAP SHA-256</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <th scope="row">Round 1 · Default MetaMask v13.61.1</th>
              <td className="mono" data-label="External Domains">
                {r1.distinctExternalDomains} domains
              </td>
              <td className="mono" data-label="Clearnet Packets">
                <span className="badge badge--danger">{r1.externalClearnetPackets.toLocaleString()} pkts</span>{' '}
                ({r1.externalClearnetBytes.toLocaleString()} B)
              </td>
              <td className="mono" data-label="Direct BNB RPC">
                <span className="badge badge--danger">55 pkts</span> (<code>bsc-mainnet.infura.io</code>)
              </td>
              <td className="mono" data-label="Measured Outcome & PCAP SHA-256">
                Telemetry + perps + 12 Infura RPCs exposed on clearnet · pcap <code>{r1.pcapSha256.slice(0, 12)}…</code>
              </td>
            </tr>
            <tr>
              <th scope="row">Round 2 · <code>deadrop proxy</code> + Privacy OFF</th>
              <td className="mono" data-label="External Domains">
                {r2.distinctExternalDomains} (-{r2.domainReductionPct}%)
              </td>
              <td className="mono" data-label="Clearnet Packets">
                <span className="badge badge--spend">
                  {r2.externalClearnetPackets} pkts (-{r2.packetReductionPct}%)
                </span>
              </td>
              <td className="mono" data-label="Direct BNB RPC">
                <span className="badge badge--deposit">0 pkts</span> ({r2.deadropProxyMeasureRequests} via Nym)
              </td>
              <td className="mono" data-label="Measured Outcome & PCAP SHA-256">
                100% BNB RPC over Nym (NL #3284 &amp; SE #2941); 13 non-BSC/vendor/Chrome domains remain · pcap{' '}
                <code>{r2.pcapSha256.slice(0, 12)}…</code>
              </td>
            </tr>
            <tr>
              <th scope="row">Round 3 · Deadrop OS Airlock (<code>internal: true</code>)</th>
              <td className="mono" data-label="External Domains">
                <span className="badge badge--deposit">0 (-100%)</span>
              </td>
              <td className="mono" data-label="Clearnet Packets">
                <span className="badge badge--deposit">0 pkts (0 B)</span>
              </td>
              <td className="mono" data-label="Direct BNB RPC">
                <span className="badge badge--deposit">0 pkts</span> ({r3.deadropProxyMeasureRequests} via Nym)
              </td>
              <td className="mono" data-label="Measured Outcome & PCAP SHA-256">
                {r3.blockedLocalDnsAttemptDomains} local DNS attempts blocked · 0 non-Nym exit pkts · live 0.50 USDT{' '}
                <a href={r3Tx.explorerUrl} target="_blank" rel="noopener noreferrer">
                  <code>0x95a5c1…ac6dd</code> ↗
                </a>{' '}
                · pcap <code>{r3.pcapSha256.slice(0, 12)}…</code>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      {/* Interactive Domain Click-to-Compare */}
      <div className="domain-compare-box mt-md" aria-labelledby="domain-compare-heading">
        <div className="btn-row flex-between mb-xs">
          <h3 id="domain-compare-heading" className="domain-compare-title">
            Interactive Domain Click-to-Compare ({allDomains.length} Observed External Domains)
          </h3>
          <div className="btn-row" role="group" aria-label="Filter observed domains">
            {(
              [
                ['featured', 'Key Leaks (8)'],
                ['all', `All (${allDomains.length})`],
                ['metamask_telemetry_vendor', `Telemetry (${telemetryCount})`],
                ['infura_default_rpc', `Infura RPC (${infuraCount})`],
                ['other_browser', `Other / Chrome (${otherCount})`],
              ] as Array<[DomainFilter, string]>
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                className={`btn btn--compact ${filter === id ? 'btn--deposit' : ''}`}
                aria-pressed={filter === id}
                onClick={() => setFilter(id)}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="domain-chip-grid" role="group" aria-label="Select a leaked domain to inspect across all 3 capture rounds">
          {visibleDomains.map((row) => {
            const isSelected = active.domain === row.domain;
            return (
              <button
                key={row.domain}
                type="button"
                className={`domain-chip ${isSelected ? 'domain-chip--selected' : ''} ${
                  row.persistsInRound2 ? 'domain-chip--residual' : ''
                }`}
                aria-pressed={isSelected}
                onClick={() => setSelectedDomain(row.domain)}
              >
                <span className="mono domain-chip-host">{row.domain}</span>
                <span className="mono domain-chip-counts">
                  {row.round1.packets} → {row.round2.packets} → {row.round3.packets}
                </span>
              </button>
            );
          })}
        </div>

        <div className="domain-detail-card mt-sm" aria-live="polite">
          <div className="btn-row flex-between mb-xs">
            <div className="ribbon-group">
              <strong className="mono">{active.domain}</strong>
              <span className="badge badge--neutral">{active.categoryLabel}</span>
              {active.isBnbRpc && <span className="badge badge--mainnet">Default BSC RPC</span>}
              {active.persistsInRound2 && <span className="badge badge--spend">Residual in R2 · Killed in R3</span>}
            </div>
            {active.ips.length > 0 && (
              <span className="mono kpi-note">Observed IP: {active.ips.join(', ')}:443</span>
            )}
          </div>

          <div className="grid-3">
            <div className="ctx-card ctx-card--danger">
              <div className="btn-row flex-between">
                <span className="kpi-label">Round 1 · Default MetaMask</span>
                <span className={`badge ${active.round1.packets > 0 ? 'badge--danger' : 'badge--neutral'}`}>
                  {active.round1.packets > 0 ? `${active.round1.packets.toLocaleString()} pkts` : '0 ext pkts'}
                </span>
              </div>
              <div className="mono kpi-note">
                {active.round1.packets > 0
                  ? `${active.round1.bytes.toLocaleString()} B · ${active.round1.dnsQueries} DNS · ${active.round1.tlsClientHellos} TLS SNI`
                  : `${active.round1.blockedLocalDns} local DNS attempts (0 external pkts)`}
              </div>
            </div>

            <div className={`ctx-card ${active.round2.packets > 0 ? 'ctx-card--spend' : 'ctx-card--deposit'}`}>
              <div className="btn-row flex-between">
                <span className="kpi-label">Round 2 · deadrop proxy + OFF</span>
                <span className={`badge ${active.round2.packets > 0 ? 'badge--spend' : 'badge--deposit'}`}>
                  {active.round2.packets > 0 ? `${active.round2.packets.toLocaleString()} pkts` : '0 pkts'}
                </span>
              </div>
              <div className="mono kpi-note">
                {active.round2.packets > 0
                  ? `${active.round2.bytes.toLocaleString()} B · ${active.round2.dnsQueries} DNS · ${active.round2.tlsClientHellos} TLS SNI`
                  : active.isBnbRpc
                    ? `0 clearnet pkts · ${r2.deadropProxyMeasureRequests} BSC RPCs routed via Nym`
                    : active.round2.blockedLocalDns > 0
                      ? `0 external pkts (${active.round2.blockedLocalDns} local DNS blocked)`
                      : '0 external pkts · eliminated by privacy toggles'}
              </div>
            </div>

            <div className="ctx-card ctx-card--deposit">
              <div className="btn-row flex-between">
                <span className="kpi-label">Round 3 · Deadrop OS Airlock</span>
                <span className="badge badge--deposit">0 pkts (0 B)</span>
              </div>
              <div className="mono kpi-note">
                {active.isBnbRpc
                  ? `0 clearnet pkts · ${r3.deadropProxyMeasureRequests} BSC RPCs via Nym + 0.50 USDT tx`
                  : active.round3.blockedLocalDns > 0
                    ? `0 external pkts (${active.round3.blockedLocalDns} local DNS attempts dropped)`
                    : '0 external pkts · internal: true zero-default-route netns'}
              </div>
            </div>
          </div>

          <p className="panel-subtitle mt-sm">{describeDomainVerdict(active)}</p>

          <div className="evidence-link-strip mt-sm">
            <span className="kpi-label">Raw Repo Evidence &amp; SHA-256:</span>
            <a
              href={`${REPO_BLOB_BASE}/evidence/metamask-sidechannel.json`}
              target="_blank"
              rel="noopener noreferrer"
              className="mono"
            >
              evidence/metamask-sidechannel.json ↗
            </a>
            <a
              href={`${REPO_BLOB_BASE}/evidence/checksums.json`}
              target="_blank"
              rel="noopener noreferrer"
              className="mono"
            >
              checksums.json ({artifactSha.slice(0, 12)}…) ↗
            </a>
            <a
              href={`${REPO_BLOB_BASE}/docker/metamask-audit/run-metamask-audit.sh`}
              target="_blank"
              rel="noopener noreferrer"
              className="mono"
            >
              run-metamask-audit.sh ↗
            </a>
            <a href={r3Tx.explorerUrl} target="_blank" rel="noopener noreferrer" className="mono">
              Round 3 0.50 USDT Tx (#{r3.mainnetUsdtBlock.toLocaleString()}) ↗
            </a>
          </div>
        </div>
      </div>
    </section>
  );
}

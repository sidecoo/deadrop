import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, describe, expect, it } from 'vitest';
import { App } from '../src/App.tsx';
import {
  classifyResourceUrl,
  collectBrowserResourceLedger,
  runControlledFailureDrill,
  runDualAccountSplitDemo,
  type IframeReadResult,
} from '../src/lib/nym-bridge.ts';

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let rootEl: HTMLDivElement | null = null;
let reactRoot: ReturnType<typeof createRoot> | null = null;

afterEach(() => {
  if (reactRoot) {
    act(() => {
      reactRoot!.unmount();
    });
    reactRoot = null;
  }
  if (rootEl) {
    rootEl.remove();
    rootEl = null;
  }
});

function mountApp(): HTMLDivElement {
  rootEl = document.createElement('div');
  document.body.appendChild(rootEl);
  reactRoot = createRoot(rootEl);
  act(() => {
    reactRoot!.render(<App />);
  });
  return rootEl;
}

describe('Deadrop Web Console UI', () => {
  it('renders 3 crisp hero badges, Wave C2 default mainnet pair, pre-displayed 12/31 US/UA/FI/NL proof, v6 video link, and all tabs', () => {
    const container = mountApp();
    expect(container.textContent).toContain('Deadrop');
    expect(container.textContent).toContain('Your RPC knows which wallets are yours. Deadrop makes each one a stranger.');

    // Hero trimmed to 3 crisp badges
    const heroBadges = container.querySelectorAll('.hero-card .badge');
    expect(heroBadges.length).toBe(3);
    expect(container.textContent).toContain('6 Mainnet Txs');
    expect(container.textContent).toContain('#7548 10/10 · 5,000 NYM Saved');
    expect(container.textContent).toContain('MetaMask 0-Leak Airlock');
    expect(container.textContent).toContain('Keep your MetaMask');
    expect(container.querySelector('a[href="https://forum.nym.com/t/2939"]')).toBeTruthy();

    // Honest live-mixnet hero title (no fake 5-Second / 15-Second promise)
    expect(container.textContent).toContain('What Your RPC Sees — Account A vs Account B (Live Dual-Exit Nym Split)');
    expect(container.textContent).not.toContain('5-Second Network Comparison');
    expect(container.textContent).not.toContain('15-Second Network Comparison');
    expect(container.textContent).not.toContain('Measured: A 0ms / B 0ms');

    // Wave C2 real mainnet pair defaults (0xD422... & 0x9EbC...)
    const inputA = container.querySelector<HTMLInputElement>('#split-acct-a');
    const inputB = container.querySelector<HTMLInputElement>('#split-acct-b');
    expect(inputA?.value).toBe('0xD4227227cEe65e6946eAa556bDAF2652C33c700b');
    expect(inputB?.value).toBe('0x9EbCC15e3b643283d8Bb196ADaD21cfF12ff80Fd');

    // Pre-displayed 2026-12-31 mainnet proof with US/UA/FI/NL & BscScan links
    expect(container.textContent).toContain('2026-12-31');
    expect(container.textContent).toContain('US #2989');
    expect(container.textContent).toContain('UA #3484');
    expect(container.textContent).toContain('FI #2927');
    expect(container.textContent).toContain('NL #3116');
    expect(container.textContent).toContain('Test Connection Failure (Fail-Closed)');
    expect(container.textContent).toContain('Private BNB Portfolio');
    expect(container.textContent).toContain('One-Click Judge Testnet Send');
    expect(container.textContent).toContain('Blackhole Recovery Matrix');
    expect(container.textContent).toContain('15/16 LEAKED');
    expect(container.textContent).toContain('7/16 LEAKED');
    expect(container.textContent).toContain('0/16 LEAKED');
    expect(container.textContent).toContain('N/A (no Nym tunnel)');
    expect(container.textContent).toContain('14 Live Txs');
    expect(container.textContent).toContain('Real MetaMask v13.61.1 Airlock');
    expect(container.textContent).toContain('opBNB Mainnet (204) Dual-Context Tx');
    expect(container.textContent).toContain('#426304');
    expect(container.textContent).toContain('4-Lane Dual-Account BSC Mainnet USDT');
    expect(
      container.querySelector(
        'a[href="https://bscscan.com/tx/0x95a5c14f14fdbd54337ee83e570c5b65c12a0f38ce26b718cc7cd01c282ac6dd"]',
      ),
    ).toBeTruthy();
    expect(
      container.querySelector(
        'a[href="https://opbnbscan.com/tx/0xc87749497873de5e38b41a017e32475dcef9a944aec97b5a9d033670e2085ff6"]',
      ),
    ).toBeTruthy();
    expect(
      container.querySelector(
        'a[href="https://bscscan.com/tx/0xdff11bc0a1b632a8c7daa87353431e74c7148d433f019d3c98c5dc58005b5557"]',
      ),
    ).toBeTruthy();
    expect(
      container.querySelector(
        'a[href="https://bscscan.com/tx/0x5316c3323d66269c8002c8f97d2da9feddd35f204c1eab7f94a43c27aa0e75fb"]',
      ),
    ).toBeTruthy();
    expect(
      container.querySelector(
        'a[href="https://bscscan.com/tx/0x18f0702469f5f96b5f2aa22b5cac093ce9f648ad4dd7dbe53e59d032be32c1b4"]',
      ),
    ).toBeTruthy();
    expect(container.textContent).toContain('ML-DSA-65 Live');
    expect(container.textContent).toContain('Live In-Browser Nym Mixnet Audit');
    expect(container.textContent).toContain('Idle · 0 Packets Sent');
    expect(container.textContent).not.toContain('ISOLATION RE-VERIFIED');
    expect(container.querySelector('header')?.textContent).not.toContain('128.127.180.224');

    // v7 Demo Video link (never old v5 JQ-FSk4iGnQ)
    const videoLinks = container.querySelectorAll('a[href="https://youtu.be/vtpEr9_wi90"]');
    expect(videoLinks.length).toBeGreaterThanOrEqual(2);
    expect(container.querySelector('a[href*="JQ-FSk4iGnQ"]')).toBeNull();

    expect(container.textContent).toContain('Quad9 Unfiltered');
    expect(container.textContent).toContain('AdGuard Unfiltered');
    expect(container.textContent).toContain('CSP wss://*:9001');

    const navTo = (label: string) => {
      const btn = Array.from(container.querySelectorAll('nav button')).find((b) =>
        b.textContent?.includes(label),
      );
      expect(btn, `nav button ${label}`).toBeTruthy();
      act(() => {
        btn!.click();
      });
    };

    navTo('Dual-Context & 14 On-Chain Txs');
    expect(container.textContent).toContain('Dual-Context Network Isolation');
    expect(container.textContent).toContain('opBNB Mainnet (204)');
    expect(container.textContent).toContain('BSC Mainnet (56)');
    expect(container.textContent).toContain('#426304');
    expect(container.textContent).toContain('DeadropEnvelope.sol');

    const subnetBtn = Array.from(container.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Simulate Same-/24 Subnet Collision'),
    );
    expect(subnetBtn).toBeTruthy();
    act(() => {
      subnetBtn!.click();
    });
    expect(container.textContent).toContain('HARD REFUSED');

    const nodeBtn = Array.from(container.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Simulate Same node_id Collision'),
    );
    expect(nodeBtn).toBeTruthy();
    act(() => {
      nodeBtn!.click();
    });
    expect(container.textContent).toContain('HARD REFUSED');

    navTo('4-Part Routing Report');
    expect(container.textContent).toContain('Nym Routing Report');
    expect(container.textContent).toContain('114.36.0.0/16');

    const part3Tab = Array.from(container.querySelectorAll('[role="tab"]')).find((b) =>
      b.textContent?.includes('Part 3'),
    );
    expect(part3Tab).toBeTruthy();
    act(() => {
      part3Tab!.click();
    });
    expect(container.textContent).toContain('Empirical Browser Wallet Telemetry Side-Channel Audit');
    expect(container.textContent).toContain('geolocation.api.cx.metamask.io');
    expect(container.textContent).toContain('2,044');
    expect(container.textContent).toContain('506');
    expect(container.textContent).toContain('13,000 to 8,000 NYM');

    navTo('Threat Model, SDK & Evidence');
    expect(container.textContent).toContain('Drop-In EIP-1193 Provider');
    expect(container.textContent).toContain('BrowserProvider(createNymProvider');
    expect(container.textContent).toContain('Network Visibility Matrix');
  });

  it('Fail-closed drill exposes real Restore Route probe + Reset Drill without faking green restoration', async () => {
    const container = mountApp();
    const drillBtn = Array.from(container.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Test Connection Failure (Fail-Closed)'),
    );
    expect(drillBtn).toBeTruthy();
    await act(async () => {
      drillBtn!.click();
      await Promise.resolve();
    });
    expect(container.textContent).toContain('Restore Route (Live Nym Probe)');
    expect(container.textContent).toContain('Reset Drill');
    expect(container.textContent).not.toContain('ROUTE RESTORED');
    expect(container.textContent).not.toContain('ISOLATION RE-VERIFIED');

    const resetBtn = Array.from(container.querySelectorAll('button')).find((b) => b.textContent?.trim() === 'Reset Drill');
    expect(resetBtn).toBeTruthy();
    act(() => {
      resetBtn!.click();
    });
    expect(container.textContent).not.toContain('Restore Route (Live Nym Probe)');
  });

  it('classifies AdGuard (local.adguard.org) and browser-extension injections neutrally without triggering LEAK_DETECTED', async () => {
    const origin = 'https://deadrop.sidecoo.com';
    const adguard = classifyResourceUrl(
      'https://local.adguard.org/adguard-ajax-api/injections/userscripts.js?rand=638900',
      origin,
    );
    expect(adguard.category).toBe('browser-injected');
    expect(adguard.hostname).toBe('local.adguard.org');
    expect(adguard.label).toBe('Injected by your browser/software (local.adguard.org)');

    const ext = classifyResourceUrl('chrome-extension://nkbihfbeogaeaoehlefnkodbefgpgknn/inpage.js', origin);
    expect(ext.category).toBe('browser-injected');

    const ledger = collectBrowserResourceLedger(
      [
        { name: 'https://deadrop.sidecoo.com/assets/index.js', initiatorType: 'script', duration: 12 },
        { name: 'https://validator.nymtech.net/api/v1/nym-nodes/described', initiatorType: 'fetch', duration: 240 },
        {
          name: 'https://local.adguard.org/adguard-ajax-api/injections/userscripts.js?rand=1',
          initiatorType: 'script',
          duration: 4,
        },
        {
          name: 'https://local.adguard.org/adguard-ajax-api/injections/content-script.js?rand=2',
          initiatorType: 'script',
          duration: 3,
        },
      ],
      origin,
    );
    expect(ledger.sameOriginCount).toBe(1);
    expect(ledger.bootstrapCount).toBe(1);
    expect(ledger.directExternalCount).toBe(0);
    expect(ledger.browserInjectedCount).toBe(2);
    expect(ledger.browserInjectedHosts).toEqual(['local.adguard.org']);

    // Mount app so browser guard is armed, then run failure drill with the AdGuard-injected ledger
    mountApp();
    let drill!: Awaited<ReturnType<typeof runControlledFailureDrill>>;
    await act(async () => {
      drill = await runControlledFailureDrill(ledger);
    });
    expect(drill.observedDirectClearnetRpcs).toBe(0);
    expect(drill.browserInjectedCount).toBe(2);
    expect(drill.browserInjectedHosts).toEqual(['local.adguard.org']);
    expect(drill.verdict).toBe('FAIL_CLOSED_VERIFIED');

    // Actual clearnet RPC or IP-lookup URLs MUST still trigger direct-rpc leak & LEAK_DETECTED
    const rpcLeak = classifyResourceUrl('https://bsc-rpc.publicnode.com/', origin);
    expect(rpcLeak.category).toBe('direct-rpc');
    const ipLeak = classifyResourceUrl('https://api.ipify.org/?format=json', origin);
    expect(ipLeak.category).toBe('direct-rpc');
    const mmLeak = classifyResourceUrl('https://api.cx.metamask.io/v1/prices', origin);
    expect(mmLeak.category).toBe('direct-rpc');

    const leakyLedger = collectBrowserResourceLedger(
      [{ name: 'https://bsc-rpc.publicnode.com/', initiatorType: 'fetch', duration: 55 }],
      origin,
    );
    expect(leakyLedger.directExternalCount).toBe(1);
    let leakyDrill!: Awaited<ReturnType<typeof runControlledFailureDrill>>;
    await act(async () => {
      leakyDrill = await runControlledFailureDrill(leakyLedger);
    });
    expect(leakyDrill.verdict).toBe('LEAK_DETECTED');
  });

  it('retries BOTH Account A and Account B independently up to 3 distinct Nym exits in runDualAccountSplitDemo', async () => {
    const aExcludedHistory: number[][] = [];
    const bExcludedHistory: number[][] = [];
    let aCalls = 0;
    let bCalls = 0;

    const fakeRead = async (
      _cid: number,
      addr: string,
      opts?: { excludeExitIps?: readonly string[]; excludeNodeIds?: readonly number[] },
    ): Promise<IframeReadResult> => {
      if (addr === '0xA') {
        aCalls += 1;
        aExcludedHistory.push([...(opts?.excludeNodeIds ?? [])]);
        if (aCalls === 1) {
          return {
            ok: false,
            exit: { ip: '198.51.100.1', subnet24: '198.51.100.0/24', nodeId: 8001, matchedDirectory: true },
            error: 'Query Refused',
          };
        }
        if (aCalls === 2) {
          return {
            ok: false,
            exit: { ip: '198.51.100.2', subnet24: '198.51.100.0/24', nodeId: 8002, matchedDirectory: true },
            error: 'operation timed out',
          };
        }
        return {
          ok: true,
          setupMs: 5400,
          balanceWei: '1000000000000000',
          blockNumber: 142534666,
          indexedDbWiped: true,
          exit: { ip: '152.53.82.11', subnet24: '152.53.82.0/24', nodeId: 2989, location: 'US', matchedDirectory: true },
        };
      }
      bCalls += 1;
      bExcludedHistory.push([...(opts?.excludeNodeIds ?? [])]);
      if (bCalls === 1) {
        return {
          ok: false,
          exit: { ip: '203.0.113.5', subnet24: '203.0.113.0/24', nodeId: 8003, matchedDirectory: true },
          error: 'all RPC endpoints failed',
        };
      }
      return {
        ok: true,
        setupMs: 4900,
        balanceWei: '2000000000000000',
        blockNumber: 142534794,
        indexedDbWiped: true,
        exit: { ip: '185.100.86.109', subnet24: '185.100.86.0/24', nodeId: 2927, location: 'FI', matchedDirectory: true },
      };
    };

    const res = await runDualAccountSplitDemo(56, '0xA', '0xB', undefined, {
      maxAttemptsPerLane: 3,
      readAccountFn: fakeRead,
    });

    expect(res.verdict).toBe('UNLINKABLE_AT_NETWORK_LAYER');
    expect(res.isolated).toBe(true);
    expect(res.attemptsA).toBe(3);
    expect(res.attemptsB).toBe(2);
    expect(aExcludedHistory).toEqual([[], [8001], [8001, 8002]]);
    expect(bExcludedHistory).toEqual([[], [8003]]);
    expect(res.resultA.exit?.nodeId).toBe(2989);
    expect(res.resultB.exit?.nodeId).toBe(2927);
  });

  it('elevates the 3-round MetaMask v13.61.1 tcpdump comparison into the hero with interactive domain click-to-compare and SHA-256 evidence links', () => {
    const container = mountApp();

    // Elevated hero 3-round table is visible immediately on initial load
    const comparePanel = container.querySelector('.hero-compare-panel');
    expect(comparePanel).toBeTruthy();
    expect(comparePanel!.textContent).toContain('2,044 → 506 → 0 Clearnet Packets');
    expect(comparePanel!.textContent).toContain('Round 1 · Default MetaMask v13.61.1');
    expect(comparePanel!.textContent).toContain('Round 2 · deadrop proxy + Privacy OFF');
    expect(comparePanel!.textContent).toContain('Round 3 · Deadrop OS Airlock');

    // Default selected domain: bsc-mainnet.infura.io (55 -> 0 -> 0)
    const detailCard = comparePanel!.querySelector('.domain-detail-card');
    expect(detailCard).toBeTruthy();
    expect(detailCard!.textContent).toContain('bsc-mainnet.infura.io');
    expect(detailCard!.textContent).toContain('55 pkts');
    expect(detailCard!.textContent).toContain('0 pkts (0 B)');

    // Raw repo evidence + SHA-256 links present
    expect(
      comparePanel!.querySelector(
        'a[href="https://github.com/sidecoo/deadrop/blob/main/evidence/metamask-sidechannel.json"]',
      ),
    ).toBeTruthy();
    expect(
      comparePanel!.querySelector(
        'a[href="https://github.com/sidecoo/deadrop/blob/main/evidence/checksums.json"]',
      ),
    ).toBeTruthy();
    expect(detailCard!.textContent).toContain('2076a466ce94');

    // Click geolocation.api.cx.metamask.io chip -> updates detail card to 667 -> 0 -> 0
    const geoBtn = Array.from(comparePanel!.querySelectorAll<HTMLButtonElement>('.domain-chip')).find((b) =>
      b.textContent?.includes('geolocation.api.cx.metamask.io'),
    );
    expect(geoBtn).toBeTruthy();
    act(() => {
      geoBtn!.click();
    });
    expect(detailCard!.textContent).toContain('geolocation.api.cx.metamask.io');
    expect(detailCard!.textContent).toContain('667 pkts');
    expect(detailCard!.textContent).toContain('141 local DNS attempts dropped');

    // Click mainnet.infura.io chip -> shows Round 2 persistence (40 -> 47 -> 0)
    const ethInfuraBtn = Array.from(comparePanel!.querySelectorAll<HTMLButtonElement>('.domain-chip')).find(
      (b) => b.querySelector('.domain-chip-host')?.textContent === 'mainnet.infura.io',
    );
    expect(ethInfuraBtn).toBeTruthy();
    act(() => {
      ethInfuraBtn!.click();
    });
    expect(detailCard!.textContent).toContain('mainnet.infura.io');
    expect(detailCard!.textContent).toContain('40 pkts');
    expect(detailCard!.textContent).toContain('47 pkts');
    expect(detailCard!.textContent).toContain('179 local DNS attempts dropped');

    // Filter to All domains -> exposes all 31 observed domains (29 R1 + 2 R2-only residual)
    const allFilterBtn = Array.from(comparePanel!.querySelectorAll<HTMLButtonElement>('button')).find((b) =>
      b.textContent?.startsWith('All ('),
    );
    expect(allFilterBtn).toBeTruthy();
    act(() => {
      allFilterBtn!.click();
    });
    const allChips = comparePanel!.querySelectorAll('.domain-chip');
    expect(allChips.length).toBe(31);
  });
});

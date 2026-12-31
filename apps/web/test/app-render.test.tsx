import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, describe, expect, it } from 'vitest';
import { App } from '../src/App.tsx';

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
  it('renders Live Privacy Console, 3-Column RPC Split, 1-RTT Multicall3, Dual-Context 13 Txs (incl. opBNB 204, ERC-8004 #426304, 4-Lane USDT), 4-Part Routing Report, and SDK tabs', () => {
    const container = mountApp();
    expect(container.textContent).toContain('Deadrop');
    expect(container.textContent).toContain('Your RPC knows which wallets are yours. Deadrop makes each one a stranger.');
    expect(container.textContent).toContain('What Your RPC Sees');
    expect(container.textContent).toContain('Test Connection Failure (Fail-Closed)');
    expect(container.textContent).toContain('Private BNB Portfolio');
    expect(container.textContent).toContain('One-Click Judge Testnet Send');
    expect(container.textContent).toContain('Blackhole Recovery Matrix');
    expect(container.textContent).toContain('15/16 LEAKED');
    expect(container.textContent).toContain('7/16 LEAKED');
    expect(container.textContent).toContain('0/16 LEAKED');
    expect(container.textContent).toContain('N/A (no Nym tunnel)');
    expect(container.textContent).toContain('13 Live Txs');
    expect(container.textContent).toContain('opBNB Mainnet (204) Dual-Context Tx');
    expect(container.textContent).toContain('#426304');
    expect(container.textContent).toContain('4-Lane Dual-Account BSC Mainnet USDT');
    expect(container.textContent).toContain('US #2989');
    expect(container.textContent).toContain('UA #3484');
    expect(container.textContent).toContain('FI #2927');
    expect(container.textContent).toContain('NL #3116');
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
    expect(container.querySelector('a[href="https://youtu.be/JQ-FSk4iGnQ"]')).toBeTruthy();
    expect(container.textContent).toContain('Quad9 Unfiltered');
    expect(container.textContent).toContain('AdGuard Unfiltered');
    expect(container.textContent).toContain('CSP wss://*:9001');
    expect(container.textContent).toContain('@apeirs 10/10 Independent Repro');
    expect(container.textContent).toContain('5-Dim Isolation');
    expect(container.textContent).toContain('2048B Padding + Poisson Anti-TRAP');

    const navTo = (label: string) => {
      const btn = Array.from(container.querySelectorAll('nav button')).find((b) =>
        b.textContent?.includes(label),
      );
      expect(btn, `nav button ${label}`).toBeTruthy();
      act(() => {
        btn!.click();
      });
    };

    navTo('Dual-Context & 13 On-Chain Txs');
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
    expect(container.textContent).toContain('Browser Wallet Telemetry Side-Channel Audit');
    expect(container.textContent).toContain('api.cx.metamask.io');
    expect(container.textContent).toContain('deadrop airlock');
    expect(container.textContent).toContain('deadrop wrap');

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
});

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
  it('renders Live Browser Nym Audit, Dual-Context Proof, 4-Part Routing Report, and Threat Model / SDK tabs', () => {
    const container = mountApp();
    expect(container.textContent).toContain('Deadrop');
    expect(container.textContent).toContain('When you check your balance and when you send a transaction, the network sees two strangers.');
    expect(container.textContent).toContain('Escape Control Matrix');
    expect(container.textContent).toContain('8 Live Txs');
    expect(container.textContent).toContain('ML-DSA-65 Live');
    expect(container.textContent).toContain('Live In-Browser Nym Mixnet Audit');
    expect(container.textContent).toContain('Idle · 0 Packets Sent (Click Run Live Audit)');
    expect(container.querySelector('header')?.textContent).not.toContain('128.127.180.224');
    expect(container.querySelector('a[href="https://youtu.be/ixIzvJrNHV0"]')).toBeTruthy();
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

    navTo('Dual-Context & On-Chain Proof');
    expect(container.textContent).toContain('Dual-Context Network Isolation');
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

    navTo('Threat Model, SDK & Evidence');
    expect(container.textContent).toContain('Drop-In EIP-1193 Provider');
    expect(container.textContent).toContain('BrowserProvider(createNymProvider');
    expect(container.textContent).toContain('Network Visibility Matrix');
  });
});

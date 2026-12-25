import { makeDecider } from './guard-common.ts';
import type { Guard, GuardOptions } from './guard-common.ts';

export interface BrowserGuardOptions extends GuardOptions {
  /** The global to guard. Default `globalThis`; tests pass a fake. */
  target?: Record<string, any>;
  /** Allow requests to the page's own origin (same-origin static assets). */
  allowSameOrigin?: boolean;
  /** Optional observer invoked when a Worker is instantiated (logged, never blocked so legitimate Workers run under CSP). */
  onWorkerCreated?: (scriptUrl: string) => void;
}

/**
 * Main-thread leak guard for browser runtimes (9-Vector enforcement):
 *   1. `fetch` (uses native `Request.prototype.url` getter to defeat own-property shadowing)
 *   2. `XMLHttpRequest.prototype.open`
 *   3. `WebSocket` (strictly `wss:` to tunnel ports only — blocks wss:443 & plaintext ws://)
 *   4. `WebSocket` Trojan `:9001` host pinning via `syncVerifiedGateways()` (blocks unverified :9001 hosts)
 *   5. `EventSource`
 *   6. `navigator.sendBeacon`
 *   7. `RTCPeerConnection` / `webkitRTCPeerConnection` (unconditionally blocked: prevents STUN/ICE real-IP leaks that CSP cannot govern)
 *   8. `WebTransport` (unconditionally blocked: prevents HTTP/3 QUIC bypasses)
 *   9. `SharedWorker` (unconditionally blocked: prevents cross-tab worker egress outside page guard)
 *
 * Dedicated `Worker` instantiations are observed (not blocked) because legitimate app Workers and smolmix-wasm
 * `blob:` Workers inherit the page's strict `Content-Security-Policy` (`connect-src 'self' https://validator.nymtech.net wss://*:9001`).
 */
export function installBrowserGuard(o: BrowserGuardOptions = {}): Guard {
  const g = (o.target ?? globalThis) as Record<string, any>;
  const d = makeDecider(o);
  const restore: (() => void)[] = [];
  const origin = (g.location?.origin as string | undefined) ?? '';

  const requestUrlGetter =
    typeof g.Request === 'function'
      ? Object.getOwnPropertyDescriptor(g.Request.prototype, 'url')?.get
      : undefined;

  const extractHref = (raw: unknown): string => {
    if (typeof raw === 'string') return raw;
    if (raw instanceof URL) return raw.href;
    if (requestUrlGetter && typeof g.Request === 'function' && raw instanceof g.Request) {
      return String(requestUrlGetter.call(raw));
    }
    return String((raw as { url?: string })?.url ?? raw);
  };

  const check = (layer: string, raw: unknown) => {
    const href = extractHref(raw);
    let u: URL;
    try {
      u = new URL(href, g.location?.href ?? 'about:blank');
    } catch {
      d.check(layer, String(href));
      return;
    }
    if (u.protocol === 'blob:' || u.protocol === 'data:') return;
    if (o.allowSameOrigin && origin && u.origin === origin) return;
    d.check(layer, u.hostname, u.port ? Number(u.port) : u.protocol === 'https:' || u.protocol === 'wss:' ? 443 : 80, {
      protocol: u.protocol,
    });
  };

  const patch = (obj: Record<string, any> | undefined, key: string, make: (orig: any) => any) => {
    if (!obj || typeof obj[key] === 'undefined') return;
    const orig = obj[key];
    obj[key] = make(orig);
    restore.push(() => void (obj[key] = orig));
  };

  patch(g, 'fetch', (orig) => async function (this: unknown, input: unknown, init?: unknown) {
    check('fetch', input);
    return orig.call(this, input, init);
  });
  patch(
    g.XMLHttpRequest?.prototype,
    'open',
    (orig) =>
      function (this: unknown, method: string, url: unknown, ...rest: unknown[]) {
        check('XMLHttpRequest', url);
        return orig.call(this, method, url, ...rest);
      },
  );
  for (const name of ['WebSocket', 'EventSource']) {
    patch(
      g,
      name,
      (Orig) =>
        new Proxy(Orig, {
          construct(target, args, nt) {
            check(name, args[0]);
            return Reflect.construct(target, args, nt);
          },
        }),
    );
  }
  patch(g.navigator, 'sendBeacon', (orig) => function (this: unknown, url: unknown, data?: unknown) {
    check('sendBeacon', url);
    return orig.call(this, url, data);
  });

  // Unconditionally block WebRTC (STUN/ICE leaks real IP outside CSP), WebTransport (HTTP/3 QUIC),
  // and SharedWorker (cross-tab worker egress outside this page's guard realm).
  for (const name of ['RTCPeerConnection', 'webkitRTCPeerConnection', 'WebTransport', 'SharedWorker']) {
    patch(
      g,
      name,
      (Orig) =>
        new Proxy(Orig, {
          construct(_target, args) {
            d.check(name, String(args[0] ?? name), 0);
            throw new Error(`blocked ${name}`);
          },
        }),
    );
  }

  // Observe Worker creation without blocking (CSP governs Worker egress).
  if (typeof g.Worker === 'function') {
    patch(
      g,
      'Worker',
      (Orig) =>
        new Proxy(Orig, {
          construct(target, args, nt) {
            o.onWorkerCreated?.(String(args[0] ?? ''));
            return Reflect.construct(target, args, nt);
          },
        }),
    );
  }

  return {
    violations: d.violations,
    seal: d.seal,
    open: d.open,
    allowTunnelHost: d.allowTunnelHost,
    syncVerifiedGateways: d.syncVerifiedGateways,
    uninstall: () => {
      for (const r of restore.reverse()) r();
      restore.length = 0;
    },
  };
}

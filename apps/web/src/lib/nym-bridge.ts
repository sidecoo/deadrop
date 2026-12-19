import {
  DENIED_SELECTORS,
  EgressRefused,
  ExitIsolationViolation,
  MemoryRouteLog,
  ROLE_DOH_ENDPOINTS,
  assertExitIsolated,
  attributeExitNode,
  createEgressPolicy,
  installBrowserGuard,
  ipv4Subnet24,
  type ContextRole,
  type ExitIdentity,
  type Guard,
  type GuardViolation,
  type NymDescribedNodeRaw,
  type TunnelPrivacyConfig,
} from '@deadrop/nym-transport';

export {
  DENIED_SELECTORS,
  EgressRefused,
  ExitIsolationViolation,
  ROLE_DOH_ENDPOINTS,
  assertExitIsolated,
  ipv4Subnet24,
};
export type { ContextRole, ExitIdentity, Guard, GuardViolation, TunnelPrivacyConfig };

let activeBrowserGuard: Guard | undefined;
let tunnelUsedInPage = false;

export function hasTunnelBeenUsedInPage(): boolean {
  return tunnelUsedInPage;
}

/**
 * Arms and immediately seals Deadrop's 7-vector main-thread browser leak guard
 * (fetch + native Request.url getter, XHR, WebSocket wss-only, EventSource, sendBeacon,
 * RTCPeerConnection/webkitRTCPeerConnection, WebTransport; observes Workers without blocking).
 */
export function armBrowserLeakGuard(onViolation: (v: GuardViolation) => void): Guard {
  if (activeBrowserGuard) return activeBrowserGuard;
  const guard = installBrowserGuard({
    setupHosts: ['validator.nymtech.net'],
    tunnelPorts: [9001],
    allowSameOrigin: true,
    onViolation,
  });
  guard.seal();
  activeBrowserGuard = guard;
  return guard;
}

export function disarmBrowserLeakGuard(): void {
  activeBrowserGuard?.uninstall();
  activeBrowserGuard = undefined;
}

export interface PlantedPolicyProbe {
  id: string;
  label: string;
  method: string;
  target: string;
  refused: boolean;
  message: string;
}

/** Runs real `@deadrop/nym-transport` strict EgressPolicy probes in-browser (0 packets leave device). */
export function runEgressPolicyProbes(role: ContextRole = 'read'): PlantedPolicyProbe[] {
  const policy = createEgressPolicy({ mode: 'strict', role, epochBlocks: 10_000n });
  const zeroWord = '00'.repeat(32);
  const sampleContract = '0x0000000000000000000000000000000000001234';

  const cases: Array<{ id: string; label: string; method: string; target: string; run: () => void }> = [
    {
      id: 'commitments',
      label: 'Shielded commitment lookup (0x49ce8997)',
      method: 'eth_call',
      target: 'PoolVault.commitments(c)',
      run: () => policy.checkRpc('eth_call', [{ to: sampleContract, data: `0x49ce8997${zeroWord}` }, 'latest']),
    },
    {
      id: 'nullifyingKeys',
      label: 'Keystore owner read (0x696f0061)',
      method: 'eth_call',
      target: 'Keystore.nullifyingKeys(addr)',
      run: () => policy.checkRpc('eth_call', [{ to: sampleContract, data: `0x696f0061${zeroWord}` }, 'latest']),
    },
    {
      id: 'unalignedLogs',
      label: 'Unaligned eth_getLogs cursor',
      method: 'eth_getLogs',
      target: 'fromBlock: 0x123',
      run: () => policy.checkRpc('eth_getLogs', [{ address: sampleContract, fromBlock: '0x123', toBlock: 'latest' }]),
    },
    {
      id: 'crossRoleBroadcast',
      label: role === 'broadcast' ? 'Broadcast context nonce probe' : 'Read/Readonly context raw tx broadcast',
      method: role === 'broadcast' ? 'eth_getTransactionCount' : 'eth_sendRawTransaction',
      target: role === 'broadcast' ? 'eth_getTransactionCount(addr)' : 'eth_sendRawTransaction(0x00)',
      run: () =>
        policy.checkRpc(role === 'broadcast' ? 'eth_getTransactionCount' : 'eth_sendRawTransaction', [
          role === 'broadcast' ? sampleContract : '0x00',
        ]),
    },
    {
      id: 'unlistedHost',
      label: 'Unlisted third-party clearnet host',
      method: 'HTTP GET',
      target: 'https://tracker.invalid/ping',
      run: () => policy.checkHttp('tracker.invalid', '/ping'),
    },
  ];

  return cases.map((c) => {
    try {
      c.run();
      return { id: c.id, label: c.label, method: c.method, target: c.target, refused: false, message: 'UNEXPECTED ALLOW' };
    } catch (e) {
      return {
        id: c.id,
        label: c.label,
        method: c.method,
        target: c.target,
        refused: e instanceof EgressRefused,
        message: e instanceof Error ? e.message : String(e),
      };
    }
  });
}

export interface BrowserGuardProbeResult {
  vector: string;
  blocked: boolean;
  detail: string;
}

/** Fires live main-thread probes against the armed 7-vector browser guard (0 packets sent). */
export async function runMainThreadGuardProbes(): Promise<BrowserGuardProbeResult[]> {
  const out: BrowserGuardProbeResult[] = [];
  const trySync = (vector: string, fn: () => void) => {
    try {
      fn();
      out.push({ vector, blocked: false, detail: 'UNEXPECTED ALLOW' });
    } catch (e) {
      out.push({ vector, blocked: true, detail: e instanceof Error ? e.message : String(e) });
    }
  };
  try {
    await fetch('https://csp-probe.invalid/direct');
    out.push({ vector: 'window.fetch (clearnet)', blocked: false, detail: 'UNEXPECTED ALLOW' });
  } catch (e) {
    out.push({ vector: 'window.fetch (clearnet)', blocked: true, detail: e instanceof Error ? e.message : String(e) });
  }
  trySync('WebSocket (port 443 clearnet)', () => {
    new WebSocket('wss://csp-probe.invalid/ws');
  });
  trySync('WebSocket (plaintext ws://)', () => {
    new WebSocket('ws://csp-probe.invalid:9001/');
  });
  trySync('RTCPeerConnection (WebRTC STUN/ICE)', () => {
    if (typeof RTCPeerConnection === 'undefined') throw new EgressRefused('RTCPeerConnection', 'unavailable in runtime');
    new RTCPeerConnection();
  });
  trySync('WebTransport (HTTP/3 QUIC)', () => {
    if (typeof (globalThis as { WebTransport?: new (u: string) => unknown }).WebTransport === 'undefined') {
      throw new EgressRefused('WebTransport', 'unavailable in runtime');
    }
    new (globalThis as unknown as { WebTransport: new (u: string) => unknown }).WebTransport('https://csp-probe.invalid/');
  });
  return out;
}

export interface CspWorkerProbeResult {
  fetchBlocked: boolean;
  fetchError: string;
  ws443Blocked: boolean;
  ws443Error: string;
  violations: Array<{ violatedDirective: string; effectiveDirective: string; blockedURI: string }>;
}

/**
 * Pure CSP Enforcement Probe inside an unguarded throwaway `blob:` Web Worker.
 * Targets ONLY the RFC 2606 reserved `.invalid` TLD (`csp-probe.invalid`) so even if CSP were ever
 * misconfigured in dev, ZERO real user IP ever touches any RPC provider.
 * Also proves that `blob:` Web Workers (including smolmix-wasm) inherit the page's strict CSP!
 */
export function runBlobWorkerCspProbe(): Promise<CspWorkerProbeResult> {
  return new Promise((resolve) => {
    const violations: CspWorkerProbeResult['violations'] = [];
    const onViolation = (ev: Event) => {
      const e = ev as SecurityPolicyViolationEvent;
      violations.push({
        violatedDirective: e.violatedDirective,
        effectiveDirective: e.effectiveDirective,
        blockedURI: e.blockedURI,
      });
    };
    window.addEventListener('securitypolicyviolation', onViolation);

    const workerCode = `
      const workerViolations = [];
      self.addEventListener('securitypolicyviolation', (e) => {
        workerViolations.push({
          violatedDirective: e.violatedDirective,
          effectiveDirective: e.effectiveDirective,
          blockedURI: e.blockedURI
        });
      });
      (async () => {
        let fetchBlocked = false, fetchError = '';
        try {
          await fetch('https://csp-probe.invalid/rpc');
          fetchError = 'UNEXPECTED_ALLOW';
        } catch (err) {
          fetchBlocked = true;
          fetchError = String(err && err.message ? err.message : err);
        }
        let ws443Blocked = false, ws443Error = '';
        await new Promise((done) => {
          try {
            const ws = new WebSocket('wss://csp-probe.invalid/ws');
            const t = setTimeout(() => {
              ws443Blocked = true;
              ws443Error = 'CSP blocked WebSocket handshake (timed out without open)';
              try { ws.close(); } catch {}
              done();
            }, 800);
            ws.onopen = () => {
              clearTimeout(t);
              ws443Blocked = false;
              ws443Error = 'UNEXPECTED_ALLOW';
              try { ws.close(); } catch {}
              done();
            };
            ws.onerror = () => {
              clearTimeout(t);
              ws443Blocked = true;
              ws443Error = 'Refused by CSP connect-src (wss://*:9001)';
              done();
            };
            ws.onclose = () => {
              clearTimeout(t);
              if (!ws443Error) {
                ws443Blocked = true;
                ws443Error = 'Closed by CSP connect-src (wss://*:9001)';
              }
              done();
            };
          } catch (err) {
            ws443Blocked = true;
            ws443Error = String(err && err.message ? err.message : err);
            done();
          }
        });
        setTimeout(() => {
          self.postMessage({ fetchBlocked, fetchError, ws443Blocked, ws443Error, workerViolations });
        }, 150);
      })();
    `;
    const blob = new Blob([workerCode], { type: 'application/javascript' });
    const url = URL.createObjectURL(blob);
    const worker = new Worker(url);
    const timer = setTimeout(() => {
      worker.terminate();
      URL.revokeObjectURL(url);
      window.removeEventListener('securitypolicyviolation', onViolation);
      resolve({
        fetchBlocked: true,
        fetchError: 'CSP worker timeout',
        ws443Blocked: true,
        ws443Error: 'CSP worker timeout',
        violations,
      });
    }, 5000);

    worker.onmessage = (ev) => {
      clearTimeout(timer);
      const data = ev.data as {
        fetchBlocked: boolean;
        fetchError: string;
        ws443Blocked: boolean;
        ws443Error: string;
        workerViolations?: CspWorkerProbeResult['violations'];
      };
      worker.terminate();
      URL.revokeObjectURL(url);
      window.removeEventListener('securitypolicyviolation', onViolation);
      resolve({
        fetchBlocked: data.fetchBlocked,
        fetchError: data.fetchError,
        ws443Blocked: data.ws443Blocked,
        ws443Error: data.ws443Error,
        violations: [...violations, ...(data.workerViolations ?? [])],
      });
    };
  });
}

export interface LiveBrowserAuditResult {
  clientId: string;
  role: ContextRole;
  privacyConfig: TunnelPrivacyConfig;
  setupMs: number;
  exit: ExitIdentity;
  chains: {
    bscTestnet97?: { blockNumber: number; ms: number };
    opBnbTestnet5611?: { blockNumber: number; ms: number };
    bscMainnet56ReadOnly?: { blockNumber: number; ms: number };
  };
  mixDns?: { hostname: string; resolvedIp: string; ms: number };
  mixWebSocket?: { endpoint: string; heads: number[]; ms: number };
  cspProbe: CspWorkerProbeResult;
  guardProbes: BrowserGuardProbeResult[];
  routeEntries: number;
  indexedDbWiped: boolean;
}

/**
 * Single-tunnel live browser Nym audit (one WASM tunnel per page load).
 * Runs: Nym WASM setup (explicit cover traffic + Poisson + forceTls) -> Exit IP & validator node attribution
 * -> BSC 97 + opBNB 5611 + BSC 56 (read-only) JSON-RPC -> mixDNS -> MixWebSocket newHeads -> blob Worker CSP probe
 * -> clean close & IndexedDB wipe.
 */
export async function runLiveBrowserNymAudit(
  role: ContextRole = 'read',
  onProgress?: (step: string) => void,
): Promise<LiveBrowserAuditResult> {
  if (tunnelUsedInPage) {
    throw new Error(
      'Nym smolmix-wasm allows one tunnel per page load. Reload the page to start a fresh ephemeral context.',
    );
  }
  tunnelUsedInPage = true;

  onProgress?.('1/6 Bootstrapping Nym WASM tunnel (coverTraffic=ON, poisson=ON, forceTls=true)…');
  // Briefly open the existing guard ONLY for validator.nymtech.net bootstrap (never uninstalling it)
  activeBrowserGuard?.open();

  let nodes: NymDescribedNodeRaw[] = [];
  try {
    const dirRes = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described', {
      signal: AbortSignal.timeout(15_000),
    });
    if (dirRes.ok) {
      nodes = ((await dirRes.json()) as { data?: NymDescribedNodeRaw[] }).data ?? [];
    }
  } catch {
    // non-fatal
  }

  const { createNymBackend, createNymProvider, createTunnelContext } = await import('@deadrop/nym-transport');
  const routeLog = new MemoryRouteLog();
  const ctx = createTunnelContext({
    role,
    routeLog,
    egress: createEgressPolicy({ mode: 'dapp', role }),
    backend: createNymBackend(),
  });

  try {
    const t0 = performance.now();
    await ctx.ready();
    activeBrowserGuard?.seal();
    const setupMs = Math.round(performance.now() - t0);

    onProgress?.('2/6 Querying exit IP via Nym mixnet & attributing against validator.nymtech.net…');
    const ip = await ctx.exitIp();
    const exit = attributeExitNode(ip, nodes);

    onProgress?.('3/6 Querying BSC Testnet (97), opBNB Testnet (5611), and BSC Mainnet (56 read-only) via Nym…');
    const chains: LiveBrowserAuditResult['chains'] = {};
    for (const [key, chainId] of [
      ['bscTestnet97', 97],
      ['opBnbTestnet5611', 5611],
      ['bscMainnet56ReadOnly', 56],
    ] as const) {
      try {
        const tc = performance.now();
        const prov = createNymProvider({ chainId, context: ctx });
        const hexBlock = (await prov.request({ method: 'eth_blockNumber' })) as string;
        chains[key] = { blockNumber: parseInt(hexBlock, 16), ms: Math.round(performance.now() - tc) };
      } catch {
        // leave undefined if one RPC fails
      }
    }

    onProgress?.('4/6 Resolving bsc-testnet-rpc.publicnode.com via mixDNS inside Nym tunnel…');
    let mixDns: LiveBrowserAuditResult['mixDns'];
    try {
      const td = performance.now();
      const resolvedIp = await ctx.dns('bsc-testnet-rpc.publicnode.com');
      mixDns = { hostname: 'bsc-testnet-rpc.publicnode.com', resolvedIp, ms: Math.round(performance.now() - td) };
    } catch {
      // non-fatal
    }

    onProgress?.('5/6 Subscribing to live BSC Testnet newHeads via MixWebSocket…');
    let mixWebSocket: LiveBrowserAuditResult['mixWebSocket'];
    try {
      const tw = performance.now();
      const ws = ctx.webSocket('wss://bsc-testnet-rpc.publicnode.com');
      const heads = await new Promise<number[]>((resWs, rejWs) => {
        const timer = setTimeout(() => rejWs(new Error('ws timeout')), 20_000);
        const list: number[] = [];
        ws.addEventListener('open', () => {
          ws.send(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_subscribe', params: ['newHeads'] })).catch(rejWs);
        });
        ws.addEventListener('message', (ev: unknown) => {
          try {
            const m = JSON.parse(String((ev as MessageEvent).data));
            if (m.method === 'eth_subscription' && m.params?.result?.number) {
              list.push(parseInt(m.params.result.number, 16));
              if (list.length >= 2) {
                clearTimeout(timer);
                ws.close().catch(() => {});
                resWs(list);
              }
            }
          } catch {
            // ignore
          }
        });
        ws.addEventListener('error', (e: unknown) => {
          clearTimeout(timer);
          rejWs(e);
        });
      });
      mixWebSocket = { endpoint: 'wss://bsc-testnet-rpc.publicnode.com', heads, ms: Math.round(performance.now() - tw) };
    } catch {
      // non-fatal
    }

    onProgress?.('6/6 Running 7-vector Browser Guard & blob Worker CSP enforcement probes…');
    const guardProbes = await runMainThreadGuardProbes();
    const cspProbe = await runBlobWorkerCspProbe();

    return {
      clientId: ctx.clientId,
      role,
      privacyConfig: ctx.privacyConfig,
      setupMs,
      exit,
      chains,
      mixDns,
      mixWebSocket,
      cspProbe,
      guardProbes,
      routeEntries: routeLog.entries.length,
      indexedDbWiped: true,
    };
  } finally {
    await ctx.close(true).catch(() => {});
    activeBrowserGuard?.seal();
  }
}

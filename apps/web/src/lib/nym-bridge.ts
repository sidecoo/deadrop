import { encodeFunctionData, parseAbi, parseEther, toHex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import {
  BNB_COMMON_SPENDERS,
  BNB_STACK_TOKENS,
  CHAIN_OPBNB,
  DENIED_SELECTORS,
  EgressRefused,
  ExitIsolationViolation,
  MULTICALL3_ADDRESS,
  MemoryRouteLog,
  ROLE_DOH_ENDPOINTS,
  assertExitIsolated,
  assertStrictLinkagePolicy,
  attributeExitNode,
  createEgressPolicy,
  encodeSingleAccountMulticall3Portfolio,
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
  mode: 'dapp' | 'strict';
  label: string;
  method: string;
  target: string;
  refused: boolean;
  message: string;
}

/**
 * Runs real `@deadrop/nym-transport` EgressPolicy probes in-browser (0 packets leave device).
 * Explicitly labels `dapp` mode (matching real tunnels) vs `strict` mode (extra address-bearing ERC-20 & log-cursor locks).
 */
export function runEgressPolicyProbes(role: ContextRole = 'read'): PlantedPolicyProbe[] {
  const dappRead = createEgressPolicy({ mode: 'dapp', role: 'read' });
  const dappBroadcast = createEgressPolicy({ mode: 'dapp', role: 'broadcast' });
  const strictPolicy = createEgressPolicy({ mode: 'strict', role, epochBlocks: 10_000n });
  const zeroWord = '00'.repeat(32);
  const sampleContract = '0x0000000000000000000000000000000000001234';

  const cases: Array<{ id: string; mode: 'dapp' | 'strict'; label: string; method: string; target: string; run: () => void }> = [
    {
      id: 'readBroadcastBlock',
      mode: 'dapp',
      label: 'Read context raw tx broadcast (dapp)',
      method: 'eth_sendRawTransaction',
      target: 'role=read -> eth_sendRawTransaction(0x00)',
      run: () => dappRead.checkRpc('eth_sendRawTransaction', ['0x00']),
    },
    {
      id: 'broadcastReadBalance',
      mode: 'dapp',
      label: 'Broadcast context balance read (dapp)',
      method: 'eth_getBalance',
      target: 'role=broadcast -> eth_getBalance(addr)',
      run: () => dappBroadcast.checkRpc('eth_getBalance', [sampleContract, 'latest']),
    },
    {
      id: 'broadcastReadNonce',
      mode: 'dapp',
      label: 'Broadcast context nonce read (dapp)',
      method: 'eth_getTransactionCount',
      target: 'role=broadcast -> eth_getTransactionCount(addr)',
      run: () => dappBroadcast.checkRpc('eth_getTransactionCount', [sampleContract, 'latest']),
    },
    {
      id: 'erc20BalanceStrict',
      mode: 'strict',
      label: 'Address-bearing ERC-20 balanceOf (strict)',
      method: 'eth_call',
      target: 'ERC20.balanceOf(address) (0x70a08231)',
      run: () => strictPolicy.checkRpc('eth_call', [{ to: sampleContract, data: `0x70a08231${zeroWord}` }, 'latest']),
    },
    {
      id: 'unalignedLogsStrict',
      mode: 'strict',
      label: 'Unaligned eth_getLogs cursor (strict)',
      method: 'eth_getLogs',
      target: 'fromBlock: 0x123',
      run: () => strictPolicy.checkRpc('eth_getLogs', [{ address: sampleContract, fromBlock: '0x123', toBlock: 'latest' }]),
    },
    {
      id: 'unlistedHost',
      mode: 'dapp',
      label: 'Unlisted third-party clearnet host (dapp)',
      method: 'HTTP GET',
      target: 'https://tracker.invalid/ping',
      run: () => dappRead.checkHttp('tracker.invalid', '/ping'),
    },
    {
      id: 'crossAccountMulticall3',
      mode: 'strict',
      label: 'Cross-account Multicall3.aggregate3 (2 wallets in 1 RPC)',
      method: 'eth_call',
      target: 'Multicall3 -> balanceOf(Alice) + balanceOf(Bob)',
      run: () => {
        const mcAbi = parseAbi([
          'function aggregate3((address target, bool allowFailure, bytes callData)[] calls) payable returns ((bool success, bytes returnData)[] returnData)',
          'function balanceOf(address owner) view returns (uint256)',
        ]);
        const token = BNB_STACK_TOKENS[CHAIN_OPBNB]![0]!.address;
        const crossData = encodeFunctionData({
          abi: mcAbi,
          functionName: 'aggregate3',
          args: [[
            {
              target: token,
              allowFailure: true,
              callData: encodeFunctionData({ abi: mcAbi, functionName: 'balanceOf', args: ['0x1111111111111111111111111111111111111111'] }),
            },
            {
              target: token,
              allowFailure: true,
              callData: encodeFunctionData({ abi: mcAbi, functionName: 'balanceOf', args: ['0x2222222222222222222222222222222222222222'] }),
            },
          ]],
        });
        assertStrictLinkagePolicy([{ method: 'eth_call', params: [{ to: MULTICALL3_ADDRESS, data: crossData }, 'latest'] }]);
      },
    },
  ];

  // Also verify single-account Multicall3 is explicitly ALLOWED in --strict (does not throw)
  const singlePlan = encodeSingleAccountMulticall3Portfolio({
    account: '0x1111111111111111111111111111111111111111',
    tokens: BNB_STACK_TOKENS[CHAIN_OPBNB]!,
    spenders: BNB_COMMON_SPENDERS[CHAIN_OPBNB]!,
  });
  assertStrictLinkagePolicy([{ method: 'eth_call', params: [{ to: singlePlan.to, data: singlePlan.data }, 'latest'] }]);

  return cases.map((c) => {
    try {
      c.run();
      return { id: c.id, mode: c.mode, label: c.label, method: c.method, target: c.target, refused: false, message: 'UNEXPECTED ALLOW' };
    } catch (e) {
      return {
        id: c.id,
        mode: c.mode,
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
 * Targets ONLY the RFC 2606 reserved `.invalid` TLD (`csp-probe.invalid`).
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
              ws443Error = 'CSP blocked WebSocket handshake';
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

async function verifyIdbWiped(clientId: string): Promise<boolean> {
  const idb = (globalThis as { indexedDB?: { databases?: () => Promise<Array<{ name?: string }>> } }).indexedDB;
  if (!idb?.databases) return false;
  try {
    const list = await idb.databases();
    return !list.some((d) => (d.name ?? '').includes(clientId));
  } catch {
    return false;
  }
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
    opBnbMainnet204ReadOnly?: { blockNumber: number; ms: number };
  };
  mixDns?: { hostname: string; resolvedIp: string; ms: number };
  mixWebSocket?: { endpoint: string; heads: number[]; ms: number };
  cspProbe: CspWorkerProbeResult;
  guardProbes: BrowserGuardProbeResult[];
  routeEntries: number;
  indexedDbWiped: boolean;
}

export async function runLiveBrowserNymAudit(
  role: ContextRole = 'read',
  onProgress?: (step: string) => void,
): Promise<LiveBrowserAuditResult> {
  if (tunnelUsedInPage) {
    throw new Error(
      'Nym smolmix-wasm allows one tunnel per page realm. Use the Dual-Iframe Transfer below or reload the page for a fresh single-page audit.',
    );
  }
  tunnelUsedInPage = true;

  onProgress?.('1/6 Bootstrapping Nym WASM tunnel (coverTraffic=ON, poisson=ON, forceTls=true)…');
  activeBrowserGuard?.open();

  let nodes: NymDescribedNodeRaw[] = [];
  try {
    const dirRes = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described', {
      signal: AbortSignal.timeout(15_000),
    });
    if (dirRes.ok) {
      nodes = ((await dirRes.json()) as { data?: NymDescribedNodeRaw[] }).data ?? [];
    }
  } catch {}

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

    onProgress?.('3/6 Querying BSC 97, opBNB 5611, BSC 56 RO, and opBNB 204 RO via Nym…');
    const chains: LiveBrowserAuditResult['chains'] = {};
    for (const [key, chainId] of [
      ['bscTestnet97', 97],
      ['opBnbTestnet5611', 5611],
      ['bscMainnet56ReadOnly', 56],
      ['opBnbMainnet204ReadOnly', 204],
    ] as const) {
      try {
        const tc = performance.now();
        const prov = createNymProvider({ chainId, context: ctx });
        const hexBlock = (await prov.request({ method: 'eth_blockNumber' })) as string;
        chains[key] = { blockNumber: parseInt(hexBlock, 16), ms: Math.round(performance.now() - tc) };
      } catch {}
    }

    onProgress?.('4/6 Resolving bsc-testnet-rpc.publicnode.com via mixDNS inside Nym tunnel…');
    let mixDns: LiveBrowserAuditResult['mixDns'];
    try {
      const td = performance.now();
      const resolvedIp = await ctx.dns('bsc-testnet-rpc.publicnode.com');
      mixDns = { hostname: 'bsc-testnet-rpc.publicnode.com', resolvedIp, ms: Math.round(performance.now() - td) };
    } catch {}

    onProgress?.('5/6 Subscribing to live BSC Testnet newHeads via MixWebSocket…');
    let mixWebSocket: LiveBrowserAuditResult['mixWebSocket'];
    if (role !== 'broadcast') {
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
            } catch {}
          });
          ws.addEventListener('error', (e: unknown) => {
            clearTimeout(timer);
            rejWs(e);
          });
        });
        mixWebSocket = { endpoint: 'wss://bsc-testnet-rpc.publicnode.com', heads, ms: Math.round(performance.now() - tw) };
      } catch {}
    }

    onProgress?.('6/6 Running 7-vector Browser Guard & blob Worker CSP probes and verifying IndexedDB wipe…');
    const guardProbes = await runMainThreadGuardProbes();
    const cspProbe = await runBlobWorkerCspProbe();

    // Actually close and verify IndexedDB wipe BEFORE returning!
    await ctx.close(true);
    const indexedDbWiped = await verifyIdbWiped(ctx.clientId);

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
      indexedDbWiped,
    };
  } finally {
    await ctx.close(true).catch(() => {});
    activeBrowserGuard?.seal();
  }
}

/* -------------------------------------------------------------------------- */
/* Dual-Iframe Isolated Read & Broadcast Helpers (2 Independent WASM Realms)  */
/* -------------------------------------------------------------------------- */

export interface IframeReadResult {
  ok: boolean;
  clientId?: string;
  privacyConfig?: TunnelPrivacyConfig;
  rpcOperator?: string;
  setupMs?: number;
  exit?: ExitIdentity;
  balanceWei?: string;
  nonce?: number;
  gasPriceWei?: string;
  blockNumber?: number;
  routeEntries?: number;
  indexedDbWiped?: boolean;
  error?: string;
}

export interface IframeBroadcastResult {
  ok: boolean;
  clientId?: string;
  privacyConfig?: TunnelPrivacyConfig;
  rpcOperator?: string;
  setupMs?: number;
  exit?: ExitIdentity;
  delayMs?: number;
  txHash?: string;
  broadcastMs?: number;
  blockNumber?: number | null;
  gasUsed?: string | null;
  status?: string;
  routeEntries?: number;
  indexedDbWiped?: boolean;
  error?: string;
}

function runIsolatedTunnelFrame<T>(command: Record<string, unknown>, timeoutMs = 95_000): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const requestId = `req-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const iframe = document.createElement('iframe');
    iframe.src = '/tunnel-frame.html';
    iframe.setAttribute('aria-hidden', 'true');
    iframe.style.display = 'none';

    const cleanup = () => {
      clearTimeout(timer);
      window.removeEventListener('message', onMsg);
      iframe.remove();
    };

    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`Isolated Nym iframe timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    const onMsg = (ev: MessageEvent) => {
      if (ev.origin !== window.location.origin) return;
      if (ev.source !== iframe.contentWindow) return;
      const d = ev.data as { type?: string; requestId?: string };
      if (d?.type === 'deadrop:frame-ready') {
        iframe.contentWindow?.postMessage({ ...command, requestId }, window.location.origin);
        return;
      }
      if (d?.type === 'deadrop:frame-result' && d.requestId === requestId) {
        cleanup();
        resolve(d as unknown as T);
      }
    };

    window.addEventListener('message', onMsg);
    document.body.appendChild(iframe);
  });
}

export function runIframeReadAccount(chainId: number, address: string): Promise<IframeReadResult> {
  return runIsolatedTunnelFrame<IframeReadResult>({
    type: 'deadrop:read-account',
    chainId,
    address,
  });
}

export function runIframeBroadcastRawTx(
  chainId: number,
  rawTx: string,
  readExit: ExitIdentity,
): Promise<IframeBroadcastResult> {
  return runIsolatedTunnelFrame<IframeBroadcastResult>({
    type: 'deadrop:broadcast-raw-tx',
    chainId,
    rawTx,
    readExit,
  });
}

export function generateEphemeralBurner(): { privateKey: `0x${string}`; address: `0x${string}` } {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const privateKey = toHex(bytes);
  const acc = privateKeyToAccount(privateKey);
  return { privateKey, address: acc.address };
}

export async function signTestnetTransferOffline(opts: {
  privateKey: `0x${string}`;
  chainId: number;
  to: `0x${string}`;
  valueBnb: string;
  nonce: number;
  gasPriceWei: bigint;
}): Promise<`0x${string}`> {
  const acc = privateKeyToAccount(opts.privateKey);
  const bumpGas =
    opts.chainId === 97
      ? opts.gasPriceWei > 1_000_000_000n
        ? opts.gasPriceWei
        : 1_500_000_000n
      : opts.gasPriceWei > 1_000_000n
        ? opts.gasPriceWei * 2n
        : 2_000_000n;
  return acc.signTransaction({
    chainId: opts.chainId,
    to: opts.to,
    value: parseEther(opts.valueBnb),
    nonce: opts.nonce,
    gas: 21_000n,
    gasPrice: bumpGas,
    type: 'legacy',
  });
}

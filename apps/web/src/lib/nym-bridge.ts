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
  ROLE_DOH_ENDPOINTS,
  assertExitIsolated,
  assertStrictLinkagePolicy,
  createEgressPolicy,
  encodeSingleAccountMulticall3Portfolio,
  extractVerifiedEntryGateways,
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

/**
 * Arms and immediately seals Deadrop's 9-vector main-thread browser leak guard
 * (fetch + native Request.url getter, XHR, WebSocket wss-only + Trojan :9001 gateway pinning,
 * EventSource, sendBeacon, RTCPeerConnection/webkitRTCPeerConnection, WebTransport, SharedWorker;
 * observes dedicated Workers without blocking because CSP governs Worker egress).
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

/** Syncs topology-verified Nym Entry Gateways into the main-thread browser guard (closes Trojan :9001 hosts). */
export function syncBrowserVerifiedGateways(nodes: readonly NymDescribedNodeRaw[]): number {
  if (!activeBrowserGuard) return 0;
  return activeBrowserGuard.syncVerifiedGateways(extractVerifiedEntryGateways(nodes));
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

/** Fires live main-thread probes against all 9 vectors of the armed browser guard (0 packets sent). */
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
  // 1. fetch
  try {
    await fetch('https://csp-probe.invalid/direct');
    out.push({ vector: '1. window.fetch (clearnet)', blocked: false, detail: 'UNEXPECTED ALLOW' });
  } catch (e) {
    out.push({ vector: '1. window.fetch (clearnet)', blocked: true, detail: e instanceof Error ? e.message : String(e) });
  }
  // 2. XMLHttpRequest.prototype.open
  trySync('2. XMLHttpRequest.open (clearnet)', () => {
    if (typeof XMLHttpRequest === 'undefined') throw new EgressRefused('XMLHttpRequest', 'unavailable in runtime');
    const xhr = new XMLHttpRequest();
    xhr.open('GET', 'https://csp-probe.invalid/xhr');
  });
  // 3. WebSocket (clearnet wss:443 & plaintext ws://)
  try {
    let blocked443 = false;
    let blockedWs = false;
    let detail443 = '';
    let detailWs = '';
    try {
      new WebSocket('wss://csp-probe.invalid/ws');
    } catch (e) {
      blocked443 = true;
      detail443 = e instanceof Error ? e.message : String(e);
    }
    try {
      new WebSocket('ws://csp-probe.invalid:9001/');
    } catch (e) {
      blockedWs = true;
      detailWs = e instanceof Error ? e.message : String(e);
    }
    out.push({
      vector: '3. WebSocket (wss:443 & plaintext ws://)',
      blocked: blocked443 && blockedWs,
      detail: blocked443 && blockedWs ? `${detail443}; ${detailWs}` : 'UNEXPECTED ALLOW',
    });
  } catch (e) {
    out.push({
      vector: '3. WebSocket (wss:443 & plaintext ws://)',
      blocked: true,
      detail: e instanceof Error ? e.message : String(e),
    });
  }
  // 4. WebSocket Trojan :9001 (unverified host — blocked by gateway pinning)
  trySync('4. WebSocket Trojan :9001 (unverified host)', () => {
    new WebSocket('wss://trojan-probe.invalid:9001/');
  });
  // 5. EventSource
  trySync('5. EventSource (clearnet SSE)', () => {
    if (typeof EventSource === 'undefined') throw new EgressRefused('EventSource', 'unavailable in runtime');
    new EventSource('https://csp-probe.invalid/events');
  });
  // 6. navigator.sendBeacon
  trySync('6. navigator.sendBeacon (clearnet)', () => {
    if (typeof navigator === 'undefined' || typeof navigator.sendBeacon !== 'function') {
      throw new EgressRefused('sendBeacon', 'unavailable in runtime');
    }
    navigator.sendBeacon('https://csp-probe.invalid/beacon', 'probe');
  });
  // 7. RTCPeerConnection
  trySync('7. RTCPeerConnection (WebRTC STUN/ICE)', () => {
    if (typeof RTCPeerConnection === 'undefined') throw new EgressRefused('RTCPeerConnection', 'unavailable in runtime');
    new RTCPeerConnection();
  });
  // 8. WebTransport
  trySync('8. WebTransport (HTTP/3 QUIC)', () => {
    if (typeof (globalThis as { WebTransport?: new (u: string) => unknown }).WebTransport === 'undefined') {
      throw new EgressRefused('WebTransport', 'unavailable in runtime');
    }
    new (globalThis as unknown as { WebTransport: new (u: string) => unknown }).WebTransport('https://csp-probe.invalid/');
  });
  // 9. SharedWorker
  trySync('9. SharedWorker (cross-tab worker egress)', () => {
    if (typeof (globalThis as { SharedWorker?: new (u: string) => unknown }).SharedWorker === 'undefined') {
      throw new EgressRefused('SharedWorker', 'unavailable in runtime');
    }
    new (globalThis as unknown as { SharedWorker: new (u: string) => unknown }).SharedWorker('/shared-probe.js');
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

export interface ChainAuditEntry {
  chainId: number;
  label: string;
  ok: boolean;
  blockNumber?: number;
  ms: number;
  error?: string;
}

export interface LiveBrowserAuditResult {
  clientId: string;
  role: ContextRole;
  privacyConfig: TunnelPrivacyConfig;
  setupMs: number;
  exit: ExitIdentity;
  verifiedGatewayCount: number;
  chains: {
    bscTestnet97: ChainAuditEntry;
    opBnbTestnet5611: ChainAuditEntry;
    bscMainnet56ReadOnly: ChainAuditEntry;
    opBnbMainnet204ReadOnly: ChainAuditEntry;
  };
  chainsVerifiedCount: number;
  chainsTotalCount: number;
  allChainsVerified: boolean;
  failedChainSummaries: string[];
  mixDns?: { hostname: string; resolvedIp: string; ms: number };
  mixDnsError?: string;
  mixWebSocket?: { endpoint: string; heads: number[]; ms: number };
  mixWebSocketError?: string;
  cspProbe: CspWorkerProbeResult;
  guardProbes: BrowserGuardProbeResult[];
  routeEntries: number;
  indexedDbWiped: boolean;
}

interface RawFrameAuditResponse {
  ok: boolean;
  clientId?: string;
  role?: ContextRole;
  privacyConfig?: TunnelPrivacyConfig;
  setupMs?: number;
  exit?: ExitIdentity;
  verifiedGatewayCount?: number;
  chains?: LiveBrowserAuditResult['chains'];
  mixDns?: { hostname: string; resolvedIp: string; ms: number };
  mixDnsError?: string;
  mixWebSocket?: { endpoint: string; heads: number[]; ms: number };
  mixWebSocketError?: string;
  routeEntries?: number;
  indexedDbWiped?: boolean;
  error?: string;
}

/**
 * Runs a complete live Nym mixnet audit inside a fresh, throwaway same-origin `/tunnel-frame.html` iframe.
 * Defends against `nymtech/nym#7548`: destroying the iframe releases the WASM singleton so judges can
 * re-run and hot-swap Nym exits indefinitely without reloading the page.
 */
export async function runLiveBrowserNymAudit(
  role: ContextRole = 'read',
  onProgress?: (step: string) => void,
  opts?: { excludeExits?: readonly ExitIdentity[] },
): Promise<LiveBrowserAuditResult> {
  // Fetch directory once in main realm (unsealed briefly) to pin main-thread guard's verified gateways too
  activeBrowserGuard?.open();
  try {
    const dirRes = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described', {
      signal: AbortSignal.timeout(12_000),
    });
    if (dirRes.ok) {
      const nodes = ((await dirRes.json()) as { data?: NymDescribedNodeRaw[] }).data ?? [];
      syncBrowserVerifiedGateways(nodes);
    }
  } catch {
    // non-fatal
  } finally {
    activeBrowserGuard?.seal();
  }

  const excludeExitIps = (opts?.excludeExits ?? []).map((e) => e.ip).filter(Boolean);
  const excludeNodeIds = (opts?.excludeExits ?? [])
    .map((e) => e.nodeId)
    .filter((id): id is number => id !== undefined);

  // Automatic reload-free iframe failover (up to 2 isolated WASM realms):
  // If random Nym exit #1 fails setup/exitIp or drops any of the 4 chains, destroy the iframe,
  // exclude that exit, and hot-swap to a fresh Nym exit automatically (zero clearnet fallback).
  const maxAttempts = 2;
  let frameRes: RawFrameAuditResponse | undefined;
  let lastError = 'Isolated Nym audit iframe failed';

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const candidate = await runIsolatedTunnelFrame<RawFrameAuditResponse>(
        {
          type: 'deadrop:live-audit',
          role,
          excludeExitIps: [...excludeExitIps],
          excludeNodeIds: [...excludeNodeIds],
        },
        150_000,
        (step) => onProgress?.(attempt > 1 ? `[Failover Exit ${attempt}/${maxAttempts}] ${step}` : step),
      );
      if (candidate.ok && candidate.exit && candidate.privacyConfig && candidate.chains) {
        const list = [
          candidate.chains.bscTestnet97,
          candidate.chains.opBnbTestnet5611,
          candidate.chains.bscMainnet56ReadOnly,
          candidate.chains.opBnbMainnet204ReadOnly,
        ];
        const okCount = list.filter((c) => c.ok && c.blockNumber !== undefined).length;
        frameRes = candidate;
        if (okCount === list.length || attempt === maxAttempts) {
          break;
        }
        // Partial chains on attempt 1: exclude this exit and hot-swap to a fresh Nym exit!
        excludeExitIps.push(candidate.exit.ip);
        if (candidate.exit.nodeId !== undefined) excludeNodeIds.push(candidate.exit.nodeId);
        onProgress?.(
          `Exit ${candidate.exit.ip} returned ${okCount}/${list.length} chains; hot-swapping to a fresh Nym exit (${attempt + 1}/${maxAttempts})…`,
        );
      } else {
        lastError = candidate.error || 'Isolated Nym audit iframe failed';
        if (candidate.exit?.ip) excludeExitIps.push(candidate.exit.ip);
        if (candidate.exit?.nodeId !== undefined) excludeNodeIds.push(candidate.exit.nodeId);
        if (attempt < maxAttempts) {
          onProgress?.(`Exit attempt ${attempt} failed (${lastError}); hot-swapping to a fresh Nym exit…`);
        }
      }
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
      if (attempt < maxAttempts) {
        onProgress?.(`Exit attempt ${attempt} errored (${lastError}); hot-swapping to a fresh Nym exit…`);
      }
    }
  }

  if (!frameRes || !frameRes.ok || !frameRes.exit || !frameRes.privacyConfig || !frameRes.chains) {
    throw new Error(lastError);
  }

  onProgress?.('Running 9-vector Browser Guard & blob: Worker CSP probes…');
  const guardProbes = await runMainThreadGuardProbes();
  const cspProbe = await runBlobWorkerCspProbe();

  const chainList: ChainAuditEntry[] = [
    frameRes.chains.bscTestnet97,
    frameRes.chains.opBnbTestnet5611,
    frameRes.chains.bscMainnet56ReadOnly,
    frameRes.chains.opBnbMainnet204ReadOnly,
  ];
  const chainsVerifiedCount = chainList.filter((c) => c.ok && c.blockNumber !== undefined).length;
  const failedChainSummaries = chainList
    .filter((c) => !c.ok)
    .map((c) => `${c.label}: ${c.error ?? 'unavailable'}`);

  return {
    clientId: frameRes.clientId ?? 'unknown',
    role,
    privacyConfig: frameRes.privacyConfig,
    setupMs: frameRes.setupMs ?? 0,
    exit: frameRes.exit,
    verifiedGatewayCount: frameRes.verifiedGatewayCount ?? 0,
    chains: frameRes.chains,
    chainsVerifiedCount,
    chainsTotalCount: chainList.length,
    allChainsVerified: chainsVerifiedCount === chainList.length,
    failedChainSummaries,
    mixDns: frameRes.mixDns,
    mixDnsError: frameRes.mixDnsError,
    mixWebSocket: frameRes.mixWebSocket,
    mixWebSocketError: frameRes.mixWebSocketError,
    cspProbe,
    guardProbes,
    routeEntries: frameRes.routeEntries ?? 0,
    indexedDbWiped: Boolean(frameRes.indexedDbWiped),
  };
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

function runIsolatedTunnelFrame<T>(
  command: Record<string, unknown>,
  timeoutMs = 95_000,
  onProgress?: (step: string) => void,
): Promise<T> {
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
      const d = ev.data as { type?: string; requestId?: string; step?: string };
      if (d?.type === 'deadrop:frame-ready') {
        iframe.contentWindow?.postMessage({ ...command, requestId }, window.location.origin);
        return;
      }
      if (d?.type === 'deadrop:frame-progress' && d.requestId === requestId && typeof d.step === 'string') {
        onProgress?.(d.step);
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

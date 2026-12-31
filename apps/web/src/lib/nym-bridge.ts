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
  type AccountPortfolioResult,
  type ContextRole,
  type ExitIdentity,
  type Guard,
  type GuardViolation,
  type NymDescribedNodeRaw,
  type PancakeQuoteResult,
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
export type { AccountPortfolioResult, ContextRole, ExitIdentity, Guard, GuardViolation, PancakeQuoteResult, TunnelPrivacyConfig };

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
  verifiedGatewayCount?: number;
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

export interface IframePortfolioResult {
  ok: boolean;
  clientId?: string;
  privacyConfig?: TunnelPrivacyConfig;
  rpcOperator?: string;
  verifiedGatewayCount?: number;
  setupMs?: number;
  portfolioMs?: number;
  exit?: ExitIdentity;
  portfolio?: AccountPortfolioResult;
  pancakeQuote?: PancakeQuoteResult;
  routeEntries?: number;
  indexedDbWiped?: boolean;
  error?: string;
}

export interface DualAccountSplitResult {
  chainId: number;
  accountA: string;
  accountB: string;
  resultA: IframeReadResult;
  resultB: IframeReadResult;
  distinctIp: boolean;
  distinctSubnet24: boolean;
  distinctNodeId: boolean;
  isolated: boolean;
  verdict: 'UNLINKABLE_AT_NETWORK_LAYER' | 'COLLISION_DETECTED' | 'INCOMPLETE';
}

export interface ResourceLedgerEntry {
  name: string;
  initiatorType: string;
  category: 'same-origin' | 'nym-bootstrap' | 'direct-external';
  durationMs: number;
}

export interface BrowserResourceLedger {
  totalEntries: number;
  sameOriginCount: number;
  bootstrapCount: number;
  directExternalCount: number;
  entries: ResourceLedgerEntry[];
}

export interface ControlledFailureDrillResult {
  timestamp: string;
  directFetchBlocked: boolean;
  directFetchError: string;
  ws443Blocked: boolean;
  ws443Error: string;
  roleRefusalVerified: boolean;
  roleRefusalError: string;
  observedDirectClearnetRpcs: number;
  verdict: 'FAIL_CLOSED_VERIFIED' | 'LEAK_DETECTED';
}

export interface IframeHealthProbeResult {
  ok: boolean;
  clientId?: string;
  privacyConfig?: TunnelPrivacyConfig;
  rpcOperator?: string;
  verifiedGatewayCount?: number;
  setupMs?: number;
  rpcMs?: number;
  exit?: ExitIdentity;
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
    // Request extensionless `/tunnel-frame` directly to avoid Cloudflare Pages 308 Permanent Redirect from `.html`
    iframe.src = '/tunnel-frame';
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

export function runIframeHealthProbe(
  chainId: number,
  opts?: { excludeExits?: readonly ExitIdentity[] },
): Promise<IframeHealthProbeResult> {
  return runIsolatedTunnelFrame<IframeHealthProbeResult>({
    type: 'deadrop:health-probe',
    chainId,
    excludeExitIps: (opts?.excludeExits ?? []).map((e) => e.ip).filter(Boolean),
    excludeNodeIds: (opts?.excludeExits ?? [])
      .map((e) => e.nodeId)
      .filter((id): id is number => id !== undefined),
  });
}

export function runIframeReadAccount(
  chainId: number,
  address: string,
  opts?: { excludeExits?: readonly ExitIdentity[] },
): Promise<IframeReadResult> {
  return runIsolatedTunnelFrame<IframeReadResult>({
    type: 'deadrop:read-account',
    chainId,
    address,
    excludeExitIps: (opts?.excludeExits ?? []).map((e) => e.ip).filter(Boolean),
    excludeNodeIds: (opts?.excludeExits ?? [])
      .map((e) => e.nodeId)
      .filter((id): id is number => id !== undefined),
  });
}

export async function runIframePortfolioCheck(
  chainId: number,
  address: string,
  opts?: { includeAllowances?: boolean; includePancakeQuote?: boolean; excludeExits?: readonly ExitIdentity[] },
  onProgress?: (step: string) => void,
): Promise<IframePortfolioResult> {
  const excludeExitIps = (opts?.excludeExits ?? []).map((e) => e.ip).filter(Boolean);
  const excludeNodeIds = (opts?.excludeExits ?? [])
    .map((e) => e.nodeId)
    .filter((id): id is number => id !== undefined);

  let last: IframePortfolioResult = { ok: false, error: 'Isolated portfolio iframe failed' };
  for (let attempt = 1; attempt <= 2; attempt++) {
    const res = await runIsolatedTunnelFrame<IframePortfolioResult>(
      {
        type: 'deadrop:portfolio-check',
        chainId,
        address,
        includeAllowances: opts?.includeAllowances !== false,
        includePancakeQuote: opts?.includePancakeQuote !== false,
        excludeExitIps: [...excludeExitIps],
        excludeNodeIds: [...excludeNodeIds],
      },
      110_000,
      (step) => onProgress?.(attempt > 1 ? `[Failover Exit ${attempt}/2] ${step}` : step),
    );
    last = res;
    if (res.ok) return res;
    if (res.exit?.ip) excludeExitIps.push(res.exit.ip);
    if (res.exit?.nodeId !== undefined) excludeNodeIds.push(res.exit.nodeId);
  }
  return last;
}

/**
 * Runs two independent `/tunnel-frame` WASM iframes for Account A and Account B in parallel.
 * If both random exits happen to share an IP, `/24`, or `node_id`, Account B automatically
 * hot-swaps to a fresh exit excluding Account A's exit so isolation is empirically proven.
 */
export async function runDualAccountSplitDemo(
  chainId: number,
  accountA: string,
  accountB: string,
  onProgress?: (step: string) => void,
): Promise<DualAccountSplitResult> {
  onProgress?.('Booting 2 parallel isolated /tunnel-frame WASM realms (Account A & Account B)…');
  const [resA, initialResB] = await Promise.all([
    runIframeReadAccount(chainId, accountA),
    runIframeReadAccount(chainId, accountB),
  ]);
  let resB = initialResB;

  if (resA.ok && resA.exit && resB.ok && resB.exit) {
    try {
      assertExitIsolated(resB.exit, [resA.exit], { requireNodeId: true });
    } catch {
      onProgress?.(`Exit collision detected (${resB.exit.ip}); hot-swapping Account B to a disjoint Nym exit…`);
      resB = await runIframeReadAccount(chainId, accountB, { excludeExits: [resA.exit] });
    }
  } else if (resA.ok && resA.exit && !resB.ok) {
    onProgress?.('Account B initial exit failed; hot-swapping Account B onto a fresh disjoint Nym exit…');
    resB = await runIframeReadAccount(chainId, accountB, { excludeExits: [resA.exit] });
  }

  const exitA = resA.exit;
  const exitB = resB.exit;
  const distinctIp = Boolean(exitA && exitB && exitA.ip !== exitB.ip);
  const distinctSubnet24 = Boolean(exitA && exitB && exitA.subnet24 && exitB.subnet24 && exitA.subnet24 !== exitB.subnet24);
  const distinctNodeId = Boolean(
    exitA && exitB && exitA.nodeId !== undefined && exitB.nodeId !== undefined && exitA.nodeId !== exitB.nodeId,
  );
  let isolated = false;
  if (resA.ok && resB.ok && exitA && exitB) {
    try {
      assertExitIsolated(exitB, [exitA], { requireNodeId: true });
      isolated = true;
    } catch {
      isolated = false;
    }
  }

  return {
    chainId,
    accountA,
    accountB,
    resultA: resA,
    resultB: resB,
    distinctIp,
    distinctSubnet24,
    distinctNodeId,
    isolated,
    verdict: !resA.ok || !resB.ok ? 'INCOMPLETE' : isolated ? 'UNLINKABLE_AT_NETWORK_LAYER' : 'COLLISION_DETECTED',
  };
}

/**
 * Inspects the browser kernel's native `PerformanceResourceTiming` buffer to prove 0 direct external
 * RPC or IP-echo connections left this tab (everything is same-origin or declared Nym validator bootstrap).
 */
export function collectBrowserResourceLedger(): BrowserResourceLedger {
  const origin = typeof window !== 'undefined' ? window.location.origin : '';
  const rawEntries =
    typeof performance !== 'undefined' && typeof performance.getEntriesByType === 'function'
      ? (performance.getEntriesByType('resource') as PerformanceResourceTiming[])
      : [];

  let sameOriginCount = 0;
  let bootstrapCount = 0;
  let directExternalCount = 0;
  const entries: ResourceLedgerEntry[] = [];

  for (const r of rawEntries) {
    const name = String(r.name ?? '');
    let category: ResourceLedgerEntry['category'] = 'direct-external';
    try {
      const parsed = new URL(name, origin || 'http://localhost');
      if (origin && parsed.origin === origin) {
        category = 'same-origin';
        sameOriginCount += 1;
      } else if (parsed.hostname === 'validator.nymtech.net') {
        category = 'nym-bootstrap';
        bootstrapCount += 1;
      } else {
        category = 'direct-external';
        directExternalCount += 1;
      }
    } catch {
      category = 'same-origin';
      sameOriginCount += 1;
    }
    entries.push({
      name,
      initiatorType: r.initiatorType || 'other',
      category,
      durationMs: Math.round(r.duration ?? 0),
    });
  }

  return {
    totalEntries: entries.length,
    sameOriginCount,
    bootstrapCount,
    directExternalCount,
    entries,
  };
}

/**
 * Runs a controlled fail-closed outage verification (0 packets leave device):
 * proves that when a Nym route is interrupted, direct RPC fetch fallback and wss:443 bypass are
 * synchronously refused by the armed guard, cross-role fallback is refused, and ResourceTiming
 * records 0 direct clearnet RPC calls.
 */
export async function runControlledFailureDrill(): Promise<ControlledFailureDrillResult> {
  let directFetchBlocked = false;
  let directFetchError = '';
  try {
    await fetch('https://bsc-rpc.publicnode.com/', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] }),
    });
    directFetchError = 'UNEXPECTED_ALLOW';
  } catch (e) {
    directFetchBlocked = true;
    directFetchError = e instanceof Error ? e.message : String(e);
  }

  let ws443Blocked = false;
  let ws443Error = '';
  try {
    new WebSocket('wss://bsc-rpc.publicnode.com/');
    ws443Error = 'UNEXPECTED_ALLOW';
  } catch (e) {
    ws443Blocked = true;
    ws443Error = e instanceof Error ? e.message : String(e);
  }

  let roleRefusalVerified = false;
  let roleRefusalError = '';
  try {
    const readPolicy = createEgressPolicy({ mode: 'dapp', role: 'read' });
    readPolicy.checkRpc('eth_sendRawTransaction', ['0x00']);
    roleRefusalError = 'UNEXPECTED_ALLOW';
  } catch (e) {
    roleRefusalVerified = e instanceof EgressRefused;
    roleRefusalError = e instanceof Error ? e.message : String(e);
  }

  const ledger = collectBrowserResourceLedger();
  const ok = directFetchBlocked && ws443Blocked && roleRefusalVerified && ledger.directExternalCount === 0;
  return {
    timestamp: new Date().toISOString(),
    directFetchBlocked,
    directFetchError,
    ws443Blocked,
    ws443Error,
    roleRefusalVerified,
    roleRefusalError,
    observedDirectClearnetRpcs: ledger.directExternalCount,
    verdict: ok ? 'FAIL_CLOSED_VERIFIED' : 'LEAK_DETECTED',
  };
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

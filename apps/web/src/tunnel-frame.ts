import './lib/buffer-polyfill.ts';
import {
  CHAIN_BSC,
  MemoryRouteLog,
  assertExitIsolated,
  attributeExitNode,
  createEgressPolicy,
  createNymBackend,
  createNymProvider,
  createTunnelContext,
  defaultRpcUrlsForRole,
  extractVerifiedEntryGateways,
  installBrowserGuard,
  readAccountPortfolioOverNym,
  readPancakeV2BnbUsdtQuoteOverNym,
  selectAlternativeIpr,
  waitBroadcastDelay,
  type ContextRole,
  type ExitIdentity,
  type NymDescribedNodeRaw,
} from '@deadrop/nym-transport';

interface ReadFrameCmd {
  type: 'deadrop:read-account';
  requestId: string;
  chainId: number;
  address: string;
  mode?: 'split' | 'full';
  excludeExitIps?: string[];
  excludeNodeIds?: number[];
}

interface PortfolioFrameCmd {
  type: 'deadrop:portfolio-check';
  requestId: string;
  chainId: number;
  address: string;
  includeAllowances?: boolean;
  includePancakeQuote?: boolean;
  excludeExitIps?: string[];
  excludeNodeIds?: number[];
}

interface BroadcastFrameCmd {
  type: 'deadrop:broadcast-raw-tx';
  requestId: string;
  chainId: number;
  rawTx: string;
  readExit: ExitIdentity;
}

interface LiveAuditFrameCmd {
  type: 'deadrop:live-audit';
  requestId: string;
  role: ContextRole;
  excludeExitIps?: string[];
  excludeNodeIds?: number[];
}

interface HealthProbeFrameCmd {
  type: 'deadrop:health-probe';
  requestId: string;
  chainId: number;
  excludeExitIps?: string[];
  excludeNodeIds?: number[];
}

type FrameCmd = ReadFrameCmd | PortfolioFrameCmd | BroadcastFrameCmd | LiveAuditFrameCmd | HealthProbeFrameCmd;

interface ChainProbeEntry {
  chainId: number;
  label: string;
  ok: boolean;
  blockNumber?: number;
  ms: number;
  error?: string;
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

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
    promise.then(
      (val) => {
        clearTimeout(timer);
        resolve(val);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      },
    );
  });
}

const guard = installBrowserGuard({
  setupHosts: ['validator.nymtech.net'],
  tunnelPorts: [9001],
  allowSameOrigin: true,
});
guard.seal();

function reply(payload: unknown): void {
  window.parent.postMessage(payload, window.location.origin);
}

interface SkimmedNodeRaw {
  node_id: number;
  role?: string | Record<string, unknown>;
  performance?: string | number;
  supported_roles?: { exit_ipr?: boolean };
}

async function fetchAndPinDirectory(): Promise<{
  nodes: NymDescribedNodeRaw[];
  activeExitNodeIds: Set<number>;
}> {
  let nodes: NymDescribedNodeRaw[] = [];
  const activeExitNodeIds = new Set<number>();

  await Promise.all([
    (async () => {
      try {
        const r = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described', {
          signal: AbortSignal.timeout(15_000),
        });
        if (r.ok) {
          nodes = ((await r.json()) as { data?: NymDescribedNodeRaw[] }).data ?? [];
          guard.syncVerifiedGateways(extractVerifiedEntryGateways(nodes));
        }
      } catch {
        // non-fatal; guard pins first gateway learned during setup if directory fetch fails
      }
    })(),
    (async () => {
      try {
        const r = await fetch('https://validator.nymtech.net/api/v1/unstable/nym-nodes/skimmed', {
          signal: AbortSignal.timeout(12_000),
        });
        if (r.ok) {
          const j = (await r.json()) as { nodes?: { data?: SkimmedNodeRaw[] } };
          for (const n of j.nodes?.data ?? []) {
            const perf = Number(n.performance ?? 0);
            if (n.role === 'ExitGateway' && n.supported_roles?.exit_ipr === true && perf >= 0.9) {
              activeExitNodeIds.add(n.node_id);
            }
          }
        }
      } catch {
        // non-fatal; falls back to full described exit pool
      }
    })(),
  ]);

  return { nodes, activeExitNodeIds };
}

window.addEventListener('message', async (ev: MessageEvent) => {
  if (ev.origin !== window.location.origin) return;
  const msg = ev.data as FrameCmd | undefined;
  if (!msg || typeof msg !== 'object' || !('type' in msg)) return;

  if (msg.type === 'deadrop:live-audit') {
    const emitProgress = (step: string) =>
      reply({ type: 'deadrop:frame-progress', requestId: msg.requestId, step });

    const routeLog = new MemoryRouteLog();
    guard.open();
    emitProgress('1/6 Bootstrapping isolated Nym WASM iframe (coverTraffic=ON, poisson=ON, forceTls=true)…');
    const { nodes, activeExitNodeIds } = await fetchAndPinDirectory();

    const excludeIps = msg.excludeExitIps ?? [];
    const excludeNodeIds = msg.excludeNodeIds ?? [];
    const preferredIpr = selectAlternativeIpr(nodes, {
      ips: excludeIps,
      nodeIds: excludeNodeIds,
      preferNodeIds: activeExitNodeIds,
    })?.iprAddress;

    const ctx = createTunnelContext({
      role: msg.role,
      preferredIpr,
      routeLog,
      egress: createEgressPolicy({ mode: 'dapp', role: msg.role }),
      backend: createNymBackend(),
    });

    let exit: ExitIdentity | undefined;
    try {
      const t0 = performance.now();
      await ctx.ready();
      guard.seal();
      const setupMs = Math.round(performance.now() - t0);

      emitProgress('2/6 Querying exit IP via Nym mixnet & attributing against validator.nymtech.net…');
      const ip = await withTimeout(ctx.exitIp(), 20_000, 'exitIp');
      exit = attributeExitNode(ip, nodes);

      // Query all 4 chains sequentially (1 at a time) so we never saturate smolmix's single WASM IPR stream,
      // using 7.5s per-endpoint failover across 3 ordered public RPC operators inside a 24s per-chain cap.
      emitProgress('3/6 Querying 4 BNB chains sequentially via Nym (ordered RPC fallbacks · 24s cap each)…');
      const chainSpecs = [
        { key: 'bscTestnet97', chainId: 97, label: 'BSC 97' },
        { key: 'opBnbTestnet5611', chainId: 5611, label: 'opBNB 5611' },
        { key: 'bscMainnet56ReadOnly', chainId: 56, label: 'BSC 56 RO' },
        { key: 'opBnbMainnet204ReadOnly', chainId: 204, label: 'opBNB 204 RO' },
      ] as const;

      const chains: Record<string, ChainProbeEntry> = {};
      const statusBadges: string[] = [];

      const queryOneChain = async (
        spec: (typeof chainSpecs)[number],
        timeoutMs = 24_000,
        rotateFallbacks = false,
      ): Promise<ChainProbeEntry> => {
        const tc = performance.now();
        try {
          const baseUrls = defaultRpcUrlsForRole(spec.chainId, msg.role);
          const rpcUrl = rotateFallbacks && baseUrls.length > 1 ? [...baseUrls.slice(1), baseUrls[0]!] : baseUrls;
          const prov = createNymProvider({
            chainId: spec.chainId,
            rpcUrl,
            context: ctx,
            perEndpointTimeoutMs: 7_500,
            perEndpointRetries: 0,
          });
          const hexBlock = await withTimeout(
            prov.request({ method: 'eth_blockNumber' }) as Promise<string>,
            timeoutMs,
            spec.label,
          );
          const blockNumber = parseInt(hexBlock, 16);
          if (!Number.isFinite(blockNumber) || blockNumber <= 0) {
            throw new Error(`Invalid block number "${hexBlock}"`);
          }
          return {
            chainId: spec.chainId,
            label: spec.label,
            ok: true,
            blockNumber,
            ms: Math.round(performance.now() - tc),
          };
        } catch (err) {
          return {
            chainId: spec.chainId,
            label: spec.label,
            ok: false,
            ms: Math.round(performance.now() - tc),
            error: err instanceof Error ? err.message : String(err),
          };
        }
      };

      for (const spec of chainSpecs) {
        const entry = await queryOneChain(spec, 24_000, false);
        chains[spec.key] = entry;
        statusBadges.push(entry.ok ? `${spec.label} #${entry.blockNumber}` : `${spec.label} RETRY`);
        emitProgress(`3/6 Live 4-chain Nym RPC (${Object.keys(chains).length}/4): ${statusBadges.join(' · ')}`);
      }

      // Single targeted retry with rotated RPC fallback order for any chain that missed pass 1
      for (const spec of chainSpecs) {
        if (!chains[spec.key]?.ok) {
          emitProgress(`3/6 Retrying ${spec.label} on alternate RPC operator inside Nym tunnel…`);
          const retried = await queryOneChain(spec, 22_000, true);
          if (retried.ok) {
            chains[spec.key] = retried;
          } else {
            chains[spec.key] = {
              ...retried,
              error: `${chains[spec.key]?.error ?? 'failed'}; retry: ${retried.error ?? 'failed'}`,
            };
          }
        }
      }

      emitProgress('4/6 Resolving bsc-testnet-rpc.publicnode.com via mixDNS inside Nym tunnel…');
      let mixDns: { hostname: string; resolvedIp: string; ms: number } | undefined;
      let mixDnsError: string | undefined;
      try {
        const td = performance.now();
        const resolvedIp = await withTimeout(ctx.dns('bsc-testnet-rpc.publicnode.com'), 12_000, 'mixDNS');
        mixDns = { hostname: 'bsc-testnet-rpc.publicnode.com', resolvedIp, ms: Math.round(performance.now() - td) };
      } catch (e) {
        mixDnsError = e instanceof Error ? e.message : String(e);
      }

      emitProgress('5/6 Subscribing to live BSC Testnet newHeads via MixWebSocket…');
      let mixWebSocket: { endpoint: string; heads: number[]; ms: number } | undefined;
      let mixWebSocketError: string | undefined;
      if (msg.role !== 'broadcast') {
        try {
          const tw = performance.now();
          const ws = ctx.webSocket('wss://bsc-testnet-rpc.publicnode.com');
          const heads = await new Promise<number[]>((resWs, rejWs) => {
            const list: number[] = [];
            const timer = setTimeout(() => {
              ws.close().catch(() => {});
              if (list.length > 0) resWs(list);
              else rejWs(new Error('MixWebSocket timed out after 14000ms'));
            }, 14_000);
            ws.addEventListener('open', () => {
              ws.send(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_subscribe', params: ['newHeads'] })).catch(rejWs);
            });
            ws.addEventListener('message', (evMsg: unknown) => {
              try {
                const m = JSON.parse(String((evMsg as MessageEvent).data));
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
              rejWs(e instanceof Error ? e : new Error('MixWebSocket error'));
            });
          });
          mixWebSocket = { endpoint: 'wss://bsc-testnet-rpc.publicnode.com', heads, ms: Math.round(performance.now() - tw) };
        } catch (e) {
          mixWebSocketError = e instanceof Error ? e.message : String(e);
        }
      }

      emitProgress('6/6 Closing ephemeral WASM tunnel & verifying IndexedDB wipe…');
      await ctx.close(true);
      const indexedDbWiped = await verifyIdbWiped(ctx.clientId);

      reply({
        type: 'deadrop:frame-result',
        requestId: msg.requestId,
        ok: true,
        clientId: ctx.clientId,
        role: msg.role,
        privacyConfig: ctx.privacyConfig,
        setupMs,
        exit,
        verifiedGatewayCount: extractVerifiedEntryGateways(nodes).length,
        chains,
        mixDns,
        mixDnsError,
        mixWebSocket,
        mixWebSocketError,
        routeEntries: routeLog.entries.length,
        indexedDbWiped,
      });
    } catch (err) {
      await ctx.close(true).catch(() => {});
      guard.seal();
      reply({
        type: 'deadrop:frame-result',
        requestId: msg.requestId,
        ok: false,
        role: msg.role,
        exit,
        error: err instanceof Error ? err.message : String(err),
      });
    }
    return;
  }

  if (msg.type === 'deadrop:portfolio-check') {
    const emitProgress = (step: string) =>
      reply({ type: 'deadrop:frame-progress', requestId: msg.requestId, step });

    const routeLog = new MemoryRouteLog();
    guard.open();
    emitProgress('1/3 Booting isolated /tunnel-frame Nym WASM tunnel (Quad9 9.9.9.10)…');
    const { nodes, activeExitNodeIds } = await fetchAndPinDirectory();
    const excludeIps = msg.excludeExitIps ?? [];
    const excludeNodeIds = msg.excludeNodeIds ?? [];
    const preferredIpr = selectAlternativeIpr(nodes, {
      ips: excludeIps,
      nodeIds: excludeNodeIds,
      preferNodeIds: activeExitNodeIds,
    })?.iprAddress;

    const ctx = createTunnelContext({
      role: 'readonly',
      preferredIpr,
      routeLog,
      egress: createEgressPolicy({ mode: 'dapp', role: 'readonly' }),
      backend: createNymBackend(),
    });
    let exit: ExitIdentity | undefined;
    try {
      const t0 = performance.now();
      await ctx.ready();
      guard.seal();
      const setupMs = Math.round(performance.now() - t0);
      emitProgress('2/3 Resolving Nym exit & executing 1-RTT Single-Account Multicall3 over Nym…');
      const ip = await withTimeout(ctx.exitIp(), 20_000, 'exitIp');
      exit = attributeExitNode(ip, nodes);

      const prov = createNymProvider({
        chainId: msg.chainId,
        context: ctx,
        perEndpointTimeoutMs: 12_000,
        perEndpointRetries: 0,
      });
      const tRead = performance.now();
      const portfolio = await withTimeout(
        readAccountPortfolioOverNym(prov, {
          chainId: msg.chainId,
          account: msg.address as `0x${string}`,
          includeAllowances: msg.includeAllowances !== false,
        }),
        25_000,
        'Multicall3 portfolio',
      );
      const portfolioMs = Math.round(performance.now() - tRead);

      let pancakeQuote = undefined;
      if (msg.includePancakeQuote !== false && msg.chainId === CHAIN_BSC) {
        try {
          pancakeQuote = await withTimeout(readPancakeV2BnbUsdtQuoteOverNym(prov), 12_000, 'PancakeSwap V2 quote');
        } catch {
          // Non-fatal quote timeout
        }
      }

      emitProgress('3/3 Closing ephemeral WASM tunnel & verifying IndexedDB wipe…');
      await ctx.close(true);
      const indexedDbWiped = await verifyIdbWiped(ctx.clientId);
      reply({
        type: 'deadrop:frame-result',
        requestId: msg.requestId,
        ok: true,
        role: 'readonly',
        clientId: ctx.clientId,
        privacyConfig: ctx.privacyConfig,
        rpcOperator: new URL(defaultRpcUrlsForRole(msg.chainId, 'readonly')[0]!).hostname,
        verifiedGatewayCount: extractVerifiedEntryGateways(nodes).length,
        setupMs,
        portfolioMs,
        exit,
        portfolio,
        pancakeQuote,
        routeEntries: routeLog.entries.length,
        indexedDbWiped,
      });
    } catch (err) {
      await ctx.close(true).catch(() => {});
      guard.seal();
      reply({
        type: 'deadrop:frame-result',
        requestId: msg.requestId,
        ok: false,
        role: 'readonly',
        exit,
        error: err instanceof Error ? err.message : String(err),
      });
    }
    return;
  }

  if (msg.type === 'deadrop:read-account') {
    const routeLog = new MemoryRouteLog();
    guard.open();
    const { nodes, activeExitNodeIds } = await fetchAndPinDirectory();
    const excludeIps = msg.excludeExitIps ?? [];
    const excludeNodeIds = msg.excludeNodeIds ?? [];
    const preferredIpr = selectAlternativeIpr(nodes, {
      ips: excludeIps,
      nodeIds: excludeNodeIds,
      preferNodeIds: activeExitNodeIds,
    })?.iprAddress;

    const ctx = createTunnelContext({
      role: 'read',
      preferredIpr,
      routeLog,
      egress: createEgressPolicy({ mode: 'dapp', role: 'read' }),
      backend: createNymBackend(),
    });
    let exit: ExitIdentity | undefined;
    try {
      const t0 = performance.now();
      await withTimeout(ctx.ready(), 35_000, 'setupMixTunnel');
      guard.seal();
      const setupMs = Math.round(performance.now() - t0);
      const ip = await withTimeout(ctx.exitIp(), 16_000, 'exitIp');
      exit = attributeExitNode(ip, nodes);
      // Fail-closed: require verified Nym validator node_id attribution before forwarding RPC traffic
      assertExitIsolated(exit, [], { requireNodeId: true });
      const prov = createNymProvider({ chainId: msg.chainId, context: ctx, perEndpointTimeoutMs: 10_000, perEndpointRetries: 0 });
      // Issue RPC calls sequentially (1 at a time) so we never saturate smolmix's single WASM IPR stream
      const balanceHex = (await withTimeout(
        prov.request({ method: 'eth_getBalance', params: [msg.address, 'latest'] } as never),
        22_000,
        'eth_getBalance',
      )) as string;
      const blockHex = (await withTimeout(
        prov.request({ method: 'eth_blockNumber' }),
        22_000,
        'eth_blockNumber',
      )) as string;

      let nonce: number | undefined;
      let gasPriceWei: string | undefined;
      if (msg.mode !== 'split') {
        const nonceHex = (await withTimeout(
          prov.request({ method: 'eth_getTransactionCount', params: [msg.address, 'latest'] } as never),
          22_000,
          'eth_getTransactionCount',
        )) as string;
        const gasPriceHex = (await withTimeout(
          prov.request({ method: 'eth_gasPrice' }),
          22_000,
          'eth_gasPrice',
        )) as string;
        nonce = parseInt(nonceHex, 16);
        gasPriceWei = BigInt(gasPriceHex).toString();
      }

      await ctx.close(true);
      const indexedDbWiped = await verifyIdbWiped(ctx.clientId);
      reply({
        type: 'deadrop:frame-result',
        requestId: msg.requestId,
        ok: true,
        role: 'read',
        clientId: ctx.clientId,
        privacyConfig: ctx.privacyConfig,
        rpcOperator: new URL(defaultRpcUrlsForRole(msg.chainId, 'read')[0]!).hostname,
        verifiedGatewayCount: extractVerifiedEntryGateways(nodes).length,
        setupMs,
        exit,
        balanceWei: BigInt(balanceHex).toString(),
        nonce,
        gasPriceWei,
        blockNumber: parseInt(blockHex, 16),
        routeEntries: routeLog.entries.length,
        indexedDbWiped,
      });
    } catch (err) {
      await ctx.close(true).catch(() => {});
      guard.seal();
      reply({
        type: 'deadrop:frame-result',
        requestId: msg.requestId,
        ok: false,
        role: 'read',
        exit,
        error: err instanceof Error ? err.message : String(err),
      });
    }
    return;
  }

  if (msg.type === 'deadrop:health-probe') {
    const routeLog = new MemoryRouteLog();
    guard.open();
    const { nodes, activeExitNodeIds } = await fetchAndPinDirectory();
    const excludeIps = msg.excludeExitIps ?? [];
    const excludeNodeIds = msg.excludeNodeIds ?? [];
    const preferredIpr = selectAlternativeIpr(nodes, {
      ips: excludeIps,
      nodeIds: excludeNodeIds,
      preferNodeIds: activeExitNodeIds,
    })?.iprAddress;

    const ctx = createTunnelContext({
      role: 'readonly',
      preferredIpr,
      routeLog,
      egress: createEgressPolicy({ mode: 'dapp', role: 'readonly' }),
      backend: createNymBackend(),
    });
    let exit: ExitIdentity | undefined;
    try {
      const t0 = performance.now();
      await ctx.ready();
      guard.seal();
      const setupMs = Math.round(performance.now() - t0);
      const ip = await withTimeout(ctx.exitIp(), 20_000, 'exitIp');
      exit = attributeExitNode(ip, nodes);
      // Fail-closed: require verified Nym validator node_id attribution before claiming live route recovery
      assertExitIsolated(exit, [], { requireNodeId: true });

      const tRpc = performance.now();
      const prov = createNymProvider({
        chainId: msg.chainId,
        context: ctx,
        perEndpointTimeoutMs: 12_000,
        perEndpointRetries: 0,
      });
      const hexBlock = (await withTimeout(prov.request({ method: 'eth_blockNumber' }) as Promise<string>, 22_000, 'eth_blockNumber'));
      const blockNumber = parseInt(hexBlock, 16);
      if (!Number.isFinite(blockNumber) || blockNumber <= 0) {
        throw new Error(`Invalid block number "${hexBlock}"`);
      }
      const rpcMs = Math.round(performance.now() - tRpc);
      await ctx.close(true);
      const indexedDbWiped = await verifyIdbWiped(ctx.clientId);
      reply({
        type: 'deadrop:frame-result',
        requestId: msg.requestId,
        ok: true,
        role: 'readonly',
        clientId: ctx.clientId,
        privacyConfig: ctx.privacyConfig,
        rpcOperator: new URL(defaultRpcUrlsForRole(msg.chainId, 'readonly')[0]!).hostname,
        verifiedGatewayCount: extractVerifiedEntryGateways(nodes).length,
        setupMs,
        rpcMs,
        exit,
        blockNumber,
        routeEntries: routeLog.entries.length,
        indexedDbWiped,
      });
    } catch (err) {
      await ctx.close(true).catch(() => {});
      guard.seal();
      reply({
        type: 'deadrop:frame-result',
        requestId: msg.requestId,
        ok: false,
        role: 'readonly',
        exit,
        error: err instanceof Error ? err.message : String(err),
      });
    }
    return;
  }

  if (msg.type === 'deadrop:broadcast-raw-tx') {
    const routeLog = new MemoryRouteLog();
    guard.open();
    const { nodes, activeExitNodeIds } = await fetchAndPinDirectory();

    const alt = selectAlternativeIpr(nodes, {
      ips: [msg.readExit.ip],
      nodeIds: msg.readExit.nodeId !== undefined ? [msg.readExit.nodeId] : [],
      preferNodeIds: activeExitNodeIds,
    });

    const ctx = createTunnelContext({
      role: 'broadcast',
      preferredIpr: alt?.iprAddress,
      routeLog,
      egress: createEgressPolicy({ mode: 'dapp', role: 'broadcast' }),
      backend: createNymBackend(),
    });
    try {
      const t0 = performance.now();
      await ctx.ready();
      guard.seal();
      const setupMs = Math.round(performance.now() - t0);
      const ip = await ctx.exitIp();
      const exit = attributeExitNode(ip, nodes);
      assertExitIsolated(exit, [msg.readExit], { requireNodeId: true });

      const delayMs = await waitBroadcastDelay({ meanMs: 400, minMs: 120, maxMs: 900 });
      const prov = createNymProvider({ chainId: msg.chainId, context: ctx, perEndpointTimeoutMs: 15_000, perEndpointRetries: 0 });
      const tb = performance.now();
      const txHash = (await prov.request({ method: 'eth_sendRawTransaction', params: [msg.rawTx] } as never)) as string;
      const broadcastMs = Math.round(performance.now() - tb);

      // Poll receipt strictly through the same Nym Broadcast tunnel (zero clearnet RPC)
      type FrameReceipt = { blockNumber: string; gasUsed: string; status: string };
      let receipt: FrameReceipt | null = null;
      for (let i = 0; i < 20; i++) {
        receipt = (await prov.request({ method: 'eth_getTransactionReceipt', params: [txHash] } as never)) as FrameReceipt | null;
        if (receipt && receipt.blockNumber) break;
        await new Promise((r) => setTimeout(r, 2000));
      }

      await ctx.close(true);
      const indexedDbWiped = await verifyIdbWiped(ctx.clientId);
      reply({
        type: 'deadrop:frame-result',
        requestId: msg.requestId,
        ok: true,
        role: 'broadcast',
        clientId: ctx.clientId,
        privacyConfig: ctx.privacyConfig,
        rpcOperator: new URL(defaultRpcUrlsForRole(msg.chainId, 'broadcast')[0]!).hostname,
        setupMs,
        exit,
        delayMs,
        txHash,
        broadcastMs,
        blockNumber: receipt ? parseInt(receipt.blockNumber, 16) : null,
        gasUsed: receipt ? BigInt(receipt.gasUsed).toString() : null,
        status: receipt?.status === '0x1' ? 'confirmed' : 'pending',
        routeEntries: routeLog.entries.length,
        indexedDbWiped,
      });
    } catch (err) {
      await ctx.close(true).catch(() => {});
      guard.seal();
      reply({
        type: 'deadrop:frame-result',
        requestId: msg.requestId,
        ok: false,
        role: 'broadcast',
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }
});

// Signal parent that this isolated WASM realm is ready
reply({ type: 'deadrop:frame-ready' });

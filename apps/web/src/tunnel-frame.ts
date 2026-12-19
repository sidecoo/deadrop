import './lib/buffer-polyfill.ts';
import {
  MemoryRouteLog,
  assertExitIsolated,
  attributeExitNode,
  createEgressPolicy,
  createNymBackend,
  createNymProvider,
  createTunnelContext,
  defaultRpcUrlsForRole,
  installBrowserGuard,
  selectAlternativeIpr,
  waitBroadcastDelay,
  type ExitIdentity,
  type NymDescribedNodeRaw,
} from '@deadrop/nym-transport';

interface ReadFrameCmd {
  type: 'deadrop:read-account';
  requestId: string;
  chainId: number;
  address: string;
}

interface BroadcastFrameCmd {
  type: 'deadrop:broadcast-raw-tx';
  requestId: string;
  chainId: number;
  rawTx: string;
  readExit: ExitIdentity;
}

type FrameCmd = ReadFrameCmd | BroadcastFrameCmd;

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

const guard = installBrowserGuard({
  setupHosts: ['validator.nymtech.net'],
  tunnelPorts: [9001],
  allowSameOrigin: true,
});
guard.seal();

function reply(payload: unknown): void {
  window.parent.postMessage(payload, window.location.origin);
}

window.addEventListener('message', async (ev: MessageEvent) => {
  if (ev.origin !== window.location.origin) return;
  const msg = ev.data as FrameCmd | undefined;
  if (!msg || typeof msg !== 'object' || !('type' in msg)) return;

  if (msg.type === 'deadrop:read-account') {
    const routeLog = new MemoryRouteLog();
    guard.open();
    let nodes: NymDescribedNodeRaw[] = [];
    try {
      const r = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described', { signal: AbortSignal.timeout(15_000) });
      if (r.ok) nodes = ((await r.json()) as { data?: NymDescribedNodeRaw[] }).data ?? [];
    } catch {}

    const ctx = createTunnelContext({
      role: 'read',
      routeLog,
      egress: createEgressPolicy({ mode: 'dapp', role: 'read' }),
      backend: createNymBackend(),
    });
    try {
      const t0 = performance.now();
      await ctx.ready();
      guard.seal();
      const setupMs = Math.round(performance.now() - t0);
      const ip = await ctx.exitIp();
      const exit = attributeExitNode(ip, nodes);
      const prov = createNymProvider({ chainId: msg.chainId, context: ctx });
      const [balanceHex, nonceHex, gasPriceHex, blockHex] = (await Promise.all([
        prov.request({ method: 'eth_getBalance', params: [msg.address, 'latest'] } as never),
        prov.request({ method: 'eth_getTransactionCount', params: [msg.address, 'latest'] } as never),
        prov.request({ method: 'eth_gasPrice' }),
        prov.request({ method: 'eth_blockNumber' }),
      ])) as [string, string, string, string];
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
        setupMs,
        exit,
        balanceWei: BigInt(balanceHex).toString(),
        nonce: parseInt(nonceHex, 16),
        gasPriceWei: BigInt(gasPriceHex).toString(),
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
        error: err instanceof Error ? err.message : String(err),
      });
    }
    return;
  }

  if (msg.type === 'deadrop:broadcast-raw-tx') {
    const routeLog = new MemoryRouteLog();
    guard.open();
    let nodes: NymDescribedNodeRaw[] = [];
    try {
      const r = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described', { signal: AbortSignal.timeout(15_000) });
      if (r.ok) nodes = ((await r.json()) as { data?: NymDescribedNodeRaw[] }).data ?? [];
    } catch {}

    const alt = selectAlternativeIpr(nodes, {
      ips: [msg.readExit.ip],
      nodeIds: msg.readExit.nodeId !== undefined ? [msg.readExit.nodeId] : [],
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
      assertExitIsolated(exit, [msg.readExit]);

      const delayMs = await waitBroadcastDelay({ meanMs: 400, minMs: 120, maxMs: 900 });
      const prov = createNymProvider({ chainId: msg.chainId, context: ctx });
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

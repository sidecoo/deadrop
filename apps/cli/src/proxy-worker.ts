// Isolated OS-process Nym worker for `deadrop proxy` (one WASM mixnet tunnel per process).
// Communicates with the parent proxy orchestrator via newline-delimited JSON on stdin/stdout.
import { createInterface } from 'node:readline';
import {
  CHAIN_BSC,
  CHAIN_OPBNB,
  MemoryRouteLog,
  NodeBypassMonitor,
  assertExitIsolated,
  attributeExitNode,
  createEgressPolicy,
  createNymProvider,
  createTunnelContext,
  defaultRpcUrlsForRole,
  extractVerifiedEntryGateways,
  installNodeGuard,
  waitBroadcastDelay,
  type ContextRole,
  type ExitIdentity,
  type NymDescribedNodeRaw,
} from '../../../packages/nym-transport/src/index.ts';

interface WorkerInit {
  role: ContextRole;
  chainId: number;
  padBytes: number;
  preferredIpr?: string;
  peerExits?: ExitIdentity[];
  broadcastDelayMeanMs?: number;
  allowMainnetBroadcast?: boolean;
}

const init = JSON.parse(process.argv[2] ?? '{}') as WorkerInit;
const role: ContextRole = init.role === 'broadcast' || init.role === 'readonly' ? init.role : 'read';
const chainId = Number(init.chainId ?? 97);
const padBytes = Number(init.padBytes ?? 2048);
const allowMainnetBroadcast =
  init.allowMainnetBroadcast === true && role === 'broadcast' && (chainId === CHAIN_BSC || chainId === CHAIN_OPBNB);

const send = (msg: Record<string, unknown>) => {
  process.stdout.write(JSON.stringify(msg) + '\n');
};

const guard = installNodeGuard({ setupHosts: ['validator.nymtech.net'], tunnelPorts: [9001] });
const monitor = new NodeBypassMonitor();
monitor.start();

let nodes: NymDescribedNodeRaw[] = [];
try {
  const res = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described', {
    signal: AbortSignal.timeout(20_000),
  });
  if (!res.ok) {
    throw new Error(`Nym validator directory returned HTTP ${res.status}`);
  }
  const j = (await res.json()) as { data?: NymDescribedNodeRaw[] };
  nodes = j.data ?? [];
  if (nodes.length === 0) {
    throw new Error('Nym validator directory returned 0 described nodes');
  }
  guard.syncVerifiedGateways(extractVerifiedEntryGateways(nodes));
} catch (err) {
  // Fail-closed: never start a worker without verified Nym directory node_id attribution
  monitor.stop();
  guard.uninstall();
  send({
    type: 'fatal',
    error: `missing-node-id: Nym validator directory unavailable (${String((err as Error)?.message ?? err)}); refusing fail-open worker startup`,
  });
  process.exit(1);
}

const routeLog = new MemoryRouteLog();
const ctx = createTunnelContext({
  role,
  preferredIpr: init.preferredIpr,
  padBytes,
  routeLog,
  egress: createEgressPolicy({ mode: 'dapp', role }),
});

try {
  const t0 = Date.now();
  await ctx.ready();
  guard.seal();
  monitor.setPhase('app');
  const setupMs = Date.now() - t0;
  const ip = await ctx.exitIp();
  const exit = attributeExitNode(ip, nodes);
  // Fail-closed: require verified node_id attribution AND strict IP / /24 / node_id isolation
  assertExitIsolated(exit, init.peerExits ?? [], { requireNodeId: true });
  const rpcUrl = defaultRpcUrlsForRole(chainId, role)[0] ?? '';
  const provider = createNymProvider({
    chainId,
    context: ctx,
    allowMainnetBroadcast,
  });

  send({
    type: 'ready',
    role,
    chainId,
    clientId: ctx.clientId,
    tunnelId: ctx.id,
    exit,
    setupMs,
    dohOperator: ctx.privacyConfig.dohOperator,
    rpcOperator: rpcUrl ? new URL(rpcUrl).hostname : '',
    padBytes,
  });

  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    if (!line.trim()) continue;
    let cmd: { id?: string; type: string; method?: string; params?: unknown[] };
    try {
      cmd = JSON.parse(line);
    } catch {
      continue;
    }

    if (cmd.type === 'shutdown') {
      break;
    }

    if (cmd.type === 'status') {
      send({
        type: 'status',
        id: cmd.id,
        role,
        exit,
        dohOperator: ctx.privacyConfig.dohOperator,
        rpcOperator: rpcUrl ? new URL(rpcUrl).hostname : '',
        routeEntries: routeLog.entries.length,
        guardViolations: guard.violations.length,
        bypass: monitor.summarize(),
      });
      continue;
    }

    if (cmd.type === 'keepalive') {
      try {
        const t0Ka = Date.now();
        const chainHex = await Promise.race([
          provider.request({ method: 'eth_chainId' }),
          new Promise<never>((_, rej) => setTimeout(() => rej(new Error('keepalive eth_chainId timed out after 20000ms')), 20_000)),
        ]);
        send({ type: 'keepalive_result', id: cmd.id, ok: true, chainId: chainHex, ms: Date.now() - t0Ka });
      } catch (e) {
        send({ type: 'keepalive_result', id: cmd.id, ok: false, message: String((e as Error)?.message ?? e) });
      }
      continue;
    }

    if (cmd.type === 'rpc' && cmd.method) {
      try {
        if (role === 'broadcast' && cmd.method === 'eth_sendRawTransaction') {
          const mean = init.broadcastDelayMeanMs ?? 450;
          if (mean > 0) await waitBroadcastDelay({ meanMs: mean, minMs: Math.min(150, mean), maxMs: mean * 3 });
        }
        const result = await provider.request({
          method: cmd.method,
          params: cmd.params ?? [],
        } as never);
        send({ type: 'rpc_result', id: cmd.id, ok: true, result });
      } catch (e) {
        const err = e as { code?: number; message?: string; data?: unknown };
        send({
          type: 'rpc_result',
          id: cmd.id,
          ok: false,
          code: typeof err.code === 'number' ? err.code : -32603,
          message: String(err?.message ?? e),
          data: err.data,
        });
      }
    }
  }
} catch (e) {
  send({ type: 'fatal', error: String((e as Error)?.message ?? e) });
} finally {
  monitor.stop();
  await ctx.close(true).catch(() => {});
  guard.uninstall();
  process.exit(0);
}

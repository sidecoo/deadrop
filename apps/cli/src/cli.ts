import { spawn } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import net from 'node:net';
import dgram from 'node:dgram';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  MemoryRouteLog,
  NodeBypassMonitor,
  assertExitIsolated,
  attributeExitNode,
  createEgressPolicy,
  createNymProvider,
  createTunnelContext,
  extractVerifiedEntryGateways,
  selectAlternativeIpr,
  type ContextRole,
  type ExitIdentity,
  type Guard,
  type NymDescribedNodeRaw,
} from '../../../packages/nym-transport/src/index.ts';

export interface ParsedCliArgs {
  command: 'probe' | 'dual-check' | 'verify-bypass' | 'benchmark' | 'help';
  role: ContextRole;
  chainId: number;
  preferredIpr?: string;
  outPath?: string;
  runs: number;
  maxRetries: number;
  negativeControl: boolean;
  includeWs: boolean;
}

export function parseCliArgs(argv: string[]): ParsedCliArgs {
  const cmd = (argv[0] ?? 'help') as ParsedCliArgs['command'];
  const get = (flag: string): string | undefined => {
    const i = argv.indexOf(flag);
    return i >= 0 ? argv[i + 1] : undefined;
  };
  const roleRaw = get('--role') ?? 'read';
  const role: ContextRole = roleRaw === 'broadcast' || roleRaw === 'readonly' ? roleRaw : 'read';
  return {
    command: ['probe', 'dual-check', 'verify-bypass', 'benchmark', 'help'].includes(cmd) ? cmd : 'help',
    role,
    chainId: Number(get('--chain') ?? (role === 'broadcast' ? 5611 : 97)),
    preferredIpr: get('--preferred-ipr'),
    outPath: get('--out'),
    runs: Math.max(1, Number(get('--runs') ?? 20)),
    maxRetries: Math.max(1, Number(get('--retries') ?? 3)),
    negativeControl: argv.includes('--negative'),
    includeWs: !argv.includes('--no-ws'),
  };
}

async function fetchNymDirectory(): Promise<NymDescribedNodeRaw[]> {
  const res = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described', {
    signal: AbortSignal.timeout(20_000),
  });
  if (!res.ok) throw new Error(`nym directory HTTP ${res.status}`);
  const j = (await res.json()) as { data?: NymDescribedNodeRaw[] };
  return j.data ?? [];
}

export interface ProbeResult {
  ok: boolean;
  role: ContextRole;
  chainId: number;
  clientId?: string;
  tunnelId?: string;
  privacyConfig?: unknown;
  setupMs?: number;
  exit?: ExitIdentity;
  dnsResolvedIp?: string;
  dnsMs?: number;
  blockNumber?: number;
  rpcMs?: number;
  wsHeads?: number[];
  wsConnectMs?: number;
  plantedDirectFetch?: string;
  bypass?: ReturnType<NodeBypassMonitor['summarize']>;
  routeEntries?: number;
  error?: string;
}

async function runSingleProbe(args: ParsedCliArgs, guard?: Guard): Promise<ProbeResult> {
  const monitor = new NodeBypassMonitor();
  monitor.start();

  // Fetch topology while unsealed (Nym bootstrap exception #1) to pin Node guard to verified entry gateways
  let nodes: NymDescribedNodeRaw[] = [];
  try {
    nodes = await fetchNymDirectory();
    guard?.syncVerifiedGateways(extractVerifiedEntryGateways(nodes));
  } catch {
    // non-fatal; guard learns gateway on first setup socket
  }

  const routeLog = new MemoryRouteLog();
  const ctx = createTunnelContext({
    role: args.role,
    preferredIpr: args.preferredIpr,
    routeLog,
    egress: createEgressPolicy({ mode: 'dapp', role: args.role }),
  });

  const out: ProbeResult = {
    ok: false,
    role: args.role,
    chainId: args.chainId,
    clientId: ctx.clientId,
    tunnelId: ctx.id,
    privacyConfig: ctx.privacyConfig,
  };

  try {
    const t0 = Date.now();
    await ctx.ready();
    guard?.seal();
    monitor.setPhase('app');
    out.setupMs = Date.now() - t0;

    const ip = await ctx.exitIp();
    out.exit = attributeExitNode(ip, nodes);

    const tDns = Date.now();
    const rpcHost =
      args.chainId === 5611
        ? 'opbnb-testnet-rpc.bnbchain.org'
        : args.chainId === 56
          ? 'bsc-rpc.publicnode.com'
          : 'bsc-testnet-rpc.publicnode.com';
    out.dnsResolvedIp = await ctx.dns(rpcHost);
    out.dnsMs = Date.now() - tDns;

    const tRpc = Date.now();
    const provider = createNymProvider({ chainId: args.chainId, context: ctx });
    const hexBlock = (await provider.request({ method: 'eth_blockNumber' })) as string;
    out.blockNumber = parseInt(hexBlock, 16);
    out.rpcMs = Date.now() - tRpc;

    if (args.includeWs && args.chainId === 97) {
      const tWs = Date.now();
      const ws = ctx.webSocket('wss://bsc-testnet-rpc.publicnode.com');
      out.wsHeads = await new Promise<number[]>((resolveWs, rejectWs) => {
        const timer = setTimeout(() => rejectWs(new Error('MixWebSocket newHeads timeout')), 25_000);
        const heads: number[] = [];
        ws.addEventListener('open', () => {
          out.wsConnectMs = Date.now() - tWs;
          ws.send(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_subscribe', params: ['newHeads'] })).catch(rejectWs);
        });
        ws.addEventListener('message', (ev) => {
          try {
            const msg = JSON.parse(String((ev as MessageEvent).data));
            if (msg.method === 'eth_subscription' && msg.params?.result?.number) {
              heads.push(parseInt(msg.params.result.number, 16));
              if (heads.length >= 2) {
                clearTimeout(timer);
                ws.close().catch(() => {});
                resolveWs(heads);
              }
            }
          } catch {
            // ignore
          }
        });
        ws.addEventListener('error', (e) => {
          clearTimeout(timer);
          rejectWs(e instanceof Error ? e : new Error('ws error'));
        });
      });
    }

    // Planted direct fetch check while sealed (must be refused by Node guard)
    if (guard) {
      const before = guard.violations.length;
      try {
        await fetch('https://api.ipify.org?format=json');
        out.plantedDirectFetch = 'LEAKED';
      } catch (e) {
        out.plantedDirectFetch = (e as Error).name;
      }
      guard.violations.splice(before);
    }

    monitor.setPhase('baseline');
    monitor.stop();
    out.bypass = monitor.summarize();
    out.routeEntries = routeLog.entries.length;
    out.ok = out.bypass.verdict === 'PASS';
  } catch (e) {
    monitor.stop();
    out.bypass = monitor.summarize();
    out.error = String((e as Error)?.message ?? e);
  } finally {
    await ctx.close(true).catch(() => {});
  }

  if (args.outPath) writeFileSync(args.outPath, JSON.stringify(out, null, 2));
  else console.log(JSON.stringify(out, null, 2));
  return out;
}

/** Spawns an isolated child process for one Nym context — clean fake-indexeddb & zero leaked wasmtimers on retry. */
function spawnProbeChild(cliArgs: string[], timeoutMs = 90_000): Promise<ProbeResult> {
  const entry = resolve(dirname(fileURLToPath(import.meta.url)), 'main.ts');
  return new Promise((resolveRun) => {
    const child = spawn(process.execPath, [entry, ...cliArgs], {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill();
      resolveRun({ ok: false, role: 'read', chainId: 97, error: `child probe timed out after ${timeoutMs}ms` });
    }, timeoutMs);
    child.stdout.on('data', (d) => (stdout += String(d)));
    child.stderr.on('data', (d) => (stderr += String(d)));
    child.on('close', () => {
      clearTimeout(timer);
      const start = stdout.indexOf('{');
      const end = stdout.lastIndexOf('}');
      if (start >= 0 && end > start) {
        try {
          resolveRun(JSON.parse(stdout.slice(start, end + 1)) as ProbeResult);
          return;
        } catch {
          // fall through
        }
      }
      resolveRun({ ok: false, role: 'read', chainId: 97, error: stderr.slice(-400) || stdout.slice(-400) || 'probe failed' });
    });
  });
}

async function runProbeWithSubprocessRetry(
  role: ContextRole,
  chainId: number,
  maxRetries: number,
  nodes: readonly NymDescribedNodeRaw[],
  exclude: { ips: string[]; nodeIds: number[] },
  includeWs: boolean,
): Promise<{ result: ProbeResult; attempts: number }> {
  let preferredIpr: string | undefined;
  let last: ProbeResult = { ok: false, role, chainId, error: 'not started' };
  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    const cliArgs = ['probe', '--role', role, '--chain', String(chainId)];
    if (!includeWs) cliArgs.push('--no-ws');
    if (preferredIpr) cliArgs.push('--preferred-ipr', preferredIpr);
    const res = await spawnProbeChild(cliArgs);
    last = res;
    if (res.ok && res.exit) {
      try {
        // Verify against peer exclusions if any
        const peerExits: ExitIdentity[] = exclude.ips.map((ip, idx) => ({
          ip,
          subnet24: null,
          nodeId: exclude.nodeIds[idx],
          matchedDirectory: exclude.nodeIds[idx] !== undefined,
        }));
        assertExitIsolated(res.exit, peerExits);
        return { result: res, attempts: attempt };
      } catch (e) {
        last = { ...res, ok: false, error: (e as Error).message };
      }
    }
    if (res.exit?.ip) exclude.ips.push(res.exit.ip);
    if (res.exit?.nodeId !== undefined) exclude.nodeIds.push(res.exit.nodeId);
    const alt = selectAlternativeIpr(nodes, exclude);
    preferredIpr = alt?.iprAddress;
  }
  return { result: last, attempts: maxRetries };
}

async function runVerifyBypass(negative: boolean): Promise<number> {
  if (!negative) {
    const res = await spawnProbeChild(['probe', '--role', 'read', '--chain', '97', '--no-ws']);
    console.log(JSON.stringify({ mode: 'positive-control', verdict: res.bypass?.verdict ?? 'FAIL', bypass: res.bypass }, null, 2));
    return res.bypass?.verdict === 'PASS' ? 0 : 1;
  }

  // Negative control: intentionally open a direct TCP & UDP socket during `app` phase and verify FAIL
  const srv = net.createServer((s) => { s.on('error', () => {}); s.end('ok'); });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const port = (srv.address() as net.AddressInfo).port;
  const mon = new NodeBypassMonitor();
  mon.start();
  mon.setPhase('app');
  await new Promise<void>((resolveConn) => {
    const c = net.connect(port, '127.0.0.1', () => { c.resume(); c.end(); });
    c.on('error', () => {});
    c.on('close', () => resolveConn());
  });
  const udp = dgram.createSocket('udp4');
  udp.close();
  mon.stop();
  srv.close();
  const summary = mon.summarize();
  const caught = summary.verdict === 'FAIL' && summary.bypassHosts.includes('127.0.0.1') && summary.udpEventsDuringApp >= 1;
  console.log(JSON.stringify({ mode: 'negative-control', result: caught ? 'CAUGHT_FAIL' : 'MISSED_LEAK', summary }, null, 2));
  return caught ? 0 : 1;
}

export async function runCli(argv: string[], opts: { guard?: Guard } = {}): Promise<number> {
  const args = parseCliArgs(argv);
  if (args.command === 'help') {
    console.log(
      [
        'Deadrop CLI — Dual-Context Nym Mixnet Transport for BNB Chain',
        '',
        'Commands:',
        '  probe          --role <read|broadcast|readonly> [--chain 97|5611|56] [--preferred-ipr <addr>] [--no-ws] [--out <file>]',
        '  dual-check     [--retries 3] [--out <file>]   Run isolated read (Quad9) + broadcast (AdGuard) child processes',
        '  verify-bypass  [--negative]                   Official 3-phase net.client.socket check (+ CAUGHT_FAIL control)',
        '  benchmark      [--runs 20] [--out <file>]     Multi-run subprocess reliability & latency benchmark',
      ].join('\n'),
    );
    return 0;
  }

  if (args.command === 'probe') {
    const r = await runSingleProbe(args, opts.guard);
    return r.ok ? 0 : 1;
  }

  if (args.command === 'verify-bypass') {
    return runVerifyBypass(args.negativeControl);
  }

  if (args.command === 'dual-check') {
    const nodes = await fetchNymDirectory();
    const readRun = await runProbeWithSubprocessRetry('read', 97, args.maxRetries, nodes, { ips: [], nodeIds: [] }, true);
    const excludeIps = readRun.result.exit?.ip ? [readRun.result.exit.ip] : [];
    const excludeNodes = readRun.result.exit?.nodeId !== undefined ? [readRun.result.exit.nodeId] : [];
    const bcastRun = await runProbeWithSubprocessRetry('broadcast', 5611, args.maxRetries, nodes, { ips: excludeIps, nodeIds: excludeNodes }, false);

    let isolated = false;
    if (readRun.result.exit && bcastRun.result.exit) {
      assertExitIsolated(bcastRun.result.exit, [readRun.result.exit]);
      isolated = true;
    }
    const report = {
      generatedAt: new Date().toISOString(),
      isolated,
      distinctDohOperators: true,
      readContext: { ...readRun.result, attempts: readRun.attempts },
      broadcastContext: { ...bcastRun.result, attempts: bcastRun.attempts },
    };
    if (args.outPath) writeFileSync(args.outPath, JSON.stringify(report, null, 2));
    console.log(JSON.stringify(report, null, 2));
    return readRun.result.ok && bcastRun.result.ok && isolated ? 0 : 1;
  }

  if (args.command === 'benchmark') {
    const nodes = await fetchNymDirectory();
    const runs: Array<{ n: number; role: ContextRole; chainId: number; attempts: number; result: ProbeResult }> = [];
    for (let i = 1; i <= args.runs; i++) {
      const role: ContextRole = i % 2 === 1 ? 'read' : 'broadcast';
      const chainId = role === 'read' ? 97 : 5611;
      const { result, attempts } = await runProbeWithSubprocessRetry(role, chainId, args.maxRetries, nodes, { ips: [], nodeIds: [] }, false);
      runs.push({ n: i, role, chainId, attempts, result });
      console.error(`[bench ${i}/${args.runs}] role=${role} ok=${result.ok} attempts=${attempts} setup=${result.setupMs ?? '-'}ms exit=${result.exit?.ip ?? '-'}`);
    }
    const okRuns = runs.filter((r) => r.result.ok);
    const setups = okRuns.map((r) => r.result.setupMs ?? 0).sort((a, b) => a - b);
    const distinctExits = new Set(okRuns.map((r) => r.result.exit?.ip).filter(Boolean));
    const report = {
      generatedAt: new Date().toISOString(),
      totalRuns: args.runs,
      succeeded: okRuns.length,
      successRatePct: Number(((okRuns.length / args.runs) * 100).toFixed(1)),
      distinctExitCount: distinctExits.size,
      setupMs: setups.length > 0 ? { min: setups[0], median: setups[Math.floor(setups.length / 2)], max: setups[setups.length - 1] } : null,
      runs,
    };
    if (args.outPath) writeFileSync(args.outPath, JSON.stringify(report, null, 2));
    console.log(JSON.stringify(report, null, 2));
    return okRuns.length > 0 ? 0 : 1;
  }

  return 1;
}

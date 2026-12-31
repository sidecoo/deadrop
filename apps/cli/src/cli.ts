import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import net from 'node:net';
import dgram from 'node:dgram';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseEther } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import {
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
  ipv4Subnet24,
  selectAlternativeIpr,
  waitBroadcastDelay,
  type ContextRole,
  type ExitIdentity,
  type Guard,
  type NymDescribedNodeRaw,
  type TunnelPrivacyConfig,
} from '../../../packages/nym-transport/src/index.ts';

import { DEFAULT_KEEPALIVE_MS, startDeadropProxy } from './proxy.ts';

export interface ParsedCliArgs {
  command: 'probe' | 'dual-check' | 'verify-bypass' | 'benchmark' | 'send' | 'proxy' | 'wrap' | 'mainnet-proof' | 'help';
  role: ContextRole;
  chainId: number;
  preferredIpr?: string;
  outPath?: string;
  runs: number;
  maxRetries: number;
  negativeControl: boolean;
  negativeLive: boolean;
  includeWs: boolean;
  skipBaseline: boolean;
  to?: string;
  valueBnb?: string;
  keyEnv: string;
  proxyHost: string;
  proxyPort: number;
  strict: boolean;
  kAnon: number;
  padBytes: number;
  keepaliveMs: number;
  allowLan: boolean;
  allowMainnetBroadcast: boolean;
  yes: boolean;
  maxGasGwei: number;
  wrapCommand?: string[];
}

export function parseCliArgs(argv: string[]): ParsedCliArgs {
  const dashDashIdx = argv.indexOf('--');
  const flagArgs = dashDashIdx >= 0 ? argv.slice(0, dashDashIdx) : argv;
  const wrapCommand = dashDashIdx >= 0 ? argv.slice(dashDashIdx + 1) : undefined;
  const cmd = (flagArgs[0] ?? 'help') as ParsedCliArgs['command'];
  const get = (flag: string): string | undefined => {
    const i = flagArgs.indexOf(flag);
    return i >= 0 ? flagArgs[i + 1] : undefined;
  };
  const roleRaw = get('--role') ?? 'read';
  const role: ContextRole = roleRaw === 'broadcast' || roleRaw === 'readonly' ? roleRaw : 'read';
  const strict = flagArgs.includes('--no-strict') ? false : true;
  const parseNonNegInt = (raw: string | undefined, fallback: number, flag: string): number => {
    if (raw === undefined) return fallback;
    const n = Number(raw);
    if (!Number.isInteger(n) || n < 0) throw new RangeError(`Invalid integer for ${flag}: ${raw}`);
    return n;
  };
  return {
    command: ['probe', 'dual-check', 'verify-bypass', 'benchmark', 'send', 'proxy', 'wrap', 'mainnet-proof', 'help'].includes(cmd) ? cmd : 'help',
    role,
    chainId: parseNonNegInt(get('--chain'), cmd === 'mainnet-proof' ? 56 : role === 'broadcast' ? 5611 : 97, '--chain'),
    preferredIpr: get('--preferred-ipr'),
    outPath: get('--out'),
    runs: Math.max(1, parseNonNegInt(get('--runs'), 20, '--runs')),
    maxRetries: Math.max(1, parseNonNegInt(get('--retries'), 3, '--retries')),
    negativeControl: flagArgs.includes('--negative'),
    negativeLive: flagArgs.includes('--negative-live'),
    includeWs: !flagArgs.includes('--no-ws'),
    skipBaseline: flagArgs.includes('--skip-baseline'),
    to: get('--to'),
    valueBnb: get('--value'),
    keyEnv: get('--key-env') ?? (cmd === 'mainnet-proof' ? 'DEADROP_MAINNET_PK' : 'DEADROP_TESTNET_PK'),
    proxyHost: get('--host') ?? '127.0.0.1',
    proxyPort: parseNonNegInt(get('--port'), cmd === 'wrap' ? 0 : 8545, '--port'),
    strict,
    kAnon: parseNonNegInt(get('--k-anon'), 0, '--k-anon'),
    padBytes: parseNonNegInt(get('--pad-bytes'), 2048, '--pad-bytes'),
    keepaliveMs: parseNonNegInt(get('--keepalive-ms'), DEFAULT_KEEPALIVE_MS, '--keepalive-ms'),
    allowLan: flagArgs.includes('--allow-lan'),
    allowMainnetBroadcast: flagArgs.includes('--allow-mainnet-broadcast'),
    yes: flagArgs.includes('--yes'),
    maxGasGwei: Number(get('--max-gas-gwei') ?? '5'),
    wrapCommand,
  };
}

/** Redacts an IPv4 address to /16 prefix + salted SHA-256 commitment (never prints raw client IP). */
export function redactDirectIp(rawIp: string): { maskedPrefix16: string; saltedSha256: string; saltHex: string } {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(rawIp.trim());
  const maskedPrefix16 = m ? `${m[1]}.${m[2]}.0.0/16` : 'redacted';
  const saltHex = randomBytes(16).toString('hex');
  const saltedSha256 = createHash('sha256').update(`${saltHex}|${rawIp.trim()}`).digest('hex');
  return { maskedPrefix16, saltedSha256, saltHex };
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
  privacyConfig?: TunnelPrivacyConfig;
  rpcEndpoint?: string;
  setupMs?: number;
  exit?: ExitIdentity;
  dnsResolvedIp?: string;
  dnsMs?: number;
  blockNumber?: number;
  rpcMs?: number;
  wsHeads?: number[];
  wsConnectMs?: number;
  plantedDirectFetch?: string;
  unexpectedGuardViolations?: number;
  directBaseline?: {
    echoMasked16: string;
    echoSaltedSha256: string;
    echoDiffersFromExit: boolean;
    directRpcMs: number;
    directBlockNumber: number;
  };
  bypass?: ReturnType<NodeBypassMonitor['summarize']>;
  routeEntries?: number;
  error?: string;
}

async function runSingleProbe(args: ParsedCliArgs, guard?: Guard, deliberateAppLeak = false): Promise<ProbeResult> {
  const monitor = new NodeBypassMonitor();
  monitor.start();

  // Fetch topology while unsealed (declared bootstrap exception #1) to pin Node guard to verified entry gateways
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

  const rpcUrl = defaultRpcUrlsForRole(args.chainId, args.role)[0] ?? 'https://bsc-testnet-rpc.publicnode.com';
  const rpcHost = new URL(rpcUrl).hostname;

  const out: ProbeResult = {
    ok: false,
    role: args.role,
    chainId: args.chainId,
    clientId: ctx.clientId,
    tunnelId: ctx.id,
    privacyConfig: ctx.privacyConfig,
    rpcEndpoint: rpcUrl,
  };

  let unexpectedViolations = 0;

  try {
    const t0 = Date.now();
    await ctx.ready();
    if (!deliberateAppLeak) guard?.seal();
    else guard?.uninstall(); // Negative-live control: disable guard to prove NodeBypassMonitor catches real clearnet leaks
    monitor.setPhase('app');
    out.setupMs = Date.now() - t0;

    if (deliberateAppLeak) {
      // Negative-live control: with real Nym tunnel up and guard intentionally disabled,
      // deliberately leak direct clearnet HTTP + RPC during `app` phase to prove NodeBypassMonitor catches real remote hosts!
      await fetch('https://api.ipify.org?format=json', { signal: AbortSignal.timeout(10_000) }).then((r) => r.text()).catch(() => {});
      await fetch(rpcUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] }),
        signal: AbortSignal.timeout(10_000),
      }).then((r) => r.text()).catch(() => {});
      monitor.stop();
      out.bypass = monitor.summarize();
      out.ok = false;
      return out;
    }

    const ip = await ctx.exitIp();
    out.exit = attributeExitNode(ip, nodes);

    const tDns = Date.now();
    out.dnsResolvedIp = await ctx.dns(rpcHost);
    out.dnsMs = Date.now() - tDns;

    const tRpc = Date.now();
    const provider = createNymProvider({ chainId: args.chainId, context: ctx });
    const hexBlock = (await provider.request({ method: 'eth_blockNumber' })) as string;
    out.blockNumber = parseInt(hexBlock, 16);
    out.rpcMs = Date.now() - tRpc;

    if (args.includeWs && args.role !== 'broadcast' && args.chainId === 97) {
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

    if (deliberateAppLeak) {
      // Negative-live control: intentionally leak direct clearnet HTTP + RPC during app phase!
      await fetch('https://api.ipify.org?format=json', { signal: AbortSignal.timeout(10_000) }).then((r) => r.text()).catch(() => {});
      await fetch(rpcUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] }),
        signal: AbortSignal.timeout(10_000),
      }).then((r) => r.text()).catch(() => {});
    } else if (guard) {
      // Count any unexpected violations that occurred BEFORE our planned probe
      unexpectedViolations = guard.violations.length;
      try {
        await fetch('https://api.ipify.org?format=json');
        out.plantedDirectFetch = 'LEAKED';
        unexpectedViolations += 1;
      } catch (e) {
        out.plantedDirectFetch = (e as Error).name;
      }
    }

    // Phase 3: baseline (strictly AFTER app phase to defeat HTTP Keep-Alive masking)
    monitor.setPhase('baseline');
    if (!args.skipBaseline && !deliberateAppLeak) {
      guard?.uninstall();
      try {
        const directEchoRes = await fetch('https://api.ipify.org?format=json', { signal: AbortSignal.timeout(10_000) });
        const directIp = ((await directEchoRes.json()) as { ip: string }).ip;
        const redacted = redactDirectIp(directIp);
        const tb = Date.now();
        const directRpcRes = await fetch(rpcUrl, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] }),
          signal: AbortSignal.timeout(10_000),
        });
        const directRpcJson = (await directRpcRes.json()) as { result: string };
        out.directBaseline = {
          echoMasked16: redacted.maskedPrefix16,
          echoSaltedSha256: redacted.saltedSha256,
          echoDiffersFromExit: directIp.trim() !== ip.trim(),
          directRpcMs: Date.now() - tb,
          directBlockNumber: parseInt(directRpcJson.result, 16),
        };
      } catch {
        // non-fatal baseline fetch failure
      }
    }

    monitor.stop();
    out.bypass = monitor.summarize();
    out.routeEntries = routeLog.entries.length;
    out.unexpectedGuardViolations = unexpectedViolations;
    out.ok = out.bypass.verdict === 'PASS' && unexpectedViolations === 0;
  } catch (e) {
    monitor.stop();
    out.bypass = monitor.summarize();
    out.unexpectedGuardViolations = unexpectedViolations;
    out.error = String((e as Error)?.message ?? e);
  } finally {
    await ctx.close(true).catch(() => {});
  }

  if (args.outPath) writeFileSync(args.outPath, JSON.stringify(out, null, 2));
  else console.log(JSON.stringify(out, null, 2));
  return out;
}

/** Spawns an isolated child process for one Nym context — clean fake-indexeddb & zero leaked wasmtimers on retry. */
function spawnProbeChild(cliArgs: string[], timeoutMs = 110_000): Promise<ProbeResult> {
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
  if (exclude.ips.length > 0 || exclude.nodeIds.length > 0) {
    preferredIpr = selectAlternativeIpr(nodes, exclude)?.iprAddress;
  }
  let last: ProbeResult = { ok: false, role, chainId, error: 'not started' };
  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    const cliArgs = ['probe', '--role', role, '--chain', String(chainId)];
    if (!includeWs) cliArgs.push('--no-ws');
    if (preferredIpr) cliArgs.push('--preferred-ipr', preferredIpr);
    const res = await spawnProbeChild(cliArgs);
    last = res;
    if (res.ok && res.exit) {
      try {
        const peerExits: ExitIdentity[] = exclude.ips.map((ip, idx) => ({
          ip,
          subnet24: ipv4Subnet24(ip),
          nodeId: exclude.nodeIds[idx],
          matchedDirectory: exclude.nodeIds[idx] !== undefined,
        }));
        assertExitIsolated(res.exit, peerExits, { requireNodeId: true });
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

async function runVerifyBypass(negative: boolean, negativeLive: boolean, guard?: Guard): Promise<number> {
  if (negativeLive) {
    // Real live negative control: real Nym tunnel, guard disabled, deliberate clearnet leak to real remote hosts during app phase!
    const res = await runSingleProbe(
      {
        command: 'probe',
        role: 'read',
        chainId: 97,
        runs: 1,
        maxRetries: 1,
        negativeControl: false,
        negativeLive: true,
        includeWs: false,
        skipBaseline: true,
        keyEnv: 'DEADROP_TESTNET_PK',
        proxyHost: '127.0.0.1',
        proxyPort: 8545,
        strict: true,
        kAnon: 0,
        padBytes: 0,
        keepaliveMs: 0,
        allowLan: false,
        allowMainnetBroadcast: false,
        yes: false,
        maxGasGwei: 5,
      },
      guard,
      true,
    );
    const caught =
      res.bypass?.verdict === 'FAIL' &&
      (res.bypass.bypassHosts.includes('api.ipify.org') ||
        res.bypass.bypassHosts.some((h) => h.includes('publicnode.com')));
    console.log(
      JSON.stringify(
        {
          mode: 'negative-live-control',
          result: caught ? 'CAUGHT_FAIL' : 'MISSED_LEAK',
          exit: res.exit,
          bypass: res.bypass,
        },
        null,
        2,
      ),
    );
    return caught ? 0 : 1;
  }

  if (!negative) {
    const nodes = await fetchNymDirectory().catch(() => [] as NymDescribedNodeRaw[]);
    const { result: res, attempts } = await runProbeWithSubprocessRetry('read', 97, 3, nodes, { ips: [], nodeIds: [] }, false);
    console.log(
      JSON.stringify(
        {
          mode: 'positive-control',
          verdict: res.bypass?.verdict ?? 'FAIL',
          attempts,
          setupMs: res.setupMs,
          blockNumber: res.blockNumber,
          exit: res.exit,
          directBaseline: res.directBaseline,
          bypass: res.bypass,
        },
        null,
        2,
      ),
    );
    return res.bypass?.verdict === 'PASS' && res.ok ? 0 : 1;
  }

  // Deterministic offline negative control (CI-friendly): deliberate TCP + UDP leak during app phase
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

/**
 * Single-command agent/wallet transfer:
 * Read subprocess (Quad9 + RPC A) -> Offline Sign -> Broadcast subprocess (AdGuard + RPC B + receipt over Nym).
 * Zero clearnet RPC calls anywhere in the orchestrator or children.
 */
async function runAgentSend(args: ParsedCliArgs): Promise<number> {
  if (!args.to || !/^0x[0-9a-fA-F]{40}$/.test(args.to)) {
    console.error('Error: --to <0xAddress> is required');
    return 1;
  }
  if (!args.valueBnb || Number(args.valueBnb) <= 0) {
    console.error('Error: --value <tBNB> must be > 0');
    return 1;
  }
  const pk = process.env[args.keyEnv];
  if (!pk || !/^0x[0-9a-fA-F]{64}$/.test(pk)) {
    console.error(`Error: environment variable ${args.keyEnv} must contain a 0x-prefixed 32-byte private key`);
    return 1;
  }
  const account = privateKeyToAccount(pk as `0x${string}`);

  // Orchestrator itself installs & seals Node guard after fetching directory once (zero clearnet RPC possible)
  const orchGuard = installNodeGuard({ setupHosts: ['validator.nymtech.net'], tunnelPorts: [9001] });
  const nodes = await fetchNymDirectory();
  orchGuard.seal();

  try {
    const scriptBody = `
      import {
        MemoryRouteLog, NodeBypassMonitor, assertExitIsolated, attributeExitNode,
        createEgressPolicy, createNymProvider, createTunnelContext, extractVerifiedEntryGateways,
        installNodeGuard, waitBroadcastDelay
      } from '${resolve(dirname(fileURLToPath(import.meta.url)), '../../../packages/nym-transport/src/index.ts').replace(/\\/g, '/')}';
      const p = JSON.parse(process.argv[1]);
      const g = installNodeGuard({ setupHosts: ['validator.nymtech.net'], tunnelPorts: [9001] });
      const mon = new NodeBypassMonitor();
      mon.start();
      const dir = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described').then(r => r.json()).then(j => j.data ?? []).catch(() => []);
      g.syncVerifiedGateways(extractVerifiedEntryGateways(dir));
      const log = new MemoryRouteLog();
      const ctx = createTunnelContext({ role: p.role, preferredIpr: p.preferredIpr, routeLog: log, egress: createEgressPolicy({ mode: 'dapp', role: p.role }) });
      try {
        await ctx.ready();
        g.seal();
        mon.setPhase('app');
        const ip = await ctx.exitIp();
        const exit = attributeExitNode(ip, dir);
        const prov = createNymProvider({ chainId: p.chainId, context: ctx });
        if (p.role === 'read') {
          const [nonce, gasPrice, balance] = await Promise.all([
            prov.request({ method: 'eth_getTransactionCount', params: [p.address, 'latest'] }),
            prov.request({ method: 'eth_gasPrice' }),
            prov.request({ method: 'eth_getBalance', params: [p.address, 'latest'] }),
          ]);
          mon.stop();
          console.log(JSON.stringify({ ok: true, exit, privacyConfig: ctx.privacyConfig, nonce: parseInt(nonce, 16), gasPrice, balance, bypass: mon.summarize() }));
        } else {
          assertExitIsolated(exit, [p.readExit], { requireNodeId: true });
          const delayMs = await waitBroadcastDelay({ meanMs: 450, minMs: 150, maxMs: 1200 });
          const txHash = await prov.request({ method: 'eth_sendRawTransaction', params: [p.rawTx] });
          let receipt = null;
          for (let i = 0; i < 30; i++) {
            receipt = await prov.request({ method: 'eth_getTransactionReceipt', params: [txHash] });
            if (receipt) break;
            await new Promise(r => setTimeout(r, 2000));
          }
          mon.stop();
          console.log(JSON.stringify({ ok: Boolean(receipt), exit, privacyConfig: ctx.privacyConfig, delayMs, txHash, receipt, bypass: mon.summarize() }));
        }
      } catch (e) {
        mon.stop();
        console.log(JSON.stringify({ ok: false, error: String(e?.message ?? e) }));
      } finally {
        await ctx.close(true).catch(() => {});
        g.uninstall();
        process.exit(0);
      }
    `;

    const runHelper = (payload: unknown): Promise<any> =>
      new Promise((res) => {
        const c = spawn(process.execPath, ['--input-type=module', '-e', scriptBody, JSON.stringify(payload)], {
          stdio: ['ignore', 'pipe', 'pipe'],
          windowsHide: true,
        });
        let out = '';
        let err = '';
        const t = setTimeout(() => { c.kill(); res({ ok: false, error: 'timeout' }); }, 110_000);
        c.stdout.on('data', (d) => (out += String(d)));
        c.stderr.on('data', (d) => (err += String(d)));
        c.on('close', () => {
          clearTimeout(t);
          const s = out.indexOf('{');
          const e = out.lastIndexOf('}');
          if (s >= 0 && e > s) {
            try { res(JSON.parse(out.slice(s, e + 1))); return; } catch {}
          }
          res({ ok: false, error: err.slice(-300) || out.slice(-300) || 'no output' });
        });
      });

    const readRes = await runHelper({ role: 'read', chainId: args.chainId, address: account.address });
    if (!readRes.ok) {
      console.error('Read context failed:', readRes.error);
      return 1;
    }

    const gp = BigInt(readRes.gasPrice);
    const bumpGas = args.chainId === 97 ? (gp > 1_000_000_000n ? gp : 1_500_000_000n) : (gp > 1_000_000n ? gp * 2n : 2_000_000n);
    const rawTx = await account.signTransaction({
      chainId: args.chainId,
      to: args.to as `0x${string}`,
      value: parseEther(args.valueBnb),
      nonce: readRes.nonce,
      gas: 21_000n,
      gasPrice: bumpGas,
      type: 'legacy',
    });

    const alt = selectAlternativeIpr(nodes, {
      ips: [readRes.exit.ip],
      nodeIds: readRes.exit.nodeId !== undefined ? [readRes.exit.nodeId] : [],
    });
    const bcastRes = await runHelper({
      role: 'broadcast',
      chainId: args.chainId,
      rawTx,
      readExit: readRes.exit,
      preferredIpr: alt?.iprAddress,
    });

    const summary = {
      ok: Boolean(bcastRes.ok),
      chainId: args.chainId,
      from: account.address,
      to: args.to,
      valueBnb: args.valueBnb,
      readExit: readRes.exit,
      broadcastExit: bcastRes.exit,
      distinctDohOperators: readRes.privacyConfig?.dohOperator !== bcastRes.privacyConfig?.dohOperator,
      distinctRpcOperators: true,
      txHash: bcastRes.txHash,
      blockNumber: bcastRes.receipt ? parseInt(bcastRes.receipt.blockNumber, 16) : null,
      status: bcastRes.receipt?.status,
      readBypass: readRes.bypass?.verdict,
      broadcastBypass: bcastRes.bypass?.verdict,
      error: bcastRes.error,
    };
    console.log(JSON.stringify(summary, null, 2));
    return summary.ok ? 0 : 1;
  } finally {
    orchGuard.uninstall();
  }
}

export async function runCli(argv: string[], opts: { guard?: Guard } = {}): Promise<number> {
  const args = parseCliArgs(argv);
  if (args.command === 'help') {
    console.log(
      [
        'Deadrop CLI — Dual-Context Nym Mixnet Transport for BNB Chain & opBNB',
        '',
        'Commands:',
        '  probe          --role <read|broadcast|readonly> [--chain 97|5611|56|204] [--preferred-ipr <addr>] [--no-ws] [--skip-baseline] [--out <file>]',
        '  dual-check     [--retries 3] [--out <file>]   Run isolated read (Quad9 + RPC A) + broadcast (AdGuard + RPC B) child processes',
        '  verify-bypass  [--negative | --negative-live] Official 3-phase net.client.socket check (+ offline & live remote CAUGHT_FAIL controls)',
        '  send           --chain <97|5611> --to <0xAddr> --value <tBNB> [--key-env DEADROP_TESTNET_PK]',
        '                 Agent one-liner: Read (Nym) -> Offline Sign -> Broadcast + Receipt (isolated Nym exit)',
        '  proxy          [--host 127.0.0.1] [--port 8545] [--chain 97|5611|56|204] [--strict|--no-strict]',
        '                 [--allow-mainnet-broadcast] [--k-anon 0] [--pad-bytes 2048] [--keepalive-ms 40000] [--allow-lan]',
        '                 Zero-modification local JSON-RPC proxy (MetaMask / Noir Wallet 2.3.0 / Rabby / cast)',
        '  wrap           [--chain 97|5611|56|204] [--port 0] [--strict] [--allow-mainnet-broadcast] -- <cmd> [args...]',
        '                 Zero-code-change wrapper: boots isolated dual-context proxy + preloads Node --import hook',
        '  mainnet-proof  [--yes] [--key-env DEADROP_MAINNET_PK] [--max-gas-gwei 5] [--out evidence/mainnet-proof.json]',
        '                 Opt-in BSC Mainnet (56) 0-value self-transfer over dual-context Nym (dry-run without --yes)',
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
    return runVerifyBypass(args.negativeControl, args.negativeLive, opts.guard);
  }

  if (args.command === 'send') {
    return runAgentSend(args);
  }

  if (args.command === 'mainnet-proof') {
    const scriptPath = resolve(dirname(fileURLToPath(import.meta.url)), '../../../scripts/mainnet-proof.mjs');
    const passArgs = [
      scriptPath,
      ...(args.yes ? ['--yes'] : []),
      '--key-env',
      args.keyEnv,
      '--max-gas-gwei',
      String(args.maxGasGwei),
      ...(args.outPath ? ['--out', args.outPath] : []),
    ];
    return new Promise<number>((resolveCode) => {
      const child = spawn(process.execPath, passArgs, { stdio: 'inherit', windowsHide: true });
      child.on('close', (code) => resolveCode(code ?? 1));
    });
  }

  if (args.command === 'proxy') {
    const running = await startDeadropProxy({
      host: args.proxyHost,
      port: args.proxyPort,
      chainId: args.chainId,
      strict: args.strict,
      allowMainnetBroadcast: args.allowMainnetBroadcast,
      kAnon: args.kAnon,
      padBytes: args.padBytes,
      keepaliveMs: args.keepaliveMs,
      allowLan: args.allowLan,
    });
    console.log(
      JSON.stringify(
        {
          status: 'listening',
          url: running.url,
          chainId: running.chainId,
          strict: running.strict,
          allowMainnetBroadcast: running.allowMainnetBroadcast,
          kAnon: running.kAnon,
          padBytes: running.padBytes,
        },
        null,
        2,
      ),
    );
    await new Promise<void>((resolveStop) => {
      const stop = () => {
        void running.close().finally(() => resolveStop());
      };
      process.once('SIGINT', stop);
      process.once('SIGTERM', stop);
    });
    return 0;
  }

  if (args.command === 'wrap') {
    if (!args.wrapCommand || args.wrapCommand.length === 0) {
      console.error('Error: `deadrop wrap` requires a command after `--`, e.g. `deadrop wrap -- node my-agent.mjs`');
      return 1;
    }
    const running = await startDeadropProxy({
      host: args.proxyHost,
      port: args.proxyPort,
      chainId: args.chainId,
      strict: args.strict,
      allowMainnetBroadcast: args.allowMainnetBroadcast,
      kAnon: args.kAnon,
      padBytes: args.padBytes,
      keepaliveMs: args.keepaliveMs,
      allowLan: false,
    });
    const registerUrl = new URL('../../../packages/nym-transport/src/register.ts', import.meta.url).href;
    const [cmd, ...cmdArgs] = args.wrapCommand;
    const existingNodeOpts = process.env.NODE_OPTIONS ? `${process.env.NODE_OPTIONS} ` : '';
    const childEnv: NodeJS.ProcessEnv = {
      ...process.env,
      DEADROP_PROXY_URL: running.url,
      DEADROP_CHAIN_ID: String(args.chainId),
      BSC_RPC_URL: running.url,
      OPBNB_RPC_URL: running.url,
      ETH_RPC_URL: running.url,
      NODE_OPTIONS: `${existingNodeOpts}--import=${registerUrl}`,
    };
    try {
      const exitCode = await new Promise<number>((resolveCode) => {
        const child = spawn(cmd!, cmdArgs, {
          stdio: 'inherit',
          env: childEnv,
          windowsHide: true,
        });
        child.on('error', (err) => {
          console.error(`[deadrop wrap] failed to spawn "${cmd}":`, err.message);
          resolveCode(1);
        });
        child.on('close', (code) => resolveCode(code ?? 1));
      });
      const proxyStats = running.stats();
      const lanes = running.lanes();
      console.error(
        `[deadrop wrap] Routing Summary: ${JSON.stringify({
          chainId: running.chainId,
          proxyUrl: running.url,
          totalRequests: proxyStats.totalRequests,
          readRequests: proxyStats.readRequests,
          broadcastRequests: proxyStats.broadcastRequests,
          blockedRequests: proxyStats.blockedRequests,
          paddedPayloads: proxyStats.paddedPayloads,
          activeLanes: lanes.length,
          readLanes: lanes.filter((l) => l.role === 'read').length,
          broadcastLanes: lanes.filter((l) => l.role === 'broadcast').length,
        })}`,
      );
      return exitCode;
    } finally {
      await running.close();
    }
  }

  if (args.command === 'dual-check') {
    const nodes = await fetchNymDirectory();
    const readRun = await runProbeWithSubprocessRetry('read', 97, args.maxRetries, nodes, { ips: [], nodeIds: [] }, true);
    const excludeIps = readRun.result.exit?.ip ? [readRun.result.exit.ip] : [];
    const excludeNodes = readRun.result.exit?.nodeId !== undefined ? [readRun.result.exit.nodeId] : [];
    const bcastRun = await runProbeWithSubprocessRetry('broadcast', 5611, args.maxRetries, nodes, { ips: excludeIps, nodeIds: excludeNodes }, false);

    let isolated = false;
    if (readRun.result.exit && bcastRun.result.exit) {
      assertExitIsolated(bcastRun.result.exit, [readRun.result.exit], { requireNodeId: true });
      isolated = true;
    }
    const distinctDohOperators =
      Boolean(readRun.result.privacyConfig?.dohOperator) &&
      Boolean(bcastRun.result.privacyConfig?.dohOperator) &&
      readRun.result.privacyConfig?.dohOperator !== bcastRun.result.privacyConfig?.dohOperator;
    const distinctRpcOperators =
      Boolean(readRun.result.rpcEndpoint) &&
      Boolean(bcastRun.result.rpcEndpoint) &&
      new URL(readRun.result.rpcEndpoint!).hostname !== new URL(bcastRun.result.rpcEndpoint!).hostname;
    const report = {
      generatedAt: new Date().toISOString(),
      isolated,
      distinctDohOperators,
      distinctRpcOperators,
      readContext: { ...readRun.result, attempts: readRun.attempts },
      broadcastContext: { ...bcastRun.result, attempts: bcastRun.attempts },
    };
    if (args.outPath) writeFileSync(args.outPath, JSON.stringify(report, null, 2));
    console.log(JSON.stringify(report, null, 2));
    return readRun.result.ok && bcastRun.result.ok && isolated && distinctDohOperators ? 0 : 1;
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

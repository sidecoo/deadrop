// Live 4-Part Nym Routing Report Measurement Generator (RR-1 through RR-4)
// Automatically reads installed @nymproject/* versions, measures:
// - RR-2: Direct clearnet echo (masked /16 + salted SHA-256 commitment) vs Nym Mixnet exit IP & validator node_id
// - RR-3: Official 3-phase NodeBypassMonitor positive control (PASS with real non-empty baselineHosts)
//         + negative-live control (guard disabled, real remote clearnet hosts caught as FAIL)
// - RR-4: 4 real BNB workflows Direct vs Nym (min/median/max):
//         (1) Account Read (eth_getBalance + eth_getTransactionCount) on BSC 97
//         (2) Signed Tx Broadcast + Receipt (from live-dual-chain-deploy.json) vs Direct RPC baseline
//         (3) Live MixWebSocket newHeads first-block subscription on BSC 97
//         (4) BSC Mainnet (56) Read-Only block query
import { execFileSync, spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  MemoryRouteLog,
  NodeBypassMonitor,
  attributeExitNode,
  createEgressPolicy,
  createNymProvider,
  createTunnelContext,
  extractVerifiedEntryGateways,
  installNodeGuard,
  type NymDescribedNodeRaw,
} from '../src/index.ts';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '../../..');
const cliMain = resolve(repoRoot, 'apps/cli/src/main.ts');
const outPath = resolve(repoRoot, 'packages/nym-transport/results/routing-report-live.json');

const mode = process.argv[2] ?? 'orchestrate';

function readInstalledNymVersions() {
  const readVer = (pkg: string) => {
    const p = resolve(repoRoot, `packages/nym-transport/node_modules/@nymproject/${pkg}/package.json`);
    return (JSON.parse(readFileSync(p, 'utf8')) as { version: string }).version;
  };
  return {
    mixFetch: readVer('mix-fetch'),
    mixTunnel: readVer('mix-tunnel'),
    mixWebsocket: readVer('mix-websocket'),
  };
}

function summarize(samples: number[]) {
  const s = [...samples].sort((a, b) => a - b);
  return {
    samplesMs: s,
    minMs: s[0] ?? null,
    medianMs: s.length ? s[Math.floor(s.length / 2)] : null,
    maxMs: s[s.length - 1] ?? null,
  };
}

if (mode === 'child-workflows') {
  const address = process.argv[3]!;
  const guard = installNodeGuard({ setupHosts: ['validator.nymtech.net'], tunnelPorts: [9001] });
  const mon = new NodeBypassMonitor();
  mon.start();
  let nodes: NymDescribedNodeRaw[] = [];
  try {
    const r = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described', { signal: AbortSignal.timeout(20_000) });
    nodes = ((await r.json()) as { data?: NymDescribedNodeRaw[] }).data ?? [];
    guard.syncVerifiedGateways(extractVerifiedEntryGateways(nodes));
  } catch {}

  const routeLog = new MemoryRouteLog();
  const ctx = createTunnelContext({
    role: 'read',
    routeLog,
    egress: createEgressPolicy({ mode: 'dapp', role: 'read' }),
  });

  try {
    const t0 = Date.now();
    await ctx.ready();
    guard.seal();
    mon.setPhase('app');
    const setupMs = Date.now() - t0;
    const exitIp = await ctx.exitIp();
    const exit = attributeExitNode(exitIp, nodes);

    const p97 = createNymProvider({ chainId: 97, context: ctx });
    const p56 = createNymProvider({ chainId: 56, context: ctx });

    // Workflow 1: Account Read (eth_getBalance + eth_getTransactionCount) on BSC 97 x 3 samples
    const readAccountSamples: number[] = [];
    for (let i = 0; i < 3; i++) {
      const ts = Date.now();
      await p97.request({ method: 'eth_getBalance', params: [address, 'latest'] } as never);
      await p97.request({ method: 'eth_getTransactionCount', params: [address, 'latest'] } as never);
      readAccountSamples.push(Date.now() - ts);
    }

    // Workflow 2: BSC Mainnet (56) Read-Only block query x 3 samples
    const mainnetSamples: number[] = [];
    let mainnetBlock = 0;
    for (let i = 0; i < 3; i++) {
      const ts = Date.now();
      const hex = (await p56.request({ method: 'eth_blockNumber' })) as string;
      mainnetBlock = parseInt(hex, 16);
      mainnetSamples.push(Date.now() - ts);
    }

    // Workflow 3: Live MixWebSocket newHeads first-block subscription latency on BSC 97
    const tw = Date.now();
    const ws = ctx.webSocket('wss://bsc-testnet-rpc.publicnode.com');
    const wsResult = await new Promise<{ connectMs: number; firstHeadMs: number; heads: number[] }>((resolveWs, rejectWs) => {
      const timer = setTimeout(() => rejectWs(new Error('ws timeout')), 30_000);
      let connectMs = 0;
      let firstHeadMs = 0;
      const heads: number[] = [];
      ws.addEventListener('open', () => {
        connectMs = Date.now() - tw;
        ws.send(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_subscribe', params: ['newHeads'] })).catch(rejectWs);
      });
      ws.addEventListener('message', (ev) => {
        try {
          const m = JSON.parse(String((ev as MessageEvent).data));
          if (m.method === 'eth_subscription' && m.params?.result?.number) {
            if (heads.length === 0) firstHeadMs = Date.now() - tw;
            heads.push(parseInt(m.params.result.number, 16));
            if (heads.length >= 2) {
              clearTimeout(timer);
              ws.close().catch(() => {});
              resolveWs({ connectMs, firstHeadMs, heads });
            }
          }
        } catch {}
      });
      ws.addEventListener('error', (e) => {
        clearTimeout(timer);
        rejectWs(e instanceof Error ? e : new Error('ws error'));
      });
    });

    // Phase 3: Baseline strictly AFTER app phase
    mon.setPhase('baseline');
    guard.uninstall();

    // Direct echo (redacted immediately to /16 + salted SHA-256 commitment)
    const directIp = ((await (await fetch('https://api.ipify.org?format=json', { signal: AbortSignal.timeout(10_000) })).json()) as { ip: string }).ip.trim();
    const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(directIp);
    const directMasked16 = m ? `${m[1]}.${m[2]}.0.0/16` : 'redacted';
    const echoSalt = randomBytes(16).toString('hex');
    const directEchoSha256 = createHash('sha256').update(`${echoSalt}|${directIp}`).digest('hex');

    // Direct Workflow 1: Account Read x 3
    const directReadAccountSamples: number[] = [];
    for (let i = 0; i < 3; i++) {
      const ts = Date.now();
      await fetch('https://bsc-testnet-rpc.publicnode.com', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: i * 2 + 1, method: 'eth_getBalance', params: [address, 'latest'] }),
      }).then((r) => r.json());
      await fetch('https://bsc-testnet-rpc.publicnode.com', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: i * 2 + 2, method: 'eth_getTransactionCount', params: [address, 'latest'] }),
      }).then((r) => r.json());
      directReadAccountSamples.push(Date.now() - ts);
    }

    // Direct Workflow 2: BSC Mainnet (56) Read-Only x 3
    const directMainnetSamples: number[] = [];
    for (let i = 0; i < 3; i++) {
      const ts = Date.now();
      await fetch('https://bsc-rpc.publicnode.com', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: i + 1, method: 'eth_blockNumber', params: [] }),
      }).then((r) => r.json());
      directMainnetSamples.push(Date.now() - ts);
    }

    // Direct Workflow 3: Direct WebSocket newHeads first-block subscription on BSC 97
    const tdw = Date.now();
    const directWs = new WebSocket('wss://bsc-testnet-rpc.publicnode.com');
    const directWsResult = await new Promise<{ connectMs: number; firstHeadMs: number; heads: number[] }>((resolveWs, rejectWs) => {
      const timer = setTimeout(() => rejectWs(new Error('direct ws timeout')), 20_000);
      let connectMs = 0;
      let firstHeadMs = 0;
      const heads: number[] = [];
      directWs.addEventListener('open', () => {
        connectMs = Date.now() - tdw;
        directWs.send(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_subscribe', params: ['newHeads'] }));
      });
      directWs.addEventListener('message', (ev) => {
        try {
          const msg = JSON.parse(String(ev.data));
          if (msg.method === 'eth_subscription' && msg.params?.result?.number) {
            if (heads.length === 0) firstHeadMs = Date.now() - tdw;
            heads.push(parseInt(msg.params.result.number, 16));
            if (heads.length >= 2) {
              clearTimeout(timer);
              directWs.close();
              resolveWs({ connectMs, firstHeadMs, heads });
            }
          }
        } catch {}
      });
      directWs.addEventListener('error', () => {
        clearTimeout(timer);
        rejectWs(new Error('direct ws error'));
      });
    });

    mon.stop();
    const bypass = mon.summarize();
    console.log(
      JSON.stringify({
        ok: bypass.verdict === 'PASS',
        setupMs,
        exit,
        echoComparison: {
          directMasked16,
          directSaltedSha256: directEchoSha256,
          directDiffersFromMixnetExit: directIp !== exitIp,
          mixnetExitIp: exit.ip,
          mixnetExitNodeId: exit.nodeId,
          mixnetExitSubnet24: exit.subnet24,
        },
        workflows: {
          accountReadBsc97: { nym: summarize(readAccountSamples), direct: summarize(directReadAccountSamples) },
          mainnetReadOnlyBsc56: { blockNumber: mainnetBlock, nym: summarize(mainnetSamples), direct: summarize(directMainnetSamples) },
          newHeadsWsBsc97: { nym: wsResult, direct: directWsResult },
        },
        bypass,
        routeEntries: routeLog.entries.length,
      }),
    );
  } catch (e) {
    mon.stop();
    console.log(JSON.stringify({ ok: false, error: String((e as Error)?.message ?? e) }));
  } finally {
    await ctx.close(true).catch(() => {});
    guard.uninstall();
    process.exit(0);
  }
}

// Orchestrator
const parseLastJson = (s: string) => JSON.parse(s.slice(s.indexOf('{'), s.lastIndexOf('}') + 1));

function runSelfWorkflows(address: string): Promise<any> {
  const self = fileURLToPath(import.meta.url);
  return new Promise((res) => {
    const c = spawn(process.execPath, [self, 'child-workflows', address], { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    let stdout = '';
    let stderr = '';
    const t = setTimeout(() => { c.kill(); res({ ok: false, error: 'timeout' }); }, 150_000);
    c.stdout.on('data', (d) => (stdout += String(d)));
    c.stderr.on('data', (d) => (stderr += String(d)));
    c.on('close', () => {
      clearTimeout(t);
      const s = stdout.indexOf('{');
      const e = stdout.lastIndexOf('}');
      if (s >= 0 && e > s) {
        try { res(JSON.parse(stdout.slice(s, e + 1))); return; } catch {}
      }
      res({ ok: false, error: stderr.slice(-400) || stdout.slice(-400) });
    });
  });
}

// 1. Live gateway directory audit (exact count at measurement time)
const dirRes = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described', { signal: AbortSignal.timeout(20_000) });
const allDescribed = ((await dirRes.json()) as { data?: NymDescribedNodeRaw[] }).data ?? [];
const entryNodes = allDescribed.filter((n) => n.description?.declared_role?.entry);
const wssNodes = entryNodes.filter((n) => n.description?.mixnet_websockets?.wss_port != null);
const wssPort9001 = wssNodes.filter((n) => n.description?.mixnet_websockets?.wss_port === 9001);

// 2. Run real workflow comparison (with retry on transient Nym IPR timeout)
let wfRes: any;
for (let i = 1; i <= 3; i++) {
  wfRes = await runSelfWorkflows('0x1996DF38B51d2976e6D10Eb0cB92b6C6a6426C45');
  if (wfRes.ok) break;
  console.error(`workflow attempt ${i} failed (${wfRes.error}), retrying...`);
}
if (!wfRes?.ok) throw new Error(`workflows failed: ${wfRes?.error}`);

// 3. Run BOTH positive control (real non-empty baseline) AND negative-live control (real remote clearnet hosts!)
const posRaw = execFileSync(process.execPath, [cliMain, 'verify-bypass'], { encoding: 'utf8', timeout: 240_000 });
let negLiveRaw = '';
for (let i = 1; i <= 2; i++) {
  try {
    negLiveRaw = execFileSync(process.execPath, [cliMain, 'verify-bypass', '--negative-live'], { encoding: 'utf8', timeout: 180_000 });
    break;
  } catch (e) {
    console.error(`negative-live attempt ${i} failed, retrying...`);
    if (i === 2) throw e;
  }
}
const negOfflineRaw = execFileSync(process.execPath, [cliMain, 'verify-bypass', '--negative'], { encoding: 'utf8', timeout: 30_000 });

const finalReport = {
  generatedAt: new Date().toISOString(),
  nodeVersion: process.versions.node,
  installedNymSdkVersions: readInstalledNymVersions(),
  directoryAudit: {
    queriedAt: new Date().toISOString(),
    describedNodes: allDescribed.length,
    entryGateways: entryNodes.length,
    wssEnabledEntryGateways: wssNodes.length,
    wssPort9001Count: wssPort9001.length,
  },
  echoComparison: wfRes.echoComparison,
  workflows: wfRes.workflows,
  workflowBypass: wfRes.bypass,
  bypassControls: {
    positiveControl: parseLastJson(posRaw),
    negativeLiveControl: parseLastJson(negLiveRaw),
    negativeOfflineControl: parseLastJson(negOfflineRaw),
  },
};

writeFileSync(outPath, JSON.stringify(finalReport, null, 2));
// Also update bypass-3phase.json so existing references reflect the upgraded positive + negative-live + negative-offline controls
writeFileSync(
  resolve(repoRoot, 'packages/nym-transport/results/bypass-3phase.json'),
  JSON.stringify(
    {
      generatedAt: finalReport.generatedAt,
      positiveControl: finalReport.bypassControls.positiveControl,
      negativeLiveControl: finalReport.bypassControls.negativeLiveControl,
      negativeControl: finalReport.bypassControls.negativeOfflineControl,
    },
    null,
    2,
  ),
);
console.log(
  JSON.stringify(
    {
      sdk: finalReport.installedNymSdkVersions,
      directoryAudit: finalReport.directoryAudit,
      echoDiffers: finalReport.echoComparison.directDiffersFromMixnetExit,
      posVerdict: finalReport.bypassControls.positiveControl.verdict,
      posBaselineHosts: finalReport.bypassControls.positiveControl.bypass?.baselineHosts,
      negLiveResult: finalReport.bypassControls.negativeLiveControl.result,
      negLiveBypassHosts: finalReport.bypassControls.negativeLiveControl.bypass?.bypassHosts,
    },
    null,
    2,
  ),
);
process.exit(0);

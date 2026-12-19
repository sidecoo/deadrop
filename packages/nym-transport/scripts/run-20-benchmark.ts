// 20-run isolated subprocess reliability & latency benchmark (10 read/Quad9 + 10 broadcast/AdGuard Unfiltered)
// plus post-app direct baseline measurements across 4 live BNB Chain endpoints (defeating HTTP Keep-Alive masking).
import { spawn } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { selectAlternativeIpr, type NymDescribedNodeRaw } from '../src/index.ts';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '../../..');
const cliMain = resolve(repoRoot, 'apps/cli/src/main.ts');
const outPath = resolve(repoRoot, 'packages/nym-transport/results/benchmark-20.json');

const TOTAL_RUNS = Number(process.argv[2] ?? 20);
const CONCURRENCY = 2;
const MAX_RETRIES = 3;

async function fetchDirectory(): Promise<NymDescribedNodeRaw[]> {
  const r = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described', { signal: AbortSignal.timeout(20_000) });
  return ((await r.json()) as { data?: NymDescribedNodeRaw[] }).data ?? [];
}

function runOneChild(role: 'read' | 'broadcast', chainId: number, preferredIpr?: string, includeWs = false): Promise<any> {
  return new Promise((res) => {
    const args = [cliMain, 'probe', '--role', role, '--chain', String(chainId)];
    if (!includeWs) args.push('--no-ws');
    if (preferredIpr) args.push('--preferred-ipr', preferredIpr);
    const c = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => { c.kill(); res({ ok: false, error: 'timeout 85s' }); }, 85_000);
    c.stdout.on('data', (d) => (stdout += String(d)));
    c.stderr.on('data', (d) => (stderr += String(d)));
    c.on('close', () => {
      clearTimeout(timer);
      const s = stdout.indexOf('{');
      const e = stdout.lastIndexOf('}');
      if (s >= 0 && e > s) {
        try { res(JSON.parse(stdout.slice(s, e + 1))); return; } catch {}
      }
      res({ ok: false, error: stderr.slice(-250) || stdout.slice(-250) || 'no output' });
    });
  });
}

async function runSlot(n: number, nodes: readonly NymDescribedNodeRaw[]) {
  const role: 'read' | 'broadcast' = n % 2 === 1 ? 'read' : 'broadcast';
  const chainId = role === 'read' ? 97 : 5611;
  const includeWs = n <= 4 && role === 'read';
  const badIps: string[] = [];
  let preferredIpr: string | undefined;
  let last: any;
  for (let attempt = 1; attempt <= MAX_RETRIES; attempt++) {
    last = await runOneChild(role, chainId, preferredIpr, includeWs);
    if (last.ok) {
      return { n, role, chainId, attempts: attempt, ok: true, setupMs: last.setupMs, dnsMs: last.dnsMs, rpcMs: last.rpcMs, wsConnectMs: last.wsConnectMs, wsHeads: last.wsHeads, exit: last.exit, dohOperator: last.privacyConfig?.dohOperator, bypassVerdict: last.bypass?.verdict };
    }
    if (last.exit?.ip) badIps.push(last.exit.ip);
    preferredIpr = selectAlternativeIpr(nodes, { ips: badIps })?.iprAddress;
  }
  return { n, role, chainId, attempts: MAX_RETRIES, ok: false, error: last?.error };
}

async function measureDirectBaseline() {
  const targets = [
    { flow: 'BSC Testnet RPC (publicnode)', url: 'https://bsc-testnet-rpc.publicnode.com', chainId: 97 },
    { flow: 'BSC Testnet Fallback (thirdweb)', url: 'https://97.rpc.thirdweb.com', chainId: 97 },
    { flow: 'opBNB Testnet RPC', url: 'https://opbnb-testnet-rpc.bnbchain.org', chainId: 5611 },
    { flow: 'BSC Mainnet Read-Only RPC', url: 'https://bsc-rpc.publicnode.com', chainId: 56 },
  ];
  const out = [];
  for (const t of targets) {
    const times: number[] = [];
    for (let i = 0; i < 5; i++) {
      const t0 = Date.now();
      const r = await fetch(t.url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: i + 1, method: 'eth_blockNumber', params: [] }),
        signal: AbortSignal.timeout(15_000),
      });
      await r.json();
      times.push(Date.now() - t0);
    }
    times.sort((a, b) => a - b);
    out.push({ ...t, samplesMs: times, minMs: times[0], medianMs: times[2], maxMs: times[4] });
  }
  return out;
}

const nodes = await fetchDirectory();
const runs: any[] = [];
for (let i = 1; i <= TOTAL_RUNS; i += CONCURRENCY) {
  const batch = [];
  for (let j = i; j < i + CONCURRENCY && j <= TOTAL_RUNS; j++) batch.push(runSlot(j, nodes));
  const settled = await Promise.all(batch);
  for (const r of settled) {
    runs.push(r);
    console.error(`[bench ${r.n}/${TOTAL_RUNS}] role=${r.role} ok=${r.ok} att=${r.attempts} setup=${r.setupMs ?? '-'}ms rpc=${r.rpcMs ?? '-'}ms exit=${r.exit?.ip ?? '-'} node=#${r.exit?.nodeId ?? '-'}`);
  }
}

const directBaselines = await measureDirectBaseline();
const okRuns = runs.filter((r) => r.ok);
const median = (arr: number[]) => {
  if (arr.length === 0) return null;
  const s = [...arr].sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)];
};
const readOk = okRuns.filter((r) => r.role === 'read');
const bcastOk = okRuns.filter((r) => r.role === 'broadcast');
const report = {
  generatedAt: new Date().toISOString(),
  totalRuns: TOTAL_RUNS,
  succeeded: okRuns.length,
  successRatePct: Number(((okRuns.length / TOTAL_RUNS) * 100).toFixed(1)),
  firstAttemptSucceeded: okRuns.filter((r) => r.attempts === 1).length,
  distinctExitIps: new Set(okRuns.map((r) => r.exit?.ip).filter(Boolean)).size,
  distinctSubnets24: new Set(okRuns.map((r) => r.exit?.subnet24).filter(Boolean)).size,
  readQuad9: {
    runs: runs.filter((r) => r.role === 'read').length,
    succeeded: readOk.length,
    medianSetupMs: median(readOk.map((r) => r.setupMs)),
    medianDnsMs: median(readOk.map((r) => r.dnsMs)),
    medianRpcMs: median(readOk.map((r) => r.rpcMs)),
  },
  broadcastAdGuard: {
    runs: runs.filter((r) => r.role === 'broadcast').length,
    succeeded: bcastOk.length,
    medianSetupMs: median(bcastOk.map((r) => r.setupMs)),
    medianDnsMs: median(bcastOk.map((r) => r.dnsMs)),
    medianRpcMs: median(bcastOk.map((r) => r.rpcMs)),
  },
  allBypassPassed: okRuns.every((r) => r.bypassVerdict === 'PASS'),
  directBaselines,
  runs,
};
writeFileSync(outPath, JSON.stringify(report, null, 2));
console.log(JSON.stringify({ succeeded: report.succeeded, totalRuns: report.totalRuns, successRatePct: report.successRatePct, distinctExitIps: report.distinctExitIps, distinctSubnets24: report.distinctSubnets24, readQuad9: report.readQuad9, broadcastAdGuard: report.broadcastAdGuard }, null, 2));
process.exit(0);

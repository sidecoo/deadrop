#!/usr/bin/env node
/**
 * Deadrop 20-Run Live Dual-Account Nym Split Reliability Check
 *
 * Serves the built `apps/web/dist` bundle locally with the exact Cloudflare Pages CSP
 * headers (including zero-redirect HTTP 200 `/tunnel-frame`), launches headless Chrome
 * via `playwright-core`, and clicks the real "Run Live Account A vs B Split (2 Iframes)"
 * button 20 times in fresh isolated browser contexts against BSC Mainnet (56 RO, $0 spend).
 *
 * Proves the P0-1 independent 3-exit hot-swap retry fix on BOTH Account A and Account B
 * (`@deadrop/exit-hotswap`) end-to-end on the live Nym mixnet.
 *
 * Usage:
 *   node scripts/reliability-20-dual-lane.mjs [--runs 20] [--concurrency 2] [--out evidence/dual-lane-reliability-20.json]
 */
import { createServer } from 'node:http';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..');
const distDir = resolve(repoRoot, 'apps/web/dist');

const argv = process.argv.slice(2);
const getArg = (flag, fallback) => {
  const i = argv.indexOf(flag);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : fallback;
};
const TOTAL_RUNS = Math.max(1, Number(getArg('--runs', '20')));
const CONCURRENCY = Math.max(1, Math.min(4, Number(getArg('--concurrency', '2'))));
const OUT_PATH = resolve(repoRoot, getArg('--out', 'evidence/dual-lane-reliability-20.json'));

if (!existsSync(join(distDir, 'index.html'))) {
  console.error('apps/web/dist/index.html missing — run `cd apps/web && npm run build` first.');
  process.exit(1);
}

const req = createRequire(resolve(repoRoot, 'packages/nym-transport/package.json'));
const { chromium } = req('playwright-core');

function findChromeExecutable() {
  const candidates = [
    process.env.CHROME_PATH,
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean);
  for (const p of candidates) {
    if (existsSync(p)) return p;
  }
  return undefined;
}

const MIME_BY_EXT = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.wasm': 'application/wasm',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

const CSP_MAIN =
  "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self' https://validator.nymtech.net wss://*:9001; worker-src 'self' blob:; child-src 'self'; frame-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self';";
const CSP_FRAME =
  "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self' https://validator.nymtech.net wss://*:9001; worker-src 'self' blob:; child-src 'self'; frame-src 'self'; frame-ancestors 'self'; object-src 'none'; base-uri 'none'; form-action 'self';";

function startDistServer() {
  return new Promise((resolveSrv) => {
    const srv = createServer((reqHttp, res) => {
      const urlPath = (reqHttp.url || '/').split('?')[0];
      const isFrame = urlPath === '/tunnel-frame' || urlPath === '/tunnel-frame.html';
      const rel = urlPath === '/' ? 'index.html' : isFrame ? 'tunnel-frame.html' : urlPath.replace(/^\/+/, '');
      const full = resolve(distDir, rel);
      if (!full.startsWith(distDir) || !existsSync(full)) {
        res.writeHead(404);
        res.end('Not Found');
        return;
      }
      const ext = extname(full).toLowerCase();
      res.writeHead(200, {
        'Content-Type': MIME_BY_EXT[ext] || 'application/octet-stream',
        'Content-Security-Policy': isFrame ? CSP_FRAME : CSP_MAIN,
        'X-Frame-Options': isFrame ? 'SAMEORIGIN' : 'DENY',
        'X-Content-Type-Options': 'nosniff',
        'X-DNS-Prefetch-Control': 'off',
        'Referrer-Policy': 'no-referrer',
      });
      res.end(readFileSync(full));
    });
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      resolveSrv({ srv, url: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function median(nums) {
  if (nums.length === 0) return 0;
  const sorted = [...nums].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0 ? Math.round((sorted[mid - 1] + sorted[mid]) / 2) : sorted[mid];
}

function parseExitLine(text) {
  const m = /(\d{1,3}(?:\.\d{1,3}){3})\s+\(#(\d+),\s*([^)]+)\)/.exec(text || '');
  if (!m) return null;
  const ip = m[1];
  const parts = ip.split('.');
  return {
    ip,
    subnet24: `${parts[0]}.${parts[1]}.${parts[2]}.0/24`,
    nodeId: Number(m[2]),
    location: m[3].trim(),
  };
}

const { srv, url } = await startDistServer();
const chromePath = findChromeExecutable();
const browser = await chromium.launch({
  executablePath: chromePath,
  headless: true,
  args: ['--no-sandbox', '--disable-dev-shm-usage'],
});

const runs = [];
let nextRunIdx = 1;

async function executeOneRun(runNumber) {
  const t0 = Date.now();
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await context.newPage();
  const consoleErrors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });
  page.on('pageerror', (err) => {
    consoleErrors.push(err.message);
  });

  try {
    await page.goto(url, { waitUntil: 'networkidle', timeout: 25_000 });
    const btn = page.getByRole('button', { name: /Run Live Account A vs B Split/i });
    await btn.click();

    // Wait for button to re-enable after split finishes (up to 180s covering up to 3 exits/lane)
    // Note: Playwright signature is waitForFunction(pageFunction, arg, options)!
    await page.waitForFunction(
      () => {
        const b = Array.from(document.querySelectorAll('button')).find((el) =>
          /Run Live Account A vs B Split|Retry Live Account A vs B Split|Probing 2 Live Nym Exits/i.test(
            el.textContent || '',
          ),
        );
        return Boolean(b && !b.hasAttribute('disabled'));
      },
      undefined,
      { timeout: 180_000 },
    );

    const extracted = await page.evaluate(() => {
      const card3 = document.querySelectorAll('.compare-card')[2];
      const badge = card3?.querySelector('.badge')?.textContent?.trim() || '';
      const dds = Array.from(card3?.querySelectorAll('dd') || []).map((el) => el.textContent?.trim() || '');
      const foot = card3?.querySelector('.compare-card-foot')?.textContent?.trim() || '';
      const ledgerText = document.querySelector('.ledger-bar')?.textContent?.trim() || '';
      const directMatch = /Direct RPC \/ IP Leaks:\s*(\d+)/.exec(ledgerText);
      const statusEl = document.querySelector('section[aria-labelledby="rpc-perspective-heading"] [role="status"]');
      return {
        badge,
        ddA: dds[0] || '',
        ddB: dds[1] || '',
        ddIso: dds[2] || '',
        foot,
        statusText: statusEl?.textContent?.trim() || '',
        directRpcLeaks: directMatch ? Number(directMatch[1]) : -1,
      };
    });

    const wallMs = Date.now() - t0;
    const exitA = parseExitLine(extracted.ddA);
    const exitB = parseExitLine(extracted.ddB);
    const ok =
      extracted.badge.includes('VERIFIED LIVE: UNLINKABLE AT NETWORK LAYER') &&
      Boolean(exitA) &&
      Boolean(exitB) &&
      exitA.ip !== exitB.ip &&
      exitA.subnet24 !== exitB.subnet24 &&
      exitA.nodeId !== exitB.nodeId &&
      extracted.directRpcLeaks === 0 &&
      !extracted.foot.includes('A 0ms / B 0ms');

    const attMatch = /\[(\d+)\/3\].*\[(\d+)\/3\]/.exec(extracted.statusText);
    const record = {
      run: runNumber,
      ok,
      wallMs,
      verdict: extracted.badge,
      attemptsA: attMatch ? Number(attMatch[1]) : ok ? 1 : 3,
      attemptsB: attMatch ? Number(attMatch[2]) : ok ? 1 : 3,
      exitA,
      exitB,
      isolationSummary: extracted.ddIso,
      footer: extracted.foot,
      directRpcLeaks: extracted.directRpcLeaks,
      consoleErrorCount: consoleErrors.length,
      consoleErrors: consoleErrors.slice(0, 3),
    };
    console.log(
      `[run ${String(runNumber).padStart(2, '0')}/${TOTAL_RUNS}] ${ok ? 'PASS' : 'FAIL'} · ${Math.round(wallMs / 1000)}s · A=${exitA ? `${exitA.location}#${exitA.nodeId}` : 'FAIL'}(att=${record.attemptsA}) ≠ B=${exitB ? `${exitB.location}#${exitB.nodeId}` : 'FAIL'}(att=${record.attemptsB}) · leaks=${record.directRpcLeaks}`,
    );
    return record;
  } catch (err) {
    const wallMs = Date.now() - t0;
    const record = {
      run: runNumber,
      ok: false,
      wallMs,
      verdict: 'ERROR',
      attemptsA: 0,
      attemptsB: 0,
      exitA: null,
      exitB: null,
      error: err instanceof Error ? err.message : String(err),
      directRpcLeaks: -1,
      consoleErrorCount: consoleErrors.length,
    };
    console.log(`[run ${String(runNumber).padStart(2, '0')}/${TOTAL_RUNS}] FAIL · ${Math.round(wallMs / 1000)}s · ${record.error}`);
    return record;
  } finally {
    await context.close().catch(() => {});
  }
}

console.log(`=== Deadrop ${TOTAL_RUNS}-Run Live Dual-Account Nym Split Reliability Check (concurrency=${CONCURRENCY}, BSC 56 RO) ===`);
const workers = Array.from({ length: CONCURRENCY }, async () => {
  while (true) {
    const myRun = nextRunIdx++;
    if (myRun > TOTAL_RUNS) break;
    const r = await executeOneRun(myRun);
    runs.push(r);
  }
});

await Promise.all(workers);
await browser.close();
srv.close();

runs.sort((a, b) => a.run - b.run);
const succeeded = runs.filter((r) => r.ok).length;
const allExits = runs.flatMap((r) => [r.exitA, r.exitB]).filter(Boolean);
const distinctIps = new Set(allExits.map((e) => e.ip));
const distinctSubnets = new Set(allExits.map((e) => e.subnet24));
const distinctNodes = new Set(allExits.map((e) => e.nodeId));
const distinctCountries = new Set(allExits.map((e) => e.location).filter((l) => l && l !== '?'));
const retriedRuns = runs.filter((r) => r.ok && (r.attemptsA > 1 || r.attemptsB > 1)).length;

const report = {
  generatedAt: new Date().toISOString(),
  protocol: 'deadrop-dual-lane-browser-reliability-20',
  package: '@deadrop/exit-hotswap',
  chainId: 56,
  network: 'BNB Smart Chain Mainnet (Read-Only, $0 spend)',
  accountA: '0xD4227227cEe65e6946eAa556bDAF2652C33c700b',
  accountB: '0x9EbCC15e3b643283d8Bb196ADaD21cfF12ff80Fd',
  maxAttemptsPerLane: 3,
  totalRuns: TOTAL_RUNS,
  succeeded,
  failed: TOTAL_RUNS - succeeded,
  successRatePct: Number(((succeeded / TOTAL_RUNS) * 100).toFixed(1)),
  recoveredViaMultiExitRetry: retriedRuns,
  medianWallMs: median(runs.filter((r) => r.ok).map((r) => r.wallMs)),
  distinctExitIpsObserved: distinctIps.size,
  distinctSubnets24Observed: distinctSubnets.size,
  distinctNodeIdsObserved: distinctNodes.size,
  distinctCountriesObserved: [...distinctCountries].sort(),
  zeroDirectRpcLeaksAllRuns: runs.every((r) => r.directRpcLeaks === 0),
  zeroConsoleErrorsAllRuns: runs.every((r) => r.consoleErrorCount === 0),
  runs,
};

writeFileSync(OUT_PATH, JSON.stringify(report, null, 2) + '\n');
console.log(`\n=== Reliability Summary: ${succeeded}/${TOTAL_RUNS} (${report.successRatePct}%) · retried=${retriedRuns} · median=${report.medianWallMs}ms · exits=${distinctNodes.size} nodes / ${distinctCountries.size} countries ===`);
console.log(`Saved to ${OUT_PATH}`);
process.exit(succeeded >= Math.ceil(TOTAL_RUNS * 0.9) ? 0 : 1);

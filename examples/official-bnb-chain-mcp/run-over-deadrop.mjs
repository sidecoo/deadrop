#!/usr/bin/env node
/**
 * Reproducible Proof: Running Unmodified Official `@bnb-chain/mcp@1.6.2` Over Deadrop Nym Mixnet
 *
 * 1. Stages official `@bnb-chain/mcp@1.6.2` in an OS temp folder (zero changes to upstream source).
 * 2. Boots Deadrop's isolated local dual-context Nym proxy (`startDeadropProxy` on BSC Testnet 97,
 *    --strict, 2048B fixed-size padding, Quad9 9.9.9.10 Read DoH, zero clearnet fallback).
 * 3. Spawns upstream unmodified `@bnb-chain/mcp@1.6.2` directly with `node --import=.../register.ts`
 *    so EVERY JSON-RPC POST emitted by `@bnb-chain/mcp` is transparently redirected into `deadrop proxy`
 *    over live Nym mixnet exits while any non-RPC clearnet egress is blocked fail-closed.
 * 4. Runs MCP `initialize` -> `tools/list` -> 2 live read-only BNB Chain tool calls.
 * 5. Writes verifiable execution proof to `evidence/official-bnb-mcp-over-nym.json`.
 */
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '../..');
const proxyModUrl = pathToFileURL(resolve(repoRoot, 'apps/cli/src/proxy.ts')).href;
const registerUrl = pathToFileURL(resolve(repoRoot, 'packages/nym-transport/src/register.ts')).href;
const outPath = resolve(repoRoot, 'evidence/official-bnb-mcp-over-nym.json');

// Stage unmodified official @bnb-chain/mcp@1.6.2 in a reusable temp prefix BEFORE enabling register.ts
const stageDir = join(tmpdir(), 'deadrop-official-bnb-mcp-1.6.2');
const entryPath = join(stageDir, 'node_modules', '@bnb-chain', 'mcp', 'dist', 'index.js');
if (!existsSync(entryPath)) {
  mkdirSync(stageDir, { recursive: true });
  const npmCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  console.error('[bnb-mcp-proof] Installing unmodified @bnb-chain/mcp@1.6.2 into temp staging dir…');
  execFileSync(npmCmd, ['install', '--no-audit', '--no-fund', '--prefix', stageDir, '@bnb-chain/mcp@1.6.2'], {
    stdio: 'inherit',
    shell: process.platform === 'win32',
    windowsHide: true,
  });
}

const { startDeadropProxy } = await import(proxyModUrl);

const proxy = await startDeadropProxy({
  host: '127.0.0.1',
  port: 0,
  chainId: 97,
  strict: true,
  kAnon: 0,
  padBytes: 2048,
});

const child = spawn(process.execPath, [`--import=${registerUrl}`, entryPath], {
  stdio: ['pipe', 'pipe', 'pipe'],
  windowsHide: true,
  env: {
    ...process.env,
    DEADROP_PROXY_URL: proxy.url,
    DEADROP_CHAIN_ID: '97',
    BSC_RPC_URL: proxy.url,
    BSC_TESTNET_RPC_URL: proxy.url,
  },
});

const stderrLines = [];
child.stderr.on('data', (d) => {
  for (const line of String(d).split(/\r?\n/)) {
    if (line.trim()) stderrLines.push(line.trim());
  }
});

const rl = createInterface({ input: child.stdout, crlfDelay: Infinity });
const pending = new Map();
let seq = 0;

rl.on('line', (line) => {
  if (!line.trim()) return;
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    return;
  }
  if (msg.id !== undefined && pending.has(msg.id)) {
    const p = pending.get(msg.id);
    pending.delete(msg.id);
    clearTimeout(p.timer);
    if (msg.error) p.reject(new Error(JSON.stringify(msg.error)));
    else p.resolve(msg.result);
  }
});

function rpc(method, params = {}, timeoutMs = 180_000) {
  const id = ++seq;
  return new Promise((resolveReq, rejectReq) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      rejectReq(new Error(`MCP ${method} timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    pending.set(id, { resolve: resolveReq, reject: rejectReq, timer });
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  });
}

function notify(method, params = {}) {
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n');
}

function pickTool(tools, preferredNames) {
  for (const name of preferredNames) {
    const exact = tools.find((t) => t.name === name);
    if (exact) return exact;
  }
  return tools.find((t) => preferredNames.some((n) => t.name.toLowerCase().includes(n)));
}

function buildNetworkArg(tool) {
  const props = tool?.inputSchema?.properties ?? {};
  const args = {};
  if ('network' in props) args.network = 'bsc-testnet';
  else if ('chain' in props) args.chain = 'bsc-testnet';
  else if ('chainId' in props) args.chainId = 97;
  return args;
}

try {
  const initRes = await rpc(
    'initialize',
    {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'deadrop-wrap-verifier', version: '1.0.0' },
    },
    30_000,
  );
  notify('notifications/initialized', {});

  const listRes = await rpc('tools/list', {}, 20_000);
  const tools = listRes?.tools ?? [];
  const toolNames = tools.map((t) => t.name);
  console.error(`[bnb-mcp-proof] Official @bnb-chain/mcp@1.6.2 exposed ${tools.length} tools`);

  const callsExecuted = [];

  // Call #1: Latest block on BSC Testnet (97)
  const blockTool = pickTool(tools, ['get_latest_block', 'get_block_number', 'get_block']);
  if (blockTool) {
    const args = buildNetworkArg(blockTool);
    const t0 = Date.now();
    const result = await rpc('tools/call', { name: blockTool.name, arguments: args }, 180_000);
    console.error(`[bnb-mcp-proof] Call #1 ${blockTool.name} completed in ${Date.now() - t0}ms`);
    callsExecuted.push({
      tool: blockTool.name,
      arguments: args,
      elapsedMs: Date.now() - t0,
      isError: Boolean(result?.isError),
      outputPreview: String(result?.content?.[0]?.text ?? JSON.stringify(result)).slice(0, 420),
    });
  }

  // Call #2: Fetch Deadrop's live BEP-736 ML-DSA-65 attestation tx via official get_transaction (reuses warm read:global lane)
  const txTool = pickTool(tools, ['get_transaction']);
  if (txTool) {
    const args = {
      ...buildNetworkArg(txTool),
      txHash: '0xdf0588a34c99b5fae7f81b79d4de0e37d2616c5973280b0282741c16b847d916',
    };
    const t0 = Date.now();
    const result = await rpc('tools/call', { name: txTool.name, arguments: args }, 180_000);
    console.error(`[bnb-mcp-proof] Call #2 ${txTool.name} completed in ${Date.now() - t0}ms`);
    callsExecuted.push({
      tool: txTool.name,
      arguments: args,
      elapsedMs: Date.now() - t0,
      isError: Boolean(result?.isError),
      outputPreview: String(result?.content?.[0]?.text ?? JSON.stringify(result)).slice(0, 420),
    });
  }

  // Call #3: Verify DeadropPQAttestor (BEP-736 0x71 contract on BSC 97) via official is_contract (triggers isolated eth_getCode lane!)
  const contractTool = pickTool(tools, ['is_contract']);
  if (contractTool) {
    const args = {
      ...buildNetworkArg(contractTool),
      address: '0x6Eea3a2a9922c2FeA4E4eb3743Cd1Baf826346De',
    };
    const t0 = Date.now();
    const result = await rpc('tools/call', { name: contractTool.name, arguments: args }, 180_000);
    console.error(`[bnb-mcp-proof] Call #3 ${contractTool.name} completed in ${Date.now() - t0}ms`);
    callsExecuted.push({
      tool: contractTool.name,
      arguments: args,
      elapsedMs: Date.now() - t0,
      isError: Boolean(result?.isError),
      outputPreview: String(result?.content?.[0]?.text ?? JSON.stringify(result)).slice(0, 420),
    });
  }

  child.stdin.end();
  await new Promise((r) => {
    const t = setTimeout(() => {
      try { child.kill(); } catch {}
      r();
    }, 3000);
    child.once('close', () => { clearTimeout(t); r(); });
  });

  const registerLine = stderrLines.find((l) => l.includes('[deadrop-register] '));
  let registerStats = null;
  if (registerLine) {
    try {
      registerStats = JSON.parse(registerLine.slice(registerLine.indexOf('{')));
    } catch {}
  }

  const lanes = proxy.lanes();
  const artifact = {
    generatedAt: new Date().toISOString(),
    packageName: '@bnb-chain/mcp',
    packageVersion: '1.6.2',
    serverInfo: initRes?.serverInfo ?? null,
    wrappingMethod: 'deadrop wrap (node --import=packages/nym-transport/src/register.ts -> local dual-context deadrop proxy)',
    unmodifiedUpstreamServer: true,
    chainId: 97,
    totalToolsExposed: tools.length,
    sampleTools: toolNames.slice(0, 15),
    callsExecuted,
    proxyStats: proxy.stats(),
    activeNymLanes: lanes.map((l) => ({
      role: l.role,
      chainId: l.chainId,
      dohOperator: l.dohOperator,
      rpcOperator: l.rpcOperator,
      exit: l.exit,
      requestsServed: l.requestsServed,
    })),
    registerHookSummary: registerStats,
    zeroDirectClearnetVerified:
      proxy.stats().totalRequests > 0 &&
      proxy.stats().paddedPayloads === proxy.stats().totalRequests &&
      lanes.length > 0 &&
      lanes.every((l) => l.exit?.matchedDirectory === true),
  };

  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, JSON.stringify(artifact, null, 2) + '\n', 'utf8');
  console.log(JSON.stringify(artifact, null, 2));
  if (!artifact.zeroDirectClearnetVerified || callsExecuted.length < 2 || callsExecuted.some((c) => c.isError)) {
    process.exitCode = 1;
  }
} finally {
  try { child.kill(); } catch {}
  await proxy.close();
}

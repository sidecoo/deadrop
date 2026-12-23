// 100% Nym-Routed Dual-Context On-Chain Deployment & Verification (Zero Clearnet RPCs!)
// - Orchestrator installs & seals installNodeGuard() immediately after fetching validator directory once.
// - Read Child (Quad9 Unfiltered 9.9.9.10 + Read RPCs: PublicNode 97 / BNBChain 5611) reads balance, nonce, gas, blockNumber.
// - Offline Signer signs deploy + recordAttestation + dispatch locally.
// - Broadcast Children (AdGuard Unfiltered 94.140.14.140 + Broadcast RPCs: BNBChain 97 / PublicNode 5611) broadcast txs
//   AND poll eth_getTransactionReceipt + eth_getBlockByNumber (block timestamp) strictly over Nym!
// - Salted exit commitments hide plaintext node_ids on-chain; salt + canonical preimage are stored in JSON for verification.
import { spawn } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeFunctionData, keccak256, parseEther, toHex } from 'viem';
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
  selectAlternativeIpr,
  waitBroadcastDelay,
  type NymDescribedNodeRaw,
  type ExitIdentity,
} from '../src/index.ts';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '../../..');
const artifactPath = resolve(repoRoot, 'contracts/out/DeadropEnvelope.sol/DeadropEnvelope.json');
const outPath = resolve(repoRoot, 'packages/nym-transport/results/live-dual-chain-deploy.json');

const mode = process.argv[2] ?? 'orchestrate';

async function fetchDirectory(): Promise<NymDescribedNodeRaw[]> {
  const r = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described', { signal: AbortSignal.timeout(20_000) });
  if (!r.ok) throw new Error(`nym directory HTTP ${r.status}`);
  return ((await r.json()) as { data?: NymDescribedNodeRaw[] }).data ?? [];
}

function loadDeployerKey(): `0x${string}` {
  const envPath = process.env.DEADROP_KEYS_FILE ?? resolve(repoRoot, '../secrets/deadrop-testnet.env');
  const raw = readFileSync(envPath, 'utf8');
  const m = raw.match(/DEADROP_TESTNET_PK=(0x[0-9a-fA-F]{64})/);
  if (!m) throw new Error('DEADROP_TESTNET_PK not found');
  return m[1] as `0x${string}`;
}

if (mode === 'child-read') {
  const payload = JSON.parse(process.argv[3]!);
  const guard = installNodeGuard({ setupHosts: ['validator.nymtech.net'], tunnelPorts: [9001] });
  const monitor = new NodeBypassMonitor();
  monitor.start();
  let nodes: NymDescribedNodeRaw[] = [];
  try {
    nodes = await fetchDirectory();
    guard.syncVerifiedGateways(extractVerifiedEntryGateways(nodes));
  } catch {}
  const routeLog = new MemoryRouteLog();
  const ctx = createTunnelContext({
    role: 'read',
    preferredIpr: payload.preferredIpr,
    routeLog,
    egress: createEgressPolicy({ mode: 'dapp', role: 'read' }),
  });
  try {
    const t0 = Date.now();
    await ctx.ready();
    guard.seal();
    monitor.setPhase('app');
    const setupMs = Date.now() - t0;
    const ip = await ctx.exitIp();
    const exit = attributeExitNode(ip, nodes);
    const results: Record<string, unknown> = {};
    for (const chainId of payload.chains as number[]) {
      const rpcUrl = defaultRpcUrlsForRole(chainId, 'read')[0]!;
      const p = createNymProvider({ chainId, context: ctx });
      const tr = Date.now();
      const nonce = (await p.request({ method: 'eth_getTransactionCount', params: [payload.address, 'latest'] } as never)) as string;
      const gasPrice = (await p.request({ method: 'eth_gasPrice' })) as string;
      const blockNumber = (await p.request({ method: 'eth_blockNumber' })) as string;
      const balance = (await p.request({ method: 'eth_getBalance', params: [payload.address, 'latest'] } as never)) as string;
      results[String(chainId)] = {
        rpcOperator: new URL(rpcUrl).hostname,
        nonce: parseInt(nonce, 16),
        gasPriceHex: gasPrice,
        blockNumber: parseInt(blockNumber, 16),
        balanceWei: BigInt(balance).toString(),
        readStateMs: Date.now() - tr,
      };
    }
    const dnsIp = await ctx.dns('bsc-testnet-rpc.publicnode.com');
    monitor.stop();
    const bypass = monitor.summarize();
    const guardViolations = guard.violations.length;
    console.log(
      JSON.stringify({
        ok: bypass.verdict === 'PASS' && guardViolations === 0,
        clientId: ctx.clientId,
        tunnelId: ctx.id,
        privacyConfig: ctx.privacyConfig,
        setupMs,
        exit,
        dnsIp,
        results,
        bypass,
        guardViolations,
        routeEntries: routeLog.entries.length,
      }),
    );
  } catch (e) {
    monitor.stop();
    console.log(JSON.stringify({ ok: false, error: String((e as Error)?.message ?? e) }));
  } finally {
    await ctx.close(true).catch(() => {});
    guard.uninstall();
    process.exit(0);
  }
}

if (mode === 'child-broadcast') {
  const payload = JSON.parse(process.argv[3]!);
  const guard = installNodeGuard({ setupHosts: ['validator.nymtech.net'], tunnelPorts: [9001] });
  const monitor = new NodeBypassMonitor();
  monitor.start();
  let nodes: NymDescribedNodeRaw[] = [];
  try {
    nodes = await fetchDirectory();
    guard.syncVerifiedGateways(extractVerifiedEntryGateways(nodes));
  } catch {}
  const routeLog = new MemoryRouteLog();
  const ctx = createTunnelContext({
    role: 'broadcast',
    preferredIpr: payload.preferredIpr,
    routeLog,
    egress: createEgressPolicy({ mode: 'dapp', role: 'broadcast' }),
  });
  try {
    const t0 = Date.now();
    await ctx.ready();
    guard.seal();
    monitor.setPhase('app');
    const setupMs = Date.now() - t0;
    const ip = await ctx.exitIp();
    const exit = attributeExitNode(ip, nodes);
    assertExitIsolated(exit, [payload.readExit as ExitIdentity]);

    const delayMs = await waitBroadcastDelay({ meanMs: 450, minMs: 150, maxMs: 1200 });
    const dnsIp = await ctx.dns('data-seed-prebsc-1-s1.bnbchain.org');

    const sent: Array<{
      chainId: number;
      rpcOperator: string;
      label: string;
      txHash: string;
      broadcastMs: number;
      receiptWaitMs: number;
      contractAddress?: string;
      blockNumber: number;
      blockTimestampIso: string;
      gasUsed: string;
      status: string;
    }> = [];

    for (const item of payload.rawTxs as Array<{ chainId: number; label: string; rawTx: string }>) {
      const rpcUrl = defaultRpcUrlsForRole(item.chainId, 'broadcast')[0]!;
      const p = createNymProvider({ chainId: item.chainId, context: ctx });
      const tb = Date.now();
      const txHash = (await p.request({ method: 'eth_sendRawTransaction', params: [item.rawTx] } as never)) as string;
      const broadcastMs = Date.now() - tb;

      // Poll receipt strictly through the SAME Nym broadcast tunnel (zero clearnet RPC!)
      type NymTxReceipt = {
        contractAddress?: string | null;
        blockNumber: string;
        gasUsed: string;
        status: string;
      };
      const tw = Date.now();
      let rcpt: NymTxReceipt | null = null;
      for (let attempt = 0; attempt < 35; attempt++) {
        rcpt = (await p.request({ method: 'eth_getTransactionReceipt', params: [txHash] } as never)) as NymTxReceipt | null;
        if (rcpt && rcpt.blockNumber) break;
        await new Promise((r) => setTimeout(r, 2000));
      }
      if (!rcpt || rcpt.status !== '0x1') {
        throw new Error(`tx ${txHash} failed or timed out over Nym (status=${rcpt?.status ?? 'null'})`);
      }
      const receiptWaitMs = Date.now() - tw;
      const block = (await p.request({ method: 'eth_getBlockByNumber', params: [rcpt.blockNumber, false] } as never)) as {
        timestamp?: string;
      } | null;
      const blockTimestampIso = block?.timestamp
        ? new Date(parseInt(block.timestamp, 16) * 1000).toISOString()
        : new Date().toISOString();

      sent.push({
        chainId: item.chainId,
        rpcOperator: new URL(rpcUrl).hostname,
        label: item.label,
        txHash,
        broadcastMs,
        receiptWaitMs,
        contractAddress: rcpt.contractAddress ?? undefined,
        blockNumber: parseInt(rcpt.blockNumber, 16),
        blockTimestampIso,
        gasUsed: BigInt(rcpt.gasUsed).toString(),
        status: 'success',
      });
    }

    monitor.stop();
    const bypass = monitor.summarize();
    const guardViolations = guard.violations.length;
    console.log(
      JSON.stringify({
        ok: bypass.verdict === 'PASS' && guardViolations === 0,
        clientId: ctx.clientId,
        tunnelId: ctx.id,
        privacyConfig: ctx.privacyConfig,
        setupMs,
        exit,
        delayMs,
        dnsIp,
        sent,
        bypass,
        guardViolations,
        routeEntries: routeLog.entries.length,
      }),
    );
  } catch (e) {
    monitor.stop();
    console.log(JSON.stringify({ ok: false, error: String((e as Error)?.message ?? e) }));
  } finally {
    await ctx.close(true).catch(() => {});
    guard.uninstall();
    process.exit(0);
  }
}

function runChild(childMode: string, argObj: unknown, timeoutMs = 180_000): Promise<any> {
  const self = fileURLToPath(import.meta.url);
  return new Promise((res) => {
    const c = spawn(process.execPath, [self, childMode, JSON.stringify(argObj)], {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => { c.kill(); res({ ok: false, error: 'child timeout' }); }, timeoutMs);
    c.stdout.on('data', (d) => (stdout += String(d)));
    c.stderr.on('data', (d) => (stderr += String(d)));
    c.on('close', () => {
      clearTimeout(timer);
      const s = stdout.indexOf('{');
      const e = stdout.lastIndexOf('}');
      if (s >= 0 && e > s) {
        try { res(JSON.parse(stdout.slice(s, e + 1))); return; } catch {}
      }
      res({ ok: false, error: stderr.slice(-400) || stdout.slice(-400) || 'no json output' });
    });
  });
}

// Orchestrator — installs & seals Node guard immediately after fetching Nym validator directory once!
const orchGuard = installNodeGuard({ setupHosts: ['validator.nymtech.net'], tunnelPorts: [9001] });
const nodes = await fetchDirectory();
orchGuard.seal(); // ZERO clearnet RPC or HTTP allowed in orchestrator from this line onward!

try {
  const pk = loadDeployerKey();
  const account = privateKeyToAccount(pk);
  const artifact = JSON.parse(readFileSync(artifactPath, 'utf8'));
  const bytecode = artifact.bytecode.object as `0x${string}`;
  const abi = artifact.abi;

  // Step 1: Isolated Read Context (Quad9 9.9.9.10 + Read RPCs) reads balance, nonce, gas on BOTH chains strictly over Nym
  let readRes: any;
  let readIpr: string | undefined;
  const badReadIps: string[] = [];
  for (let i = 1; i <= 3; i++) {
    readRes = await runChild('child-read', { address: account.address, chains: [97, 5611], preferredIpr: readIpr });
    if (readRes.ok) break;
    if (readRes.exit?.ip) badReadIps.push(readRes.exit.ip);
    readIpr = selectAlternativeIpr(nodes, { ips: badReadIps })?.iprAddress;
    console.error(`Read attempt ${i} failed (${readRes.error}), retrying with alt IPR...`);
  }
  if (!readRes?.ok) throw new Error(`Read context failed: ${readRes?.error}`);

  const targetChains: number[] = [];
  if (BigInt(readRes.results['97'].balanceWei) > parseEther('0.0008')) targetChains.push(97);
  if (BigInt(readRes.results['5611'].balanceWei) > parseEther('0.0002')) targetChains.push(5611);
  console.error(
    `Read OK over Nym: exit=${readRes.exit.ip} node=#${readRes.exit.nodeId} DoH=${readRes.privacyConfig.dohOperator} | targets=${targetChains.join(',')}`,
  );
  if (targetChains.length === 0) throw new Error('No funded testnet chains');

  // Step 2: Offline sign deploy txs
  const deployRawTxs: Array<{ chainId: number; label: string; rawTx: string }> = [];
  const nonces: Record<number, number> = {};
  for (const chainId of targetChains) {
    const st = readRes.results[String(chainId)];
    nonces[chainId] = st.nonce;
    const gasPrice = BigInt(st.gasPriceHex);
    const bumpGas =
      chainId === 97
        ? gasPrice > 1_000_000_000n
          ? gasPrice
          : 1_500_000_000n
        : gasPrice > 1_000_000n
          ? gasPrice * 2n
          : 2_000_000n;
    const rawTx = await account.signTransaction({
      chainId,
      nonce: nonces[chainId]!,
      gas: 950_000n,
      gasPrice: bumpGas,
      data: bytecode,
      type: 'legacy',
    });
    deployRawTxs.push({ chainId, label: `deploy-DeadropEnvelope-chain${chainId}`, rawTx });
  }

  // Step 3: Broadcast deploy txs + wait for receipts strictly over Nym (AdGuard 94.140.14.140 + distinct Broadcast RPCs)
  let bcast1: any;
  const excludeBcastIps = [readRes.exit.ip];
  const excludeBcastNodes = readRes.exit.nodeId !== undefined ? [readRes.exit.nodeId] : [];
  let bcastIpr = selectAlternativeIpr(nodes, { ips: excludeBcastIps, nodeIds: excludeBcastNodes })?.iprAddress;
  for (let i = 1; i <= 3; i++) {
    bcast1 = await runChild('child-broadcast', { readExit: readRes.exit, rawTxs: deployRawTxs, preferredIpr: bcastIpr });
    if (bcast1.ok) break;
    if (bcast1.exit?.ip) excludeBcastIps.push(bcast1.exit.ip);
    if (bcast1.exit?.nodeId !== undefined) excludeBcastNodes.push(bcast1.exit.nodeId);
    bcastIpr = selectAlternativeIpr(nodes, { ips: excludeBcastIps, nodeIds: excludeBcastNodes })?.iprAddress;
    console.error(`Broadcast deploy attempt ${i} failed (${bcast1.error}), retrying...`);
  }
  if (!bcast1?.ok) throw new Error(`Broadcast deploy failed: ${bcast1?.error}`);
  console.error(
    `Broadcast deploy OK over Nym: exit=${bcast1.exit.ip} node=#${bcast1.exit.nodeId} DoH=${bcast1.privacyConfig.dohOperator}`,
  );

  const deployments: Record<
    string,
    {
      address: string;
      deployTx: string;
      blockNumber: number;
      blockTimestampIso: string;
      gasUsed: string;
      broadcastMs: number;
      receiptWaitMs: number;
      rpcOperator: string;
    }
  > = {};
  for (const s of bcast1.sent) {
    if (!s.contractAddress) throw new Error(`No contractAddress for ${s.txHash}`);
    deployments[String(s.chainId)] = {
      address: s.contractAddress,
      deployTx: s.txHash,
      blockNumber: s.blockNumber,
      blockTimestampIso: s.blockTimestampIso,
      gasUsed: s.gasUsed,
      broadcastMs: s.broadcastMs,
      receiptWaitMs: s.receiptWaitMs,
      rpcOperator: s.rpcOperator,
    };
    console.error(`Deployed DeadropEnvelope on chain ${s.chainId}: ${s.contractAddress} (block ${s.blockNumber})`);
  }

  // Step 4: Build reproducible salted commitments (NO plaintext node_ids on-chain!) + measured flowCount/bypassCount
  const saltBytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(saltBytes);
  const commitmentSalt = toHex(saltBytes);
  const readCommitPreimage = `${commitmentSalt}|read|${readRes.exit.ip}|${readRes.exit.subnet24}|${readRes.exit.nodeId ?? 0}`;
  const bcastCommitPreimage = `${commitmentSalt}|broadcast|${bcast1.exit.ip}|${bcast1.exit.subnet24}|${bcast1.exit.nodeId ?? 0}`;
  const readExitCommit = keccak256(toHex(readCommitPreimage));
  const bcastExitCommit = keccak256(toHex(bcastCommitPreimage));

  const measuredFlowCount = Number(readRes.routeEntries) + Number(bcast1.routeEntries);
  const measuredBypassCount =
    Number(readRes.bypass.bypassHosts.length) + Number(bcast1.bypass.bypassHosts.length);

  const reportPreimageObj = {
    version: 'deadrop-v3',
    deployer: account.address,
    chains: targetChains,
    deployments: Object.fromEntries(
      Object.entries(deployments).map(([cid, d]) => [cid, { address: d.address, deployTx: d.deployTx, blockNumber: d.blockNumber }]),
    ),
    readExitCommit,
    bcastExitCommit,
    readDoh: readRes.privacyConfig.dohOperator,
    broadcastDoh: bcast1.privacyConfig.dohOperator,
    measuredFlowCount,
    measuredBypassCount,
  };
  const reportPreimageCanonical = JSON.stringify(reportPreimageObj);
  const reportHash = keccak256(toHex(reportPreimageCanonical));
  const contextTag = keccak256(toHex(`${commitmentSalt}|dispatch|${reportHash}`));

  const followRawTxs: Array<{ chainId: number; label: string; rawTx: string }> = [];
  for (const chainId of targetChains) {
    const dep = deployments[String(chainId)]!;
    const st = readRes.results[String(chainId)];
    const gasPrice = BigInt(st.gasPriceHex);
    const bumpGas =
      chainId === 97
        ? gasPrice > 1_000_000_000n
          ? gasPrice
          : 1_500_000_000n
        : gasPrice > 1_000_000n
          ? gasPrice * 2n
          : 2_000_000n;
    const attestData = encodeFunctionData({
      abi,
      functionName: 'recordAttestation',
      args: [readExitCommit, bcastExitCommit, reportHash, measuredFlowCount, measuredBypassCount],
    });
    const dispatchData = encodeFunctionData({
      abi,
      functionName: 'dispatch',
      args: ['0x000000000000000000000000000000000000dEaD', contextTag],
    });
    followRawTxs.push({
      chainId,
      label: `recordAttestation-chain${chainId}`,
      rawTx: await account.signTransaction({
        chainId,
        to: dep.address as `0x${string}`,
        nonce: nonces[chainId]! + 1,
        gas: 220_000n,
        gasPrice: bumpGas,
        data: attestData,
        type: 'legacy',
      }),
    });
    followRawTxs.push({
      chainId,
      label: `dispatch-chain${chainId}`,
      rawTx: await account.signTransaction({
        chainId,
        to: dep.address as `0x${string}`,
        value: parseEther('0.00005'),
        nonce: nonces[chainId]! + 2,
        gas: 120_000n,
        gasPrice: bumpGas,
        data: dispatchData,
        type: 'legacy',
      }),
    });
  }

  // Step 5: Broadcast follow-up txs & poll receipts via a 3rd isolated Nym exit
  let bcast2: any;
  const ex2Ips = [readRes.exit.ip, bcast1.exit.ip];
  const ex2Nodes = [readRes.exit.nodeId, bcast1.exit.nodeId].filter((x): x is number => x !== undefined);
  let bcast2Ipr = selectAlternativeIpr(nodes, { ips: ex2Ips, nodeIds: ex2Nodes })?.iprAddress;
  for (let i = 1; i <= 3; i++) {
    bcast2 = await runChild('child-broadcast', { readExit: readRes.exit, rawTxs: followRawTxs, preferredIpr: bcast2Ipr });
    if (bcast2.ok) break;
    if (bcast2.exit?.ip) ex2Ips.push(bcast2.exit.ip);
    if (bcast2.exit?.nodeId !== undefined) ex2Nodes.push(bcast2.exit.nodeId);
    bcast2Ipr = selectAlternativeIpr(nodes, { ips: ex2Ips, nodeIds: ex2Nodes })?.iprAddress;
    console.error(`Broadcast follow-up attempt ${i} failed (${bcast2.error}), retrying...`);
  }
  if (!bcast2?.ok) throw new Error(`Broadcast follow-up txs failed: ${bcast2?.error}`);

  const summary = {
    generatedAt: new Date().toISOString(),
    deployer: account.address,
    orchestratorGuardViolations: orchGuard.violations.length,
    zeroClearnetRpcVerified: orchGuard.violations.length === 0,
    chains: targetChains,
    readResults: readRes.results,
    deployments,
    followReceipts: bcast2.sent,
    isolationProof: {
      readExit: readRes.exit,
      broadcastDeployExit: bcast1.exit,
      broadcastTxExit: bcast2.exit,
      readDoh: readRes.privacyConfig.dohOperator,
      broadcastDoh: bcast1.privacyConfig.dohOperator,
      readRpcOperators: Object.fromEntries(targetChains.map((c) => [String(c), readRes.results[String(c)].rpcOperator])),
      broadcastRpcOperators: Object.fromEntries(targetChains.map((c) => [String(c), deployments[String(c)]!.rpcOperator])),
      distinctDohOperators: readRes.privacyConfig.dohOperator !== bcast1.privacyConfig.dohOperator,
      distinctRpcOperators: targetChains.every((c) => readRes.results[String(c)].rpcOperator !== deployments[String(c)]!.rpcOperator),
      distinctSubnets: readRes.exit.subnet24 !== bcast1.exit.subnet24 && readRes.exit.subnet24 !== bcast2.exit.subnet24,
      distinctNodeIds: readRes.exit.nodeId !== bcast1.exit.nodeId && readRes.exit.nodeId !== bcast2.exit.nodeId,
      readBypassVerdict: readRes.bypass.verdict,
      broadcastDeployBypassVerdict: bcast1.bypass.verdict,
      broadcastTxBypassVerdict: bcast2.bypass.verdict,
      readDnsIp: readRes.dnsIp,
      broadcastDnsIp: bcast1.dnsIp,
      broadcastDelayMs: bcast1.delayMs,
      measuredFlowCount,
      measuredBypassCount,
      commitmentVerification: {
        salt: commitmentSalt,
        readCommitPreimage,
        readExitCommit,
        bcastCommitPreimage,
        bcastExitCommit,
        reportPreimageCanonical,
        reportHash,
        note: 'Recompute keccak256(utf8Bytes(preimage)) to independently verify every on-chain commitment stored in DeadropEnvelope.attestations(1).',
      },
    },
  };
  writeFileSync(outPath, JSON.stringify(summary, null, 2));
  console.log(JSON.stringify(summary, null, 2));
} finally {
  orchGuard.uninstall();
}
process.exit(0);

// 100% Nym-Routed Post-Quantum Attestation Deployment & Live BEP-736 (0x71 ML-DSA-65) Proof on BSC Testnet (97)
// - Orchestrator installs & seals installNodeGuard() immediately after fetching Nym validator directory once (0 clearnet RPCs).
// - Child 1 (Read, Quad9 9.9.9.10 + PublicNode RPC): reads nonce, gasPrice, balance & preflights BEP-736 0x71 precompile over Nym.
// - Child 2 (Broadcast #1, AdGuard 94.140.14.140 + BNB Official RPC): deploys DeadropPQAttestor(DeadropEnvelope) & polls receipt over Nym.
// - Offline RAM Signer: generates FIPS 204 ML-DSA-65 keypair, signs domain-separated 32-byte digest, never writes secretKey to disk.
// - Child 3 (Broadcast #2, 3rd distinct Nym exit): broadcasts attestPostQuantum(input, pk[1952], sig[3309]) & polls receipt + logs over Nym.
import { spawn } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import {
  bytesToHex,
  encodeAbiParameters,
  encodeDeployData,
  encodeFunctionData,
  hexToBytes,
  keccak256,
  parseEther,
  toHex,
} from 'viem';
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
  type ExitIdentity,
  type NymDescribedNodeRaw,
} from '../src/index.ts';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '../../..');
const artifactPath = resolve(repoRoot, 'contracts/out/DeadropPQAttestor.sol/DeadropPQAttestor.json');
const resultOutPath = resolve(repoRoot, 'packages/nym-transport/results/live-pq-attest-bsc97.json');
const evidenceOutPath = resolve(repoRoot, 'evidence/live-pq-attest-bsc97.json');

const CHAIN_ID = 97;
const ENVELOPE_BSC97 = '0x2Fb0fEB00C8B9cC8B65fb794fDb464dF4A764B21' as const;
const BEP736_PRECOMPILE = '0x0000000000000000000000000000000000000071' as const;
const PQ_ATTEST_TYPEHASH = keccak256(
  toHex(
    'DeadropPQAttestation(uint256 chainId,address attestor,address envelope,address reporter,uint256 pqNonce,bytes32 pubKeyHash,bytes32 readExitCommit,bytes32 broadcastExitCommit,bytes32 reportHash,uint16 flowCount,uint8 bypassCount)',
  ),
);

const mode = process.argv[2] ?? 'orchestrate';

type NymTxReceipt = {
  contractAddress?: string | null;
  blockNumber: string;
  gasUsed: string;
  effectiveGasPrice?: string;
  status: string;
  logs?: Array<{ address: string; topics: string[]; data: string }>;
};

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
  const payload = JSON.parse(process.argv[3]!) as {
    address: string;
    preferredIpr?: string;
    preflightInputHex: `0x${string}`;
  };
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
    const rpcUrl = defaultRpcUrlsForRole(CHAIN_ID, 'read')[0]!;
    const p = createNymProvider({ chainId: CHAIN_ID, context: ctx });

    const tr = Date.now();
    const nonce = (await p.request({ method: 'eth_getTransactionCount', params: [payload.address, 'latest'] } as never)) as string;
    const gasPrice = (await p.request({ method: 'eth_gasPrice' })) as string;
    const blockNumber = (await p.request({ method: 'eth_blockNumber' })) as string;
    const balance = (await p.request({ method: 'eth_getBalance', params: [payload.address, 'latest'] } as never)) as string;
    // Preflight live BEP-736 0x71 precompile strictly over Nym Read context
    const preflightResult = (await p.request({
      method: 'eth_call',
      params: [{ to: BEP736_PRECOMPILE, data: payload.preflightInputHex }, 'latest'],
    } as never)) as string;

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
        rpcOperator: new URL(rpcUrl).hostname,
        nonce: parseInt(nonce, 16),
        gasPriceHex: gasPrice,
        blockNumber: parseInt(blockNumber, 16),
        balanceWei: BigInt(balance).toString(),
        readStateMs: Date.now() - tr,
        bep736PreflightResult: preflightResult,
        bep736Active: BigInt(preflightResult || '0x0') === 1n,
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
  const payload = JSON.parse(process.argv[3]!) as {
    peerExits: ExitIdentity[];
    rawTx: `0x${string}`;
    label: string;
    preferredIpr?: string;
  };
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
    assertExitIsolated(exit, payload.peerExits);

    const delayMs = await waitBroadcastDelay({ meanMs: 450, minMs: 150, maxMs: 1200 });
    const rpcUrl = defaultRpcUrlsForRole(CHAIN_ID, 'broadcast')[0]!;
    const p = createNymProvider({ chainId: CHAIN_ID, context: ctx });

    const tb = Date.now();
    const txHash = (await p.request({ method: 'eth_sendRawTransaction', params: [payload.rawTx] } as never)) as string;
    const broadcastMs = Date.now() - tb;

    const tw = Date.now();
    let rcpt: NymTxReceipt | null = null;
    for (let attempt = 0; attempt < 40; attempt++) {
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
        rpcOperator: new URL(rpcUrl).hostname,
        label: payload.label,
        txHash,
        broadcastMs,
        receiptWaitMs,
        contractAddress: rcpt.contractAddress ?? undefined,
        blockNumber: parseInt(rcpt.blockNumber, 16),
        blockTimestampIso,
        gasUsed: BigInt(rcpt.gasUsed).toString(),
        effectiveGasPriceWei: rcpt.effectiveGasPrice ? BigInt(rcpt.effectiveGasPrice).toString() : undefined,
        logCount: rcpt.logs?.length ?? 0,
        logAddresses: (rcpt.logs ?? []).map((l) => l.address),
        logTopic0s: (rcpt.logs ?? []).map((l) => l.topics[0] ?? ''),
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
    const timer = setTimeout(() => {
      c.kill();
      res({ ok: false, error: 'child timeout' });
    }, timeoutMs);
    c.stdout.on('data', (d) => (stdout += String(d)));
    c.stderr.on('data', (d) => (stderr += String(d)));
    c.on('close', () => {
      clearTimeout(timer);
      const s = stdout.indexOf('{');
      const e = stdout.lastIndexOf('}');
      if (s >= 0 && e > s) {
        try {
          res(JSON.parse(stdout.slice(s, e + 1)));
          return;
        } catch {}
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

  // Generate ephemeral ML-DSA-65 keypair in RAM (secretKey never serialized)
  const pqKeys = ml_dsa65.keygen();
  if (pqKeys.publicKey.length !== 1952) throw new Error(`unexpected ML-DSA-65 pk len ${pqKeys.publicKey.length}`);
  const preflightMsg = hexToBytes(keccak256(toHex('deadrop-bep736-preflight-check')));
  const preflightSig = ml_dsa65.sign(preflightMsg, pqKeys.secretKey);
  const preflightBuf = new Uint8Array(1952 + 32 + 3309);
  preflightBuf.set(pqKeys.publicKey, 0);
  preflightBuf.set(preflightMsg, 1952);
  preflightBuf.set(preflightSig, 1984);
  const preflightInputHex = bytesToHex(preflightBuf);

  // Step 1: Isolated Read Context (Quad9 9.9.9.10 + PublicNode RPC) reads state & preflights BEP-736 0x71 over Nym
  let readRes: any;
  let readIpr: string | undefined;
  const badReadIps: string[] = [];
  for (let i = 1; i <= 4; i++) {
    readRes = await runChild('child-read', {
      address: account.address,
      preferredIpr: readIpr,
      preflightInputHex,
    });
    if (readRes.ok && readRes.bep736Active) break;
    if (readRes.exit?.ip) badReadIps.push(readRes.exit.ip);
    readIpr = selectAlternativeIpr(nodes, { ips: badReadIps })?.iprAddress;
    console.error(`Read attempt ${i} failed (${readRes.error ?? 'bep736Active=false'}), retrying...`);
  }
  if (!readRes?.ok || !readRes?.bep736Active) {
    throw new Error(`Read / BEP-736 preflight over Nym failed: ${readRes?.error ?? JSON.stringify(readRes)}`);
  }
  console.error(
    `Read + BEP-736 0x71 preflight OK over Nym: exit=${readRes.exit.ip} node=#${readRes.exit.nodeId} balance=${Number(BigInt(readRes.balanceWei)) / 1e18} tBNB nonce=${readRes.nonce} gasPrice=${readRes.gasPriceHex}`,
  );
  if (BigInt(readRes.balanceWei) < parseEther('0.0004')) {
    throw new Error(`Insufficient tBNB balance: ${readRes.balanceWei}`);
  }

  const liveGasPrice = BigInt(readRes.gasPriceHex);
  const gasPrice = liveGasPrice > 100_000_000n ? liveGasPrice : 200_000_000n;

  // Step 2: Offline sign DeadropPQAttestor(ENVELOPE_BSC97) deploy tx
  const deployData = encodeDeployData({
    abi,
    bytecode,
    args: [ENVELOPE_BSC97],
  });
  const deployRawTx = await account.signTransaction({
    chainId: CHAIN_ID,
    nonce: readRes.nonce,
    gas: 1_500_000n,
    gasPrice,
    data: deployData,
    type: 'legacy',
  });

  // Step 3: Isolated Broadcast Context #1 deploys DeadropPQAttestor strictly over Nym
  let bcastDeploy: any;
  const ex1Ips = [readRes.exit.ip];
  const ex1Nodes = readRes.exit.nodeId !== undefined ? [readRes.exit.nodeId] : [];
  let bcast1Ipr = selectAlternativeIpr(nodes, { ips: ex1Ips, nodeIds: ex1Nodes })?.iprAddress;
  for (let i = 1; i <= 4; i++) {
    bcastDeploy = await runChild('child-broadcast', {
      peerExits: [readRes.exit],
      rawTx: deployRawTx,
      label: 'deploy-DeadropPQAttestor-chain97',
      preferredIpr: bcast1Ipr,
    });
    if (bcastDeploy.ok && bcastDeploy.contractAddress) break;
    if (bcastDeploy.exit?.ip) ex1Ips.push(bcastDeploy.exit.ip);
    if (bcastDeploy.exit?.nodeId !== undefined) ex1Nodes.push(bcastDeploy.exit.nodeId);
    bcast1Ipr = selectAlternativeIpr(nodes, { ips: ex1Ips, nodeIds: ex1Nodes })?.iprAddress;
    console.error(`Broadcast deploy attempt ${i} failed (${bcastDeploy.error}), retrying...`);
  }
  if (!bcastDeploy?.ok || !bcastDeploy?.contractAddress) {
    throw new Error(`Broadcast deploy failed: ${bcastDeploy?.error}`);
  }
  const pqAttestorAddress = bcastDeploy.contractAddress as `0x${string}`;
  console.error(
    `Deployed DeadropPQAttestor on BSC Testnet 97 over Nym: ${pqAttestorAddress} tx=${bcastDeploy.txHash} block=${bcastDeploy.blockNumber} gasUsed=${bcastDeploy.gasUsed} exit=${bcastDeploy.exit.ip} (#${bcastDeploy.exit.nodeId})`,
  );

  // Step 4: Build salted commitments + sign exact domain-separated 32-byte digest with ML-DSA-65 (FIPS 204) in RAM
  const saltBytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(saltBytes);
  const commitmentSalt = toHex(saltBytes);
  const readCommitPreimage = `${commitmentSalt}|read|${readRes.exit.ip}|${readRes.exit.subnet24}|${readRes.exit.nodeId ?? 0}`;
  const bcastCommitPreimage = `${commitmentSalt}|broadcast|${bcastDeploy.exit.ip}|${bcastDeploy.exit.subnet24}|${bcastDeploy.exit.nodeId ?? 0}`;
  const readExitCommit = keccak256(toHex(readCommitPreimage));
  const bcastExitCommit = keccak256(toHex(bcastCommitPreimage));
  const measuredFlowCount = Number(readRes.routeEntries) + Number(bcastDeploy.routeEntries);
  const measuredBypassCount =
    Number(readRes.bypass.bypassHosts.length) + Number(bcastDeploy.bypass.bypassHosts.length);

  const reportPreimageCanonical = JSON.stringify({
    version: 'deadrop-v3-pq-bep736',
    chainId: CHAIN_ID,
    envelope: ENVELOPE_BSC97,
    pqAttestor: pqAttestorAddress,
    reporter: account.address,
    readExitCommit,
    bcastExitCommit,
    readDoh: readRes.privacyConfig.dohOperator,
    broadcastDoh: bcastDeploy.privacyConfig.dohOperator,
    readRpcOperator: readRes.rpcOperator,
    broadcastRpcOperator: bcastDeploy.rpcOperator,
    measuredFlowCount,
    measuredBypassCount,
  });
  const reportHash = keccak256(toHex(reportPreimageCanonical));

  const pqPubKeyHex = bytesToHex(pqKeys.publicKey);
  const pqPubKeyHash = keccak256(pqPubKeyHex);
  const pqNonce = 0n;

  const messageDigest = keccak256(
    encodeAbiParameters(
      [
        { type: 'bytes32' },
        { type: 'uint256' },
        { type: 'address' },
        { type: 'address' },
        { type: 'address' },
        { type: 'uint256' },
        { type: 'bytes32' },
        { type: 'bytes32' },
        { type: 'bytes32' },
        { type: 'bytes32' },
        { type: 'uint16' },
        { type: 'uint8' },
      ],
      [
        PQ_ATTEST_TYPEHASH,
        BigInt(CHAIN_ID),
        pqAttestorAddress,
        ENVELOPE_BSC97,
        account.address,
        pqNonce,
        pqPubKeyHash,
        readExitCommit,
        bcastExitCommit,
        reportHash,
        measuredFlowCount,
        measuredBypassCount,
      ],
    ),
  );

  const msgBytes = hexToBytes(messageDigest);
  const pqSigBytes = ml_dsa65.sign(msgBytes, pqKeys.secretKey);
  const localVerifyOk = ml_dsa65.verify(pqSigBytes, msgBytes, pqKeys.publicKey);
  if (!localVerifyOk || pqSigBytes.length !== 3309) {
    throw new Error(`ML-DSA-65 local verify failed (ok=${localVerifyOk}, len=${pqSigBytes.length})`);
  }
  const pqSignatureHex = bytesToHex(pqSigBytes);

  const attestCalldata = encodeFunctionData({
    abi,
    functionName: 'attestPostQuantum',
    args: [
      {
        readExitCommit,
        broadcastExitCommit: bcastExitCommit,
        reportHash,
        flowCount: measuredFlowCount,
        bypassCount: measuredBypassCount,
      },
      pqPubKeyHex,
      pqSignatureHex,
    ],
  });

  const attestRawTx = await account.signTransaction({
    chainId: CHAIN_ID,
    to: pqAttestorAddress,
    nonce: readRes.nonce + 1,
    gas: 850_000n,
    gasPrice,
    data: attestCalldata,
    type: 'legacy',
  });

  // Step 5: Isolated Broadcast Context #2 (3rd distinct Nym exit!) broadcasts ML-DSA-65 BEP-736 attestation tx strictly over Nym
  let bcastAttest: any;
  const ex2Ips = [readRes.exit.ip, bcastDeploy.exit.ip];
  const ex2Nodes = [readRes.exit.nodeId, bcastDeploy.exit.nodeId].filter((x): x is number => x !== undefined);
  let bcast2Ipr = selectAlternativeIpr(nodes, { ips: ex2Ips, nodeIds: ex2Nodes })?.iprAddress;
  for (let i = 1; i <= 4; i++) {
    bcastAttest = await runChild('child-broadcast', {
      peerExits: [readRes.exit, bcastDeploy.exit],
      rawTx: attestRawTx,
      label: 'attestPostQuantum-ML-DSA-65-chain97',
      preferredIpr: bcast2Ipr,
    });
    if (bcastAttest.ok) break;
    if (bcastAttest.exit?.ip) ex2Ips.push(bcastAttest.exit.ip);
    if (bcastAttest.exit?.nodeId !== undefined) ex2Nodes.push(bcastAttest.exit.nodeId);
    bcast2Ipr = selectAlternativeIpr(nodes, { ips: ex2Ips, nodeIds: ex2Nodes })?.iprAddress;
    console.error(`Broadcast PQ attest attempt ${i} failed (${bcastAttest.error}), retrying...`);
  }
  if (!bcastAttest?.ok) {
    throw new Error(`Broadcast PQ attest failed: ${bcastAttest?.error}`);
  }

  console.error(
    `BEP-736 ML-DSA-65 Attestation LIVE on BSC Testnet 97 over Nym: tx=${bcastAttest.txHash} block=${bcastAttest.blockNumber} gasUsed=${bcastAttest.gasUsed} logs=${bcastAttest.logCount} exit=${bcastAttest.exit.ip} (#${bcastAttest.exit.nodeId})`,
  );

  const summary = {
    generatedAt: new Date().toISOString(),
    chainId: CHAIN_ID,
    network: 'bsc-testnet-hooke',
    precompile: {
      bep: 'BEP-736',
      algorithm: 'ML-DSA-65 (NIST FIPS 204)',
      address: BEP736_PRECOMPILE,
      fixedVerificationGas: 9000,
      publicKeyBytes: 1952,
      messageBytes: 32,
      signatureBytes: 3309,
      totalPrecompileInputBytes: 5293,
      preflightResultOverNym: readRes.bep736PreflightResult,
    },
    deployer: account.address,
    envelopeAddress: ENVELOPE_BSC97,
    pqAttestorAddress,
    orchestratorGuardViolations: orchGuard.violations.length,
    zeroClearnetRpcVerified: orchGuard.violations.length === 0,
    deployTx: {
      txHash: bcastDeploy.txHash,
      blockNumber: bcastDeploy.blockNumber,
      blockTimestampIso: bcastDeploy.blockTimestampIso,
      gasUsed: bcastDeploy.gasUsed,
      broadcastMs: bcastDeploy.broadcastMs,
      receiptWaitMs: bcastDeploy.receiptWaitMs,
      rpcOperator: bcastDeploy.rpcOperator,
      exit: bcastDeploy.exit,
      bypassVerdict: bcastDeploy.bypass.verdict,
    },
    pqAttestTx: {
      txHash: bcastAttest.txHash,
      blockNumber: bcastAttest.blockNumber,
      blockTimestampIso: bcastAttest.blockTimestampIso,
      gasUsed: bcastAttest.gasUsed,
      broadcastMs: bcastAttest.broadcastMs,
      receiptWaitMs: bcastAttest.receiptWaitMs,
      rpcOperator: bcastAttest.rpcOperator,
      logCount: bcastAttest.logCount,
      logAddresses: bcastAttest.logAddresses,
      logTopic0s: bcastAttest.logTopic0s,
      exit: bcastAttest.exit,
      bypassVerdict: bcastAttest.bypass.verdict,
    },
    isolationProof: {
      readExit: readRes.exit,
      broadcastDeployExit: bcastDeploy.exit,
      broadcastPqAttestExit: bcastAttest.exit,
      readDoh: readRes.privacyConfig.dohOperator,
      broadcastDoh: bcastDeploy.privacyConfig.dohOperator,
      readRpcOperator: readRes.rpcOperator,
      broadcastRpcOperator: bcastDeploy.rpcOperator,
      distinctDohOperators: readRes.privacyConfig.dohOperator !== bcastDeploy.privacyConfig.dohOperator,
      distinctRpcOperators: readRes.rpcOperator !== bcastDeploy.rpcOperator,
      distinctSubnets:
        readRes.exit.subnet24 !== bcastDeploy.exit.subnet24 &&
        readRes.exit.subnet24 !== bcastAttest.exit.subnet24 &&
        bcastDeploy.exit.subnet24 !== bcastAttest.exit.subnet24,
      distinctNodeIds:
        readRes.exit.nodeId !== bcastDeploy.exit.nodeId &&
        readRes.exit.nodeId !== bcastAttest.exit.nodeId &&
        bcastDeploy.exit.nodeId !== bcastAttest.exit.nodeId,
      readBypassVerdict: readRes.bypass.verdict,
      broadcastDeployBypassVerdict: bcastDeploy.bypass.verdict,
      broadcastPqAttestBypassVerdict: bcastAttest.bypass.verdict,
    },
    pqVerification: {
      pqNonce: 0,
      pqPubKeyHash,
      messageDigest,
      pqPubKeyHex,
      pqSignatureHex,
      localNobleVerify: localVerifyOk,
      commitmentSalt,
      readCommitPreimage,
      readExitCommit,
      bcastCommitPreimage,
      bcastExitCommit,
      reportPreimageCanonical,
      reportHash,
      measuredFlowCount,
      measuredBypassCount,
      note: 'Independent auditors can verify ML-DSA-65 signature locally via @noble/post-quantum or via staticcall to BSC Testnet Hooke precompile 0x71 with abi.encodePacked(pqPubKeyHex, messageDigest, pqSignatureHex). Secret key was ephemeral in RAM and never written to disk.',
    },
  };

  mkdirSync(dirname(resultOutPath), { recursive: true });
  mkdirSync(dirname(evidenceOutPath), { recursive: true });
  writeFileSync(resultOutPath, JSON.stringify(summary, null, 2));
  writeFileSync(evidenceOutPath, JSON.stringify(summary, null, 2));
  console.log(
    JSON.stringify(
      {
        ok: true,
        pqAttestorAddress,
        deployTx: summary.deployTx.txHash,
        pqAttestTx: summary.pqAttestTx.txHash,
        deployGasUsed: summary.deployTx.gasUsed,
        pqAttestGasUsed: summary.pqAttestTx.gasUsed,
        logCount: summary.pqAttestTx.logCount,
        isolationProof: summary.isolationProof,
      },
      null,
      2,
    ),
  );
} finally {
  orchGuard.uninstall();
}
process.exit(0);

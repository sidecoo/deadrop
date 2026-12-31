import { PassThrough } from 'node:stream';
import { describe, expect, it } from 'vitest';
import { encodeFunctionData, keccak256, parseAbi, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import {
  BNB_COMMON_SPENDERS,
  BNB_STACK_TOKENS,
  CHAIN_BSC,
  CHAIN_OPBNB,
  MULTICALL3_ADDRESS,
  encodeSingleAccountMulticall3Portfolio,
  type ExitIdentity,
  type NymDescribedNodeRaw,
} from '../../../packages/nym-transport/src/index.ts';
import { parseCliArgs } from '../src/cli.ts';
import {
  SubprocessNymProxyRouter,
  isTransportOrTimeoutFailure,
  startDeadropProxy,
  type LaneSnapshot,
  type ProxyRouterBackend,
  type SpawnedWorkerProcess,
  type WorkerSpawnInit,
} from '../src/proxy.ts';

const ALICE_KEY = '0x0000000000000000000000000000000000000000000000000000000000000001' as const;
const BOB_KEY = '0x0000000000000000000000000000000000000000000000000000000000000002' as const;
const ALICE_ACC = privateKeyToAccount(ALICE_KEY);
const BOB_ACC = privateKeyToAccount(BOB_KEY);
const ALICE = ALICE_ACC.address.toLowerCase();
const BOB = BOB_ACC.address.toLowerCase();

interface RecordedDispatch {
  role: 'read' | 'broadcast';
  laneId: string;
  pinnedAccount?: string;
  chainId: number;
  method: string;
  params: unknown[];
  paddedBytes: number;
}

function createMockRouter(): { router: ProxyRouterBackend; calls: RecordedDispatch[] } {
  const calls: RecordedDispatch[] = [];
  const laneCounts = new Map<string, LaneSnapshot>();
  let txSeq = 1;

  const router: ProxyRouterBackend = {
    async dispatch(opts) {
      calls.push({
        role: opts.role,
        laneId: opts.laneId,
        pinnedAccount: opts.pinnedAccount,
        chainId: opts.chainId,
        method: opts.method,
        params: opts.params,
        paddedBytes: new TextEncoder().encode(opts.paddedBody).byteLength,
      });
      const prev = laneCounts.get(opts.laneId);
      laneCounts.set(opts.laneId, {
        laneId: opts.laneId,
        chainId: opts.chainId,
        role: opts.role,
        pinnedAccount: opts.pinnedAccount,
        dohOperator: opts.role === 'broadcast' ? 'AdGuard Unfiltered (94.140.14.140)' : 'Quad9 Unfiltered (9.9.9.10)',
        rpcOperator: opts.role === 'broadcast' ? 'data-seed-prebsc-1-s1.bnbchain.org' : 'bsc-testnet-rpc.publicnode.com',
        requestsServed: (prev?.requestsServed ?? 0) + 1,
      });

      if (opts.method === 'eth_chainId') return '0x61';
      if (opts.method === 'eth_blockNumber') return '0x8e7c100';
      if (opts.method === 'eth_getBalance') {
        const addr = String(opts.params[0] ?? '').toLowerCase();
        if (addr === ALICE) return '0x2386f26fc10000';
        if (addr === BOB) return '0x470de4df820000';
        return '0x0';
      }
      if (opts.method === 'eth_sendRawTransaction') {
        return `0x${String(txSeq++).padStart(64, '9')}`;
      }
      if (opts.method === 'eth_getTransactionReceipt') {
        return { blockNumber: '0x8e7c105', status: '0x1', gasUsed: '0x5208' };
      }
      return '0x1';
    },
    listLanes() {
      return [...laneCounts.values()];
    },
    async close() {},
  };

  return { router, calls };
}

async function postRpc(url: string, body: unknown, headers: Record<string, string> = {}): Promise<Response> {
  return fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
}

describe('deadrop proxy (N1 local wallet RPC proxy)', () => {
  it('parses proxy CLI flags cleanly and rejects invalid integer flags fail-closed', () => {
    expect(parseCliArgs(['proxy', '--port', '9545', '--chain', '97', '--strict', '--k-anon', '8', '--pad-bytes', '2048', '--keepalive-ms', '40000'])).toMatchObject({
      command: 'proxy',
      proxyHost: '127.0.0.1',
      proxyPort: 9545,
      chainId: 97,
      strict: true,
      kAnon: 8,
      padBytes: 2048,
      keepaliveMs: 40000,
    });
    expect(parseCliArgs(['mainnet-proof', '--yes', '--max-gas-gwei', '3'])).toMatchObject({
      command: 'mainnet-proof',
      chainId: 56,
      yes: true,
      maxGasGwei: 3,
      keyEnv: 'DEADROP_MAINNET_PK',
    });
    expect(parseCliArgs(['proxy', '--no-strict', '--k-anon', '0', '--allow-lan', '--allow-mainnet-broadcast'])).toMatchObject({
      command: 'proxy',
      strict: false,
      kAnon: 0,
      allowLan: true,
      allowMainnetBroadcast: true,
    });
    expect(parseCliArgs(['proxy'])).toMatchObject({
      command: 'proxy',
      kAnon: 0, // Experimental decoy ring disabled by default
      allowMainnetBroadcast: false,
    });
    expect(parseCliArgs(['wrap', '--chain', '97', '--', 'node', 'examples/unmodified-viem-agent.mjs'])).toMatchObject({
      command: 'wrap',
      chainId: 97,
      proxyPort: 0,
      wrapCommand: ['node', 'examples/unmodified-viem-agent.mjs'],
    });
    expect(() => parseCliArgs(['proxy', '--k-anon', 'abc'])).toThrow(/Invalid integer/);
  });

  it('refuses non-loopback bind without --allow-lan', async () => {
    await expect(startDeadropProxy({ host: '0.0.0.0', port: 0 })).rejects.toThrow(/non-loopback/);
  });

  it('separates Read vs Broadcast lanes per account, keeps receipt polling on the same Broadcast lane, and pads 2048B', async () => {
    const { router, calls } = createMockRouter();
    const proxy = await startDeadropProxy({
      host: '127.0.0.1',
      port: 0,
      chainId: 97,
      strict: true,
      kAnon: 8,
      padBytes: 2048,
      epoch: 2972,
      router,
    });

    try {
      // 1. Alice & Bob reads get separate Read lanes + 8-member decoy rings
      const balAlice = await (await postRpc(proxy.url, { jsonrpc: '2.0', id: 1, method: 'eth_getBalance', params: [ALICE, 'latest'] })).json();
      expect(balAlice.result).toBe('0x2386f26fc10000');

      const balBob = await (await postRpc(proxy.url, { jsonrpc: '2.0', id: 2, method: 'eth_getBalance', params: [BOB, 'latest'] })).json();
      expect(balBob.result).toBe('0x470de4df820000');

      // 2. Real signed transactions from Alice & Bob get SEPARATE Broadcast lanes (H3 fix)
      const aliceRawTx = await ALICE_ACC.signTransaction({
        chainId: 97,
        to: '0x000000000000000000000000000000000000dEaD',
        value: 1n,
        nonce: 0,
        gas: 21_000n,
        gasPrice: 1_000_000_000n,
        type: 'legacy',
      });
      const bobRawTx = await BOB_ACC.signTransaction({
        chainId: 97,
        to: '0x000000000000000000000000000000000000dEaD',
        value: 2n,
        nonce: 0,
        gas: 21_000n,
        gasPrice: 1_000_000_000n,
        type: 'legacy',
      });

      const txAlice = await (await postRpc(proxy.url, { jsonrpc: '2.0', id: 3, method: 'eth_sendRawTransaction', params: [aliceRawTx] })).json();
      const txBob = await (await postRpc(proxy.url, { jsonrpc: '2.0', id: 4, method: 'eth_sendRawTransaction', params: [bobRawTx] })).json();

      // 3. Receipt polling for Alice's tx stays strictly on Alice's Broadcast lane (H1 fix — never hits read:global!)
      const rcptAlice = await (await postRpc(proxy.url, { jsonrpc: '2.0', id: 5, method: 'eth_getTransactionReceipt', params: [txAlice.result] })).json();
      expect(rcptAlice.result.status).toBe('0x1');

      const aliceReadCalls = calls.filter((c) => c.role === 'read' && c.pinnedAccount === ALICE);
      const bobReadCalls = calls.filter((c) => c.role === 'read' && c.pinnedAccount === BOB);
      const aliceBcastCalls = calls.filter((c) => c.role === 'broadcast' && c.pinnedAccount === ALICE);
      const bobBcastCalls = calls.filter((c) => c.role === 'broadcast' && c.pinnedAccount === BOB);

      expect(aliceReadCalls).toHaveLength(8);
      expect(bobReadCalls).toHaveLength(8);
      expect(aliceBcastCalls).toHaveLength(2); // sendRawTransaction + getTransactionReceipt
      expect(bobBcastCalls).toHaveLength(1);
      expect(aliceReadCalls[0]!.laneId).not.toBe(bobReadCalls[0]!.laneId);
      expect(aliceBcastCalls[0]!.laneId).not.toBe(bobBcastCalls[0]!.laneId);
      expect(aliceBcastCalls[1]!.method).toBe('eth_getTransactionReceipt');
      expect(aliceBcastCalls[1]!.laneId).toBe(aliceBcastCalls[0]!.laneId);

      // Every single outgoing RPC payload was padded to an exact 2048B bucket
      for (const c of calls) {
        expect(c.paddedBytes).toBe(2048);
      }

      // Redacted /health NEVER exposes user wallet addresses or raw exit IPs (C2 fix)
      const healthRaw = await fetch(`${proxy.url}/health`).then((r) => r.text());
      expect(healthRaw.toLowerCase()).not.toContain(ALICE);
      expect(healthRaw.toLowerCase()).not.toContain(BOB);
      const health = JSON.parse(healthRaw);
      expect(health.status).toBe('ok');
      expect(health.laneSummary.readLanes).toBe(2);
      expect(health.laneSummary.broadcastLanes).toBe(2);
      expect(health.stats.decoyQueriesEmitted).toBe(14);
    } finally {
      await proxy.close();
    }
  });

  it('blocks malicious cross-origin browser requests (C2), blocks mainnet (56) broadcast (M4), and enforces --strict Multicall3/cross-account checks', async () => {
    const { router, calls } = createMockRouter();
    const proxy = await startDeadropProxy({
      host: '127.0.0.1',
      port: 0,
      chainId: 56, // BSC Mainnet read-only
      strict: true,
      kAnon: 4,
      padBytes: 2048,
      router,
    });

    try {
      // 1. Arbitrary web origin blocked with 403 (no wildcard CORS)
      const evilCors = await fetch(`${proxy.url}/health`, { headers: { Origin: 'https://evil-site.example' } });
      expect(evilCors.status).toBe(403);

      // 2. Chrome extension origin allowed cleanly
      const extCors = await fetch(`${proxy.url}/health`, { headers: { Origin: 'chrome-extension://abcdefghijklmnop' } });
      expect(extCors.status).toBe(200);
      expect(extCors.headers.get('access-control-allow-origin')).toBe('chrome-extension://abcdefghijklmnop');

      // 3. Mainnet (56) eth_sendRawTransaction hard-refused (read-only)
      const mainTx = await (await postRpc(proxy.url, { jsonrpc: '2.0', id: 9, method: 'eth_sendRawTransaction', params: ['0x01'] })).json();
      expect(mainTx.error?.code).toBe(4200);

      // 4. Multicall3 blocked in --strict mode
      const mcRes = await (
        await postRpc(proxy.url, {
          jsonrpc: '2.0',
          id: 10,
          method: 'eth_call',
          params: [{ to: MULTICALL3_ADDRESS, data: '0x82ad56cb' + '0'.repeat(128) }, 'latest'],
        })
      ).json();
      expect(mcRes.error?.code).toBe(-32010);
      expect(mcRes.error?.data?.code).toBe('strict_multicall_blocked');

      // 5. Cross-account batch blocked
      const batchRes = await (
        await postRpc(proxy.url, [
          { jsonrpc: '2.0', id: 11, method: 'eth_getBalance', params: [ALICE, 'latest'] },
          { jsonrpc: '2.0', id: 12, method: 'eth_getBalance', params: [BOB, 'latest'] },
        ])
      ).json();
      expect(batchRes[0].error?.data?.code).toBe('cross_account_batch');

      // 6. Mixed read + broadcast batch blocked
      const mixedRes = await (
        await postRpc(proxy.url, [
          { jsonrpc: '2.0', id: 13, method: 'eth_blockNumber', params: [] },
          { jsonrpc: '2.0', id: 14, method: 'eth_sendRawTransaction', params: ['0x01'] },
        ])
      ).json();
      expect(mixedRes[0].error?.data?.code).toBe('mixed_read_broadcast');

      // 7. Key-bearing eth_accounts refused
      const acctRes = await (await postRpc(proxy.url, { jsonrpc: '2.0', id: 15, method: 'eth_accounts', params: [] })).json();
      expect(acctRes.error?.code).toBe(4200);

      expect(calls).toHaveLength(0);
    } finally {
      await proxy.close();
    }
  });

  it('allows single-account Multicall3 BEP-20 reads on opBNB Mainnet (204 RO) in --strict mode while blocking cross-account Multicall3 and broadcasts', async () => {
    const { router, calls } = createMockRouter();
    const proxy = await startDeadropProxy({
      host: '127.0.0.1',
      port: 0,
      chainId: CHAIN_OPBNB, // opBNB Mainnet (204) Read-Only
      strict: true,
      kAnon: 4,
      padBytes: 2048,
      router,
    });

    try {
      // 1. opBNB Mainnet (204) broadcast hard-refused (4200)
      const txRes = await (await postRpc(proxy.url, { jsonrpc: '2.0', id: 20, method: 'eth_sendRawTransaction', params: ['0x01'] })).json();
      expect(txRes.error?.code).toBe(4200);

      // 2. Single-account Multicall3 (native + WBNB + USDT + allowances for ALICE) ALLOWED on ALICE's isolated Read lane in 1 RTT!
      const singlePlan = encodeSingleAccountMulticall3Portfolio({
        account: ALICE as `0x${string}`,
        tokens: BNB_STACK_TOKENS[CHAIN_OPBNB]!,
        spenders: BNB_COMMON_SPENDERS[CHAIN_OPBNB]!,
      });
      const okRes = await (
        await postRpc(proxy.url, {
          jsonrpc: '2.0',
          id: 21,
          method: 'eth_call',
          params: [{ to: singlePlan.to, data: singlePlan.data }, 'latest'],
        })
      ).json();
      expect(okRes.error).toBeUndefined();
      expect(okRes.result).toBe('0x1');
      expect(calls).toHaveLength(1);
      expect(calls[0]?.chainId).toBe(204);
      expect(calls[0]?.role).toBe('read');
      expect(calls[0]?.pinnedAccount).toBe(ALICE);
      expect(calls[0]!.paddedBytes % 2048).toBe(0);
      expect(calls[0]!.paddedBytes).toBeGreaterThanOrEqual(2048);

      // 3. Cross-account Multicall3 (ALICE + BOB) HARD-BLOCKED in --strict mode!
      const mcAbi = parseAbi([
        'function aggregate3((address target, bool allowFailure, bytes callData)[] calls) payable returns ((bool success, bytes returnData)[] returnData)',
        'function balanceOf(address owner) view returns (uint256)',
      ]);
      const crossData = encodeFunctionData({
        abi: mcAbi,
        functionName: 'aggregate3',
        args: [
          [
            {
              target: BNB_STACK_TOKENS[CHAIN_OPBNB]![0]!.address,
              allowFailure: true,
              callData: encodeFunctionData({ abi: mcAbi, functionName: 'balanceOf', args: [ALICE as `0x${string}`] }),
            },
            {
              target: BNB_STACK_TOKENS[CHAIN_OPBNB]![0]!.address,
              allowFailure: true,
              callData: encodeFunctionData({ abi: mcAbi, functionName: 'balanceOf', args: [BOB as `0x${string}`] }),
            },
          ],
        ],
      });
      const crossRes = await (
        await postRpc(proxy.url, {
          jsonrpc: '2.0',
          id: 22,
          method: 'eth_call',
          params: [{ to: MULTICALL3_ADDRESS, data: crossData }, 'latest'],
        })
      ).json();
      expect(crossRes.error?.code).toBe(-32010);
      expect(crossRes.error?.data?.code).toBe('strict_multicall_blocked');
      expect(calls).toHaveLength(1); // zero upstream dispatches for blocked cross-account multicall
    } finally {
      await proxy.close();
    }
  });

  // =========================================================================
  // P0 Regression Counter-Example Tests (4 Isolation Vulnerabilities + Mainnet Opt-In)
  // =========================================================================

  it('[P0 #1 Race Counter-Example] detects concurrent worker exit collision at ready time and forces rotation to a distinct exit', async () => {
    const sampleNodes: NymDescribedNodeRaw[] = [
      {
        node_id: 1001,
        description: {
          host_information: { ip_address: ['45.10.20.1'], hostname: 'exit-a.nym.test' },
          declared_role: { exit_ipr: true, entry: true },
          auxiliary_details: { location: 'DE' },
          ip_packet_router: { address: 'ipr-a@keyA' },
        },
      },
      {
        node_id: 2002,
        description: {
          host_information: { ip_address: ['91.226.40.2'], hostname: 'exit-b.nym.test' },
          declared_role: { exit_ipr: true, entry: true },
          auxiliary_details: { location: 'NL' },
          ip_packet_router: { address: 'ipr-b@keyB' },
        },
      },
    ];
    const exitA: ExitIdentity = { ip: '45.10.20.1', subnet24: '45.10.20.0/24', nodeId: 1001, location: 'DE', matchedDirectory: true };
    const exitB: ExitIdentity = { ip: '91.226.40.2', subnet24: '91.226.40.0/24', nodeId: 2002, location: 'NL', matchedDirectory: true };

    const spawnRecords: Array<{ role: string; exit: ExitIdentity; killed: boolean }> = [];
    let spawnCount = 0;

    // Simulate concurrent startup race:
    // Spawn #1 (lane A) gets exitA (ready in 10ms)
    // Spawn #2 (lane B, launched concurrently while lane A is not yet ready!) ALSO gets exitA (ready in 25ms)
    // Router MUST reject Spawn #2 on re-check, kill it, and Spawn #3 rotates to exitB!
    const router = new SubprocessNymProxyRouter({
      chainId: 97,
      padBytes: 2048,
      keepaliveMs: 0,
      loadDirectory: async () => sampleNodes,
      spawnWorker: (init: WorkerSpawnInit): SpawnedWorkerProcess => {
        spawnCount += 1;
        const mySpawn = spawnCount;
        const chosenExit = mySpawn <= 2 ? exitA : exitB;
        const stdout = new PassThrough();
        const rec = { role: init.role, exit: chosenExit, killed: false };
        spawnRecords.push(rec);
        const exitListeners: Array<(c: number | null) => void> = [];

        setTimeout(() => {
          if (rec.killed) return;
          stdout.write(
            JSON.stringify({
              type: 'ready',
              role: init.role,
              chainId: init.chainId,
              exit: chosenExit,
              dohOperator: init.role === 'broadcast' ? 'AdGuard' : 'Quad9',
              rpcOperator: 'rpc.test',
            }) + '\n',
          );
        }, mySpawn === 1 ? 10 : 25);

        return {
          stdout,
          stdin: {
            write(chunk: string) {
              const msg = JSON.parse(chunk.trim()) as { id?: string; type: string };
              if (msg.type === 'rpc') {
                stdout.write(JSON.stringify({ type: 'rpc_result', id: msg.id, ok: true, result: '0x61' }) + '\n');
              }
            },
          },
          kill() {
            rec.killed = true;
            stdout.end();
            for (const fn of exitListeners) fn(0);
          },
          on(_ev, fn) {
            exitListeners.push(fn);
          },
        };
      },
    });

    try {
      // Launch two lanes concurrently before either is ready
      const [r1, r2] = await Promise.all([
        router.dispatch({
          role: 'read',
          laneId: 'read:acct-a',
          pinnedAccount: ALICE,
          chainId: 97,
          method: 'eth_chainId',
          params: [],
          paddedBody: '{}',
          padBytes: 0,
        }),
        router.dispatch({
          role: 'read',
          laneId: 'read:acct-b',
          pinnedAccount: BOB,
          chainId: 97,
          method: 'eth_chainId',
          params: [],
          paddedBody: '{}',
          padBytes: 0,
        }),
      ]);
      expect(r1).toBe('0x61');
      expect(r2).toBe('0x61');
      // Spawn #2 collided with Spawn #1's exitA and was killed; Spawn #3 rotated to exitB
      expect(spawnRecords).toHaveLength(3);
      expect(spawnRecords[1]?.killed).toBe(true);
      const activeLanes = router.listLanes();
      expect(activeLanes).toHaveLength(2);
      expect(activeLanes[0]?.exit?.nodeId).not.toBe(activeLanes[1]?.exit?.nodeId);
      expect(activeLanes[0]?.exit?.subnet24).not.toBe(activeLanes[1]?.exit?.subnet24);
    } finally {
      await router.close();
    }
  });

  it('[P0 #2 Directory Failure Counter-Example] fails closed when Nym validator directory is empty or worker exit lacks nodeId', async () => {
    // Case A: Directory returns empty -> must reject startup fail-closed
    const emptyDirRouter = new SubprocessNymProxyRouter({
      chainId: 97,
      padBytes: 2048,
      keepaliveMs: 0,
      loadDirectory: async () => [],
    });
    await expect(
      emptyDirRouter.dispatch({
        role: 'read',
        laneId: 'read:acct-a',
        chainId: 97,
        method: 'eth_blockNumber',
        params: [],
        paddedBody: '{}',
        padBytes: 0,
      }),
    ).rejects.toThrow(/missing-node-id|directory unavailable/i);
    await emptyDirRouter.close();

    // Case B: Worker reports an unattributed exit (nodeId undefined, matchedDirectory false) -> must reject fail-closed
    const unattributedRouter = new SubprocessNymProxyRouter({
      chainId: 97,
      padBytes: 2048,
      keepaliveMs: 0,
      loadDirectory: async () => [
        {
          node_id: 1001,
          description: {
            host_information: { ip_address: ['45.10.20.1'] },
            declared_role: { exit_ipr: true },
            ip_packet_router: { address: 'ipr@k' },
          },
        },
      ],
      spawnWorker: (init: WorkerSpawnInit): SpawnedWorkerProcess => {
        const stdout = new PassThrough();
        setTimeout(() => {
          stdout.write(
            JSON.stringify({
              type: 'ready',
              role: init.role,
              chainId: init.chainId,
              exit: { ip: '198.51.100.77', subnet24: '198.51.100.0/24', matchedDirectory: false },
            }) + '\n',
          );
        }, 5);
        return { stdout, stdin: { write() {} }, kill() { stdout.end(); }, on() {} };
      },
    });
    await expect(
      unattributedRouter.dispatch({
        role: 'read',
        laneId: 'read:acct-a',
        chainId: 97,
        method: 'eth_blockNumber',
        params: [],
        paddedBody: '{}',
        padBytes: 0,
      }),
    ).rejects.toThrow(/missing-node-id/i);
    await unattributedRouter.close();
  });

  it('[P0 #3 Account Leak Counter-Example] partitions eth_getCode, eth_getStorageAt, and eth_getProof into per-account Read lanes (never read:global)', async () => {
    const { router, calls } = createMockRouter();
    const proxy = await startDeadropProxy({
      host: '127.0.0.1',
      port: 0,
      chainId: 97,
      strict: true,
      kAnon: 0,
      padBytes: 2048,
      router,
    });
    try {
      await postRpc(proxy.url, { jsonrpc: '2.0', id: 30, method: 'eth_getCode', params: [ALICE, 'latest'] });
      await postRpc(proxy.url, { jsonrpc: '2.0', id: 31, method: 'eth_getStorageAt', params: [BOB, '0x0', 'latest'] });
      await postRpc(proxy.url, { jsonrpc: '2.0', id: 32, method: 'eth_getProof', params: [ALICE, ['0x0'], 'latest'] });

      expect(calls).toHaveLength(3);
      // None of these account-bearing calls may ever fall through to read:global!
      expect(calls.every((c) => c.laneId !== 'read:global')).toBe(true);
      expect(calls[0]?.pinnedAccount).toBe(ALICE);
      expect(calls[1]?.pinnedAccount).toBe(BOB);
      expect(calls[2]?.pinnedAccount).toBe(ALICE);
      expect(calls[0]?.laneId).toBe(calls[2]?.laneId);
      expect(calls[0]?.laneId).not.toBe(calls[1]?.laneId);

      // Cross-account batch mixing eth_getCode(ALICE) + eth_getStorageAt(BOB) must be blocked in --strict mode
      const crossBatch = await (
        await postRpc(proxy.url, [
          { jsonrpc: '2.0', id: 33, method: 'eth_getCode', params: [ALICE, 'latest'] },
          { jsonrpc: '2.0', id: 34, method: 'eth_getStorageAt', params: [BOB, '0x0', 'latest'] },
        ])
      ).json();
      expect(crossBatch[0].error?.data?.code).toBe('cross_account_batch');
      expect(calls).toHaveLength(3);
    } finally {
      await proxy.close();
    }
  });

  it('[P0 #4 Broadcast Timeout Counter-Example] pre-registers txHash from rawTx before dispatch so receipt polling stays on Broadcast lane after timeout', async () => {
    const calls: RecordedDispatch[] = [];
    const timeoutRouter: ProxyRouterBackend = {
      async dispatch(opts) {
        calls.push({
          role: opts.role,
          laneId: opts.laneId,
          pinnedAccount: opts.pinnedAccount,
          chainId: opts.chainId,
          method: opts.method,
          params: opts.params,
          paddedBytes: new TextEncoder().encode(opts.paddedBody).byteLength,
        });
        if (opts.method === 'eth_sendRawTransaction') {
          throw new Error('Nym worker lane timed out servicing eth_sendRawTransaction');
        }
        if (opts.method === 'eth_getTransactionReceipt') {
          return { blockNumber: '0x999', status: '0x1', gasUsed: '0x5208' };
        }
        return '0x1';
      },
      listLanes: () => [],
      async close() {},
    };

    const proxy = await startDeadropProxy({
      host: '127.0.0.1',
      port: 0,
      chainId: 97,
      strict: true,
      kAnon: 0,
      padBytes: 2048,
      router: timeoutRouter,
    });

    try {
      const signedRawTx = await ALICE_ACC.signTransaction({
        chainId: 97,
        to: '0x000000000000000000000000000000000000dEaD',
        value: 1n,
        nonce: 0,
        gas: 21_000n,
        gasPrice: 1_000_000_000n,
        type: 'legacy',
      });
      const expectedHash = keccak256(signedRawTx as Hex);

      // 1. Broadcast times out (returns JSON-RPC error, no txHash in response)
      const bcastRes = await (
        await postRpc(proxy.url, { jsonrpc: '2.0', id: 40, method: 'eth_sendRawTransaction', params: [signedRawTx] })
      ).json();
      expect(bcastRes.error).toBeDefined();

      // 2. Wallet subsequently polls eth_getTransactionReceipt(expectedHash)
      const rcptRes = await (
        await postRpc(proxy.url, { jsonrpc: '2.0', id: 41, method: 'eth_getTransactionReceipt', params: [expectedHash] })
      ).json();
      expect(rcptRes.result?.status).toBe('0x1');

      // 3. Receipt lookup MUST have stayed on Alice's exact Broadcast lane (NEVER leaked to Read lane!)
      expect(calls).toHaveLength(2);
      expect(calls[0]?.role).toBe('broadcast');
      expect(calls[1]?.role).toBe('broadcast');
      expect(calls[1]?.laneId).toBe(calls[0]?.laneId);
      expect(calls[1]?.pinnedAccount).toBe(ALICE);
    } finally {
      await proxy.close();
    }
  });

  it('supports opt-in --allow-mainnet-broadcast on both BSC Mainnet (56) and opBNB Mainnet (204) while keeping both read-only by default', async () => {
    const { router, calls } = createMockRouter();
    const proxy56 = await startDeadropProxy({
      host: '127.0.0.1',
      port: 0,
      chainId: CHAIN_BSC,
      strict: true,
      allowMainnetBroadcast: true,
      kAnon: 0,
      padBytes: 2048,
      router,
    });
    const proxy204 = await startDeadropProxy({
      host: '127.0.0.1',
      port: 0,
      chainId: CHAIN_OPBNB,
      strict: true,
      allowMainnetBroadcast: true,
      kAnon: 0,
      padBytes: 2048,
      router,
    });
    const proxy204Default = await startDeadropProxy({
      host: '127.0.0.1',
      port: 0,
      chainId: CHAIN_OPBNB,
      strict: true,
      kAnon: 0,
      padBytes: 2048,
      router,
    });
    try {
      const signed56 = await ALICE_ACC.signTransaction({
        chainId: 56,
        to: BOB as `0x${string}`,
        value: 0n,
        nonce: 0,
        gas: 21_000n,
        gasPrice: 100_000_000n,
        type: 'legacy',
      });
      const signed204 = await ALICE_ACC.signTransaction({
        chainId: 204,
        to: ALICE as `0x${string}`,
        value: 0n,
        nonce: 0,
        gas: 21_000n,
        gasPrice: 1_000_000n,
        type: 'legacy',
      });
      const ok56 = await (
        await postRpc(proxy56.url, { jsonrpc: '2.0', id: 50, method: 'eth_sendRawTransaction', params: [signed56] })
      ).json();
      expect(ok56.error).toBeUndefined();
      expect(ok56.result).toMatch(/^0x[0-9a-f]{64}$/);
      expect(calls[0]?.chainId).toBe(56);
      expect(calls[0]?.role).toBe('broadcast');
      expect(calls[0]?.pinnedAccount).toBe(ALICE);

      const ok204 = await (
        await postRpc(proxy204.url, { jsonrpc: '2.0', id: 51, method: 'eth_sendRawTransaction', params: [signed204] })
      ).json();
      expect(ok204.error).toBeUndefined();
      expect(ok204.result).toMatch(/^0x[0-9a-f]{64}$/);
      expect(calls[1]?.chainId).toBe(204);
      expect(calls[1]?.role).toBe('broadcast');
      expect(calls[1]?.pinnedAccount).toBe(ALICE);

      // Default proxy on opBNB 204 without --allow-mainnet-broadcast stays strictly read-only (4200)
      const refused204 = await (
        await postRpc(proxy204Default.url, { jsonrpc: '2.0', id: 52, method: 'eth_sendRawTransaction', params: [signed204] })
      ).json();
      expect(refused204.error?.code).toBe(4200);
    } finally {
      await proxy56.close();
      await proxy204.close();
      await proxy204Default.close();
    }
  });

  // =========================================================================
  // P1 Concurrency, Orphan-Free Worker Recovery, Public-Contract Lane & Strict Unknown Call Tests
  // =========================================================================

  it('[P1-6 Crash Recovery] 3 concurrent requests hitting a crashed worker share 1 replacement worker, succeed 3/3, and leave 0 orphan workers', async () => {
    const sampleNodes: NymDescribedNodeRaw[] = [
      {
        node_id: 3001,
        description: {
          host_information: { ip_address: ['45.20.10.1'], hostname: 'exit-1.nym.test' },
          declared_role: { exit_ipr: true, entry: true },
          auxiliary_details: { location: 'DE' },
          ip_packet_router: { address: 'ipr-1@k1' },
        },
      },
      {
        node_id: 3002,
        description: {
          host_information: { ip_address: ['91.226.50.2'], hostname: 'exit-2.nym.test' },
          declared_role: { exit_ipr: true, entry: true },
          auxiliary_details: { location: 'NL' },
          ip_packet_router: { address: 'ipr-2@k2' },
        },
      },
    ];
    const exit1: ExitIdentity = { ip: '45.20.10.1', subnet24: '45.20.10.0/24', nodeId: 3001, location: 'DE', matchedDirectory: true };
    const exit2: ExitIdentity = { ip: '91.226.50.2', subnet24: '91.226.50.0/24', nodeId: 3002, location: 'NL', matchedDirectory: true };

    const spawned: Array<{ id: number; killed: boolean; exited: boolean }> = [];

    const router = new SubprocessNymProxyRouter({
      chainId: 97,
      padBytes: 2048,
      keepaliveMs: 0,
      loadDirectory: async () => sampleNodes,
      spawnWorker: (init: WorkerSpawnInit): SpawnedWorkerProcess => {
        const myId = spawned.length + 1;
        const chosenExit = myId === 1 ? exit1 : exit2;
        const stdout = new PassThrough();
        const rec = { id: myId, killed: false, exited: false };
        spawned.push(rec);
        const exitListeners: Array<(c: number | null) => void> = [];
        let receivedRpcs = 0;

        const emitExit = (code: number | null) => {
          if (rec.exited) return;
          rec.exited = true;
          stdout.end();
          for (const fn of exitListeners) fn(code);
        };

        setTimeout(() => {
          if (rec.killed || rec.exited) return;
          stdout.write(
            JSON.stringify({
              type: 'ready',
              role: init.role,
              chainId: init.chainId,
              exit: chosenExit,
              dohOperator: 'Quad9',
              rpcOperator: 'rpc.test',
            }) + '\n',
          );
        }, myId === 1 ? 5 : 25);

        return {
          stdout,
          stdin: {
            write(chunk: string) {
              const msg = JSON.parse(chunk.trim()) as { id?: string; type: string; method?: string };
              if (msg.type === 'rpc') {
                receivedRpcs += 1;
                if (myId === 1) {
                  // Once all 3 concurrent requests have landed on worker #1, crash worker #1 abruptly!
                  if (receivedRpcs === 3) {
                    setTimeout(() => emitExit(137), 10);
                  }
                } else {
                  setTimeout(() => {
                    if (rec.killed || rec.exited) return;
                    stdout.write(
                      JSON.stringify({ type: 'rpc_result', id: msg.id, ok: true, result: `0xok_${msg.method}` }) + '\n',
                    );
                  }, 5);
                }
              }
            },
          },
          kill() {
            rec.killed = true;
            emitExit(0);
          },
          on(_ev, fn) {
            exitListeners.push(fn);
          },
        };
      },
    });

    try {
      const [a, b, c] = await Promise.all([
        router.dispatch({
          role: 'read',
          laneId: 'read:acct-a',
          pinnedAccount: ALICE,
          chainId: 97,
          method: 'eth_getBalance',
          params: [ALICE, 'latest'],
          paddedBody: '{}',
          padBytes: 0,
        }),
        router.dispatch({
          role: 'read',
          laneId: 'read:acct-a',
          pinnedAccount: ALICE,
          chainId: 97,
          method: 'eth_getTransactionCount',
          params: [ALICE, 'pending'],
          paddedBody: '{}',
          padBytes: 0,
        }),
        router.dispatch({
          role: 'read',
          laneId: 'read:acct-a',
          pinnedAccount: ALICE,
          chainId: 97,
          method: 'eth_gasPrice',
          params: [],
          paddedBody: '{}',
          padBytes: 0,
        }),
      ]);

      expect([a, b, c]).toEqual(['0xok_eth_getBalance', '0xok_eth_getTransactionCount', '0xok_eth_gasPrice']);
      // Strictly 2 spawns total: initial worker #1 + ONE deduplicated replacement worker #2 (zero duplicate/orphan spawns!)
      expect(spawned).toHaveLength(2);
      expect(spawned[0]?.exited).toBe(true);
      expect(router.listLanes()).toHaveLength(1);
      expect(router.listLanes()[0]?.exit?.nodeId).toBe(3002);
    } finally {
      await router.close();
    }
    // After close(), every single spawned worker has been terminated (0 orphans)
    expect(spawned.every((w) => w.killed || w.exited)).toBe(true);
  });

  it('[P1-6 Timeout Recovery] 3 concurrent requests hitting dispatch timeout recycle worker once, retry recycled siblings, and succeed 3/3 with 0 orphans', async () => {
    const sampleNodes: NymDescribedNodeRaw[] = [
      {
        node_id: 4001,
        description: {
          host_information: { ip_address: ['45.30.10.1'], hostname: 'exit-t1.nym.test' },
          declared_role: { exit_ipr: true, entry: true },
          auxiliary_details: { location: 'SE' },
          ip_packet_router: { address: 'ipr-t1@k1' },
        },
      },
      {
        node_id: 4002,
        description: {
          host_information: { ip_address: ['91.226.60.2'], hostname: 'exit-t2.nym.test' },
          declared_role: { exit_ipr: true, entry: true },
          auxiliary_details: { location: 'CH' },
          ip_packet_router: { address: 'ipr-t2@k2' },
        },
      },
    ];
    const exit1: ExitIdentity = { ip: '45.30.10.1', subnet24: '45.30.10.0/24', nodeId: 4001, location: 'SE', matchedDirectory: true };
    const exit2: ExitIdentity = { ip: '91.226.60.2', subnet24: '91.226.60.0/24', nodeId: 4002, location: 'CH', matchedDirectory: true };

    const spawned: Array<{ id: number; killed: boolean }> = [];

    const router = new SubprocessNymProxyRouter({
      chainId: 97,
      padBytes: 2048,
      keepaliveMs: 0,
      dispatchTimeoutMs: 40, // short deterministic timeout for unit test
      loadDirectory: async () => sampleNodes,
      spawnWorker: (init: WorkerSpawnInit): SpawnedWorkerProcess => {
        const myId = spawned.length + 1;
        const chosenExit = myId === 1 ? exit1 : exit2;
        const stdout = new PassThrough();
        const rec = { id: myId, killed: false };
        spawned.push(rec);
        const exitListeners: Array<(c: number | null) => void> = [];

        setTimeout(() => {
          if (rec.killed) return;
          stdout.write(
            JSON.stringify({
              type: 'ready',
              role: init.role,
              chainId: init.chainId,
              exit: chosenExit,
              dohOperator: 'Quad9',
              rpcOperator: 'rpc.test',
            }) + '\n',
          );
        }, myId === 1 ? 5 : 20);

        return {
          stdout,
          stdin: {
            write(chunk: string) {
              const msg = JSON.parse(chunk.trim()) as { id?: string; type: string; method?: string };
              if (msg.type === 'rpc' && myId >= 2) {
                // Worker #1 never answers (triggers dispatchTimeoutMs -> #recycleWorker -> sibling requests get "recycled" error)
                // Worker #2 responds promptly to all 3 retried requests
                setTimeout(() => {
                  if (rec.killed) return;
                  stdout.write(
                    JSON.stringify({ type: 'rpc_result', id: msg.id, ok: true, result: `0xrecovered_${msg.method}` }) + '\n',
                  );
                }, 5);
              }
            },
          },
          kill() {
            rec.killed = true;
            stdout.end();
            for (const fn of exitListeners) fn(0);
          },
          on(_ev, fn) {
            exitListeners.push(fn);
          },
        };
      },
    });

    try {
      const results = await Promise.all([
        router.dispatch({
          role: 'read',
          laneId: 'read:acct-a',
          pinnedAccount: ALICE,
          chainId: 97,
          method: 'eth_getBalance',
          params: [ALICE, 'latest'],
          paddedBody: '{}',
          padBytes: 0,
        }),
        router.dispatch({
          role: 'read',
          laneId: 'read:acct-a',
          pinnedAccount: ALICE,
          chainId: 97,
          method: 'eth_getTransactionCount',
          params: [ALICE, 'pending'],
          paddedBody: '{}',
          padBytes: 0,
        }),
        router.dispatch({
          role: 'read',
          laneId: 'read:acct-a',
          pinnedAccount: ALICE,
          chainId: 97,
          method: 'eth_gasPrice',
          params: [],
          paddedBody: '{}',
          padBytes: 0,
        }),
      ]);

      expect(results).toEqual([
        '0xrecovered_eth_getBalance',
        '0xrecovered_eth_getTransactionCount',
        '0xrecovered_eth_gasPrice',
      ]);
      expect(spawned).toHaveLength(2);
      expect(spawned[0]?.killed).toBe(true);
      expect(router.listLanes()).toHaveLength(1);
      expect(router.listLanes()[0]?.exit?.nodeId).toBe(4002);
    } finally {
      await router.close();
    }
    expect(spawned.every((w) => w.killed)).toBe(true);
  });

  it('[P1-7 & P1-8 & P1-5] routes known public contract eth_getCode without exhausting account lanes, blocks unknown multi-account eth_call, and keeps dual-account gasPrice inside exact 4 lanes', async () => {
    const { router, calls } = createMockRouter();
    const proxy = await startDeadropProxy({
      host: '127.0.0.1',
      port: 0,
      chainId: CHAIN_BSC,
      strict: true,
      allowMainnetBroadcast: true,
      maxReadLanes: 4, // default cap
      kAnon: 0,
      padBytes: 2048,
      router,
    });
    const USDT_BSC = '0x55d398326f99059fF775485246999027B3197955';
    const RECIPIENT_1 = '0x3333333333333333333333333333333333333333';
    const RECIPIENT_2 = '0x4444444444444444444444444444444444444444';

    try {
      // 1. P1-7: Account A + Account B + USDT contract + 2 recipients = 5 targets, all allowed under maxReadLanes=4
      const rA = await (await postRpc(proxy.url, { jsonrpc: '2.0', id: 60, method: 'eth_getBalance', params: [ALICE, 'latest'] })).json();
      const rB = await (await postRpc(proxy.url, { jsonrpc: '2.0', id: 61, method: 'eth_getBalance', params: [BOB, 'latest'] })).json();
      const rUsdt = await (await postRpc(proxy.url, { jsonrpc: '2.0', id: 62, method: 'eth_getCode', params: [USDT_BSC, 'latest'] })).json();
      const rRec1 = await (await postRpc(proxy.url, { jsonrpc: '2.0', id: 63, method: 'eth_getCode', params: [RECIPIENT_1, 'latest'] })).json();
      const rRec2 = await (await postRpc(proxy.url, { jsonrpc: '2.0', id: 64, method: 'eth_getCode', params: [RECIPIENT_2, 'latest'] })).json();
      expect(rA.error).toBeUndefined();
      expect(rB.error).toBeUndefined();
      expect(rUsdt.error).toBeUndefined();
      expect(rRec1.error).toBeUndefined();
      expect(rRec2.error).toBeUndefined();

      expect(calls[2]?.laneId).toBe('read:public-contracts');
      // A, B, RECIPIENT_1, RECIPIENT_2 each occupy distinct per-account lanes (never mixed!)
      const userLaneIds = new Set([calls[0]?.laneId, calls[1]?.laneId, calls[3]?.laneId, calls[4]?.laneId]);
      expect(userLaneIds.size).toBe(4);
      expect(userLaneIds.has('read:public-contracts')).toBe(false);
      expect(userLaneIds.has('read:global')).toBe(false);

      // 2. P1-5: X-Deadrop-Account keeps eth_gasPrice on ALICE's and BOB's own Read lanes (never spawns read:global)
      const gA = await (
        await postRpc(proxy.url, { jsonrpc: '2.0', id: 65, method: 'eth_gasPrice', params: [] }, { 'x-deadrop-account': ALICE })
      ).json();
      const gB = await (
        await postRpc(proxy.url, { jsonrpc: '2.0', id: 66, method: 'eth_gasPrice', params: [] }, { 'x-deadrop-account': BOB })
      ).json();
      expect(gA.error).toBeUndefined();
      expect(gB.error).toBeUndefined();
      expect(calls[5]?.laneId).toBe(calls[0]?.laneId);
      expect(calls[6]?.laneId).toBe(calls[1]?.laneId);
      expect(calls.some((c) => c.laneId === 'read:global')).toBe(false);

      // Conflicting X-Deadrop-Account header is rejected in --strict mode
      const conflictRes = await (
        await postRpc(
          proxy.url,
          { jsonrpc: '2.0', id: 67, method: 'eth_getBalance', params: [BOB, 'latest'] },
          { 'x-deadrop-account': ALICE },
        )
      ).json();
      expect(conflictRes.error?.code).toBe(-32010);

      // 3. P1-8: Unknown multi-account eth_call `balances([ALICE, BOB], [USDT])` is refused in --strict mode
      const batchAbi = parseAbi(['function balances(address[] users, address[] tokens) view returns (uint256[])']);
      const multiData = encodeFunctionData({
        abi: batchAbi,
        functionName: 'balances',
        args: [
          [ALICE as `0x${string}`, BOB as `0x${string}`],
          [USDT_BSC as `0x${string}`],
        ],
      });
      const blockedMulti = await (
        await postRpc(proxy.url, {
          jsonrpc: '2.0',
          id: 68,
          method: 'eth_call',
          params: [{ to: '0x7777777777777777777777777777777777777777', data: multiData }, 'latest'],
        })
      ).json();
      expect(blockedMulti.error?.code).toBe(-32010);
      expect(blockedMulti.error?.data?.code).toBe('cross_account_batch');
    } finally {
      await proxy.close();
    }
  });

  it('classifies Nym hyper/connection/gateway transport errors as recyclable and rotates dead exits cleanly', async () => {
    const transportMessages = [
      'hyper error: unexpected EOF while reading from Nym IPR',
      'Connection Error: upstream peer dropped',
      'connection closed before message completed',
      'Nym gateway client error: disconnected',
      'Gateway selection error: no healthy IPR responded',
    ];
    for (const msg of transportMessages) {
      expect(isTransportOrTimeoutFailure(new Error(msg)), msg).toBe(true);
      expect(isTransportOrTimeoutFailure({ code: -32603, message: msg }), `-32603 ${msg}`).toBe(true);
      // Non-transport JSON-RPC codes (e.g. execution revert / invalid params / capability refused) must NOT recycle exits
      expect(isTransportOrTimeoutFailure({ code: -32000, message: msg }), `-32000 ${msg}`).toBe(false);
      expect(isTransportOrTimeoutFailure({ code: 4200, message: msg }), `4200 ${msg}`).toBe(false);
    }
    expect(isTransportOrTimeoutFailure(new Error('Proxy shutting down'))).toBe(false);
    expect(isTransportOrTimeoutFailure(new Error('execution reverted: insufficient funds'))).toBe(false);

    // End-to-end router check: -32603 hyper error recycles dead worker #1 and succeeds via fresh exit #2
    const sampleNodes: NymDescribedNodeRaw[] = [
      {
        node_id: 5001,
        description: {
          host_information: { ip_address: ['45.40.10.1'], hostname: 'exit-h1.nym.test' },
          declared_role: { exit_ipr: true, entry: true },
          auxiliary_details: { location: 'DE' },
          ip_packet_router: { address: 'ipr-h1@k1' },
        },
      },
      {
        node_id: 5002,
        description: {
          host_information: { ip_address: ['91.226.70.2'], hostname: 'exit-h2.nym.test' },
          declared_role: { exit_ipr: true, entry: true },
          auxiliary_details: { location: 'JP' },
          ip_packet_router: { address: 'ipr-h2@k2' },
        },
      },
    ];
    const exit1: ExitIdentity = { ip: '45.40.10.1', subnet24: '45.40.10.0/24', nodeId: 5001, location: 'DE', matchedDirectory: true };
    const exit2: ExitIdentity = { ip: '91.226.70.2', subnet24: '91.226.70.0/24', nodeId: 5002, location: 'JP', matchedDirectory: true };
    const spawned: Array<{ id: number; killed: boolean }> = [];

    const router = new SubprocessNymProxyRouter({
      chainId: 204,
      padBytes: 2048,
      keepaliveMs: 0,
      loadDirectory: async () => sampleNodes,
      spawnWorker: (init: WorkerSpawnInit): SpawnedWorkerProcess => {
        const myId = spawned.length + 1;
        const chosenExit = myId === 1 ? exit1 : exit2;
        const stdout = new PassThrough();
        const rec = { id: myId, killed: false };
        spawned.push(rec);
        const exitListeners: Array<(c: number | null) => void> = [];

        setTimeout(() => {
          if (rec.killed) return;
          stdout.write(
            JSON.stringify({
              type: 'ready',
              role: init.role,
              chainId: init.chainId,
              exit: chosenExit,
              dohOperator: 'AdGuard',
              rpcOperator: 'opbnb-rpc.publicnode.com',
            }) + '\n',
          );
        }, 5);

        return {
          stdout,
          stdin: {
            write(chunk: string) {
              const msg = JSON.parse(chunk.trim()) as { id?: string; type: string };
              if (msg.type === 'rpc') {
                if (myId === 1) {
                  stdout.write(
                    JSON.stringify({
                      type: 'rpc_result',
                      id: msg.id,
                      ok: false,
                      code: -32603,
                      message: 'hyper error: connection closed by Nym gateway client error',
                    }) + '\n',
                  );
                } else {
                  stdout.write(JSON.stringify({ type: 'rpc_result', id: msg.id, ok: true, result: '0xcc' }) + '\n');
                }
              }
            },
          },
          kill() {
            rec.killed = true;
            stdout.end();
            for (const fn of exitListeners) fn(0);
          },
          on(_ev, fn) {
            exitListeners.push(fn);
          },
        };
      },
    });

    try {
      const res = await router.dispatch({
        role: 'broadcast',
        laneId: 'broadcast:acct-a',
        pinnedAccount: ALICE,
        chainId: 204,
        method: 'eth_chainId',
        params: [],
        paddedBody: '{}',
        padBytes: 0,
      });
      expect(res).toBe('0xcc');
      expect(spawned).toHaveLength(2);
      expect(spawned[0]?.killed).toBe(true);
      expect(router.listLanes()).toHaveLength(1);
      expect(router.listLanes()[0]?.exit?.nodeId).toBe(5002);
    } finally {
      await router.close();
    }
    expect(spawned.every((w) => w.killed)).toBe(true);
  });
});

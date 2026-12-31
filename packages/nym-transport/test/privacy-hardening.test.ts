import { encodeAbiParameters, encodeFunctionData, parseAbi } from 'viem';
import { describe, expect, it } from 'vitest';
import {
  BNB_COMMON_SPENDERS,
  BNB_STACK_TOKENS,
  CHAIN_OPBNB,
  DEFAULT_PAD_BYTES,
  MULTICALL3_ADDRESS,
  MemoryRouteLog,
  assertStrictLinkagePolicy,
  createEgressPolicy,
  createTunnelContext,
  decodeSingleAccountMulticall3Portfolio,
  deriveEpochDecoyAddresses,
  encodeSingleAccountMulticall3Portfolio,
  evaluateStrictLinkagePolicy,
  executeDecoyRead,
  getEpochIndex,
  inspectRpcAccountLinkage,
  padJsonRpcBody,
  unpadJsonRpcBody,
  type MixBackend,
} from '../src/index.ts';

const ALICE = '0x1111111111111111111111111111111111111111';
const BOB = '0x2222222222222222222222222222222222222222';

describe('N1 Privacy Hardening: 2048B Padding, Epoch-Pinned Decoy Rings, and Strict Multicall Guard', () => {
  it('pads small JSON-RPC payloads to exact 2048B and larger payloads to next 2048B bucket', () => {
    const small = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] });
    const padded = padJsonRpcBody(small, DEFAULT_PAD_BYTES);
    expect(new TextEncoder().encode(padded).byteLength).toBe(2048);
    expect(JSON.parse(padded)).toEqual(JSON.parse(small));
    expect(unpadJsonRpcBody(padded)).toBe(small);

    // Payload exceeding 2048B (e.g. ML-DSA-65 calldata ~5.3KB) rounds up to 6144B
    const large = JSON.stringify({
      jsonrpc: '2.0',
      id: 2,
      method: 'eth_sendRawTransaction',
      params: ['0x' + 'ab'.repeat(2600)],
    });
    const paddedLarge = padJsonRpcBody(large, 2048);
    expect(new TextEncoder().encode(paddedLarge).byteLength).toBe(6144);
    expect(JSON.parse(paddedLarge)).toEqual(JSON.parse(large));

    // Rejects invalid JSON fail-closed
    expect(() => padJsonRpcBody('{broken-json', 2048)).toThrow();
  });

  it('NymTunnelContext with padBytes: 2048 sends exact 2048B RPC bodies over backend and logs bytesOut=2048', async () => {
    const seenBodies: string[] = [];
    const backend: MixBackend = {
      async setup() {},
      async fetch(_url, init) {
        seenBodies.push(String(init.body ?? ''));
        return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x10' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      },
      webSocket() {
        throw new Error('unused');
      },
      async state() {
        return 'connected';
      },
      async disconnect() {},
    };
    const routeLog = new MemoryRouteLog();
    const ctx = createTunnelContext({
      role: 'read',
      padBytes: 2048,
      backend,
      routeLog,
      egress: createEgressPolicy({ mode: 'dapp', role: 'read' }),
    });
    await ctx.ready();
    try {
      const res = await ctx.rpcFetch('https://bsc-testnet-rpc.publicnode.com', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] }),
      });
      expect(res.ok).toBe(true);
      expect(seenBodies).toHaveLength(1);
      expect(new TextEncoder().encode(seenBodies[0]!).byteLength).toBe(2048);
      expect(routeLog.entries[0]?.bytesOut).toBe(2048);
    } finally {
      await ctx.close(false);
    }
  });

  it('derives secret-salted epoch-pinned decoy rings that resist public inversion and support active-EOA decoyPool', () => {
    const epoch = getEpochIndex(Date.UTC(2026, 11, 23));
    const ring1 = deriveEpochDecoyAddresses({ chainId: 97, targetAddress: ALICE, k: 8, epoch });
    const ring2 = deriveEpochDecoyAddresses({ chainId: 97, targetAddress: ALICE, k: 8, epoch });
    const nextEpochRing = deriveEpochDecoyAddresses({ chainId: 97, targetAddress: ALICE, k: 8, epoch: epoch + 1 });

    expect(ring1).toHaveLength(7);
    expect(new Set(ring1).size).toBe(7);
    expect(ring1).not.toContain(ALICE);
    for (const addr of ring1) {
      expect(addr).toMatch(/^0x[0-9a-f]{40}$/);
      expect(BigInt(addr)).toBeGreaterThan(0xffffn);
    }
    // Identical decoy ring across repeated batches in the same epoch: Batch_1 ∩ Batch_2 has size k
    expect(ring1).toEqual(ring2);
    // Rotates cleanly on the next epoch
    expect(nextEpochRing).not.toEqual(ring1);

    // Non-reversibility: an attacker using a guessed/public salt cannot regenerate the process CSPRNG-salted ring
    const guessedSaltRing = deriveEpochDecoyAddresses({
      chainId: 97,
      targetAddress: ALICE,
      k: 8,
      epoch,
      salt: 'public-guessed-salt-0000',
    });
    expect(guessedSaltRing).not.toEqual(ring1);

    // Caller-supplied active-EOA decoyPool is selected preferentially and deterministically per epoch
    const pool = [
      '0x3333333333333333333333333333333333333333',
      '0x4444444444444444444444444444444444444444',
      '0x5555555555555555555555555555555555555555',
      '0x6666666666666666666666666666666666666666',
    ];
    const poolRing = deriveEpochDecoyAddresses({ chainId: 97, targetAddress: ALICE, k: 4, epoch, decoyPool: pool });
    expect(poolRing).toHaveLength(3);
    for (const addr of poolRing) {
      expect(pool).toContain(addr);
    }
  });

  it('executeDecoyRead queries all k addresses in shuffled order and returns only real target balance', async () => {
    const queried: string[] = [];
    const out = await executeDecoyRead({
      chainId: 97,
      targetAddress: ALICE,
      k: 8,
      epoch: 2972,
      fetchAddress: async (addr) => {
        queried.push(addr);
        return addr === ALICE ? '0x123456' : '0x0';
      },
    });
    expect(out.result).toBe('0x123456');
    expect(out.ringSize).toBe(8);
    expect(out.totalQueries).toBe(8);
    expect(queried).toHaveLength(8);
    expect(new Set(queried).size).toBe(8);
    expect(queried[out.targetPosition]).toBe(ALICE);
  });

  it('detects Multicall3, ERC-20 balanceOf/allowance, cross-account batches, and mixed read/broadcast batches', () => {
    // Multicall3 aggregate3 targeting canonical Multicall3 address
    const mcInfo = inspectRpcAccountLinkage('eth_call', [
      { to: MULTICALL3_ADDRESS, data: '0x82ad56cb' + '0'.repeat(128) },
      'latest',
    ]);
    expect(mcInfo.isMulticall).toBe(true);

    const mcVerdict = evaluateStrictLinkagePolicy([
      { method: 'eth_call', params: [{ to: MULTICALL3_ADDRESS, data: '0x82ad56cb' + '0'.repeat(128) }, 'latest'] },
    ]);
    expect(mcVerdict.allowed).toBe(false);
    expect(mcVerdict.code).toBe('strict_multicall_blocked');

    // Cross-account batch (Alice + Bob eth_getBalance in same HTTP batch)
    const crossVerdict = evaluateStrictLinkagePolicy([
      { method: 'eth_getBalance', params: [ALICE, 'latest'] },
      { method: 'eth_getBalance', params: [BOB, 'latest'] },
    ]);
    expect(crossVerdict.allowed).toBe(false);
    expect(crossVerdict.code).toBe('cross_account_batch');

    // Mixed read + broadcast batch
    const mixVerdict = evaluateStrictLinkagePolicy([
      { method: 'eth_getTransactionCount', params: [ALICE, 'latest'] },
      { method: 'eth_sendRawTransaction', params: ['0xdeadbeef'] },
    ]);
    expect(mixVerdict.allowed).toBe(false);
    expect(mixVerdict.code).toBe('mixed_read_broadcast');

    // Pinned lane rejects query for second account
    expect(() =>
      assertStrictLinkagePolicy([{ method: 'eth_getBalance', params: [BOB, 'latest'] }], ALICE),
    ).toThrow(/pinned to/);

    // Single-account read on its own lane passes cleanly
    const okAccounts = assertStrictLinkagePolicy(
      [
        {
          method: 'eth_call',
          params: [{ to: '0x3333333333333333333333333333333333333333', data: '0x70a08231' + ALICE.slice(2).padStart(64, '0') }],
        },
      ],
      ALICE,
    );
    expect(okAccounts).toEqual([ALICE]);
  });

  it('allows single-account Multicall3 BEP-20 portfolio reads in --strict mode while hard-blocking cross-account and nested Multicall3', () => {
    const tokens = BNB_STACK_TOKENS[CHAIN_OPBNB]!;
    const spenders = BNB_COMMON_SPENDERS[CHAIN_OPBNB]!;

    // 1. Single-account Multicall3 (native BNB + BEP-20 balances + allowances for ALICE only) -> ALLOWED in 1 RTT!
    const singlePlan = encodeSingleAccountMulticall3Portfolio({
      account: ALICE as `0x${string}`,
      tokens,
      spenders,
    });
    expect(singlePlan.subcallCount).toBe(1 + tokens.length + tokens.length * spenders.length);
    const singleInfo = inspectRpcAccountLinkage('eth_call', [{ to: singlePlan.to, data: singlePlan.data }, 'latest']);
    expect(singleInfo.isMulticall).toBe(true);
    expect(singleInfo.multicallUnverified).toBe(false);
    expect(singleInfo.accounts).toEqual([ALICE]);

    const singleVerdict = evaluateStrictLinkagePolicy(
      [{ method: 'eth_call', params: [{ to: singlePlan.to, data: singlePlan.data }, 'latest'] }],
      ALICE,
    );
    expect(singleVerdict.allowed).toBe(true);
    expect(singleVerdict.accounts).toEqual([ALICE]);

    // Same single-account Multicall3 rejected on BOB's pinned lane
    const wrongLane = evaluateStrictLinkagePolicy(
      [{ method: 'eth_call', params: [{ to: singlePlan.to, data: singlePlan.data }, 'latest'] }],
      BOB,
    );
    expect(wrongLane.allowed).toBe(false);
    expect(wrongLane.code).toBe('cross_account_lane');

    // 2. Cross-account Multicall3 (ALICE + BOB balanceOf inside one aggregate3) -> HARD-BLOCKED!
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
            target: tokens[0]!.address,
            allowFailure: true,
            callData: encodeFunctionData({ abi: mcAbi, functionName: 'balanceOf', args: [ALICE as `0x${string}`] }),
          },
          {
            target: tokens[0]!.address,
            allowFailure: true,
            callData: encodeFunctionData({ abi: mcAbi, functionName: 'balanceOf', args: [BOB as `0x${string}`] }),
          },
        ],
      ],
    });
    const crossVerdict = evaluateStrictLinkagePolicy([
      { method: 'eth_call', params: [{ to: MULTICALL3_ADDRESS, data: crossData }, 'latest'] },
    ]);
    expect(crossVerdict.allowed).toBe(false);
    expect(crossVerdict.code).toBe('strict_multicall_blocked');
    expect(crossVerdict.accounts).toHaveLength(2);

    // 3. Nested Multicall3 or unknown sub-call selector -> HARD-BLOCKED fail-closed!
    const nestedData = encodeFunctionData({
      abi: mcAbi,
      functionName: 'aggregate3',
      args: [[{ target: MULTICALL3_ADDRESS as `0x${string}`, allowFailure: true, callData: singlePlan.data }]],
    });
    const nestedVerdict = evaluateStrictLinkagePolicy([
      { method: 'eth_call', params: [{ to: MULTICALL3_ADDRESS, data: nestedData }, 'latest'] },
    ]);
    expect(nestedVerdict.allowed).toBe(false);
    expect(nestedVerdict.code).toBe('strict_multicall_blocked');

    // 4. Decode portfolio return data cleanly
    const word = (v: bigint) => (`0x${v.toString(16).padStart(64, '0')}`) as `0x${string}`;
    const fakeResults = [
      { success: true, returnData: word(1_500_000_000_000_000_000n) }, // 1.5 BNB
      { success: true, returnData: word(2_000_000_000_000_000_000n) }, // 2 WBNB
      { success: true, returnData: word(250_000_000_000_000_000_000n) }, // 250 USDT
      ...spenders.flatMap(() => tokens.map(() => ({ success: true, returnData: word(0n) }))),
    ];
    const encodedReturn = encodeAbiParameters(
      [{ type: 'tuple[]', components: [{ name: 'success', type: 'bool' }, { name: 'returnData', type: 'bytes' }] }],
      [fakeResults],
    );
    const decoded = decodeSingleAccountMulticall3Portfolio({
      chainId: CHAIN_OPBNB,
      account: ALICE,
      rawResult: encodedReturn,
      plan: singlePlan,
    });
    expect(decoded.rpcRequestsUsed).toBe(1);
    expect(decoded.nativeBalanceFormatted).toBe('1.5');
    expect(decoded.tokens[0]?.formatted).toBe('2');
    expect(decoded.tokens[1]?.formatted).toBe('250');
    expect(decoded.allowances).toHaveLength(tokens.length * spenders.length);
  });

  it('recognizes eth_getCode, eth_getStorageAt, and eth_getProof account addresses and enforces disjoint Read vs Broadcast fallback RPCs', async () => {
    expect(inspectRpcAccountLinkage('eth_getCode', [ALICE, 'latest']).accounts).toEqual([ALICE]);
    expect(inspectRpcAccountLinkage('eth_getStorageAt', [BOB, '0x0', 'latest']).accounts).toEqual([BOB]);
    expect(inspectRpcAccountLinkage('eth_getProof', [ALICE, ['0x0'], 'latest']).accounts).toEqual([ALICE]);

    const cross = evaluateStrictLinkagePolicy([
      { method: 'eth_getCode', params: [ALICE, 'latest'] },
      { method: 'eth_getProof', params: [BOB, ['0x0'], 'latest'] },
    ]);
    expect(cross.allowed).toBe(false);
    expect(cross.code).toBe('cross_account_batch');

    // Verify Read vs Broadcast RPC endpoint lists are completely disjoint across all 4 chains (97, 5611, 56, 204)
    const { ROLE_RPC_URLS, assertExitIsolated } = await import('../src/index.ts');
    for (const chainId of [97, 5611, 56, 204]) {
      const readHosts = new Set((ROLE_RPC_URLS.read[chainId] ?? []).map((u) => new URL(u).hostname));
      const bcastHosts = new Set((ROLE_RPC_URLS.broadcast[chainId] ?? []).map((u) => new URL(u).hostname));
      expect(readHosts.size, `Chain ${chainId} Read RPCs empty`).toBeGreaterThan(0);
      expect(bcastHosts.size, `Chain ${chainId} Broadcast RPCs empty`).toBeGreaterThan(0);
      for (const h of bcastHosts) {
        expect(readHosts.has(h), `Chain ${chainId} shares RPC host ${h} across Read & Broadcast`).toBe(false);
      }
    }

    // Verify requireNodeId fails closed when directory attribution is missing
    expect(() =>
      assertExitIsolated(
        { ip: '198.51.100.1', subnet24: '198.51.100.0/24', matchedDirectory: false },
        [],
        { requireNodeId: true },
      ),
    ).toThrow(/missing-node-id/);
  });

  it('blocks multi-account unknown eth_call (e.g. balances(address[],address[])), partitions isApprovedForAll, and marks known public contracts', () => {
    const USDT_BSC = '0x55d398326f99059fF775485246999027B3197955';
    const OPERATOR = '0x9999999999999999999999999999999999999999';

    // Known public contract eth_getCode is tagged isPublicContractRead and does not consume an EOA account slot
    const usdtCode = inspectRpcAccountLinkage('eth_getCode', [USDT_BSC, 'latest']);
    expect(usdtCode.isPublicContractRead).toBe(true);
    expect(usdtCode.accounts).toEqual([]);

    // Arbitrary EOA / recipient eth_getCode still stays account-scoped
    const aliceCode = inspectRpcAccountLinkage('eth_getCode', [ALICE, 'latest']);
    expect(aliceCode.isPublicContractRead).toBe(false);
    expect(aliceCode.accounts).toEqual([ALICE]);

    // isApprovedForAll(ALICE, OPERATOR) routes to ALICE's lane (not read:global and not cross-account)
    const approvalAbi = parseAbi(['function isApprovedForAll(address owner, address operator) view returns (bool)']);
    const approvalData = encodeFunctionData({
      abi: approvalAbi,
      functionName: 'isApprovedForAll',
      args: [ALICE as `0x${string}`, OPERATOR as `0x${string}`],
    });
    const approvalInfo = inspectRpcAccountLinkage('eth_call', [{ to: OPERATOR, data: approvalData }, 'latest']);
    expect(approvalInfo.accounts).toEqual([ALICE]);

    // Unknown multi-account balance-checker call `balances([ALICE, BOB], [USDT])` (0xf0002ea9) -> BLOCKED in --strict!
    const batchCheckerAbi = parseAbi(['function balances(address[] users, address[] tokens) view returns (uint256[])']);
    const batchData = encodeFunctionData({
      abi: batchCheckerAbi,
      functionName: 'balances',
      args: [
        [ALICE as `0x${string}`, BOB as `0x${string}`],
        [USDT_BSC as `0x${string}`],
      ],
    });
    expect(batchData.slice(0, 10)).toBe('0xf0002ea9');
    const batchVerdict = evaluateStrictLinkagePolicy([
      { method: 'eth_call', params: [{ to: '0x7777777777777777777777777777777777777777', data: batchData }, 'latest'] },
    ]);
    expect(batchVerdict.allowed).toBe(false);
    expect(batchVerdict.code).toBe('cross_account_batch');
    expect(batchVerdict.accounts).toContain(ALICE);
    expect(batchVerdict.accounts).toContain(BOB);
  });
});

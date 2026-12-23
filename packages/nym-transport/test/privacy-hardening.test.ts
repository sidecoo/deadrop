import { describe, expect, it } from 'vitest';
import {
  DEFAULT_PAD_BYTES,
  MULTICALL3_ADDRESS,
  MemoryRouteLog,
  assertStrictLinkagePolicy,
  createEgressPolicy,
  createTunnelContext,
  deriveEpochDecoyAddresses,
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
});

import { encodeAbiParameters } from 'viem';
import { afterEach, describe, expect, it } from 'vitest';
import {
  CHAIN_OPBNB,
  MemoryRouteLog,
  createEgressPolicy,
  createNymProvider,
  createTunnelContext,
  readAccountPortfolioOverNym,
} from '../src/index.ts';
import type { NymTunnelContext } from '../src/index.ts';
import { FakeBackend, json } from './helpers.ts';

const opened: NymTunnelContext[] = [];
afterEach(async () => { for (const c of opened.splice(0)) await c.close(false); });

async function setup(chainHex: string, answers: Record<string, unknown> = {}) {
  const backend = new FakeBackend();
  const routeLog = new MemoryRouteLog();
  const ctx = createTunnelContext({ role: 'readonly', routeLog, egress: createEgressPolicy({ mode: 'dapp' }), backend });
  opened.push(ctx);
  backend.handler = (_u, init) => {
    const m = JSON.parse(String(init.body)) as { id: number; method: string };
    if (m.method === 'eth_chainId') return json({ jsonrpc: '2.0', id: m.id, result: chainHex });
    if (m.method in answers) return json({ jsonrpc: '2.0', id: m.id, result: answers[m.method] });
    return json({ jsonrpc: '2.0', id: m.id, error: { code: -32601, message: 'method not found' } });
  };
  await ctx.ready();
  return { ctx, backend, routeLog };
}

describe('createNymProvider', () => {
  it('answers eth_chainId, eth_blockNumber, eth_getBalance through the context and logs them', async () => {
    const { ctx, routeLog } = await setup('0x61', { eth_blockNumber: '0x10', eth_getBalance: '0x5' });
    const p = createNymProvider({ chainId: 97, context: ctx });
    expect(await p.request({ method: 'eth_chainId' })).toBe('0x61');
    expect(await p.request({ method: 'eth_blockNumber' })).toBe('0x10');
    expect(await p.request({ method: 'eth_getBalance', params: ['0x' + '11'.repeat(20), 'latest'] } as never)).toBe('0x5');
    expect(routeLog.entries.every((e) => e.kind === 'rpc' && e.host === 'bsc-testnet-rpc.publicnode.com')).toBe(true);
    expect(routeLog.entries.map((e) => e.rpcMethod)).toEqual(['eth_chainId', 'eth_blockNumber', 'eth_getBalance']);
  });
  it('opBNB testnet uses chain 5611 and its own default RPC', async () => {
    const { ctx, routeLog } = await setup('0x15eb');
    expect(await createNymProvider({ chainId: 5611, context: ctx }).request({ method: 'eth_chainId' })).toBe('0x15eb');
    expect(routeLog.entries[0]!.host).toBe('opbnb-testnet-rpc.bnbchain.org');
  });
  it('opBNB mainnet (204) is read-only over Nym and supports single-RTT BEP-20 Multicall3 portfolio reads', async () => {
    const word = (v: bigint) => (`0x${v.toString(16).padStart(64, '0')}`) as `0x${string}`;
    const mcResult = encodeAbiParameters(
      [{ type: 'tuple[]', components: [{ name: 'success', type: 'bool' }, { name: 'returnData', type: 'bytes' }] }],
      [[
        { success: true, returnData: word(500_000_000_000_000_000n) },
        { success: true, returnData: word(1_000_000_000_000_000_000n) },
        { success: true, returnData: word(42_000_000_000_000_000_000n) },
      ]],
    );
    const { ctx, backend, routeLog } = await setup('0xcc', { eth_blockNumber: '0x1234', eth_call: mcResult });
    const p = createNymProvider({ chainId: CHAIN_OPBNB, context: ctx });
    // Read-only enforcement: eth_sendRawTransaction refused with 4200 before touching network
    await expect(p.request({ method: 'eth_sendRawTransaction', params: ['0x00'] })).rejects.toMatchObject({ code: 4200 });
    expect(backend.calls).toHaveLength(0);

    // Single-RTT Multicall3 read of native BNB + WBNB + USDT on opBNB Mainnet (204)
    const portfolio = await readAccountPortfolioOverNym(p, {
      chainId: CHAIN_OPBNB,
      account: '0x1111111111111111111111111111111111111111',
    });
    expect(portfolio.chainId).toBe(204);
    expect(portfolio.nativeBalanceFormatted).toBe('0.5');
    expect(portfolio.tokens.map((t) => `${t.symbol}:${t.formatted}`)).toEqual(['WBNB:1', 'USDT:42']);
    expect(portfolio.rpcRequestsUsed).toBe(1);
    expect(routeLog.entries[0]!.host).toBe('opbnb-mainnet-rpc.bnbchain.org');
  });
  it('rejects an endpoint on the wrong chain', async () => {
    const { ctx } = await setup('0x38');
    await expect(createNymProvider({ chainId: 97, context: ctx }).request({ method: 'eth_blockNumber' })).rejects.toThrow(/expected 97/);
  });
  it('holds no keys: accounts empty, signing refused, mainnet read-only', async () => {
    const { ctx, backend } = await setup('0x38');
    const p = createNymProvider({ chainId: 56, context: ctx });
    expect(await p.request({ method: 'eth_accounts' })).toEqual([]);
    await expect(p.request({ method: 'eth_requestAccounts' })).rejects.toMatchObject({ code: 4100 });
    await expect(p.request({ method: 'personal_sign', params: ['0x', '0x'] })).rejects.toMatchObject({ code: 4200 });
    await expect(p.request({ method: 'eth_sendRawTransaction', params: ['0x00'] })).rejects.toMatchObject({ code: 4200 });
    expect(backend.calls).toHaveLength(0);
  });
  it('passes a JSON-RPC error through and does not fail over on it', async () => {
    const { ctx, backend } = await setup('0x61');
    const p = createNymProvider({ chainId: 97, context: ctx });
    await expect(p.request({ method: 'eth_unknownThing' } as never)).rejects.toMatchObject({ code: -32601 });
    expect(new Set(backend.calls.map((c) => new URL(c.url).host))).toEqual(new Set(['bsc-testnet-rpc.publicnode.com']));
  });
  it('an egress refusal inside viem comes out as 4200, not a failover', async () => {
    const backend = new FakeBackend();
    const ctx = createTunnelContext({ role: 'readonly', routeLog: new MemoryRouteLog(), egress: createEgressPolicy({ mode: 'dapp', denyHosts: ['bsc-testnet-rpc.publicnode.com'] }), backend });
    opened.push(ctx);
    await ctx.ready();
    await expect(createNymProvider({ chainId: 97, rpcUrl: 'https://bsc-testnet-rpc.publicnode.com', context: ctx }).request({ method: 'eth_chainId' })).rejects.toMatchObject({ code: 4200 });
    expect(backend.calls).toHaveLength(0);
  });
  it('fails over to the second endpoint on a transport error', async () => {
    const { ctx, backend } = await setup('0x61', { eth_blockNumber: '0x7' });
    const h = backend.handler;
    backend.handler = (u, i, n) => { if (u.includes('publicnode')) throw new Error('down'); return h(u, i, n); };
    const p = createNymProvider({ chainId: 97, context: ctx });
    expect(await p.request({ method: 'eth_blockNumber' })).toBe('0x7');
    expect(backend.calls.some((c) => c.url.includes('thirdweb'))).toBe(true);
  });
});

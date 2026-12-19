import { afterEach, describe, expect, it } from 'vitest';
import {
  ContextBusy,
  EgressRefused,
  ExitIsolationViolation,
  MemoryRouteLog,
  TunnelNotReady,
  TunnelSetupFailed,
  createDirectTestBackend,
  createEgressPolicy,
  createTunnelContext,
} from '../src/index.ts';
import type { ContextRole, NymTunnelContext } from '../src/index.ts';
import { FakeBackend, json } from './helpers.ts';

const opened: NymTunnelContext[] = [];
function make(
  role: ContextRole = 'read',
  backend = new FakeBackend(),
  policy = createEgressPolicy({ role, epochBlocks: 100n, extraHosts: ['api.example.org'] }),
) {
  const routeLog = new MemoryRouteLog();
  const ctx = createTunnelContext({ role, routeLog, egress: policy, backend });
  opened.push(ctx);
  return { ctx, backend, routeLog };
}
afterEach(async () => {
  for (const c of opened.splice(0)) await c.close(false);
});

describe('fail closed', () => {
  it('refuses to send before ready()', async () => {
    const { ctx, backend } = make();
    await expect(ctx.fetch('https://api.ipify.org')).rejects.toBeInstanceOf(TunnelNotReady);
    expect(backend.calls).toHaveLength(0);
  });
  it('a failed setup stays failed: no request, no fallback', async () => {
    const { ctx, backend } = make();
    backend.failSetup = true;
    await expect(ctx.ready()).rejects.toBeInstanceOf(TunnelSetupFailed);
    await expect(ctx.fetch('https://api.ipify.org')).rejects.toBeInstanceOf(TunnelNotReady);
    expect(backend.calls).toHaveLength(0);
  });
  it('a closed context sends nothing', async () => {
    const { ctx, backend } = make();
    await ctx.ready();
    await ctx.close(false);
    await expect(ctx.fetch('https://api.ipify.org')).rejects.toBeInstanceOf(TunnelNotReady);
    await expect(ctx.ready()).rejects.toBeInstanceOf(TunnelNotReady);
    expect(backend.disconnected).toBe(1);
    expect(backend.calls).toHaveLength(0);
  });
  it('one live context per process', async () => {
    const a = make('read');
    const b = make('broadcast');
    await a.ctx.ready();
    await expect(b.ctx.ready()).rejects.toBeInstanceOf(ContextBusy);
    await a.ctx.close(true);
    await b.ctx.ready();
  });
});

describe('setup options & role-separated DoH', () => {
  it('passes explicit cover traffic, Poisson, forceTls, and role-separated DoH', async () => {
    const a = make('read');
    await a.ctx.ready();
    expect(a.backend.setups[0]).toMatchObject({
      iprAttemptTimeoutMs: 30_000,
      iprMaxAttempts: 10,
      connectTimeoutMs: 300_000,
      dohEndpoints: ['https://9.9.9.10/dns-query'],
      forceTls: true,
      disableCoverTraffic: false,
      disablePoissonTraffic: false,
    });
    await a.ctx.close(false);

    const b = make('broadcast');
    await b.ctx.ready();
    expect(b.backend.setups[0]).toMatchObject({
      dohEndpoints: ['https://94.140.14.140/dns-query'],
      forceTls: true,
      disableCoverTraffic: false,
      disablePoissonTraffic: false,
    });
  });
  it('random clientId per instance with deadrop prefix, overridable', () => {
    const a = make('read').ctx;
    const b = make('broadcast').ctx;
    expect(a.clientId).not.toBe(b.clientId);
    expect(a.clientId).toMatch(/^deadrop-read-[0-9a-f]{24}$/);
    expect(b.clientId).toMatch(/^deadrop-broadcast-[0-9a-f]{24}$/);
    expect(
      createTunnelContext({
        role: 'broadcast',
        clientId: 'fixed',
        routeLog: new MemoryRouteLog(),
        egress: createEgressPolicy(),
        backend: new FakeBackend(),
      }).clientId,
    ).toBe('fixed');
  });
  it('tunnel ids differ', () => {
    expect(make().ctx.id).not.toBe(make().ctx.id);
  });
});

describe('fetch & dns', () => {
  it('logs host and route class only, never the query or body', async () => {
    const { ctx, routeLog, backend } = make();
    backend.handler = () => json({ ok: true });
    await ctx.ready();
    await ctx.fetch('https://api.example.org/items/12345678901/detail?who=0xabc', {
      method: 'POST',
      body: '{"secret":"note-field"}',
      headers: { 'content-type': 'application/json', cookie: 'a=b', authorization: 'Bearer x', 'x-user': 'me', referer: 'https://app' },
    });
    expect(routeLog.entries).toHaveLength(1);
    const e = routeLog.entries[0]!;
    expect(e).toMatchObject({ ctx: 'read', kind: 'http', method: 'POST', host: 'api.example.org', pathClass: '/items/:id/detail', status: 200, tunnelId: ctx.id });
    expect(e.bytesOut).toBe(Buffer.byteLength('{"secret":"note-field"}'));
    expect(JSON.stringify(e)).not.toMatch(/0xabc|note-field|who=/);
  });
  it('sends a fixed header set: no cookie, referer, authorization or custom headers', async () => {
    const { ctx, backend } = make();
    await ctx.ready();
    await ctx.fetch('https://api.example.org/x', {
      method: 'POST',
      body: '{}',
      headers: { 'Content-Type': 'application/json', Cookie: 'a=b', Authorization: 'x', 'X-Trace': '1', Referer: 'r', Origin: 'o' },
    });
    expect(backend.calls[0]!.init.headers).toEqual({ 'content-type': 'application/json' });
  });
  it('refuses a host off the list before anything is sent', async () => {
    const { ctx, backend, routeLog } = make();
    await ctx.ready();
    await expect(ctx.fetch('https://example.com/')).rejects.toBeInstanceOf(EgressRefused);
    expect(backend.calls).toHaveLength(0);
    expect(routeLog.entries).toHaveLength(0);
  });
  it('refuses plain http and non-http schemes', async () => {
    const { ctx, backend } = make();
    await ctx.ready();
    await expect(ctx.fetch('http://api.ipify.org/')).rejects.toBeInstanceOf(EgressRefused);
    await expect(ctx.fetch('file:///etc/passwd')).rejects.toThrow();
    expect(backend.calls).toHaveLength(0);
  });
  it('dns() enforces egress allowlist and logs kind dns', async () => {
    const { ctx, backend, routeLog } = make();
    await ctx.ready();
    expect(await ctx.dns('bsc-testnet-rpc.publicnode.com')).toBe('198.51.100.42');
    expect(backend.dnsCalls).toEqual(['bsc-testnet-rpc.publicnode.com']);
    expect(routeLog.entries[0]).toMatchObject({ kind: 'dns', host: 'bsc-testnet-rpc.publicnode.com', pathClass: '/dns', status: 200 });
    await expect(ctx.dns('evil.invalid')).rejects.toBeInstanceOf(EgressRefused);
  });
  it('exitIp echoes through tunnel and assertExitDiffersFrom rejects same IP, /24 subnet, and node_id', async () => {
    const { ctx, backend } = make();
    backend.handler = () => json({ ip: '203.0.113.9' });
    await ctx.ready();
    expect(await ctx.exitIp()).toBe('203.0.113.9');
    await expect(ctx.assertExitDiffersFrom('203.0.113.9')).rejects.toBeInstanceOf(ExitIsolationViolation);
    await expect(ctx.assertExitDiffersFrom('203.0.113.44')).rejects.toBeInstanceOf(ExitIsolationViolation);
    await expect(ctx.assertExitDiffersFrom({ ip: '198.51.100.1', subnet24: '198.51.100.0/24', nodeId: 3509, matchedDirectory: true }, 3509)).rejects.toBeInstanceOf(ExitIsolationViolation);
    expect(await ctx.assertExitDiffersFrom({ ip: '198.51.100.1', subnet24: '198.51.100.0/24', nodeId: 3509, matchedDirectory: true }, 1877)).toBe('203.0.113.9');
  });
});

describe('httpClient', () => {
  it('GET retries once, POST never retries', async () => {
    const { ctx, backend } = make();
    await ctx.ready();
    let n = 0;
    backend.handler = () => { n++; if (n === 1) throw new Error('lost'); return json({ a: 1 }); };
    expect(await ctx.httpClient().get('https://api.example.org/status')).toEqual({ a: 1 });
    expect(backend.calls).toHaveLength(2);
    backend.calls.length = 0; n = 0;
    await expect(ctx.httpClient().post('https://api.example.org/x', {})).rejects.toThrow('lost');
    expect(backend.calls).toHaveLength(1);
  });
  it('maps non-2xx to HttpResponseError without retrying', async () => {
    const { ctx, backend } = make();
    await ctx.ready();
    backend.handler = () => new Response('nope', { status: 404, statusText: 'Not Found' });
    await expect(ctx.httpClient().get('https://api.example.org/v1/missing')).rejects.toMatchObject({ status: 404 });
    expect(backend.calls).toHaveLength(1);
  });
});

describe('viemTransport', () => {
  const rpc = (ctx: NymTunnelContext, method: string, params: unknown[] = []) =>
    (ctx.viemTransport('https://bsc-testnet-rpc.publicnode.com')({} as never) as { request: (a: unknown) => Promise<unknown> }).request({ method, params });

  it('sends one JSON-RPC message per request, logs kind rpc', async () => {
    const { ctx, backend, routeLog } = make();
    backend.handler = (_u, init) => json({ jsonrpc: '2.0', id: JSON.parse(String(init.body)).id, result: '0x61' });
    await ctx.ready();
    expect(await rpc(ctx, 'eth_chainId')).toBe('0x61');
    expect(routeLog.entries[0]).toMatchObject({ kind: 'rpc', rpcMethod: 'eth_chainId', host: 'bsc-testnet-rpc.publicnode.com' });
  });
  it('refuses JSON-RPC batch and non-JSON body', async () => {
    const { ctx, backend } = make();
    await ctx.ready();
    const body = JSON.stringify([{ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }]);
    await expect(ctx.rpcFetch('https://bsc-testnet-rpc.publicnode.com', { method: 'POST', body })).rejects.toBeInstanceOf(EgressRefused);
    await expect(ctx.rpcFetch('https://bsc-testnet-rpc.publicnode.com', { method: 'POST', body: 'x' })).rejects.toBeInstanceOf(EgressRefused);
    expect(backend.calls).toHaveLength(0);
  });
  it('retries a read once but never eth_sendRawTransaction', async () => {
    const { ctx, backend } = make('broadcast');
    await ctx.ready();
    let n = 0;
    backend.handler = (_u, init) => { n++; if (n === 1) throw new Error('lost'); return json({ jsonrpc: '2.0', id: JSON.parse(String(init.body)).id, result: '0x1' }); };
    expect(await rpc(ctx, 'eth_blockNumber')).toBe('0x1');
    expect(backend.calls).toHaveLength(2);
    backend.calls.length = 0; n = 0;
    await expect(rpc(ctx, 'eth_sendRawTransaction', ['0x00'])).rejects.toThrow();
    expect(backend.calls).toHaveLength(1);
  });
});

describe('webSocket & wipe & test-only direct backend', () => {
  it('checks host, scheme and each frame', async () => {
    const { ctx, routeLog } = make();
    await ctx.ready();
    expect(() => ctx.webSocket('ws://bsc-testnet-rpc.publicnode.com')).toThrow(EgressRefused);
    expect(() => ctx.webSocket('wss://example.com')).toThrow(EgressRefused);
    const ws = ctx.webSocket('wss://bsc-testnet-rpc.publicnode.com');
    await ws.send(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_subscribe', params: ['newHeads'] }));
    await expect(ws.send(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'eth_subscribe', params: ['logs', {}] }))).rejects.toBeInstanceOf(EgressRefused);
    await expect(ws.send(new Uint8Array([1]))).rejects.toBeInstanceOf(EgressRefused);
    ws.dispatchEvent(new Event('open'));
    expect(routeLog.entries.map((e) => `${e.kind}:${e.method}:${e.rpcMethod ?? ''}`)).toEqual(['rpc:WS:eth_subscribe', 'ws:OPEN:']);
  });
  it('close(true) deletes IndexedDB stores created during context', async () => {
    // @ts-ignore
    await import('fake-indexeddb/auto');
    const idb = (globalThis as unknown as { indexedDB: IDBFactory }).indexedDB;
    const open = (n: string) => new Promise<void>((res) => { const r = idb.open(n, 1); r.onsuccess = () => { r.result.close(); res(); }; });
    await open('app-cache');
    const { ctx, backend } = make();
    backend.setup = async () => { await open('wasm-client-storage-' + ctx.clientId); };
    await ctx.ready();
    await ctx.close(true);
    expect((await idb.databases()).map((d) => d.name)).toEqual(['app-cache']);
  });
  it('permits loopback http only when allowLoopbackHttp is opted in', async () => {
    const backend = createDirectTestBackend({ simulatedExitIp: '198.51.100.10', fetchFn: (async () => json({ ok: true })) as typeof fetch });
    const policy = createEgressPolicy({ role: 'read', epochBlocks: 100n, extraHosts: ['127.0.0.1'] });
    const ctx = createTunnelContext({ role: 'read', routeLog: new MemoryRouteLog(), egress: policy, backend, allowLoopbackHttp: true });
    opened.push(ctx);
    await ctx.ready();
    expect(await ctx.exitIp()).toBe('198.51.100.10');
    expect((await ctx.fetch('http://127.0.0.1:8549/health')).status).toBe(200);
    await expect(ctx.fetch('http://api.ipify.org/')).rejects.toBeInstanceOf(EgressRefused);
  });
});

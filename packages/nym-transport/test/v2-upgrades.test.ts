import dgram from 'node:dgram';
import net from 'node:net';
import { BrowserProvider } from 'ethers';
import { afterEach, describe, expect, it } from 'vitest';
import {
  EgressRefused,
  ExitIsolationViolation,
  MemoryRouteLog,
  NodeBypassMonitor,
  assertExitIsolated,
  attributeExitNode,
  createEgressPolicy,
  createNymProvider,
  createTunnelContext,
  extractVerifiedEntryGateways,
  installBrowserGuard,
  ipv4Subnet24,
  isSupportedNodeBypassVersion,
  sampleBroadcastDelayMs,
  selectAlternativeIpr,
  type Guard,
  type NymDescribedNodeRaw,
  type NymTunnelContext,
} from '../src/index.ts';
import { FakeBackend, json } from './helpers.ts';

const opened: NymTunnelContext[] = [];
let guard: Guard | undefined;
afterEach(async () => {
  guard?.uninstall();
  guard = undefined;
  for (const c of opened.splice(0)) await c.close(false);
});

const SAMPLE_NODES: NymDescribedNodeRaw[] = [
  {
    node_id: 3509,
    description: {
      host_information: { ip_address: ['38.45.82.84'], hostname: 'gw-cz-01.example.net', keys: { ed25519: 'EdKey3509' } },
      declared_role: { entry: true, exit_ipr: true },
      auxiliary_details: { location: 'CZ' },
      ip_packet_router: { address: 'ipr3509@EdKey3509' },
      mixnet_websockets: { ws_port: 9000, wss_port: 9001 },
    },
  },
  {
    node_id: 3510,
    description: {
      host_information: { ip_address: ['38.45.82.99'], hostname: 'gw-cz-02.example.net', keys: { ed25519: 'EdKey3510' } },
      declared_role: { entry: true, exit_ipr: true },
      auxiliary_details: { location: 'CZ' },
      ip_packet_router: { address: 'ipr3510@EdKey3510' },
      mixnet_websockets: { ws_port: 9000, wss_port: 9001 },
    },
  },
  {
    node_id: 1877,
    description: {
      host_information: { ip_address: ['145.223.69.243'], hostname: 'gw-za-01.example.net', keys: { ed25519: 'EdKey1877' } },
      declared_role: { entry: true, exit_ipr: true },
      auxiliary_details: { location: 'ZA' },
      ip_packet_router: { address: 'ipr1877@EdKey1877' },
      mixnet_websockets: { ws_port: 9000, wss_port: 9001 },
    },
  },
];

describe('exit isolation (node_id + /24 subnet + IPR rotation)', () => {
  it('computes /24 subnets and attributes exits against validator directory', () => {
    expect(ipv4Subnet24('38.45.82.84')).toBe('38.45.82.0/24');
    expect(ipv4Subnet24('not-an-ip')).toBeNull();
    const attr = attributeExitNode('38.45.82.84', SAMPLE_NODES);
    expect(attr).toMatchObject({ matchedDirectory: true, nodeId: 3509, location: 'CZ', subnet24: '38.45.82.0/24' });
  });

  it('rejects same IP, same /24 subnet, and same node_id across contexts', () => {
    const a = attributeExitNode('38.45.82.84', SAMPLE_NODES);
    const sameSubnet = attributeExitNode('38.45.82.99', SAMPLE_NODES);
    const distinct = attributeExitNode('145.223.69.243', SAMPLE_NODES);

    expect(() => assertExitIsolated(a, [a])).toThrow(ExitIsolationViolation);
    expect(() => assertExitIsolated(sameSubnet, [a])).toThrow(/same-subnet24/);
    expect(() => assertExitIsolated({ ...distinct, nodeId: 3509 }, [a])).toThrow(/same-node-id/);
    expect(() => assertExitIsolated(distinct, [a])).not.toThrow();
  });

  it('extracts verified WSS entry gateways and selects alternative IPR outside excluded /24', () => {
    const gws = extractVerifiedEntryGateways(SAMPLE_NODES);
    expect(gws).toContain('gw-cz-01.example.net');
    expect(gws).toContain('145.223.69.243');

    const alt = selectAlternativeIpr(SAMPLE_NODES, { ips: ['38.45.82.84'] });
    expect(alt).toMatchObject({ nodeId: 1877, ip: '145.223.69.243', iprAddress: 'ipr1877@EdKey1877' });

    // Prefer active ExitGateway node IDs first, falling back to full pool only when exhausted
    const preferred = selectAlternativeIpr(SAMPLE_NODES, { preferNodeIds: new Set([3510]) });
    expect(preferred).toMatchObject({ nodeId: 3510, ip: '38.45.82.99' });
    const fallbackWhenPreferredExcluded = selectAlternativeIpr(SAMPLE_NODES, {
      nodeIds: [3510],
      preferNodeIds: new Set([3510]),
    });
    expect(fallbackWhenPreferredExcluded).not.toBeNull();
    expect(fallbackWhenPreferredExcluded?.nodeId).not.toBe(3510);
  });

  it('samples bounded Poisson broadcast delay within configured bounds', () => {
    for (let i = 0; i < 25; i++) {
      const d = sampleBroadcastDelayMs({ meanMs: 500, minMs: 120, maxMs: 1800 });
      expect(d).toBeGreaterThanOrEqual(120);
      expect(d).toBeLessThanOrEqual(1800);
    }
  });
});

describe('browser guard v2: WebRTC, WebTransport, Request.url shadowing, Worker observer', () => {
  it('blocks RTCPeerConnection, webkitRTCPeerConnection, WebTransport, and Request shadowing; observes Worker without blocking', async () => {
    const workerUrls: string[] = [];
    class FakeReq {
      #u: string;
      constructor(u: string) { this.#u = u; }
      get url() { return this.#u; }
    }
    class FakeRTC {}
    class FakeWT {}
    class FakeWorker {
      url: string;
      constructor(url: string) {
        this.url = url;
      }
    }
    const target: Record<string, any> = {
      location: { origin: 'https://deadrop.sidecoo.com', href: 'https://deadrop.sidecoo.com/' },
      Request: FakeReq,
      fetch: async () => new Response('ok'),
      RTCPeerConnection: FakeRTC,
      webkitRTCPeerConnection: FakeRTC,
      WebTransport: FakeWT,
      Worker: FakeWorker,
      WebSocket: class {},
      EventSource: class {},
      XMLHttpRequest: class { open() {} },
      navigator: { sendBeacon: () => true },
    };

    guard = installBrowserGuard({ target, allowSameOrigin: true, onWorkerCreated: (u) => workerUrls.push(u) });
    guard.seal();

    expect(() => new target.RTCPeerConnection()).toThrow(EgressRefused);
    expect(() => new target.webkitRTCPeerConnection()).toThrow(EgressRefused);
    expect(() => new target.WebTransport('https://quic.evil.invalid')).toThrow(EgressRefused);

    // Shadowing own `url` property on a Request instance must still be caught via native prototype getter
    const sneaky = new FakeReq('https://evil.invalid/leak');
    Object.defineProperty(sneaky, 'url', { value: 'https://deadrop.sidecoo.com/safe' });
    await expect(target.fetch(sneaky)).rejects.toBeInstanceOf(EgressRefused);

    // Legitimate Worker creation is observed, never blocked (CSP enforces Worker network isolation)
    const w = new target.Worker('blob:https://deadrop.sidecoo.com/abc');
    expect(w.url).toBe('blob:https://deadrop.sidecoo.com/abc');
    expect(workerUrls).toEqual(['blob:https://deadrop.sidecoo.com/abc']);
  });
});

describe('official 3-phase NodeBypassMonitor (net.client.socket + udp.socket)', () => {
  it('verifies supported Node version, passes clean app phase, and catches direct TCP/UDP leaks in negative control', async () => {
    expect(isSupportedNodeBypassVersion()).toBe(true);
    const srv = net.createServer((s) => { s.on('error', () => {}); s.end('ok'); });
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
    const port = (srv.address() as net.AddressInfo).port;

    // 1. Clean run: 0 sockets during app phase -> PASS
    const clean = new NodeBypassMonitor();
    clean.start();
    clean.setPhase('app');
    // No direct TCP/UDP opened during app phase
    clean.setPhase('baseline');
    await new Promise<void>((resolve) => {
      const c = net.connect(port, '127.0.0.1', () => { c.resume(); c.end(); });
      c.on('error', () => {});
      c.on('close', () => resolve());
    });
    clean.stop();
    const cleanSummary = clean.summarize();
    expect(cleanSummary.verdict).toBe('PASS');
    expect(cleanSummary.bypassHosts).toEqual([]);
    expect(cleanSummary.baselineHosts).toContain('127.0.0.1');

    // 2. Negative control: direct TCP + UDP during app phase -> FAIL
    const dirty = new NodeBypassMonitor();
    dirty.start();
    dirty.setPhase('app');
    await new Promise<void>((resolve) => {
      const c = net.connect(port, '127.0.0.1', () => { c.resume(); c.end(); });
      c.on('error', () => {});
      c.on('close', () => resolve());
    });
    const udp = dgram.createSocket('udp4');
    udp.close();
    dirty.stop();
    const dirtySummary = dirty.summarize();
    expect(dirtySummary.verdict).toBe('FAIL');
    expect(dirtySummary.bypassHosts).toContain('127.0.0.1');
    expect(dirtySummary.udpEventsDuringApp).toBeGreaterThanOrEqual(1);
    srv.close();
  });
});

describe('ethers v6 interoperability via BrowserProvider(createNymProvider())', () => {
  it('routes ethers v6 getBlockNumber and getBalance through Deadrop Nym transport', async () => {
    const backend = new FakeBackend();
    const routeLog = new MemoryRouteLog();
    const ctx = createTunnelContext({
      role: 'read',
      routeLog,
      egress: createEgressPolicy({ mode: 'dapp', role: 'read' }),
      backend,
    });
    opened.push(ctx);
    backend.handler = (_u, init) => {
      const m = JSON.parse(String(init.body)) as { id: number; method: string };
      if (m.method === 'eth_chainId') return json({ jsonrpc: '2.0', id: m.id, result: '0x61' });
      if (m.method === 'eth_blockNumber') return json({ jsonrpc: '2.0', id: m.id, result: '0x8e56000' });
      if (m.method === 'eth_getBalance') return json({ jsonrpc: '2.0', id: m.id, result: '0x2386f26fc10000' });
      return json({ jsonrpc: '2.0', id: m.id, error: { code: -32601, message: 'unsupported' } });
    };
    await ctx.ready();

    const eip1193 = createNymProvider({ chainId: 97, context: ctx });
    const ethersProvider = new BrowserProvider(eip1193 as never, 97, { staticNetwork: true });

    expect(await ethersProvider.getBlockNumber()).toBe(0x8e56000);
    expect(await ethersProvider.getBalance('0x1111111111111111111111111111111111111111')).toBe(10_000_000_000_000_000n);
    expect(routeLog.entries.every((e) => e.kind === 'rpc' && e.host === 'bsc-testnet-rpc.publicnode.com')).toBe(true);
  });

  it('README zero-boilerplate createTunnelContext({ role }) works with default egress & routeLog and splits Read vs Broadcast RPC operators', async () => {
    const readBackend = new FakeBackend();
    readBackend.handler = (_u, init) => {
      const m = JSON.parse(String(init.body)) as { id: number; method: string };
      if (m.method === 'eth_chainId') return json({ jsonrpc: '2.0', id: m.id, result: '0x61' });
      return json({ jsonrpc: '2.0', id: m.id, result: '0x123' });
    };
    // Exact README pattern: omit egress and routeLog!
    const readCtx = createTunnelContext({ role: 'read', backend: readBackend });
    opened.push(readCtx);
    await readCtx.ready();
    const readProv = createNymProvider({ chainId: 97, context: readCtx });
    expect(await readProv.request({ method: 'eth_blockNumber' })).toBe('0x123');
    expect(readBackend.calls[0]?.url).toContain('bsc-testnet-rpc.publicnode.com');
    await readCtx.close(false);

    const bcastBackend = new FakeBackend();
    bcastBackend.handler = (_u, init) => {
      const m = JSON.parse(String(init.body)) as { id: number; method: string };
      if (m.method === 'eth_chainId') return json({ jsonrpc: '2.0', id: m.id, result: '0x61' });
      return json({ jsonrpc: '2.0', id: m.id, result: '0x' + 'aa'.repeat(32) });
    };
    const bcastCtx = createTunnelContext({ role: 'broadcast', backend: bcastBackend });
    opened.push(bcastCtx);
    await bcastCtx.ready();
    const bcastProv = createNymProvider({ chainId: 97, context: bcastCtx });
    // Broadcast MUST hit a distinct RPC operator (data-seed-prebsc-1-s1.bnbchain.org) and refuse eth_getBalance
    await expect(
      bcastProv.request({ method: 'eth_getBalance', params: ['0x1111111111111111111111111111111111111111', 'latest'] } as never),
    ).rejects.toThrow(/broadcast context cannot execute read/);
    expect(await bcastProv.request({ method: 'eth_sendRawTransaction', params: ['0x01'] } as never)).toBe('0x' + 'aa'.repeat(32));
    expect(bcastBackend.calls[0]?.url).toContain('data-seed-prebsc-1-s1.bnbchain.org');
  });
});

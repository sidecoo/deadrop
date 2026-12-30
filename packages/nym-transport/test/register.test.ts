import { createServer } from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';

process.env.DEADROP_REGISTER_AUTO = '0';
const { installDeadropWrapHook } = await import('../src/register.ts');

let uninstallHook: (() => void) | undefined;
afterEach(() => {
  uninstallHook?.();
  uninstallHook = undefined;
});

describe('Deadrop zero-code-change register hook (deadrop wrap / node --import)', () => {
  it('redirects public JSON-RPC POST requests to local DEADROP_PROXY_URL and blocks non-RPC clearnet fetch fail-closed', async () => {
    const received: Array<{ method: string; url: string; body: string }> = [];
    const mockProxy = createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
      const body = Buffer.concat(chunks).toString('utf8');
      received.push({ method: req.method ?? '', url: req.url ?? '', body });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x8f9e999' }));
    });
    await new Promise<void>((r) => mockProxy.listen(0, '127.0.0.1', r));
    const port = (mockProxy.address() as { port: number }).port;

    const hook = installDeadropWrapHook({ proxyUrl: `http://127.0.0.1:${port}`, quiet: true });
    uninstallHook = hook.uninstall;

    try {
      // 1. Standard unmodified JSON-RPC fetch targeting public BNB RPC is transparently redirected to loopback proxy
      const rpcRes = await fetch('https://bsc-testnet-rpc.publicnode.com', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] }),
      });
      expect(rpcRes.ok).toBe(true);
      const rpcJson = (await rpcRes.json()) as { result: string };
      expect(rpcJson.result).toBe('0x8f9e999');
      expect(received).toHaveLength(1);
      expect(received[0]?.body).toContain('eth_blockNumber');

      // 2. Non-RPC direct clearnet fetch fails closed with EgressRefused
      await expect(fetch('https://example.com/leak')).rejects.toThrow(/egress refused/i);

      const st = hook.getStats();
      expect(st.redirectedRpcCalls).toBe(1);
      expect(st.redirectedReadCalls).toBe(1);
      expect(st.redirectedHosts).toContain('bsc-testnet-rpc.publicnode.com');
      expect(st.blockedDirectCalls).toBeGreaterThanOrEqual(1);
    } finally {
      hook.uninstall();
      uninstallHook = undefined;
      await new Promise<void>((r) => mockProxy.close(() => r()));
    }
  });
});

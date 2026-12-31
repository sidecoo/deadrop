import { describe, expect, it } from 'vitest';
import {
  BNB_STACK_TOKENS,
  CHAIN_OPBNB,
  MULTICALL3_ADDRESS,
  encodeSingleAccountMulticall3Portfolio,
} from '../../../packages/nym-transport/src/index.ts';
import type { LaneSnapshot, ProxyRouterBackend } from '../../cli/src/proxy.ts';
import { DEADROP_MCP_TOOLS, DeadropMcpServer } from '../src/server.ts';

const ALICE = '0x1111111111111111111111111111111111111111';

function createMockMcpRouter() {
  const calls: Array<{ role: 'read' | 'broadcast'; laneId: string; method: string; paddedBytes: number }> = [];
  const lanes: LaneSnapshot[] = [
    {
      laneId: 'read:mcp-11111111',
      role: 'read',
      pinnedAccount: ALICE,
      exit: { ip: '128.127.180.224', subnet24: '128.127.180.0/24', nodeId: 2950, matchedDirectory: true },
      dohOperator: 'Quad9 Unfiltered (9.9.9.10)',
      rpcOperator: 'bsc-testnet-rpc.publicnode.com',
      requestsServed: 1,
    },
    {
      laneId: 'broadcast:mcp-primary',
      role: 'broadcast',
      exit: { ip: '185.100.86.106', subnet24: '185.100.86.0/24', nodeId: 2894, matchedDirectory: true },
      dohOperator: 'AdGuard Unfiltered (94.140.14.140)',
      rpcOperator: 'data-seed-prebsc-1-s1.bnbchain.org',
      requestsServed: 1,
    },
  ];

  const router: ProxyRouterBackend = {
    async dispatch(opts) {
      calls.push({
        role: opts.role,
        laneId: opts.laneId,
        method: opts.method,
        paddedBytes: new TextEncoder().encode(opts.paddedBody).byteLength,
      });
      if (opts.method === 'eth_getBalance') {
        return String(opts.params[0]).toLowerCase() === ALICE ? '0x1bc16d674ec80000' : '0x0';
      }
      if (opts.method === 'eth_getTransactionCount') {
        return String(opts.params[0]).toLowerCase() === ALICE ? '0x7' : '0x0';
      }
      if (opts.method === 'eth_call') {
        return '0x0000000000000000000000000000000000000000000000000000000000000001';
      }
      if (opts.method === 'eth_sendRawTransaction') {
        return '0x' + 'ab'.repeat(32);
      }
      if (opts.method === 'eth_getTransactionReceipt') {
        return { blockNumber: '0x8e7c105', status: '0x1', gasUsed: '0x5208' };
      }
      return '0x0';
    },
    listLanes: () => lanes,
    async close() {},
  };
  return { router, calls };
}

describe('@deadrop/mcp (N2 zero-key dual-channel isolated MCP server)', () => {
  it('completes MCP initialize, ping, and tools/list handshake with 5 tools', async () => {
    const { router } = createMockMcpRouter();
    const mcp = new DeadropMcpServer({ router });

    const init = await mcp.handleMessage({ jsonrpc: '2.0', id: 1, method: 'initialize' });
    expect((init?.result as any).serverInfo.name).toBe('@deadrop/mcp');

    const notif = await mcp.handleMessage({ jsonrpc: '2.0', method: 'notifications/initialized' });
    expect(notif).toBeNull();

    const list = await mcp.handleMessage({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    const tools = (list?.result as any).tools;
    expect(tools).toHaveLength(5);
    expect(tools.map((t: any) => t.name)).toEqual(DEADROP_MCP_TOOLS.map((t) => t.name));
  });

  it('routes read_balance & read_contract strictly to Read channel with k-anon + 2048B padding, and broadcast_raw_tx to Broadcast channel', async () => {
    const { router, calls } = createMockMcpRouter();
    const mcp = new DeadropMcpServer({ router, epoch: 2972, padBytes: 2048 });

    const balResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 10,
      method: 'tools/call',
      params: {
        name: 'deadrop_read_balance',
        arguments: { address: ALICE, chainId: 97, includeNonce: true, kAnon: 4 },
      },
    });
    const balJson = JSON.parse((balResp?.result as any).content[0].text);
    expect(balJson.ok).toBe(true);
    expect(balJson.channel).toBe('read');
    expect(balJson.balanceWei).toBe('2000000000000000000');
    expect(balJson.nonce).toBe(7);

    const callResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 11,
      method: 'tools/call',
      params: {
        name: 'deadrop_read_contract',
        arguments: { to: '0x2Fb0fEB00C8B9cC8B65fb794fDb464dF4A764B21', data: '0x12345678', chainId: 97 },
      },
    });
    const callJson = JSON.parse((callResp?.result as any).content[0].text);
    expect(callJson.ok).toBe(true);
    expect(callJson.channel).toBe('read');

    const bcastResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 12,
      method: 'tools/call',
      params: {
        name: 'deadrop_broadcast_raw_tx',
        arguments: { rawTx: '0xf86c018504a817c80082520894111111111111111111111111111111111111111180801ca01111', chainId: 97, waitForReceipt: true },
      },
    });
    const bcastJson = JSON.parse((bcastResp?.result as any).content[0].text);
    expect(bcastJson.ok).toBe(true);
    expect(bcastJson.channel).toBe('broadcast');
    expect(bcastJson.txHash).toBe('0x' + 'ab'.repeat(32));
    expect(bcastJson.receipt.status).toBe('0x1');

    // Verify Read vs Broadcast channel separation and 2048B padding on every call
    const readCalls = calls.filter((c) => c.role === 'read');
    const broadcastCalls = calls.filter((c) => c.role === 'broadcast');
    expect(readCalls).toHaveLength(9); // 4 balance + 4 nonce + 1 contract
    expect(broadcastCalls).toHaveLength(2); // sendRawTransaction + getTransactionReceipt
    for (const c of calls) {
      expect(c.paddedBytes).toBe(2048);
    }
  });

  it('enforces zero-key invariant (rejects privateKey), blocks Multicall3 in strict mode, and blocks mainnet broadcast', async () => {
    const { router, calls } = createMockMcpRouter();
    const mcp = new DeadropMcpServer({ router, strict: true });

    // 1. Secret / privateKey parameter hard-rejected
    const pkRes = await mcp.callTool('deadrop_read_balance', {
      address: ALICE,
      privateKey: '0x' + '11'.repeat(32),
    });
    expect(pkRes.isError).toBe(true);
    expect(pkRes.content[0]!.text).toContain('Zero-key invariant violation');

    // 2. Multicall3 blocked in strict mode
    const mcRes = await mcp.callTool('deadrop_read_contract', {
      to: MULTICALL3_ADDRESS,
      data: '0x82ad56cb' + '0'.repeat(128),
      chainId: 97,
    });
    expect(mcRes.isError).toBe(true);
    expect(mcRes.content[0]!.text).toContain('strict_multicall_blocked');

    // 3. Mainnet (56) broadcast blocked (read-only) even if defaultChainId is 56
    const mainMcp = new DeadropMcpServer({ router, defaultChainId: 56, strict: true });
    const mainRes = await mainMcp.callTool('deadrop_broadcast_raw_tx', {
      rawTx: '0x' + 'aa'.repeat(30),
    });
    expect(mainRes.isError).toBe(true);
    expect(mainRes.content[0]!.text).toContain('read-only');

    // 4. Per-account read_contract lane partitioning isolates Alice vs Bob balanceOf calls (M3 fix)
    const cAlice = await mcp.callTool('deadrop_read_contract', {
      to: '0x3333333333333333333333333333333333333333',
      data: '0x70a08231' + ALICE.slice(2).padStart(64, '0'),
      chainId: 5611,
    });
    const cBob = await mcp.callTool('deadrop_read_contract', {
      to: '0x3333333333333333333333333333333333333333',
      data: '0x70a08231' + '2222222222222222222222222222222222222222'.padStart(64, '0'),
      chainId: 5611,
    });
    const cAliceJson = JSON.parse(cAlice.content[0]!.text);
    const cBobJson = JSON.parse(cBob.content[0]!.text);
    expect(cAliceJson.ok).toBe(true);
    expect(cBobJson.ok).toBe(true);
    expect(cAliceJson.laneId).not.toBe(cBobJson.laneId);
    expect(calls).toHaveLength(2);
  });

  it('verifies 5-dimension Read vs Broadcast isolation and rejects colliding /24 subnets', async () => {
    const { router } = createMockMcpRouter();
    const mcp = new DeadropMcpServer({ router });

    // Active lanes pass isolation check
    const okRes = await mcp.callTool('deadrop_verify_isolation', { chainId: 97 });
    expect(okRes.isError).toBe(false);
    const okJson = JSON.parse(okRes.content[0]!.text);
    expect(okJson.isolated).toBe(true);
    expect(okJson.distinctDohOperators).toBe(true);
    expect(okJson.distinctRpcOperators).toBe(true);

    // Same /24 subnet fails closed
    const badRes = await mcp.callTool('deadrop_verify_isolation', {
      chainId: 97,
      readExit: { ip: '185.100.86.10', subnet24: '185.100.86.0/24', nodeId: 100, matchedDirectory: true },
      broadcastExit: { ip: '185.100.86.99', subnet24: '185.100.86.0/24', nodeId: 101, matchedDirectory: true },
    });
    expect(badRes.isError).toBe(true);
    const badJson = JSON.parse(badRes.content[0]!.text);
    expect(badJson.isolated).toBe(false);

    // Missing nodeId / unattributed directory fails closed (requireNodeId: true)
    const noNodeIdRes = await mcp.callTool('deadrop_verify_isolation', {
      chainId: 97,
      readExit: { ip: '45.10.20.1', subnet24: '45.10.20.0/24', nodeId: 100, matchedDirectory: true },
      broadcastExit: { ip: '91.226.40.2', subnet24: '91.226.40.0/24', matchedDirectory: false },
    });
    expect(noNodeIdRes.isError).toBe(true);
    const noNodeIdJson = JSON.parse(noNodeIdRes.content[0]!.text);
    expect(noNodeIdJson.isolated).toBe(false);
    expect(noNodeIdJson.error).toMatch(/missing-node-id|node_id/i);

    // Audit routing returns zeroKeyInvariant & defaults
    const auditRes = await mcp.callTool('deadrop_audit_routing', { chainId: 97 });
    const auditJson = JSON.parse(auditRes.content[0]!.text);
    expect(auditJson.zeroKeyInvariant).toBe(true);
    expect(auditJson.defaults.readDoh).toContain('Quad9');
    expect(auditJson.defaults.broadcastDoh).toContain('AdGuard');
  });

  it('supports opBNB Mainnet (204) read-only and single-account Multicall3 while refusing 204 broadcast', async () => {
    const { router } = createMockMcpRouter();
    const mcp = new DeadropMcpServer({ router, strict: true, padBytes: 2048 });

    // opBNB 204 read_balance works
    const bal = await mcp.callTool('deadrop_read_balance', { address: ALICE, chainId: CHAIN_OPBNB, kAnon: 0 });
    expect(bal.isError).toBe(false);
    const balJson = JSON.parse(bal.content[0]!.text);
    expect(balJson.chainId).toBe(204);
    expect(balJson.rpcOperator).toBe('opbnb-mainnet-rpc.bnbchain.org');

    // Single-account Multicall3 on opBNB 204 allowed in strict mode
    const plan = encodeSingleAccountMulticall3Portfolio({
      account: ALICE as `0x${string}`,
      tokens: BNB_STACK_TOKENS[CHAIN_OPBNB]!,
    });
    const mcOk = await mcp.callTool('deadrop_read_contract', {
      to: plan.to,
      data: plan.data,
      chainId: CHAIN_OPBNB,
    });
    expect(mcOk.isError).toBe(false);

    // opBNB 204 broadcast refused (read-only)
    const bcastBlocked = await mcp.callTool('deadrop_broadcast_raw_tx', {
      rawTx: '0x' + 'aa'.repeat(30),
      chainId: CHAIN_OPBNB,
    });
    expect(bcastBlocked.isError).toBe(true);
    expect(bcastBlocked.content[0]!.text).toContain('read-only');
  });
});

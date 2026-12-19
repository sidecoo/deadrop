import { describe, expect, it } from 'vitest';
import { createEgressPolicy, EgressRefused } from '../src/index.ts';

const E = 100n;
const addr = '0x' + '11'.repeat(20);
const word = '00'.repeat(31) + '07';
const strict = () => createEgressPolicy({ mode: 'strict', epochBlocks: E });

describe('checkHttp', () => {
  const p = createEgressPolicy({ extraHosts: ['api.example.org', '*.relay.example.org'], denyHosts: ['evil.relay.example.org'] });
  it('allows manifest and extra hosts including role-separated broadcast RPCs', () => {
    p.checkHttp('api.ipify.org', '/');
    p.checkHttp('bsc-testnet-rpc.publicnode.com', '/');
    p.checkHttp('data-seed-prebsc-1-s1.bnbchain.org', '/');
    p.checkHttp('opbnb-testnet-rpc.bnbchain.org', '/');
    p.checkHttp('opbnb-testnet-rpc.publicnode.com', '/');
    p.checkHttp('9.9.9.10', '/dns-query');
    p.checkHttp('94.140.14.140', '/dns-query');
    p.checkHttp('api.example.org', '/status');
    p.checkHttp('a.relay.example.org', '/');
  });
  it('refuses unlisted hosts and wildcard apex', () => {
    expect(() => p.checkHttp('example.com', '/')).toThrow(EgressRefused);
    expect(() => p.checkHttp('relay.example.org', '/')).toThrow(EgressRefused);
    expect(() => p.checkHttp('api.ipify.org.evil.com', '/')).toThrow(EgressRefused);
  });
  it('deny wins over allow', () => {
    expect(() => p.checkHttp('evil.relay.example.org', '/')).toThrow(/deny list/);
  });
});

describe('checkRpc eth_call (strict & caller deniedSelectors)', () => {
  const call = (data: string) => ({ to: addr, data });
  it('refuses default address-bearing ERC-20 selectors in strict mode', () => {
    for (const sel of ['0x70a08231', '0xdd62ed3e']) {
      expect(() => strict().checkRpc('eth_call', [call(sel + word), 'latest'])).toThrow(/address-bearing/);
    }
  });
  it('refuses a deny selector even when listed in manifest', () => {
    const manifest = { hosts: [], rpcCalls: [{ selector: '0x70a08231' }], denyCalls: [] };
    expect(() => createEgressPolicy({ manifest }).checkRpc('eth_call', [call('0x70a08231' + word)])).toThrow(EgressRefused);
  });
  it('allows parameterless getters and manifest selectors', () => {
    strict().checkRpc('eth_call', [call('0x06fdde03'), 'latest']);
    strict().checkRpc('eth_call', [call('0x18160ddd'), 'latest']);
    strict().checkRpc('eth_call', [call('0x52d1902d' + word), 'latest']);
  });
  it('refuses unknown selector with arguments in strict mode', () => {
    expect(() => strict().checkRpc('eth_call', [call('0xdeadbeef' + word)])).toThrow(/not in the manifest/);
  });
  it('enforces caller-supplied deniedSelectors even in dapp mode', () => {
    const dappCustom = createEgressPolicy({ mode: 'dapp', role: 'read', deniedSelectors: ['0x12345678'] });
    expect(() => dappCustom.checkRpc('eth_call', [call('0x12345678' + word)])).toThrow(/caller deny list/);
  });
});

describe('checkRpc eth_getLogs (strict)', () => {
  const f = (o: object) => [{ address: addr, topics: ['0x' + 'aa'.repeat(32)], fromBlock: '0x' + (3n * E).toString(16), toBlock: '0x' + (4n * E - 1n).toString(16), ...o }];
  it('allows aligned range and latest tag', () => {
    strict().checkRpc('eth_getLogs', f({}));
    strict().checkRpc('eth_getLogs', f({ toBlock: 'latest' }));
  });
  it('refuses misaligned range, missing address, blockHash, extra topics', () => {
    expect(() => strict().checkRpc('eth_getLogs', f({ address: undefined }))).toThrow(/address/);
    expect(() => strict().checkRpc('eth_getLogs', f({ fromBlock: '0x' + (3n * E + 1n).toString(16) }))).toThrow(/fromBlock/);
    expect(() => strict().checkRpc('eth_getLogs', f({ toBlock: '0x' + (4n * E).toString(16) }))).toThrow(/toBlock/);
    expect(() => strict().checkRpc('eth_getLogs', f({ blockHash: '0x' + '00'.repeat(32) }))).toThrow(/blockHash/);
    expect(() => strict().checkRpc('eth_getLogs', f({ topics: ['0x' + 'aa'.repeat(32), '0x' + word.padStart(64, '0')] }))).toThrow(/topic/);
  });
});

describe('checkRpc role separation (read vs broadcast vs readonly)', () => {
  it('enforces strict role isolation in BOTH strict and dapp modes', () => {
    for (const mode of ['strict', 'dapp'] as const) {
      const readP = createEgressPolicy({ mode, role: 'read', epochBlocks: E });
      expect(() => readP.checkRpc('eth_sendRawTransaction', ['0x00'])).toThrow(EgressRefused);
      readP.checkRpc('eth_getTransactionCount', [addr, 'latest']);

      const bcastP = createEgressPolicy({ mode, role: 'broadcast', epochBlocks: E });
      bcastP.checkRpc('eth_sendRawTransaction', ['0x00']);
      bcastP.checkRpc('eth_getTransactionReceipt', ['0x' + '00'.repeat(32)]);
      bcastP.checkRpc('eth_chainId', []);
      bcastP.checkRpc('eth_blockNumber', []);
      for (const forbidden of [
        ['eth_getBalance', [addr, 'latest']],
        ['eth_getTransactionCount', [addr, 'latest']],
        ['eth_call', [{ to: addr, data: '0x06fdde03' }, 'latest']],
        ['eth_getCode', [addr, 'latest']],
        ['eth_estimateGas', [{}]],
        ['eth_getLogs', [{ address: addr }]],
      ] as const) {
        expect(() => bcastP.checkRpc(forbidden[0], [...forbidden[1]])).toThrow(EgressRefused);
      }

      const ro = createEgressPolicy({ mode, role: 'readonly', epochBlocks: E });
      for (const m of ['eth_sendRawTransaction', 'eth_getTransactionCount', 'eth_estimateGas', 'eth_fillTransaction']) {
        expect(() => ro.checkRpc(m, ['0x00'])).toThrow(EgressRefused);
      }
    }
  });
});

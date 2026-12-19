import { describe, expect, it } from 'vitest';
import { createEgressPolicy, EgressRefused } from '../src/index.ts';

const E = 100n;
const addr = '0x' + '11'.repeat(20);
const word = '00'.repeat(31) + '07';
const strict = () => createEgressPolicy({ mode: 'strict', epochBlocks: E });

describe('checkHttp', () => {
  const p = createEgressPolicy({ extraHosts: ['api.example.org', '*.relay.example.org'], denyHosts: ['evil.relay.example.org'] });
  it('allows manifest and extra hosts', () => {
    p.checkHttp('api.ipify.org', '/');
    p.checkHttp('bsc-testnet-rpc.publicnode.com', '/');
    p.checkHttp('opbnb-testnet-rpc.bnbchain.org', '/');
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

describe('checkRpc eth_call (strict)', () => {
  const call = (data: string) => ({ to: addr, data });
  it('refuses the four user-specific shielded getters', () => {
    for (const sel of ['0x49ce8997', '0x811608fd', '0x696f0061', '0x03bb850a'])
      expect(() => strict().checkRpc('eth_call', [call(sel + word), 'latest'])).toThrow(/user-specific/);
  });
  it('refuses a deny selector even when listed in manifest', () => {
    const manifest = { hosts: [], rpcCalls: [{ selector: '0x49ce8997' }], denyCalls: [] };
    expect(() => createEgressPolicy({ manifest }).checkRpc('eth_call', [call('0x49ce8997' + word)])).toThrow(EgressRefused);
  });
  it('allows argument-free getters and manifest selectors', () => {
    strict().checkRpc('eth_call', [call('0xdeadbeef'), 'latest']);
    strict().checkRpc('eth_call', [call('0xa6232a93' + word), 'latest']);
  });
  it('refuses unknown selector with arguments', () => {
    expect(() => strict().checkRpc('eth_call', [call('0xdeadbeef' + word)])).toThrow(/not in the manifest/);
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
  it('read context refuses eth_sendRawTransaction; broadcast refuses nonce/gas probes; readonly refuses all TX_METHODS', () => {
    const readP = createEgressPolicy({ role: 'read', epochBlocks: E });
    expect(() => readP.checkRpc('eth_sendRawTransaction', ['0x00'])).toThrow(EgressRefused);
    readP.checkRpc('eth_getTransactionCount', [addr, 'latest']);

    const bcastP = createEgressPolicy({ role: 'broadcast', epochBlocks: E });
    bcastP.checkRpc('eth_sendRawTransaction', ['0x00']);
    bcastP.checkRpc('eth_getTransactionReceipt', ['0x' + '00'.repeat(32)]);
    expect(() => bcastP.checkRpc('eth_getTransactionCount', [addr, 'latest'])).toThrow(EgressRefused);
    expect(() => bcastP.checkRpc('eth_estimateGas', [{}])).toThrow(EgressRefused);

    const ro = createEgressPolicy({ role: 'readonly', epochBlocks: E });
    for (const m of ['eth_sendRawTransaction', 'eth_getTransactionCount', 'eth_estimateGas', 'eth_fillTransaction']) {
      expect(() => ro.checkRpc(m, ['0x00'])).toThrow(EgressRefused);
    }
  });
  it('dapp mode allows general reads, blocks signing methods and shielded user getters, and respects read/readonly broadcast lock', () => {
    const d = createEgressPolicy({ mode: 'dapp', role: 'read' });
    d.checkRpc('eth_getBalance', [addr, 'latest']);
    expect(() => d.checkRpc('personal_sign', ['0x', addr])).toThrow(EgressRefused);
    expect(() => d.checkRpc('eth_sendRawTransaction', ['0x00'])).toThrow(EgressRefused);
    expect(() => d.checkRpc('eth_call', [{ to: addr, data: '0x49ce8997' + word }])).toThrow(EgressRefused);
  });
});

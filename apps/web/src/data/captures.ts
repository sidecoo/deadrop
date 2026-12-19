import visibilityData from '../../../../visibility.json';
import evidenceData from '../../../../evidence.json';
import type { ExitIdentity } from '../lib/nym-bridge.ts';

export interface VisibilityFact {
  fact: string;
  visible_to: string[];
  how: string;
}

export interface VisibilityMatrix {
  version: number;
  project: string;
  notes: string;
  actors: string[];
  facts: VisibilityFact[];
}

export interface EvidenceEntry {
  kind: 'tx' | 'test' | 'audit' | 'benchmark' | 'proof' | 'route';
  chain?: string;
  ref: string;
  what: string;
  at: string;
}

export const VISIBILITY = visibilityData as VisibilityMatrix;
export const EVIDENCE = evidenceData as EvidenceEntry[];

export const SOURCE_IP_PROOF = {
  redactedClientIp: '203.0.113.7',
  directMasked16: '114.36.0.0/16',
  directSaltedSha256: 'bb2e0e94685cd30bd1752b5ce49ee60b0b4b512fceb984e0e1ad5718e1fd11e8',
  mixnetWorkflowExitIp: '185.246.188.216',
  mixnetWorkflowExitNodeId: 3127,
} as const;

export const OUTBOUND_FLOWS = [
  {
    flow: 'BSC Testnet Read Context RPC',
    endpoint: 'https://bsc-testnet-rpc.publicnode.com',
    transport: 'mixFetch (HTTP/TLS over Nym)',
    route: 'NYM_MIXNET',
    notes: 'Read-side operator (PublicNode); eth_sendRawTransaction hard-refused',
  },
  {
    flow: 'BSC Testnet Broadcast Context RPC',
    endpoint: 'https://data-seed-prebsc-1-s1.bnbchain.org:8545',
    transport: 'mixFetch (HTTP/TLS over Nym)',
    route: 'NYM_MIXNET',
    notes: 'Broadcast-side operator (BNB Chain Official — distinct from Read); balance/nonce/eth_call refused',
  },
  {
    flow: 'BSC Testnet Live Block Stream',
    endpoint: 'wss://bsc-testnet-rpc.publicnode.com',
    transport: 'MixWebSocket (WSS over Nym)',
    route: 'NYM_MIXNET',
    notes: 'Live eth_subscribe("newHeads") inside Read tunnel',
  },
  {
    flow: 'opBNB Testnet Read Context RPC',
    endpoint: 'https://opbnb-testnet-rpc.bnbchain.org',
    transport: 'mixFetch (HTTP/TLS over Nym)',
    route: 'NYM_MIXNET',
    notes: 'Read-side operator (BNB Chain Official)',
  },
  {
    flow: 'opBNB Testnet Broadcast Context RPC',
    endpoint: 'https://opbnb-testnet-rpc.publicnode.com',
    transport: 'mixFetch (HTTP/TLS over Nym)',
    route: 'NYM_MIXNET',
    notes: 'Broadcast-side operator (PublicNode — distinct from Read); deploy, attest, dispatch & receipt polling',
  },
  {
    flow: 'BSC Mainnet Read-Only RPC',
    endpoint: 'https://bsc-rpc.publicnode.com',
    transport: 'mixFetch (HTTP/TLS over Nym)',
    route: 'NYM_MIXNET',
    notes: 'Chain 56 read-only block queries (0 keys, 0 funds)',
  },
  {
    flow: 'Read / Read-Only Tunnelled DNS',
    endpoint: 'https://9.9.9.10/dns-query',
    transport: 'RFC 8484 DoH + mixDNS over Nym',
    route: 'NYM_MIXNET',
    notes: 'Quad9 Unfiltered (non-Cloudflare, non-ECS; avoids 9.9.9.9 NXDOMAIN on publicnode.com)',
  },
  {
    flow: 'Broadcast Tunnelled DNS',
    endpoint: 'https://94.140.14.140/dns-query',
    transport: 'RFC 8484 DoH + mixDNS over Nym',
    route: 'NYM_MIXNET',
    notes: 'AdGuard Unfiltered (independent operator from Quad9 and Cloudflare Pages)',
  },
  {
    flow: 'Exit Identity Echo',
    endpoint: 'https://api.ipify.org?format=json',
    transport: 'mixFetch (HTTP/TLS over Nym)',
    route: 'NYM_MIXNET',
    notes: 'Verifies exit IP, /24 subnet, and validator node_id isolation',
  },
  {
    flow: 'Nym Topology & IPR Discovery (Bootstrap)',
    endpoint: 'https://validator.nymtech.net/api/v1/nym-nodes/described',
    transport: 'Direct HTTPS (Setup Phase Only)',
    route: 'DECLARED_BOOTSTRAP',
    notes: 'Required by Nym SDK before tunnel setup; sealed immediately once ready',
  },
  {
    flow: 'Nym Entry Gateway Outer Socket (Bootstrap)',
    endpoint: 'wss://<verified-nym-gateway>:9001/',
    transport: 'Direct WSS carrying 3-hop Sphinx packets',
    route: 'DECLARED_BOOTSTRAP',
    notes: '580/580 (100%) WSS-enabled entry gateways (out of 650 entry / 904 described on 2026-12-19) bind port 9001',
  },
  {
    flow: 'Post-App Measurement Baselines (Audit Scripts Only)',
    endpoint: 'api.ipify.org + BNB RPCs',
    transport: 'Direct HTTPS/WSS strictly in Phase 3 (baseline)',
    route: 'MEASUREMENT_ONLY',
    notes: 'Run strictly AFTER app phase ends (never in wallet/deploy flows) to measure direct latency & echo comparison',
  },
] as const;

export const BYPASS_3PHASE = {
  nodeVersion: '24.22.1',
  positiveVerdict: 'PASS',
  negativeResult: 'CAUGHT_FAIL',
  negativeLiveResult: 'CAUGHT_FAIL',
  tunnelHosts: ['validator.nymtech.net', 'gateway22.petroff-staking.space'],
  baselineHosts: ['api.ipify.org', 'bsc-testnet-rpc.publicnode.com'],
  negativeLiveBypassHosts: ['api.ipify.org', 'bsc-testnet-rpc.publicnode.com'],
  knownLimits: [
    'Sees new TCP client socket attempts only; idle HTTP Keep-Alive sockets are avoided by running all direct baselines strictly AFTER the app phase.',
    'Does not capture OS-level DNS lookups or QUIC/UDP outside node:dgram (udp.socket is additionally subscribed for node:dgram sockets; bootstrap OS DNS is explicitly listed in Part 1).',
    'Allows tunnel hosts learned during setup (validator.nymtech.net and the active entry gateway); any app request directly to those hosts is disclosed by hand in Part 1.',
    'Observes a single Node.js thread; worker threads or child processes maintain separate diagnostics channels.',
    'Detection-only (records attempts after they begin); hard blocking enforcement is provided separately by installNodeGuard() in Node and Content-Security-Policy in browsers.',
  ],
} as const;

export const LIVE_WORKFLOWS = [
  {
    workflow: '1. Account Read (eth_getBalance + eth_getTransactionCount, BSC 97)',
    directSummary: '649 / 863 / 1,020 ms',
    nymSummary: '1,705 / 1,822 / 9,233 ms',
    notes: '3 samples each; steady-state Nym read is ~2.1× direct clearnet',
  },
  {
    workflow: '2. Signed Tx Broadcast + Receipt Poll (BSC 97 & opBNB 5611)',
    directSummary: '45–340 ms RPC baseline',
    nymSummary: '97: 3,368–8,268 ms tx + 939–4,758 ms receipt | 5611: 1,733–10,581 ms tx + 971–4,296 ms receipt',
    notes: '6 live txs broadcast & receipt-polled strictly over Nym (0 clearnet RPCs)',
  },
  {
    workflow: '3. Live Block Stream (MixWebSocket newHeads, BSC 97)',
    directSummary: 'connect 587 ms · 1st head 1,221 ms',
    nymSummary: 'connect 3,278 ms · 1st head 4,218 ms',
    notes: 'Nym heads [149405167, 149405168] vs direct [149405183, 149405184]',
  },
  {
    workflow: '4. BSC Mainnet (56) Read-Only Block Query',
    directSummary: '272 / 578 / 581 ms',
    nymSummary: '573 / 914 / 8,614 ms',
    notes: '3 samples each; live block #140277017 verified via Nym (0 keys, 0 funds)',
  },
] as const;

export const BENCHMARK_SUMMARY = {
  generatedAt: '2026-12-19T11:32:50Z',
  totalRuns: 20,
  succeeded: 20,
  successRatePct: 100,
  firstAttemptSucceeded: 15,
  distinctExitIps: 20,
  distinctSubnets24: 18,
  allBypassPassed: true,
  readQuad9: {
    runs: 10,
    succeeded: 10,
    medianSetupMs: 14426,
    medianDnsMs: 3641,
    medianRpcMs: 4354,
  },
  broadcastAdGuard: {
    runs: 10,
    succeeded: 10,
    medianSetupMs: 14279,
    medianDnsMs: 3913,
    medianRpcMs: 5236,
  },
} as const;

export const DIRECT_BASELINES = [
  { flow: 'BSC Testnet RPC (publicnode)', minMs: 230, medianMs: 340, maxMs: 872 },
  { flow: 'BSC Testnet Fallback (thirdweb)', minMs: 247, medianMs: 375, maxMs: 969 },
  { flow: 'opBNB Testnet RPC', minMs: 38, medianMs: 45, maxMs: 224 },
  { flow: 'BSC Mainnet Read-Only RPC', minMs: 271, medianMs: 289, maxMs: 487 },
] as const;

export const DEPLOYMENT_PROOF: {
  deployer: string;
  chains: number[];
  totalOnChainTxs: number;
  readDoh: string;
  broadcastDoh: string;
  readRpcOperators: Record<string, string>;
  broadcastRpcOperators: Record<string, string>;
  readDnsIp: string;
  broadcastDnsIp: string;
  broadcastDelayMs: number;
  readBypassVerdict: string;
  broadcastDeployBypassVerdict: string;
  readExit: ExitIdentity;
  broadcastDeployExit: ExitIdentity;
  broadcastTxExit: ExitIdentity;
  rows: Array<{
    chainId: number;
    chainLabel: string;
    action: string;
    rpcOperator: string;
    txHash: string;
    contractAddress?: string;
    blockNumber: number;
    gasUsed: string;
    status: string;
    explorerUrl: string;
  }>;
} = {
  deployer: '0x1996DF38B51d2976e6D10Eb0cB92b6C6a6426C45',
  chains: [97, 5611],
  totalOnChainTxs: 6,
  readDoh: 'Quad9 Unfiltered (9.9.9.10)',
  broadcastDoh: 'AdGuard Unfiltered (94.140.14.140)',
  readRpcOperators: {
    '97': 'bsc-testnet-rpc.publicnode.com',
    '5611': 'opbnb-testnet-rpc.bnbchain.org',
  },
  broadcastRpcOperators: {
    '97': 'data-seed-prebsc-1-s1.bnbchain.org',
    '5611': 'opbnb-testnet-rpc.publicnode.com',
  },
  readDnsIp: '172.66.150.162',
  broadcastDnsIp: '15.197.152.159',
  broadcastDelayMs: 561,
  readBypassVerdict: 'PASS',
  broadcastDeployBypassVerdict: 'PASS',
  readExit: {
    ip: '128.127.180.224',
    subnet24: '128.127.180.0/24',
    nodeId: 2950,
    hostname: 'stake-16.turquoiselab.io',
    location: 'CA',
    matchedDirectory: true,
  },
  broadcastDeployExit: {
    ip: '185.100.86.106',
    subnet24: '185.100.86.0/24',
    nodeId: 2894,
    hostname: 'exit-node.finland-1.nym.cat',
    location: 'FI',
    matchedDirectory: true,
  },
  broadcastTxExit: {
    ip: '152.53.106.179',
    subnet24: '152.53.106.0/24',
    nodeId: 37,
    hostname: 'nym-exit-nl01.hermes-stakepool.de',
    location: 'NL',
    matchedDirectory: true,
  },
  rows: [
    {
      chainId: 97,
      chainLabel: 'BSC Testnet (97)',
      action: 'deploy DeadropEnvelope',
      rpcOperator: 'data-seed-prebsc-1-s1.bnbchain.org',
      txHash: '0x3365a228c74c072e0eef89e4ede34a30353bc8e10b561bb3c9b5a2bbbdec2538',
      contractAddress: '0x2Fb0fEB00C8B9cC8B65fb794fDb464dF4A764B21',
      blockNumber: 149403869,
      gasUsed: '450,404',
      status: 'Sourcify exact_match',
      explorerUrl: 'https://testnet.bscscan.com/tx/0x3365a228c74c072e0eef89e4ede34a30353bc8e10b561bb3c9b5a2bbbdec2538',
    },
    {
      chainId: 97,
      chainLabel: 'BSC Testnet (97)',
      action: 'recordAttestation (salted)',
      rpcOperator: 'data-seed-prebsc-1-s1.bnbchain.org',
      txHash: '0xdbc179ffe4be8d4522fa303e4cdff9576e8de0592c5dc7e2ba0e1a85fb2c71a0',
      blockNumber: 149404418,
      gasUsed: '182,888',
      status: 'Confirmed',
      explorerUrl: 'https://testnet.bscscan.com/tx/0xdbc179ffe4be8d4522fa303e4cdff9576e8de0592c5dc7e2ba0e1a85fb2c71a0',
    },
    {
      chainId: 97,
      chainLabel: 'BSC Testnet (97)',
      action: 'dispatch (0.00005 tBNB)',
      rpcOperator: 'data-seed-prebsc-1-s1.bnbchain.org',
      txHash: '0xce0d62c3ff1f084ab0efae67f1d60afcc7cb4ad463b44a248885f455a424401e',
      blockNumber: 149404439,
      gasUsed: '58,590',
      status: 'Confirmed',
      explorerUrl: 'https://testnet.bscscan.com/tx/0xce0d62c3ff1f084ab0efae67f1d60afcc7cb4ad463b44a248885f455a424401e',
    },
    {
      chainId: 5611,
      chainLabel: 'opBNB Testnet (5611)',
      action: 'deploy DeadropEnvelope',
      rpcOperator: 'opbnb-testnet-rpc.publicnode.com',
      txHash: '0x1feb1b705fa42b022b374826186ae645a4159e1ab2be95b985b3ec3031a7f2aa',
      contractAddress: '0xD67Efa74d1e3713230c37b77A4AaC78E9be3836B',
      blockNumber: 235529563,
      gasUsed: '450,404',
      status: 'Sourcify exact_match',
      explorerUrl: 'https://opbnb-testnet.bscscan.com/tx/0x1feb1b705fa42b022b374826186ae645a4159e1ab2be95b985b3ec3031a7f2aa',
    },
    {
      chainId: 5611,
      chainLabel: 'opBNB Testnet (5611)',
      action: 'recordAttestation (salted)',
      rpcOperator: 'opbnb-testnet-rpc.publicnode.com',
      txHash: '0x892f5b86b1c4b741f40fd838fc96a642cbbae85b29da2cdc21135788313ab01b',
      blockNumber: 235530598,
      gasUsed: '182,888',
      status: 'Confirmed',
      explorerUrl: 'https://opbnb-testnet.bscscan.com/tx/0x892f5b86b1c4b741f40fd838fc96a642cbbae85b29da2cdc21135788313ab01b',
    },
    {
      chainId: 5611,
      chainLabel: 'opBNB Testnet (5611)',
      action: 'dispatch (0.00005 tBNB)',
      rpcOperator: 'opbnb-testnet-rpc.publicnode.com',
      txHash: '0x04753aa3a4b5ba454a9866e652b3e338208d2918ee05ef1270d670517566fd71',
      blockNumber: 235530623,
      gasUsed: '58,590',
      status: 'Confirmed',
      explorerUrl: 'https://opbnb-testnet.bscscan.com/tx/0x04753aa3a4b5ba454a9866e652b3e338208d2918ee05ef1270d670517566fd71',
    },
  ],
};

export const CONSIDERED_NOT_DONE = [
  {
    pattern: '2048-byte JSON-RPC whitespace padding',
    rationale:
      'Nym Sphinx packets are already uniform fixed-size on the mixnet wire. Padding JSON requests to 2048 bytes can split one Sphinx payload into two packets (doubling latency/bandwidth) while the RPC endpoint still sees plaintext JSON and response sizes remain unpadded. Deadrop relies on Nym cover traffic, Poisson sending, and bounded broadcast delay.',
  },
  {
    pattern: 'k-anonymity decoy RPC reads',
    rationale:
      'Decoy reads multiply RPC bandwidth and can still be separated statistically over repeated sessions if decoy selection is non-uniform. Deadrop focuses strictly on network-layer separation (distinct Read vs Broadcast RPC operators, distinct DoH operators, distinct /24 & node_id exits) and openly documents that application-layer address privacy is orthogonal.',
  },
  {
    pattern: 'In-process ESM query-string WASM reloads',
    rationale:
      '@nymproject/mix-fetch binds to a bare-specifier @nymproject/mix-tunnel singleton and disconnectMixTunnel() can retain long-lived wasmtimer handles in Node. Subprocess-isolated retries (Node) and same-origin /tunnel-frame.html iframes (browser) guarantee clean state and zero leaked timers.',
  },
  {
    pattern: 'Service Worker asset caching (sw.js)',
    rationale:
      'Browsers still perform background sw.js update checks on navigation, so it does not yield true zero-request reload while risking stale builds during judging.',
  },
  {
    pattern: 'Quad9 Filtered (9.9.9.9) for BSC Testnet RPC resolution',
    rationale:
      'Empirically tested over HTTP/2 RFC 8484: 9.9.9.9 returns RCODE 3 (NXDOMAIN, ANCOUNT 0) for bsc-testnet-rpc.publicnode.com. Quad9 Unfiltered (9.9.9.10) returns RCODE 0 (ANCOUNT 2) while preserving Swiss non-profit, non-Cloudflare, non-ECS privacy.',
  },
] as const;

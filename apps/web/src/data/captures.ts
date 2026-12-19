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
} as const;

export const OUTBOUND_FLOWS = [
  {
    flow: 'BSC Testnet JSON-RPC (Read & Broadcast)',
    endpoint: 'https://bsc-testnet-rpc.publicnode.com',
    transport: 'mixFetch (HTTP/TLS over Nym)',
    route: 'NYM_MIXNET',
    notes: 'Primary chain 97 RPC; fallback https://97.rpc.thirdweb.com',
  },
  {
    flow: 'BSC Testnet Live Block Subscription',
    endpoint: 'wss://bsc-testnet-rpc.publicnode.com',
    transport: 'MixWebSocket (WSS over Nym)',
    route: 'NYM_MIXNET',
    notes: 'Live eth_subscribe("newHeads") inside Read tunnel',
  },
  {
    flow: 'opBNB Testnet JSON-RPC (Read & Broadcast)',
    endpoint: 'https://opbnb-testnet-rpc.bnbchain.org',
    transport: 'mixFetch (HTTP/TLS over Nym)',
    route: 'NYM_MIXNET',
    notes: 'Chain 5611 L2 deployment, recordAttestation & dispatch',
  },
  {
    flow: 'BSC Mainnet Read-Only JSON-RPC',
    endpoint: 'https://bsc-rpc.publicnode.com',
    transport: 'mixFetch (HTTP/TLS over Nym)',
    route: 'NYM_MIXNET',
    notes: 'Chain 56 read-only block queries (0 keys, 0 funds)',
  },
  {
    flow: 'Read / Read-Only Tunnelled DNS (DoH + mixDNS)',
    endpoint: 'https://9.9.9.10/dns-query',
    transport: 'RFC 8484 DoH + mixDNS over Nym',
    route: 'NYM_MIXNET',
    notes: 'Quad9 Unfiltered (non-Cloudflare, non-ECS; avoids 9.9.9.9 NXDOMAIN on publicnode.com)',
  },
  {
    flow: 'Broadcast Tunnelled DNS (DoH + mixDNS)',
    endpoint: 'https://94.140.14.140/dns-query',
    transport: 'RFC 8484 DoH + mixDNS over Nym',
    route: 'NYM_MIXNET',
    notes: 'AdGuard Unfiltered (independent operator from Quad9 and Cloudflare Pages)',
  },
  {
    flow: 'Exit IP Verification Echo',
    endpoint: 'https://api.ipify.org?format=json',
    transport: 'mixFetch (HTTP/TLS over Nym)',
    route: 'NYM_MIXNET',
    notes: 'Confirms exit IP, /24 subnet, and validator node_id isolation',
  },
  {
    flow: 'Nym Topology & IPR Discovery (Bootstrap)',
    endpoint: 'https://validator.nymtech.net/api/v1/nym-nodes/described',
    transport: 'HTTPS (Setup Phase Only)',
    route: 'DECLARED_BOOTSTRAP',
    notes: 'Required by Nym SDK before tunnel is ready; sealed immediately after setup',
  },
  {
    flow: 'Nym Entry Gateway Outer Socket (Bootstrap)',
    endpoint: 'wss://<verified-nym-gateway>:9001/',
    transport: 'WSS carrying 3-hop Sphinx packets',
    route: 'DECLARED_BOOTSTRAP',
    notes: '100% (580/580) of WSS-enabled Nym entry gateways bind port 9001; enforced by CSP',
  },
] as const;

export const BYPASS_3PHASE = {
  nodeVersion: '24.22.1',
  positiveVerdict: 'PASS',
  negativeResult: 'CAUGHT_FAIL',
  tunnelHosts: ['validator.nymtech.net', 'nym-exit.usa-2.silentriver.foo'],
  knownLimits: [
    'Sees new TCP client socket attempts only; idle HTTP Keep-Alive sockets are avoided by running all direct baselines strictly AFTER the app phase.',
    'Does not capture OS-level DNS lookups or QUIC/UDP outside node:dgram (udp.socket is additionally subscribed for node:dgram sockets; bootstrap OS DNS is explicitly listed in Part 1).',
    'Allows tunnel hosts learned during setup (validator.nymtech.net and the active entry gateway); any app request directly to those hosts is disclosed by hand in Part 1.',
    'Observes a single Node.js thread; worker threads or child processes maintain separate diagnostics channels.',
    'Detection-only (records attempts after they begin); hard blocking enforcement is provided separately by installNodeGuard() in Node and Content-Security-Policy in browsers.',
  ],
} as const;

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
  readDnsIp: '104.20.24.117',
  broadcastDnsIp: '52.68.151.225',
  broadcastDelayMs: 933,
  readBypassVerdict: 'PASS',
  broadcastDeployBypassVerdict: 'PASS',
  readExit: {
    ip: '185.100.84.204',
    subnet24: '185.100.84.0/24',
    nodeId: 3243,
    hostname: 'nym-exit.ro-23.lunardao.net',
    location: 'RO',
    matchedDirectory: true,
  },
  broadcastDeployExit: {
    ip: '85.120.229.173',
    subnet24: '85.120.229.0/24',
    nodeId: 2694,
    hostname: 'nym-exit-4.openstake.net',
    location: 'RO',
    matchedDirectory: true,
  },
  broadcastTxExit: {
    ip: '138.226.252.61',
    subnet24: '138.226.252.0/24',
    nodeId: 3411,
    hostname: 'nym-exit.ca15.bhsysmx.st',
    location: 'CA',
    matchedDirectory: true,
  },
  rows: [
    {
      chainId: 97,
      chainLabel: 'BSC Testnet (97)',
      action: 'deploy DeadropEnvelope',
      txHash: '0x668e65c2d185a29e52942ad38779d6238fd87e2975b1c80f5bf632ffaf666fbd',
      contractAddress: '0xD67Efa74d1e3713230c37b77A4AaC78E9be3836B',
      blockNumber: 149376966,
      gasUsed: '470,937',
      status: 'Sourcify exact_match',
      explorerUrl: 'https://testnet.bscscan.com/tx/0x668e65c2d185a29e52942ad38779d6238fd87e2975b1c80f5bf632ffaf666fbd',
    },
    {
      chainId: 97,
      chainLabel: 'BSC Testnet (97)',
      action: 'recordAttestation',
      txHash: '0x63b1b3e59f198e2963f1d908d1557e3cfd87a330030e2fb74ad8e874c387d499',
      blockNumber: 149377066,
      gasUsed: '184,053',
      status: 'Confirmed',
      explorerUrl: 'https://testnet.bscscan.com/tx/0x63b1b3e59f198e2963f1d908d1557e3cfd87a330030e2fb74ad8e874c387d499',
    },
    {
      chainId: 97,
      chainLabel: 'BSC Testnet (97)',
      action: 'dispatch (0.0001 tBNB)',
      txHash: '0xcb92365a54956b3e5a1c50f63f9411ace7f4f79da4f66a017e3f34fda58cab0f',
      blockNumber: 149377070,
      gasUsed: '58,590',
      status: 'Confirmed',
      explorerUrl: 'https://testnet.bscscan.com/tx/0xcb92365a54956b3e5a1c50f63f9411ace7f4f79da4f66a017e3f34fda58cab0f',
    },
    {
      chainId: 5611,
      chainLabel: 'opBNB Testnet (5611)',
      action: 'deploy DeadropEnvelope',
      txHash: '0xa6ec8d7636c9b09473968e4967164294820e2e09766e3bf4bbe197efa6279cdd',
      contractAddress: '0x54Fba8Fb84841a1b7bE0E6F478AB1B44249f54Cf',
      blockNumber: 235481036,
      gasUsed: '470,937',
      status: 'Sourcify exact_match',
      explorerUrl: 'https://opbnb-testnet.bscscan.com/tx/0xa6ec8d7636c9b09473968e4967164294820e2e09766e3bf4bbe197efa6279cdd',
    },
    {
      chainId: 5611,
      chainLabel: 'opBNB Testnet (5611)',
      action: 'recordAttestation',
      txHash: '0x0db63e828508eaf788d3ee17e1cdc305ace3baf3e60602426ec2cbdad40f1fe0',
      blockNumber: 235481218,
      gasUsed: '184,053',
      status: 'Confirmed',
      explorerUrl: 'https://opbnb-testnet.bscscan.com/tx/0x0db63e828508eaf788d3ee17e1cdc305ace3baf3e60602426ec2cbdad40f1fe0',
    },
    {
      chainId: 5611,
      chainLabel: 'opBNB Testnet (5611)',
      action: 'dispatch (0.0001 tBNB)',
      txHash: '0x9db8bd3806b3493e2c522a348510dc6c24490a57cc224d94bc8ca2b1de0d1879',
      blockNumber: 235481224,
      gasUsed: '58,590',
      status: 'Confirmed',
      explorerUrl: 'https://opbnb-testnet.bscscan.com/tx/0x9db8bd3806b3493e2c522a348510dc6c24490a57cc224d94bc8ca2b1de0d1879',
    },
  ],
};

export const CONSIDERED_NOT_DONE = [
  {
    pattern: '2048-byte JSON-RPC whitespace padding',
    rationale:
      'Nym Sphinx packets are already uniform fixed-size on the mixnet wire. Padding JSON-RPC requests to 2048 bytes can split a single Sphinx payload into two packets (doubling latency/bandwidth) while the RPC server still inspects plaintext JSON and responses (e.g. eth_getLogs) remain unpadded. Real timing protection comes from Nym cover traffic + Poisson sending + bounded broadcast delay.',
  },
  {
    pattern: 'In-process ESM query-string WASM reload for retries',
    rationale:
      '@nymproject/mix-fetch binds to a bare-specifier @nymproject/mix-tunnel singleton and disconnectMixTunnel() can leave long-lived wasmtimer handles in Node. Subprocess-isolated retries (spawn) guarantee clean fake-indexeddb state, fresh cryptographic keys, and zero leaked timers.',
  },
  {
    pattern: 'Service Worker asset caching (sw.js)',
    rationale:
      'Browsers still issue background sw.js update checks on navigation, so a Service Worker does not achieve true zero-request reload while risking stale cached builds for judges. Strict zero-CDN bundling and wss://*:9001 CSP deliver cleaner guarantees.',
  },
  {
    pattern: '3-Echo IP consensus across multiple public IP-check APIs',
    rationale:
      'Querying three third-party IP echo services from both contexts introduces three external cross-context observers. A single tunnelled echo (api.ipify.org) cross-referenced against validator.nymtech.net for /24 subnet and node_id isolation leaks less metadata.',
  },
  {
    pattern: 'Quad9 Filtered (9.9.9.9) for BSC Testnet RPC resolution',
    rationale:
      'Empirically tested over HTTP/2 RFC 8484: 9.9.9.9 returns RCODE 3 (NXDOMAIN, ANCOUNT 0) for bsc-testnet-rpc.publicnode.com due to threat-intel false positives. Quad9 Unfiltered (9.9.9.10) returns RCODE 0 (ANCOUNT 2) while preserving Swiss non-profit, non-Cloudflare, non-ECS privacy.',
  },
] as const;

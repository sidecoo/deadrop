import visibilityData from '../../../../visibility.json';
import evidenceData from '../../../../evidence.json';
import evidenceChecksumsData from '../../../../evidence/checksums.json';
import airlockAuditData from '../../../../evidence/airlock-escape-audit.json';
import metamaskSidechannelData from '../../../../evidence/metamask-sidechannel.json';
import mainnetProofData from '../../../../evidence/mainnet-proof.json';
import mainnetMultichain8004Data from '../../../../evidence/mainnet-v6-multichain-and-8004.json';
import walletMainnetSessionData from '../../../../evidence/wallet-mainnet-session.json';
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
export const EVIDENCE_CHECKSUMS = evidenceChecksumsData;
export const AIRLOCK_AUDIT = airlockAuditData;
export const METAMASK_SIDECHANNEL = metamaskSidechannelData;
export const MAINNET_PROOF = mainnetProofData;
export const MAINNET_MULTICHAIN_8004 = mainnetMultichain8004Data;
export const WALLET_MAINNET_SESSION = walletMainnetSessionData;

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
    flow: 'BSC Mainnet Read-Only RPC (Chain 56)',
    endpoint: 'https://bsc-rpc.publicnode.com',
    transport: 'mixFetch (HTTP/TLS over Nym)',
    route: 'NYM_MIXNET',
    notes: 'Chain 56 read-only block & Single-Account Multicall3 BEP-20 queries (0 keys, broadcasts hard-refused)',
  },
  {
    flow: 'opBNB Mainnet Read Context RPC (Chain 204)',
    endpoint: 'https://opbnb-mainnet-rpc.bnbchain.org',
    transport: 'mixFetch (HTTP/TLS over Nym; 2048B pad)',
    route: 'NYM_MIXNET',
    notes: 'Read-side operator (BNB Chain Official, fallback 204.rpc.thirdweb.com — disjoint from Broadcast); 1-RTT Single-Account Multicall3 allowed',
  },
  {
    flow: 'opBNB Mainnet Broadcast Context RPC (Chain 204, opt-in)',
    endpoint: 'https://opbnb-rpc.publicnode.com',
    transport: 'mixFetch (HTTP/TLS over Nym; 2048B pad)',
    route: 'NYM_MIXNET',
    notes: 'Broadcast-side operator (PublicNode — disjoint from Read); requires explicit --allow-mainnet-broadcast (read-only by default)',
  },
  {
    flow: 'Local Wallet Proxy & Zero-Key MCP (deadrop proxy / @deadrop/mcp)',
    endpoint: 'http://127.0.0.1:8545 (or http://deadrop-exit:8545 in airlock)',
    transport: 'Local Loopback -> OS-Process Nym Workers',
    route: 'LOCAL_LOOPBACK_TO_NYM',
    notes: 'Drop-in RPC for MetaMask / Noir Wallet / cast & 5-tool zero-key MCP; allows single-account Multicall3, hard-blocks cross-account Multicall3',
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
    workflow: '1. Account State Read (eth_getBalance + eth_getTransactionCount, BSC 97)',
    directSummary: '649 / 863 / 1,020 ms',
    nymSummary: '1,705 / 1,822 / 9,233 ms',
    notes: '3 samples each; steady-state Nym read is ~2.1× direct clearnet',
  },
  {
    workflow: '2. Signed Tx Broadcast + Receipt Poll (DeadropEnvelope, BSC 97 & opBNB 5611)',
    directSummary: '45–340 ms RPC baseline',
    nymSummary: '97: 3,368–8,268 ms tx + 939–4,758 ms receipt | 5611: 1,733–10,581 ms tx + 971–4,296 ms receipt',
    notes: '6 live DeadropEnvelope txs broadcast & receipt-polled strictly over Nym (0 clearnet RPCs)',
  },
  {
    workflow: '3. BEP-736 0x71 ML-DSA-65 PQ Deploy + Attest (BSC 97 Hooke, ~5.6 KB calldata)',
    directSummary: '~120 ms RPC baseline',
    nymSummary: 'Deploy: 14,610 ms tx / 1,163 ms receipt | Attest: 9,456 ms tx / 3,278 ms receipt',
    notes: '2 live PQ txs across 3 distinct Nym exit countries (DE #2734 / CH #3347 / AT #2680), 9k gas 0x71 precompile, 0 clearnet RPCs',
  },
  {
    workflow: '4. Live Block Stream (MixWebSocket newHeads, BSC 97)',
    directSummary: 'connect 587 ms · 1st head 1,221 ms',
    nymSummary: 'connect 3,278 ms · 1st head 4,218 ms',
    notes: 'Nym heads [149405167, 149405168] vs direct [149405183, 149405184]',
  },
  {
    workflow: '5. BSC Mainnet (56) Read-Only Block Query (+ opBNB 204 RO Single-Account Multicall3)',
    directSummary: '272 / 578 / 581 ms',
    nymSummary: '573 / 914 / 8,614 ms',
    notes: '3 samples each; live block #140277017 verified via Nym (0 keys, 0 funds)',
  },
  {
    workflow: '6. BSC Mainnet (56) 5-Dimension Dual-Context Self-Transfer (0x28c366…db90)',
    directSummary: '~289 ms RPC baseline',
    nymSummary: 'Read 15,732 ms (AU #2578) · Broadcast 7,277 ms + Receipt 1,436 ms (NL #3278)',
    notes: 'Live Chain 56 block #141,472,498 · 0.0000021 BNB fee · 898 ms Poisson delay · 2048B pad · 0 clearnet bypasses',
  },
  {
    workflow: '7. opBNB Mainnet (204) Dual-Context Self-Transfer (0xc87749…85ff6)',
    directSummary: '~45 ms RPC baseline',
    nymSummary: 'Read DE #2233 (6 reqs) · Broadcast #2193 (nym-jap.turquoiselab.io, dir location unset; 5 bcast reqs, 4 on final lane) via deadrop proxy',
    notes: 'Live Chain 204 block #222,366,622 · 21,000 gas · 0.000000021 BNB · 11 of 11 proxy reqs 2048B padded (6 Read + 5 Broadcast) · extraGlobalLaneSpawned=false',
  },
  {
    workflow: '8. BSC Mainnet (56) Official ERC-8004 AgentIdentity #426304 (0xdff11b…b5557)',
    directSummary: '~289 ms RPC baseline',
    nymSummary: 'Read CA #1500 (6 reqs) · Broadcast DE #2679 (2 reqs) via deadrop proxy',
    notes: 'Live Chain 56 block #142,534,169 · 661,510 gas · 0.0000330755 BNB · 8 of 8 2048B padded · 0x8004A169…a432',
  },
  {
    workflow: '9. 4-Lane Dual-Account BSC Mainnet (56) USDT (0x5316c3…e75fb & 0x18f070…2c1b4)',
    directSummary: '~289 ms RPC baseline',
    nymSummary: '4 pairwise-distinct exits: US #2989 / UA #3484 / FI #2927 / NL #3116',
    notes: 'Live Chain 56 blocks #142,534,666 & #142,534,794 · exactFourLanesVerified=true · 14 of 14 2048B padded · 0 A↔B link',
  },
  {
    workflow: '10. Real MetaMask v13.61.1 in OS Airlock · BSC Mainnet 0.50 USDT (0x95a5c1…ac6dd)',
    directSummary: '29 ext domains / 2,044 clearnet pkts (Round 1)',
    nymSummary: '0 clearnet domains / 0 pkts in Airlock · IT #2782 / HU #2785 / CA #3070 Read ≠ SE #2822 Broadcast',
    notes: 'Live Chain 56 block #142,767,134 · 29,703 gas · 46/46 measure reqs 2048B padded · 0 non-Nym exit pkts (108,353 exit pkts) · MegaFuel probed live (sponsorable=false)',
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

export const PQ_ATTESTATION_PROOF = {
  bep: 'BEP-736',
  algorithm: 'ML-DSA-65 (NIST FIPS 204)',
  precompileAddress: '0x0000000000000000000000000000000000000071',
  fixedVerificationGas: 9000,
  publicKeyBytes: 1952,
  signatureBytes: 3309,
  contractAddress: '0x6Eea3a2a9922c2FeA4E4eb3743Cd1Baf826346De',
  sourcifyMatchId: 63232025,
  sourcifyUrl: 'https://repo.sourcify.dev/contracts/full_match/97/0x6Eea3a2a9922c2FeA4E4eb3743Cd1Baf826346De/',
  deployTxHash: '0x68e7e558d53cdf44f62595cbff1e789651c1198540f28c0be81fe0dd170b6326',
  deployBlock: 150177614,
  deployGas: '963,186',
  deployExplorerUrl: 'https://testnet.bscscan.com/tx/0x68e7e558d53cdf44f62595cbff1e789651c1198540f28c0be81fe0dd170b6326',
  attestTxHash: '0xdf0588a34c99b5fae7f81b79d4de0e37d2616c5973280b0282741c16b847d916',
  attestBlock: 150177754,
  attestGas: '554,820',
  attestExplorerUrl: 'https://testnet.bscscan.com/tx/0xdf0588a34c99b5fae7f81b79d4de0e37d2616c5973280b0282741c16b847d916',
  pqPubKeyHash: '0x265a78c3e826ed1de4af454224b12f9ecaca386f35039fc3195b190435abf21e',
  reportHash: '0xc0d50d6fcee5e08b008a66955f201c5f494dc72b87606a555327f305aba14f39',
  measuredFlowCount: 12,
  measuredBypassCount: 0,
  readExit: {
    ip: '185.55.241.210',
    subnet24: '185.55.241.0/24',
    nodeId: 2734,
    hostname: 'de.pierrot-nym.net',
    location: 'DE',
    matchedDirectory: true,
  } as ExitIdentity,
  deployExit: {
    ip: '217.118.194.67',
    subnet24: '217.118.194.0/24',
    nodeId: 3347,
    hostname: 'ch2.oceanus-nym-vpn-exit.ch',
    location: 'CH',
    matchedDirectory: true,
  } as ExitIdentity,
  attestExit: {
    ip: '152.53.95.239',
    subnet24: '152.53.95.0/24',
    nodeId: 2680,
    hostname: 'at1.oceanus-nym-vpn-exit.ch',
    location: 'AT',
    matchedDirectory: true,
  } as ExitIdentity,
} as const;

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
  chains: [56, 204, 97, 5611],
  totalOnChainTxs: 14,
  readDoh: 'Quad9 Unfiltered (9.9.9.10)',
  broadcastDoh: 'AdGuard Unfiltered (94.140.14.140)',
  readRpcOperators: {
    '56': 'bsc-rpc.publicnode.com',
    '204': 'opbnb-mainnet-rpc.bnbchain.org',
    '97': 'bsc-testnet-rpc.publicnode.com',
    '5611': 'opbnb-testnet-rpc.bnbchain.org',
  },
  broadcastRpcOperators: {
    '56': 'bsc-dataseed.bnbchain.org',
    '204': 'opbnb-rpc.publicnode.com',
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
      chainId: 56,
      chainLabel: 'BSC Mainnet (56)',
      action: 'MetaMask v13.61.1 in Airlock · 0.50 USDT (IT/HU/CA Read -> SE #2822 Broadcast)',
      rpcOperator: 'bsc-dataseed.bnbchain.org',
      txHash: '0x95a5c14f14fdbd54337ee83e570c5b65c12a0f38ce26b718cc7cd01c282ac6dd',
      blockNumber: 142767134,
      gasUsed: '29,703',
      status: 'Confirmed · 0 Clearnet Pkts (MetaMask v13.61.1)',
      explorerUrl: 'https://bscscan.com/tx/0x95a5c14f14fdbd54337ee83e570c5b65c12a0f38ce26b718cc7cd01c282ac6dd',
    },
    {
      chainId: 204,
      chainLabel: 'opBNB Mainnet (204)',
      action: 'dual-context self-transfer (DE #2233 -> #2193 nym-jap.turquoiselab.io)',
      rpcOperator: 'opbnb-rpc.publicnode.com',
      txHash: '0xc87749497873de5e38b41a017e32475dcef9a944aec97b5a9d033670e2085ff6',
      blockNumber: 222366622,
      gasUsed: '21,000',
      status: 'Confirmed · 2 Exact Lanes (0.000000021 BNB)',
      explorerUrl: 'https://opbnbscan.com/tx/0xc87749497873de5e38b41a017e32475dcef9a944aec97b5a9d033670e2085ff6',
    },
    {
      chainId: 56,
      chainLabel: 'BSC Mainnet (56)',
      action: 'ERC-8004 AgentIdentity #426304 (CA #1500 -> DE #2679)',
      rpcOperator: 'bsc-dataseed.bnbchain.org',
      txHash: '0xdff11bc0a1b632a8c7daa87353431e74c7148d433f019d3c98c5dc58005b5557',
      contractAddress: '0x8004A169FB4a3325136EB29fA0ceB6D2e539a432',
      blockNumber: 142534169,
      gasUsed: '661,510',
      status: 'Confirmed · Minted agentId #426304',
      explorerUrl: 'https://bscscan.com/tx/0xdff11bc0a1b632a8c7daa87353431e74c7148d433f019d3c98c5dc58005b5557',
    },
    {
      chainId: 56,
      chainLabel: 'BSC Mainnet (56)',
      action: '4-Lane USDT Acct A self-transfer (US #2989 -> UA #3484)',
      rpcOperator: 'bsc-dataseed.bnbchain.org',
      txHash: '0x5316c3323d66269c8002c8f97d2da9feddd35f204c1eab7f94a43c27aa0e75fb',
      blockNumber: 142534666,
      gasUsed: '26,891',
      status: 'Confirmed · 4-Country Pairwise Distinct (Leg A)',
      explorerUrl: 'https://bscscan.com/tx/0x5316c3323d66269c8002c8f97d2da9feddd35f204c1eab7f94a43c27aa0e75fb',
    },
    {
      chainId: 56,
      chainLabel: 'BSC Mainnet (56)',
      action: '4-Lane USDT Acct B self-transfer (FI #2927 -> NL #3116)',
      rpcOperator: 'bsc-dataseed.bnbchain.org',
      txHash: '0x18f0702469f5f96b5f2aa22b5cac093ce9f648ad4dd7dbe53e59d032be32c1b4',
      blockNumber: 142534794,
      gasUsed: '26,891',
      status: 'Confirmed · 4-Country Pairwise Distinct (Leg B)',
      explorerUrl: 'https://bscscan.com/tx/0x18f0702469f5f96b5f2aa22b5cac093ce9f648ad4dd7dbe53e59d032be32c1b4',
    },
    {
      chainId: 56,
      chainLabel: 'BSC Mainnet (56)',
      action: 'dual-context self-transfer (AU #2578 -> NL #3278)',
      rpcOperator: 'bsc-dataseed.bnbchain.org',
      txHash: '0x28c36676088957b47310e9712d0033ea2f9d3374e7e25d2649a7168c7089db90',
      blockNumber: 141472498,
      gasUsed: '21,000',
      status: 'Confirmed · 5-Dim Isolated (0.0000021 BNB)',
      explorerUrl: 'https://bscscan.com/tx/0x28c36676088957b47310e9712d0033ea2f9d3374e7e25d2649a7168c7089db90',
    },
    {
      chainId: 97,
      chainLabel: 'BSC Testnet (97 · Hooke)',
      action: 'deploy DeadropPQAttestor (BEP-736 0x71)',
      rpcOperator: 'data-seed-prebsc-1-s1.bnbchain.org',
      txHash: '0x68e7e558d53cdf44f62595cbff1e789651c1198540f28c0be81fe0dd170b6326',
      contractAddress: '0x6Eea3a2a9922c2FeA4E4eb3743Cd1Baf826346De',
      blockNumber: 150177614,
      gasUsed: '963,186',
      status: 'Sourcify exact_match (#63232025)',
      explorerUrl: 'https://testnet.bscscan.com/tx/0x68e7e558d53cdf44f62595cbff1e789651c1198540f28c0be81fe0dd170b6326',
    },
    {
      chainId: 97,
      chainLabel: 'BSC Testnet (97 · Hooke)',
      action: 'attestPostQuantum (ML-DSA-65 @ 0x71)',
      rpcOperator: 'data-seed-prebsc-1-s1.bnbchain.org',
      txHash: '0xdf0588a34c99b5fae7f81b79d4de0e37d2616c5973280b0282741c16b847d916',
      blockNumber: 150177754,
      gasUsed: '554,820',
      status: 'Confirmed · 9k gas 0x71 (3 logs)',
      explorerUrl: 'https://testnet.bscscan.com/tx/0xdf0588a34c99b5fae7f81b79d4de0e37d2616c5973280b0282741c16b847d916',
    },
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

export const TELEMETRY_SIDECHANNEL_AUDIT = [
  {
    channel: 'Vendor Geolocation, Perps, Sentry & MetaMetrics (Empirical Round 1 tcpdump)',
    endpoints: 'geolocation.api.cx.metamask.io (667 pkts) · api.hyperliquid.xyz (460) · sentry.io (166) · api.segment.io (58)',
    customRpcOnly: 'LEAKS 2,044 pkts across 29 domains in Round 1 default MetaMask; Round 2 privacy toggles cut -75.2% to 506 pkts, leaving accounts.api.cx.metamask.io (35) & user-storage.api.cx.metamask.io (2)',
    deadropWeb: 'ELIMINATED — zero wallet extension needed; /tunnel-frame + strict wss://*:9001 CSP blocks all 3rd-party hosts (0 RPC leaks)',
    deadropDesktop: '0 CLEARNET PKTS (Round 3 Airlock) — unmodified Chromium + MetaMask v13.61.1 inside internal: true Linux netns (round3.pcap: 0 external pkts, 30 local DNS attempts blocked)',
  },
  {
    channel: 'Default Infura Multi-Chain Background Polling (Empirical Rounds 1 & 2 tcpdump)',
    endpoints: 'bsc-mainnet.infura.io (55 pkts R1 -> 0 R2) · 11 other *.infura.io chains (7 remain in R2: 287 pkts)',
    customRpcOnly: 'Round 2 deadrop proxy eliminates 100% of clearnet BNB RPC (0 pkts), but 7 non-BSC Infura chains (mainnet/base/monad/polygon/arbitrum/optimism/linea) still fire 287 clearnet pkts on an open host',
    deadropWeb: 'ELIMINATED — 1-RTT Single-Account Multicall3 executes strictly inside Nym /tunnel-frame (9-vector guard)',
    deadropDesktop: '0 CLEARNET PKTS (Round 3 Airlock) — 46/46 measure-window RPCs 2048B padded over live Nym exits IT/HU/CA Read ≠ SE #2822 Broadcast; live 0.50 USDT tx 0x95a5c1…ac6dd confirmed',
  },
  {
    channel: 'Phishing Lists, Config CDNs & Browser Background (Empirical Rounds 1 & 2 tcpdump)',
    endpoints: 'metamask.github.io (117 pkts R2) · cdn.contentful.com · update.googleapis.com · accounts.google.com',
    customRpcOnly: 'LEAKS origin IP & session open timing even after turning OFF MetaMask Basic Functionality & MetaMetrics (182 residual pkts in Round 2)',
    deadropWeb: 'ELIMINATED — X-DNS-Prefetch-Control: off, Referrer-Policy: no-referrer, sendBeacon/WS/WebRTC/SharedWorker blocked',
    deadropDesktop: '0 CLEARNET PKTS (Round 3 Airlock) — internal: true zero-default-route bridge blocks all 13 residual Round 2 domains; exit container captured 0 non-Nym pkts across 108,353 pkts',
  },
] as const;

export const METAMASK_HARDENING_CHECKLIST = [
  'Point BNB Chain (eip155:56) custom RPC URL to http://127.0.0.1:8545 (deadrop proxy --chain 56 --strict --pad-bytes 2048) — eliminates 100% of direct clearnet BNB RPC packets (Round 2 verified).',
  'Uncheck MetaMetrics during onboarding and disable Settings -> Privacy -> Basic Functionality — empirically cuts external clearnet packets by 75.2% (2,044 -> 506 pkts in Round 2).',
  'To eliminate the remaining 13 residual background domains (506 -> 0 clearnet pkts), run MetaMask inside Deadrop OS Airlock (bash docker/metamask-audit/run-metamask-audit.sh).',
  'For zero-extension verification or autonomous agents, use the CSP-locked /tunnel-frame web console, deadrop wrap, or deadrop airlock (16x4 Linux netns).',
] as const;

export const CONSIDERED_NOT_DONE = [
  {
    pattern: 'Onchain address privacy / shielded transfers (Out of Scope)',
    rationale:
      'Explicitly excluded by the Nym track rules. Deadrop protects network-layer metadata (IP, DNS, Read/Broadcast timing, RPC operator correlation, and cross-account clustering); on-chain sender/recipient addresses remain public on BNB Chain and opBNB.',
  },
  {
    pattern: 'Opt-in 2048-byte JSON-RPC padding tradeoffs (--pad-bytes 2048)',
    rationale:
      'Enabled by default in deadrop proxy and @deadrop/mcp (opt-in in createTunnelContext) to normalize HTTP request sizes into 2048B buckets. Honest tradeoff: RPC endpoints still read plaintext JSON content, public RPC responses remain unpadded, and padding can split one Sphinx wire packet into two.',
  },
  {
    pattern: 'Single-account vs cross-account Multicall3 in --strict mode',
    rationale:
      'Deadrop --strict allows verified single-account Multicall3.aggregate3 calls (collapsing N BEP-20 balance/allowance reads into 1 RTT on that account\'s isolated Read lane) while hard-refusing cross-account, nested, or unverified Multicall3 payloads that cluster unrelated wallets.',
  },
  {
    pattern: 'In-process ESM query-string WASM reloads',
    rationale:
      '@nymproject/mix-fetch binds to a bare-specifier @nymproject/mix-tunnel singleton and disconnectMixTunnel() can retain long-lived wasmtimer handles in Node. Subprocess-isolated retries (Node) and same-origin /tunnel-frame iframes (browser) guarantee clean state and zero leaked timers.',
  },
  {
    pattern: 'Experimental decoy rings disabled by default (--k-anon 0)',
    rationale:
      'Decoy rings only wrap eth_getBalance and eth_getTransactionCount (other wallet calls like eth_estimateGas or balanceOf still reveal the real address, and proxy restarts re-salt). Deadrop keeps kAnon=0 by default and relies on per-account isolated Nym exits as the primary defense against RPC wallet clustering.',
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

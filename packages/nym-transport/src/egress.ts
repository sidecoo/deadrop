import manifestJson from '../egress-manifest.json' with { type: 'json' };
import { EgressRefused } from './errors.ts';
import type { ContextRole, EgressPolicy } from './types.ts';

export interface EgressManifest {
  hosts: { host: string; purpose?: string; flow?: string }[];
  clearnet?: { host: string; port?: number; reason: string }[];
  rpcCalls: { selector: string; signature?: string; why?: string }[];
  denyCalls: { selector: string; signature?: string }[];
}

export function loadDefaultManifest(): EgressManifest {
  return manifestJson as EgressManifest;
}

/**
 * Privacy-sensitive getters that take a user-specific key (e.g. shielded pool commitments/nullifiers/keys).
 * Refused even in `dapp` mode so wallets integrating Deadrop cannot accidentally leak note state.
 */
export const DENIED_SELECTORS: ReadonlySet<string> = new Set([
  '0x49ce8997', // PoolVault.commitments(uint256)
  '0x811608fd', // PoolVault.spentNullifiers(uint256)
  '0x696f0061', // Keystore.nullifyingKeys(address)
  '0x03bb850a', // Keystore.viewingKeys(address)
]);

/** JSON-RPC methods with no user-specific argument. */
const GLOBAL_METHODS = new Set([
  'eth_chainId',
  'net_version',
  'eth_blockNumber',
  'eth_gasPrice',
  'eth_maxPriorityFeePerGas',
  'eth_feeHistory',
  'eth_getBlockByNumber',
  'eth_syncing',
  'web3_clientVersion',
]);

/** Transaction lifecycle methods. */
const TX_METHODS = new Set([
  'eth_sendRawTransaction',
  'eth_getTransactionReceipt',
  'eth_getTransactionByHash',
  'eth_getTransactionCount',
  'eth_estimateGas',
  'eth_fillTransaction',
]);

export interface EgressPolicyOptions {
  /** `strict` blocks user-specific reads & unaligned logs; `dapp` allows general EVM reads for EIP-1193 dApps while still blocking DENIED_SELECTORS & key-bearing methods. */
  mode?: 'strict' | 'dapp';
  /** Context role: `read` cannot broadcast raw txs; `readonly` cannot submit or probe txs; `broadcast` submits signed txs and checks receipts. */
  role?: ContextRole;
  /** Extra allowed hosts (exact or `*.suffix`). */
  extraHosts?: string[];
  /** Hosts removed from allowlist (deny wins). */
  denyHosts?: string[];
  manifest?: EgressManifest;
  /** Public epoch size for `eth_getLogs` alignment in strict mode (fail closed if omitted). */
  epochBlocks?: bigint;
  /** Called on every refusal. */
  onRefusal?: (what: string, reason: string) => void;
}

function hostMatches(host: string, pattern: string): boolean {
  const h = host.toLowerCase();
  const p = pattern.toLowerCase();
  if (p.startsWith('*.')) return h.endsWith(p.slice(1)) && h.length > p.length - 1;
  return h === p;
}

function toBigInt(v: unknown): bigint | null {
  if (typeof v !== 'string') return null;
  if (/^0x[0-9a-fA-F]+$/.test(v)) return BigInt(v);
  return null;
}

const BLOCK_TAGS = new Set(['latest', 'finalized', 'safe']);

export function createEgressPolicy(opts: EgressPolicyOptions = {}): EgressPolicy {
  const mode = opts.mode ?? 'strict';
  const manifest = opts.manifest ?? loadDefaultManifest();
  const allowHosts = [...manifest.hosts.map((h) => h.host), ...(opts.extraHosts ?? [])];
  const denyHosts = opts.denyHosts ?? [];
  const allowedSelectors = new Set(manifest.rpcCalls.map((c) => c.selector.toLowerCase()));
  const denied = new Set([...DENIED_SELECTORS, ...manifest.denyCalls.map((c) => c.selector.toLowerCase())]);
  const isRead = opts.role === 'read';
  const isReadonly = opts.role === 'readonly';
  const isBroadcast = opts.role === 'broadcast';

  const refuse = (what: string, reason: string): never => {
    opts.onRefusal?.(what, reason);
    throw new EgressRefused(what, reason);
  };

  return {
    checkHttp(host, pathClass) {
      if (denyHosts.some((p) => hostMatches(host, p))) refuse(host, 'host is on the deny list');
      if (!allowHosts.some((p) => hostMatches(host, p))) refuse(host, 'host is not on the allow list');
      if (mode === 'strict' && /\/labels\/[^/]+\/status(?:\/|$)/i.test(pathClass)) {
        refuse(`${host}${pathClass}`, 'targeted per-label lookup is forbidden');
      }
    },

    checkRpc(method, params) {
      if (typeof method !== 'string' || method.length === 0) refuse('rpc', 'method is not a string');
      if (!Array.isArray(params)) refuse(method, 'params is not an array');

      if (method === 'eth_call') {
        const call = params[0] as { data?: string; input?: string; from?: unknown } | undefined;
        const data = (call?.data ?? call?.input ?? '0x').toLowerCase();
        if (!/^0x([0-9a-f]{2})*$/.test(data) || data.length < 10) refuse(method, 'call data has no selector');
        const selector = data.slice(0, 10);
        if (denied.has(selector)) refuse(method, `selector ${selector} is a user-specific shielded state read`);
        if (mode === 'dapp') return;
        if (call?.from !== undefined && call.from !== null) {
          refuse(method, 'eth_call with from address is forbidden in strict mode');
        }
        const blockParam = params[1];
        if (blockParam !== undefined && blockParam !== null) {
          if (typeof blockParam !== 'string' || !BLOCK_TAGS.has(blockParam)) {
            refuse(method, 'eth_call at a specific historical block is forbidden in strict mode');
          }
        }
        if (data.length === 10) return;
        if (!allowedSelectors.has(selector)) refuse(method, `selector ${selector} takes an argument and is not in the manifest`);
        return;
      }

      if (method === 'eth_getLogs') {
        const f = params[0] as { address?: unknown; topics?: unknown[]; fromBlock?: unknown; toBlock?: unknown; blockHash?: unknown } | undefined;
        if (!f || typeof f !== 'object') refuse(method, 'no filter');
        if (mode === 'dapp') return;
        if (f!.address === undefined || f!.address === null) refuse(method, 'getLogs without address');
        if (f!.blockHash !== undefined) refuse(method, 'getLogs by blockHash');
        const topics = f!.topics ?? [];
        if (!Array.isArray(topics) || topics.slice(1).some((t) => t !== null && t !== undefined)) {
          refuse(method, 'topic filter beyond topic0');
        }
        const epoch = opts.epochBlocks;
        if (epoch === undefined || epoch <= 0n) refuse(method, 'no epoch size configured');
        const from = toBigInt(f!.fromBlock);
        if (from === null || from % epoch! !== 0n) refuse(method, 'fromBlock is not aligned to the epoch');
        const toRaw = f!.toBlock;
        if (typeof toRaw === 'string' && BLOCK_TAGS.has(toRaw)) return;
        const to = toBigInt(toRaw);
        if (to === null || (to + 1n) % epoch! !== 0n) refuse(method, 'toBlock is not aligned to the epoch');
        return;
      }

      if (mode === 'dapp') {
        if (/^(personal_|eth_sign|eth_accounts|eth_requestAccounts|eth_sendTransaction|wallet_)/.test(method)) {
          refuse(method, 'method needs keys the transport does not hold');
        }
        if ((isRead || isReadonly) && method === 'eth_sendRawTransaction') {
          refuse(method, `a ${opts.role} context cannot broadcast signed transactions`);
        }
        return;
      }

      if (TX_METHODS.has(method)) {
        if (isReadonly) refuse(method, 'a readonly context cannot submit or probe transactions');
        if (isRead && method === 'eth_sendRawTransaction') {
          refuse(method, 'a read context cannot broadcast signed transactions (use the isolated broadcast context)');
        }
        if (isBroadcast && (method === 'eth_getTransactionCount' || method === 'eth_estimateGas')) {
          refuse(method, 'a broadcast context does not query account nonces or gas (prepare offline from the read context)');
        }
        return;
      }

      if (method === 'eth_subscribe') {
        if (params[0] !== 'newHeads') refuse(method, 'only newHeads subscriptions are allowed');
        return;
      }
      if (method === 'eth_unsubscribe') return;
      if (GLOBAL_METHODS.has(method)) {
        if (method === 'eth_getBlockByNumber' && typeof params[0] !== 'string') {
          refuse(method, 'block selector is not a number or tag');
        }
        return;
      }
      refuse(method, 'method is not on the allow list');
    },
  };
}

export const refuseAllPolicy: EgressPolicy = {
  checkHttp(host) {
    throw new EgressRefused(host, 'no egress policy configured');
  },
  checkRpc(method) {
    throw new EgressRefused(String(method), 'no egress policy configured');
  },
};

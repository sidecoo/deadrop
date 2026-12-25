import type { EIP1193Provider } from 'viem';
import type { ContextRole, TunnelContext } from './types.ts';

export const CHAIN_BSC = 56;
export const CHAIN_BSC_TESTNET = 97;
export const CHAIN_OPBNB = 204;
export const CHAIN_OPBNB_TESTNET = 5611;

/**
 * Role-separated public BNB Chain RPC endpoints verified over Nym mixnet (see docs/ROUTING-REPORT.md).
 *
 * Read and Broadcast contexts default to DISTINCT RPC operators so no single RPC provider observes
 * both account balance/nonce preparation and the subsequent signed `eth_sendRawTransaction`:
 * - Chain 97: Read = PublicNode (`bsc-testnet-rpc.publicnode.com`), Broadcast = BNB Chain Official (`data-seed-prebsc-1-s1.bnbchain.org:8545`)
 * - Chain 5611: Read = BNB Chain Official (`opbnb-testnet-rpc.bnbchain.org`), Broadcast = PublicNode (`opbnb-testnet-rpc.publicnode.com`)
 */
export const ROLE_RPC_URLS: Record<'read' | 'broadcast', Record<number, string[]>> = {
  read: {
    [CHAIN_BSC_TESTNET]: [
      'https://bsc-testnet-rpc.publicnode.com',
      'https://97.rpc.thirdweb.com',
      'https://bsc-testnet.drpc.org',
    ],
    [CHAIN_OPBNB_TESTNET]: [
      'https://opbnb-testnet-rpc.bnbchain.org',
      'https://opbnb-testnet-rpc.publicnode.com',
      'https://opbnb-testnet.drpc.org',
    ],
    [CHAIN_BSC]: [
      'https://bsc-rpc.publicnode.com',
      'https://bsc-dataseed.bnbchain.org',
      'https://bsc-dataseed1.defibit.io',
    ],
    [CHAIN_OPBNB]: [
      'https://opbnb-mainnet-rpc.bnbchain.org',
      'https://opbnb-rpc.publicnode.com',
      'https://opbnb.drpc.org',
    ],
  },
  broadcast: {
    [CHAIN_BSC_TESTNET]: [
      'https://data-seed-prebsc-1-s1.bnbchain.org:8545',
      'https://97.rpc.thirdweb.com',
      'https://bsc-testnet.drpc.org',
    ],
    [CHAIN_OPBNB_TESTNET]: [
      'https://opbnb-testnet-rpc.publicnode.com',
      'https://opbnb-testnet.drpc.org',
    ],
    [CHAIN_BSC]: [
      'https://bsc-dataseed.bnbchain.org',
      'https://bsc-dataseed1.ninicoin.io',
      'https://bsc-dataseed1.defibit.io',
    ],
    [CHAIN_OPBNB]: [
      'https://opbnb-mainnet-rpc.bnbchain.org',
      'https://opbnb-rpc.publicnode.com',
    ],
  },
};

/** Backwards-compatible default RPC list (read-side endpoints). */
export const DEFAULT_RPC_URLS: Record<number, string[]> = ROLE_RPC_URLS.read;

export function defaultRpcUrlsForRole(chainId: number, role: ContextRole): string[] {
  const bucket = role === 'broadcast' ? ROLE_RPC_URLS.broadcast : ROLE_RPC_URLS.read;
  return [...(bucket[chainId] ?? [])];
}

export interface NymProviderOptions {
  chainId: number;
  /** One URL or an ordered list (failover on transport errors only). Default: role-separated operator list for `chainId`. */
  rpcUrl?: string | string[];
  /** Tunnel context whose role (`read` | `broadcast` | `readonly`) selects distinct RPC & DoH operators. */
  context: TunnelContext;
  /** Optional per-endpoint timeout in ms so multi-endpoint failover triggers cleanly instead of stalling. */
  perEndpointTimeoutMs?: number;
  /** Optional per-endpoint retry count for non-broadcast RPCs (default: context default of 1; pass 0 for fast multi-endpoint failover). */
  perEndpointRetries?: number;
  /**
   * Explicit opt-in flag required to broadcast `eth_sendRawTransaction` on BSC Mainnet (56)
   * when running the dedicated `deadrop mainnet-proof --yes` workflow. Default: `false` (mainnet stays read-only).
   */
  allowMainnetBroadcast?: boolean;
}

class ProviderRpcError extends Error {
  readonly code: number;
  readonly data?: unknown;
  constructor(code: number, message: string, data?: unknown) {
    super(message);
    this.name = 'ProviderRpcError';
    this.code = code;
    this.data = data;
  }
}

const READ_ONLY_CHAINS = new Set([CHAIN_BSC, CHAIN_OPBNB]);
const NO_KEYS = /^(personal_|eth_sign|eth_sendTransaction$|wallet_|eth_signTypedData)/;

/**
 * An EIP-1193 provider for BSC testnet (97), opBNB testnet (5611), BSC mainnet (56, read-only by default),
 * and opBNB mainnet (204, read-only) whose every request goes through a Nym tunnel context.
 * It holds no keys: `eth_sendRawTransaction` relays a transaction the dApp signed, `eth_accounts`
 * is empty, signing methods answer 4200, and mainnet chains (56 / 204) hard-refuse broadcasts unless
 * explicitly opted in via `allowMainnetBroadcast: true` on a `broadcast` context.
 */
export function createNymProvider(opts: NymProviderOptions): EIP1193Provider {
  const urls = ([] as string[]).concat(opts.rpcUrl ?? defaultRpcUrlsForRole(opts.chainId, opts.context.role));
  if (urls.length === 0) throw new Error(`no RPC URL for chain ${opts.chainId}`);
  const expectedHex = '0x' + opts.chainId.toString(16);
  const transportOpts =
    opts.perEndpointTimeoutMs !== undefined || opts.perEndpointRetries !== undefined
      ? { timeoutMs: opts.perEndpointTimeoutMs, retries: opts.perEndpointRetries }
      : undefined;
  const transports = urls.map(
    (u) =>
      opts.context.viemTransport(u, transportOpts)({ retryCount: 0 } as never) as {
        request: (a: { method: string; params?: unknown }) => Promise<unknown>;
      },
  );
  const checked = urls.map(() => false);
  const allowMainnetTx = opts.allowMainnetBroadcast === true && opts.context.role === 'broadcast' && opts.chainId === CHAIN_BSC;

  const classifyError = (e: unknown): ProviderRpcError | null => {
    const err = e as { name?: string; code?: number; message?: string; data?: unknown; details?: string; cause?: unknown };
    for (let c: unknown = err, i = 0; c && i < 5; c = (c as { cause?: unknown }).cause, i++) {
      const n = (c as { name?: string }).name;
      if (n === 'EgressRefused' || n === 'TunnelNotReady') return new ProviderRpcError(4200, String((c as Error).message));
    }
    if (typeof err.code === 'number' && /RpcRequestError$|RpcError$|Error$/.test(err.name ?? '') && !/^(HttpRequestError|TimeoutError|WebSocketRequestError)$/.test(err.name ?? '')) {
      return new ProviderRpcError(err.code ?? -32603, err.details ?? err.message ?? 'rpc error', err.data);
    }
    return null;
  };

  const call = async (method: string, params: unknown): Promise<unknown> => {
    let last: unknown;
    for (let i = 0; i < transports.length; i++) {
      const t = transports[i]!;
      try {
        if (!checked[i]) {
          const id = (await t.request({ method: 'eth_chainId', params: [] })) as string;
          if (BigInt(id) !== BigInt(expectedHex)) {
            throw new ProviderRpcError(-32603, `endpoint is chain ${BigInt(id)}, expected ${opts.chainId}`);
          }
          checked[i] = true;
          if (method === 'eth_chainId') return id;
        }
        return await t.request({ method, params });
      } catch (e) {
        if (e instanceof ProviderRpcError) {
          if (transports.length === 1 || !/endpoint is chain /.test(e.message)) throw e;
          last = e;
          continue;
        }
        const terminal = classifyError(e);
        if (terminal) throw terminal;
        last = e;
      }
    }
    throw new ProviderRpcError(-32603, `all RPC endpoints failed: ${String((last as Error)?.message ?? last).slice(0, 200)}`);
  };

  const provider = {
    async request({ method, params }: { method: string; params?: unknown }): Promise<unknown> {
      if (method === 'eth_accounts') return [];
      if (method === 'eth_requestAccounts') throw new ProviderRpcError(4100, 'this provider holds no accounts');
      if (method === 'wallet_switchEthereumChain') throw new ProviderRpcError(4902, 'chain is fixed for this provider');
      if (NO_KEYS.test(method)) throw new ProviderRpcError(4200, `${method} needs a key; sign elsewhere and send the raw transaction`);
      if (READ_ONLY_CHAINS.has(opts.chainId) && method === 'eth_sendRawTransaction' && !allowMainnetTx) {
        throw new ProviderRpcError(4200, 'read-only: no transactions on this chain');
      }
      return call(method, params ?? []);
    },
    on() { return provider; },
    removeListener() { return provider; },
  };
  return provider as unknown as EIP1193Provider;
}

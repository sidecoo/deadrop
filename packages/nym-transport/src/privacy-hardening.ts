import { keccak256, toHex } from 'viem';
import { EgressRefused } from './errors.ts';

export const DEFAULT_PAD_BYTES = 2048;
export const DEFAULT_EPOCH_DURATION_MS = 7 * 24 * 60 * 60 * 1000; // 1 UTC week

/** Canonical Multicall3 address deployed identically across BSC, opBNB, and Ethereum. */
export const MULTICALL3_ADDRESS = '0xca11bde05977b3631167028862be2a173976ca11';

/** Known Multicall / Multicall2 / Multicall3 aggregation selectors. */
export const MULTICALL_SELECTORS: ReadonlySet<string> = new Set([
  '0x252dba42', // aggregate((address,bytes)[])
  '0x82ad56cb', // aggregate3((address,bool,bytes)[])
  '0x174dea71', // aggregate3Value((address,bool,uint256,bytes)[])
  '0xbce38bd7', // tryAggregate(bool,(address,bytes)[])
  '0x399542e9', // tryBlockAndAggregate(bool,(address,bytes)[])
  '0xc3077fa9', // blockAndAggregate((address,bytes)[])
]);

/** Single-address read selectors whose first ABI word carries an account address. */
const SINGLE_ADDR_SELECTORS: ReadonlySet<string> = new Set([
  '0x70a08231', // ERC20.balanceOf(address)
  '0xdd62ed3e', // ERC20.allowance(address,address)
  '0x4d2301cc', // Multicall3.getEthBalance(address)
]);

const KEY_BEARING_RE = /^(personal_|eth_sign|eth_accounts|eth_requestAccounts|eth_sendTransaction$|wallet_)/;
const ETH_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

const textEncoder = new TextEncoder();

/** Ephemeral 256-bit process-local secret salt (CSPRNG) so RPC observers cannot reverse-derive decoy rings. */
let processDefaultRingSalt: string | null = null;

export function generateLocalRingSalt(): string {
  const bytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function getProcessRingSalt(): string {
  if (!processDefaultRingSalt) processDefaultRingSalt = generateLocalRingSalt();
  return processDefaultRingSalt;
}

/**
 * Pads a valid JSON-RPC payload with RFC 8259 trailing ASCII whitespace (`0x20`) so its UTF-8
 * byte length is an exact multiple of `bucketBytes` (default 2048 bytes).
 *
 * Honest defense scope: normalizes HTTP JSON-RPC request sizes against network/exit-node
 * payload-size analysis (complementing Nym's fixed-size Sphinx wire packets). RPC servers
 * still read plaintext JSON content, and RPC responses remain unpadded. Payloads larger than
 * `bucketBytes` (such as BEP-736 ML-DSA-65 calldata) round up to the next `bucketBytes` multiple.
 */
export function padJsonRpcBody(rawJson: string, bucketBytes: number = DEFAULT_PAD_BYTES): string {
  if (!Number.isInteger(bucketBytes) || bucketBytes < 64) {
    throw new RangeError(`bucketBytes must be an integer >= 64 (got ${bucketBytes})`);
  }
  // Fail closed on malformed JSON before padding
  JSON.parse(rawJson);
  const currentBytes = textEncoder.encode(rawJson).byteLength;
  const targetBytes = Math.max(bucketBytes, Math.ceil(currentBytes / bucketBytes) * bucketBytes);
  const padLen = targetBytes - currentBytes;
  return padLen === 0 ? rawJson : rawJson + ' '.repeat(padLen);
}

/** Strips trailing RFC 8259 ASCII space padding from a JSON-RPC payload. */
export function unpadJsonRpcBody(paddedJson: string): string {
  return paddedJson.trimEnd();
}

/** Computes the current UTC epoch index (default: 7-day rolling window). */
export function getEpochIndex(nowMs: number = Date.now(), epochDurationMs: number = DEFAULT_EPOCH_DURATION_MS): number {
  if (!Number.isFinite(epochDurationMs) || epochDurationMs <= 0) {
    throw new RangeError('epochDurationMs must be positive');
  }
  return Math.floor(nowMs / epochDurationMs);
}

function isReservedPrecompileOrZero(addrLower: string): boolean {
  const big = BigInt(addrLower);
  return big <= 0x000000000000000000000000000000000000ffffn;
}

export interface DecoyRingOptions {
  chainId: number;
  targetAddress: string;
  /** Total ring cardinality `k` (1 real target + `k - 1` epoch-pinned pure-EOA decoys). */
  k: number;
  /** Optional explicit epoch index; defaults to current UTC week (`getEpochIndex()`). */
  epoch?: number;
  /**
   * Local secret salt (never leaves the client). Defaults to a per-process 256-bit CSPRNG secret
   * so an external RPC operator cannot reverse-compute which ring member is the real target.
   */
  salt?: string;
  /**
   * Optional caller-supplied pool of real active chain EOAs to sample decoys from.
   * When omitted, synthetic high-entropy EOA-shaped addresses are derived; note that synthetic
   * addresses have zero balance/nonce on-chain unless `decoyPool` is populated with active EOAs.
   */
  decoyPool?: readonly string[];
}

/**
 * Deterministically derives `k - 1` decoy addresses pinned to `(secretSalt, chainId, epoch, targetAddress)`.
 *
 * Why secret-salted + epoch-pinned:
 * 1. Using a local CSPRNG secret salt prevents an RPC provider from testing each ring member as
 *    `targetAddress` to invert the ring.
 * 2. Pinning the decoy set for the entire epoch guarantees repeated batches within the epoch
 *    satisfy `|Batch_1 ∩ Batch_2| = k` (preventing within-epoch intersection attacks).
 *
 * Honest scope: if `decoyPool` is not provided, derived decoys are fresh zero-balance/zero-nonce
 * EOA addresses; full indistinguishability against stateful RPC balance heuristics requires
 * supplying an active-EOA `decoyPool` (or orthogonal PIR/shielded-pool privacy).
 */
export function deriveEpochDecoyAddresses(opts: DecoyRingOptions): string[] {
  if (!ETH_ADDRESS_RE.test(opts.targetAddress)) {
    throw new Error(`Invalid targetAddress: ${opts.targetAddress}`);
  }
  if (!Number.isInteger(opts.k) || opts.k < 2 || opts.k > 64) {
    throw new RangeError(`k must be an integer in [2, 64] (got ${opts.k})`);
  }
  const targetLower = opts.targetAddress.toLowerCase();
  const epoch = opts.epoch ?? getEpochIndex();
  const salt = opts.salt && opts.salt.length >= 16 ? opts.salt : getProcessRingSalt();
  const needed = opts.k - 1;
  const decoys: string[] = [];
  const seen = new Set<string>([targetLower]);

  // Prefer caller-supplied active EOA pool when provided (selected deterministically per secret+epoch)
  if (opts.decoyPool && opts.decoyPool.length > 0) {
    const validPool = opts.decoyPool
      .map((a) => a.toLowerCase())
      .filter((a) => ETH_ADDRESS_RE.test(a) && !seen.has(a) && !isReservedPrecompileOrZero(a));
    const ranked = validPool
      .map((addr) => ({
        addr,
        score: keccak256(toHex(`${salt}|pool|chain:${opts.chainId}|epoch:${epoch}|target:${targetLower}|cand:${addr}`)),
      }))
      .sort((a, b) => (a.score < b.score ? -1 : a.score > b.score ? 1 : 0));
    for (const item of ranked) {
      if (decoys.length >= needed) break;
      if (seen.has(item.addr)) continue;
      seen.add(item.addr);
      decoys.push(item.addr);
    }
  }

  let counter = 0;
  while (decoys.length < needed) {
    const digest = keccak256(toHex(`${salt}|chain:${opts.chainId}|epoch:${epoch}|target:${targetLower}|idx:${counter}`));
    counter += 1;
    // Take lower 20 bytes as a pure EOA-shaped address (high-entropy, zero on-chain code probability)
    const candidate = `0x${digest.slice(26)}`.toLowerCase();
    if (seen.has(candidate) || isReservedPrecompileOrZero(candidate)) continue;
    seen.add(candidate);
    decoys.push(candidate);
  }
  return decoys;
}

/** Cryptographically unbiased Fisher-Yates shuffle using WebCrypto CSPRNG. */
export function cryptoShuffle<T>(items: readonly T[]): T[] {
  const arr = [...items];
  for (let i = arr.length - 1; i > 0; i--) {
    const buf = new Uint32Array(1);
    const limit = Math.floor(0x1_0000_0000 / (i + 1)) * (i + 1);
    let r = 0;
    do {
      globalThis.crypto.getRandomValues(buf);
      r = buf[0]!;
    } while (r >= limit);
    const j = r % (i + 1);
    const tmp = arr[i]!;
    arr[i] = arr[j]!;
    arr[j] = tmp;
  }
  return arr;
}

export interface ExecuteDecoyReadOptions<T> extends DecoyRingOptions {
  /** Executes the underlying single-address RPC read over the Nym Read context. */
  fetchAddress: (address: string) => Promise<T>;
  /** Optional bounded inter-query jitter in ms (default 0 for deterministic tests). */
  jitterMaxMs?: number;
}

export interface DecoyReadOutcome<T> {
  result: T;
  epoch: number;
  ringSize: number;
  totalQueries: number;
  targetPosition: number;
  ringAddresses: string[];
}

/**
 * Wraps an account-specific read (`eth_getBalance` / `eth_getTransactionCount`) inside an
 * epoch-pinned `k`-anonymous decoy ring in CSPRNG-shuffled order, returning only the real
 * target's response while discarding decoy responses.
 */
export async function executeDecoyRead<T>(opts: ExecuteDecoyReadOptions<T>): Promise<DecoyReadOutcome<T>> {
  const epoch = opts.epoch ?? getEpochIndex();
  const targetLower = opts.targetAddress.toLowerCase();
  const decoys = deriveEpochDecoyAddresses({ ...opts, epoch });
  const ring = cryptoShuffle([targetLower, ...decoys]);
  const targetPosition = ring.indexOf(targetLower);

  let targetResult: T | undefined;
  let hasTarget = false;
  let targetErr: unknown;

  for (let i = 0; i < ring.length; i++) {
    const addr = ring[i]!;
    if (i > 0 && opts.jitterMaxMs && opts.jitterMaxMs > 0) {
      const buf = new Uint32Array(1);
      globalThis.crypto.getRandomValues(buf);
      const waitMs = buf[0]! % (opts.jitterMaxMs + 1);
      if (waitMs > 0) await new Promise((r) => setTimeout(r, waitMs));
    }
    try {
      const val = await opts.fetchAddress(addr);
      if (addr === targetLower) {
        targetResult = val;
        hasTarget = true;
      }
    } catch (e) {
      if (addr === targetLower) targetErr = e;
      // Decoy read failures are intentionally ignored so a transient error on a decoy does not break the user
    }
  }

  if (!hasTarget) {
    throw targetErr ?? new Error('Target address read failed inside decoy ring');
  }

  return {
    result: targetResult as T,
    epoch,
    ringSize: ring.length,
    totalQueries: ring.length,
    targetPosition,
    ringAddresses: ring,
  };
}

export interface RpcLinkageInspection {
  method: string;
  accounts: string[];
  isMulticall: boolean;
  isBroadcast: boolean;
  isKeyBearing: boolean;
}

function normalizeAddr(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  if (!ETH_ADDRESS_RE.test(v)) return null;
  return v.toLowerCase();
}

function extractAbiWordAddress(hexWord: string): string | null {
  if (!/^[0-9a-f]{64}$/.test(hexWord)) return null;
  if (!hexWord.startsWith('000000000000000000000000')) return null;
  const candidate = `0x${hexWord.slice(24)}`;
  return isReservedPrecompileOrZero(candidate) ? null : candidate;
}

/**
 * Inspects a single JSON-RPC call to identify account addresses, Multicall3 / batch aggregation,
 * broadcast requests, and key-bearing methods.
 */
export function inspectRpcAccountLinkage(method: string, params: unknown[] = []): RpcLinkageInspection {
  const accounts = new Set<string>();
  let isMulticall = false;
  const isBroadcast = method === 'eth_sendRawTransaction';
  const isKeyBearing = KEY_BEARING_RE.test(method);

  if (method === 'eth_getBalance' || method === 'eth_getTransactionCount') {
    const a = normalizeAddr(params[0]);
    if (a) accounts.add(a);
  } else if (method === 'eth_call' || method === 'eth_estimateGas') {
    const call = params[0] as { to?: unknown; from?: unknown; data?: unknown; input?: unknown } | undefined;
    const fromAddr = normalizeAddr(call?.from);
    if (fromAddr) accounts.add(fromAddr);
    const toAddr = normalizeAddr(call?.to);
    const dataRaw = typeof call?.data === 'string' ? call.data : typeof call?.input === 'string' ? call.input : '';
    const data = dataRaw.toLowerCase();
    const selector = data.length >= 10 ? data.slice(0, 10) : '';

    if (toAddr === MULTICALL3_ADDRESS || MULTICALL_SELECTORS.has(selector)) {
      isMulticall = true;
      // Scan 32-byte words inside multicall calldata for embedded EOA addresses (best-effort linkage detection)
      const body = data.slice(10);
      for (let off = 0; off + 64 <= body.length; off += 64) {
        const extracted = extractAbiWordAddress(body.slice(off, off + 64));
        if (extracted && extracted !== MULTICALL3_ADDRESS) accounts.add(extracted);
      }
    } else if (SINGLE_ADDR_SELECTORS.has(selector)) {
      const arg1 = extractAbiWordAddress(data.slice(10, 74));
      if (arg1) accounts.add(arg1);
      if (selector === '0xdd62ed3e') {
        const arg2 = extractAbiWordAddress(data.slice(74, 138));
        if (arg2) accounts.add(arg2);
      }
    }
  } else if (method === 'eth_getLogs') {
    const filter = params[0] as { topics?: unknown[] } | undefined;
    if (Array.isArray(filter?.topics)) {
      for (const topic of filter.topics.slice(1)) {
        if (typeof topic === 'string' && /^0x[0-9a-fA-F]{64}$/.test(topic)) {
          const extracted = extractAbiWordAddress(topic.slice(2).toLowerCase());
          if (extracted) accounts.add(extracted);
        }
      }
    }
  }

  return {
    method,
    accounts: [...accounts],
    isMulticall,
    isBroadcast,
    isKeyBearing,
  };
}

export interface StrictPolicyCheckResult {
  allowed: boolean;
  reason?: string;
  code?: 'key_bearing' | 'mixed_read_broadcast' | 'strict_multicall_blocked' | 'cross_account_batch' | 'cross_account_lane';
  accounts: string[];
}

/**
 * Enforces Deadrop's `--strict` proxy anti-clustering policy across single calls and JSON-RPC batches:
 * - Hard-refuses key-bearing methods.
 * - Hard-refuses batches mixing read calls with `eth_sendRawTransaction`.
 * - Hard-refuses Multicall3 / multicall selectors (which silently cluster multiple wallet accounts in one RPC).
 * - Hard-refuses batches referencing > 1 distinct account.
 * - Hard-refuses queries for a different account when a lane is already pinned to `pinnedAccount`.
 */
export function evaluateStrictLinkagePolicy(
  requests: ReadonlyArray<{ method: string; params?: unknown[] }>,
  pinnedAccount?: string,
): StrictPolicyCheckResult {
  const allAccounts = new Set<string>();
  let hasRead = false;
  let hasBroadcast = false;

  for (const req of requests) {
    const info = inspectRpcAccountLinkage(req.method, Array.isArray(req.params) ? req.params : []);
    if (info.isKeyBearing) {
      return {
        allowed: false,
        code: 'key_bearing',
        reason: `Key-bearing method "${req.method}" is refused (Deadrop holds no private keys)`,
        accounts: info.accounts,
      };
    }
    if (info.isBroadcast) hasBroadcast = true;
    else hasRead = true;

    if (info.isMulticall) {
      return {
        allowed: false,
        code: 'strict_multicall_blocked',
        reason: 'Multicall aggregation is blocked in --strict mode to prevent cross-account RPC clustering',
        accounts: info.accounts,
      };
    }
    for (const a of info.accounts) allAccounts.add(a);
  }

  if (hasRead && hasBroadcast) {
    return {
      allowed: false,
      code: 'mixed_read_broadcast',
      reason: 'JSON-RPC batch mixing read queries and eth_sendRawTransaction is refused (Read/Broadcast isolation)',
      accounts: [...allAccounts],
    };
  }

  if (allAccounts.size > 1) {
    return {
      allowed: false,
      code: 'cross_account_batch',
      reason: `Batch references ${allAccounts.size} distinct accounts; blocked in --strict mode to prevent wallet clustering`,
      accounts: [...allAccounts],
    };
  }

  if (pinnedAccount && allAccounts.size === 1) {
    const single = [...allAccounts][0]!;
    if (single !== pinnedAccount.toLowerCase()) {
      return {
        allowed: false,
        code: 'cross_account_lane',
        reason: `Read lane is pinned to ${pinnedAccount.toLowerCase()} and refused query for ${single}`,
        accounts: [single],
      };
    }
  }

  return { allowed: true, accounts: [...allAccounts] };
}

/** Convenience throwing wrapper for policy enforcement inside transports/proxies. */
export function assertStrictLinkagePolicy(
  requests: ReadonlyArray<{ method: string; params?: unknown[] }>,
  pinnedAccount?: string,
): string[] {
  const verdict = evaluateStrictLinkagePolicy(requests, pinnedAccount);
  if (!verdict.allowed) {
    throw new EgressRefused(verdict.code ?? 'strict_policy', verdict.reason ?? 'Strict linkage policy violation');
  }
  return verdict.accounts;
}

import { decodeFunctionData, keccak256, parseAbi, toHex } from 'viem';
import { EgressRefused } from './errors.ts';

export const DEFAULT_PAD_BYTES = 2048;
export const DEFAULT_EPOCH_DURATION_MS = 7 * 24 * 60 * 60 * 1000; // 1 UTC week

/** Canonical Multicall3 address deployed identically across BSC, opBNB, and Ethereum. */
export const MULTICALL3_ADDRESS = '0xca11bde05977b3631167028862be2a173976ca11';

/**
 * Well-known public BNB Chain / opBNB infrastructure & token contracts.
 * Querying `eth_getCode` on these shared public contracts does not identify a single user EOA
 * and is routed to a dedicated contract-metadata lane so it never exhausts per-account Read lanes.
 */
export const KNOWN_PUBLIC_CONTRACTS: ReadonlySet<string> = new Set([
  MULTICALL3_ADDRESS,
  // BSC Mainnet (56) canonical BEP-20 tokens & spenders
  '0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c', // WBNB (56)
  '0x55d398326f99059ff775485246999027b3197955', // USDT (56)
  '0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d', // USDC (56)
  '0x0e09fabb73bd3ade0a17ecc321fd13a19e81ce82', // CAKE (56)
  '0x10ed43c718714eb63d5aa57b78b54704e256024e', // PancakeSwap V2 Router (56)
  '0x000000000022d473030f116ddee9f6b43ac78ba3', // Permit2 (56 / 204)
  '0x8004a169fb4a3325136eb29fa0ceb6d2e539a432', // Official ERC-8004 IdentityRegistry (56)
  // opBNB Mainnet (204) & Testnet (5611) canonical contracts
  '0x4200000000000000000000000000000000000006', // WBNB (204 / 5611)
  '0x9e5aac1ba1a2e6aed6b32689dfcf62a509ca96f3', // USDT (204)
  '0x678aa4bf4e210cf2166753e054d5b7c31cc7fa86', // PancakeSwap V3 SmartRouter (204)
  // BSC Testnet (97) canonical tokens & spenders
  '0xae13d989dac2f0debff460ac112a837c89baa7cd', // WBNB (97)
  '0x337610d27c682e347c9cd60bd4b3b107c9d34ddd', // USDT (97)
  '0xd99d1c33f9fc3444f8101754abc46c52416550d1', // PancakeSwap V2 Testnet Router (97)
  // Deadrop public contracts
  '0x6eea3a2a9922c2fea4e4eb3743cd1baf826346de', // DeadropPQAttestor (97)
  '0x2fb0feb00c8b9cc8b65fb794fdb464df4a764b21', // DeadropEnvelope (97)
  '0xd67efa74d1e3713230c37b77a4aac78e9be3836b', // DeadropEnvelope (5611)
]);

export function isKnownPublicContract(address: string): boolean {
  return KNOWN_PUBLIC_CONTRACTS.has(address.trim().toLowerCase());
}

/** Known Multicall / Multicall2 / Multicall3 aggregation selectors. */
export const MULTICALL_SELECTORS: ReadonlySet<string> = new Set([
  '0x252dba42', // aggregate((address,bytes)[])
  '0x82ad56cb', // aggregate3((address,bool,bytes)[])
  '0x174dea71', // aggregate3Value((address,bool,uint256,bytes)[])
  '0xbce38bd7', // tryAggregate(bool,(address,bytes)[])
  '0x399542e9', // tryBlockAndAggregate(bool,(address,bytes)[])
  '0xc3077fa9', // blockAndAggregate((address,bytes)[])
]);

/** Single-address read selectors whose first ABI word carries the owner account address. */
const SINGLE_ADDR_SELECTORS: ReadonlySet<string> = new Set([
  '0x70a08231', // ERC20.balanceOf(address)
  '0xdd62ed3e', // ERC20.allowance(address owner, address spender) -> arg1 is owner
  '0x4d2301cc', // Multicall3.getEthBalance(address)
  '0xe985e9c5', // ERC721/ERC1155.isApprovedForAll(address owner, address operator) -> arg1 is owner
  '0x00fdd58e', // ERC1155.balanceOf(address account, uint256 id) -> arg1 is owner
]);

/** Single-sender write simulation selectors whose calldata recipient/spender is not a second user wallet. */
const SINGLE_SENDER_TX_SELECTORS: ReadonlySet<string> = new Set([
  '0xa9059cbb', // ERC20.transfer(address to, uint256 amount)
  '0x095ea7b3', // ERC20.approve(address spender, uint256 amount)
  '0x39509351', // ERC20.increaseAllowance(address spender, uint256 addedValue)
  '0xa457c2d7', // ERC20.decreaseAllowance(address spender, uint256 subtractedValue)
]);

/** Safe parameterless public metadata / block-info selectors permitted inside single-account Multicall3. */
const SAFE_PUBLIC_SUBCALL_SELECTORS: ReadonlySet<string> = new Set([
  '0x06fdde03', // ERC20.name()
  '0x95d89b41', // ERC20.symbol()
  '0x313ce567', // ERC20.decimals()
  '0x18160ddd', // ERC20.totalSupply()
  '0x42cbb15c', // Multicall3.getBlockNumber()
  '0xb8c9d365', // Multicall3.getCurrentBlockTimestamp()
  '0x3408e470', // Multicall3.getChainId()
]);

const MULTICALL3_DECODE_ABI = parseAbi([
  'function aggregate((address target, bytes callData)[] calls) payable returns (uint256 blockNumber, bytes[] returnData)',
  'function aggregate3((address target, bool allowFailure, bytes callData)[] calls) payable returns ((bool success, bytes returnData)[] returnData)',
  'function aggregate3Value((address target, bool allowFailure, uint256 value, bytes callData)[] calls) payable returns ((bool success, bytes returnData)[] returnData)',
  'function tryAggregate(bool requireSuccess, (address target, bytes callData)[] calls) payable returns ((bool success, bytes returnData)[] returnData)',
  'function blockAndAggregate((address target, bytes callData)[] calls) payable returns (uint256 blockNumber, bytes32 blockHash, (bool success, bytes returnData)[] returnData)',
  'function tryBlockAndAggregate(bool requireSuccess, (address target, bytes callData)[] calls) payable returns (uint256 blockNumber, bytes32 blockHash, (bool success, bytes returnData)[] returnData)',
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
 * Experimental opt-in helper that derives `k - 1` decoy addresses pinned to `(secretSalt, chainId, epoch, targetAddress)`
 * within a single proxy instance.
 *
 * Honest scope & limitations:
 * - Off by default (`kAnon = 0`). Only wraps `eth_getBalance` and `eth_getTransactionCount`; other wallet
 *   calls on the same lane (`eth_estimateGas`, `balanceOf`) still reveal the real address, and restarting
 *   a proxy generates a fresh in-memory salt unless callers persist `salt` + supply an active-EOA `decoyPool`.
 * - Synthetic derived addresses have zero on-chain balance/nonce unless an active-EOA `decoyPool` is supplied.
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
  /** True when querying bytecode metadata (`eth_getCode`) of a known public protocol/token contract. */
  isPublicContractRead: boolean;
  isMulticall: boolean;
  /** True when a Multicall3 call could not be safely decoded or contains unverified/nested sub-calls. */
  multicallUnverified: boolean;
  /** Number of decoded sub-calls when `isMulticall` is true and decoding succeeded. */
  multicallSubcallCount: number;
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

function inspectMulticallSubcalls(
  data: `0x${string}`,
  accounts: Set<string>,
): { unverified: boolean; subcallCount: number } {
  try {
    const decoded = decodeFunctionData({ abi: MULTICALL3_DECODE_ABI, data });
    const rawCalls =
      decoded.functionName === 'tryAggregate' || decoded.functionName === 'tryBlockAndAggregate'
        ? (decoded.args[1] as ReadonlyArray<{ target: string; callData: `0x${string}` }>)
        : (decoded.args[0] as ReadonlyArray<{ target: string; callData: `0x${string}` }>);

    if (!Array.isArray(rawCalls) || rawCalls.length === 0) {
      return { unverified: true, subcallCount: 0 };
    }

    for (const sub of rawCalls) {
      const subTarget = sub.target.toLowerCase();
      const subData = sub.callData.toLowerCase();
      if (subData.length < 10) {
        return { unverified: true, subcallCount: rawCalls.length };
      }
      const subSelector = subData.slice(0, 10);
      // Nested multicall is always rejected fail-closed
      if (MULTICALL_SELECTORS.has(subSelector)) {
        return { unverified: true, subcallCount: rawCalls.length };
      }
      if (SINGLE_ADDR_SELECTORS.has(subSelector)) {
        // Reject calling Multicall3.getEthBalance on non-Multicall3 or malformed word length
        const expectedMinLen = subSelector === '0xdd62ed3e' ? 10 + 128 : 10 + 64;
        if (subData.length !== expectedMinLen) {
          return { unverified: true, subcallCount: rawCalls.length };
        }
        if (subSelector === '0x4d2301cc' && subTarget !== MULTICALL3_ADDRESS) {
          return { unverified: true, subcallCount: rawCalls.length };
        }
        const owner = extractAbiWordAddress(subData.slice(10, 74));
        if (!owner) {
          return { unverified: true, subcallCount: rawCalls.length };
        }
        accounts.add(owner);
      } else if (SAFE_PUBLIC_SUBCALL_SELECTORS.has(subSelector) && subData.length === 10) {
        // Pure parameterless metadata / block getter — no wallet account attached
      } else {
        // Unknown or arbitrary sub-call selector: fail closed
        return { unverified: true, subcallCount: rawCalls.length };
      }
    }
    return { unverified: false, subcallCount: rawCalls.length };
  } catch {
    return { unverified: true, subcallCount: 0 };
  }
}

function extractUnknownCalldataAddresses(dataLower: string, targetContract: string | null): string[] {
  if (dataLower.length < 10 + 64) return [];
  const argsHex = dataLower.slice(10);
  const found = new Set<string>();
  for (let offset = 0; offset + 64 <= argsHex.length; offset += 64) {
    const candidate = extractAbiWordAddress(argsHex.slice(offset, offset + 64));
    if (!candidate) continue;
    if (candidate === targetContract) continue;
    if (KNOWN_PUBLIC_CONTRACTS.has(candidate)) continue;
    found.add(candidate);
  }
  return [...found];
}

/**
 * Inspects a single JSON-RPC call to identify account addresses, Multicall3 / batch aggregation,
 * broadcast requests, and key-bearing methods.
 */
export function inspectRpcAccountLinkage(method: string, params: unknown[] = []): RpcLinkageInspection {
  const accounts = new Set<string>();
  let isPublicContractRead = false;
  let isMulticall = false;
  let multicallUnverified = false;
  let multicallSubcallCount = 0;
  const isBroadcast = method === 'eth_sendRawTransaction';
  const isKeyBearing = KEY_BEARING_RE.test(method);

  if (
    method === 'eth_getBalance' ||
    method === 'eth_getTransactionCount' ||
    method === 'eth_getCode' ||
    method === 'eth_getStorageAt' ||
    method === 'eth_getProof'
  ) {
    const a = normalizeAddr(params[0]);
    if (a) {
      if (method === 'eth_getCode' && KNOWN_PUBLIC_CONTRACTS.has(a)) {
        isPublicContractRead = true;
      } else {
        accounts.add(a);
      }
    }
  } else if (method === 'eth_call' || method === 'eth_estimateGas' || method === 'eth_createAccessList') {
    const call = params[0] as { to?: unknown; from?: unknown; data?: unknown; input?: unknown } | undefined;
    const fromAddr = normalizeAddr(call?.from);
    if (fromAddr) accounts.add(fromAddr);
    const toAddr = normalizeAddr(call?.to);
    const dataRaw = typeof call?.data === 'string' ? call.data : typeof call?.input === 'string' ? call.input : '';
    const data = dataRaw.toLowerCase();
    const selector = data.length >= 10 ? data.slice(0, 10) : '';

    if (toAddr === MULTICALL3_ADDRESS || MULTICALL_SELECTORS.has(selector)) {
      if (selector === '0x4d2301cc' && toAddr === MULTICALL3_ADDRESS && data.length === 74) {
        // Direct Multicall3.getEthBalance(address) is a single-account read, not an aggregation call
        const arg1 = extractAbiWordAddress(data.slice(10, 74));
        if (arg1) accounts.add(arg1);
      } else {
        isMulticall = true;
        if (toAddr !== MULTICALL3_ADDRESS || !MULTICALL_SELECTORS.has(selector)) {
          // Non-canonical target or unknown selector on Multicall3 -> fail closed
          multicallUnverified = true;
        } else {
          const parsed = inspectMulticallSubcalls(data as `0x${string}`, accounts);
          multicallUnverified = parsed.unverified;
          multicallSubcallCount = parsed.subcallCount;
        }
      }
    } else if (SINGLE_ADDR_SELECTORS.has(selector)) {
      const arg1 = extractAbiWordAddress(data.slice(10, 74));
      if (arg1) accounts.add(arg1);
    } else if (
      method === 'eth_call' &&
      !(fromAddr && SINGLE_SENDER_TX_SELECTORS.has(selector)) &&
      !SAFE_PUBLIC_SUBCALL_SELECTORS.has(selector)
    ) {
      // Scan ABI words of unknown read-only eth_call payloads (e.g. balance-checker `balances(address[],address[])`)
      // so multi-account calls are rejected in --strict mode instead of falling through to read:global.
      for (const candidate of extractUnknownCalldataAddresses(data, toAddr)) {
        accounts.add(candidate);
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
    isPublicContractRead,
    isMulticall,
    multicallUnverified,
    multicallSubcallCount,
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
 * - ALLOWS verified single-account `Multicall3` (`0xcA11...CA11`) batches (e.g., native BNB + BEP-20
 *   `balanceOf` + `allowance` for ONE owner, collapsing N sequential RPC requests into 1 RTT).
 * - Hard-refuses cross-account `Multicall3` (referencing > 1 owner) and unverified/malformed/nested multicalls.
 * - Hard-refuses JSON-RPC batches referencing > 1 distinct account.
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
      if (info.multicallUnverified) {
        return {
          allowed: false,
          code: 'strict_multicall_blocked',
          reason: 'Unverified or malformed Multicall3 calldata is blocked in --strict mode (only verified single-account BEP-20/native reads are allowed)',
          accounts: info.accounts,
        };
      }
      if (info.accounts.length > 1) {
        return {
          allowed: false,
          code: 'strict_multicall_blocked',
          reason: `Cross-account Multicall3 (${info.accounts.length} distinct accounts) is blocked in --strict mode to prevent wallet clustering`,
          accounts: info.accounts,
        };
      }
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

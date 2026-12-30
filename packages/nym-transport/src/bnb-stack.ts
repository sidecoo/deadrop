import { decodeFunctionResult, encodeFunctionData, formatUnits, parseAbi, type EIP1193Provider } from 'viem';
import { MULTICALL3_ADDRESS } from './privacy-hardening.ts';
import { CHAIN_BSC, CHAIN_BSC_TESTNET, CHAIN_OPBNB, CHAIN_OPBNB_TESTNET } from './provider.ts';

export interface Bep20TokenInfo {
  symbol: string;
  address: `0x${string}`;
  decimals: number;
}

export interface SpenderInfo {
  label: string;
  address: `0x${string}`;
}

/** Canonical BEP-20 tokens on BNB Smart Chain Mainnet (56), opBNB Mainnet (204), and BSC Testnet (97). */
export const BNB_STACK_TOKENS: Readonly<Record<number, readonly Bep20TokenInfo[]>> = {
  [CHAIN_BSC]: [
    { symbol: 'WBNB', address: '0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c', decimals: 18 },
    { symbol: 'USDT', address: '0x55d398326f99059fF775485246999027B3197955', decimals: 18 },
    { symbol: 'USDC', address: '0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d', decimals: 18 },
    { symbol: 'CAKE', address: '0x0E09FaBB73Bd3Ade0a17ECC321fD13a19e81cE82', decimals: 18 },
  ],
  [CHAIN_OPBNB]: [
    { symbol: 'WBNB', address: '0x4200000000000000000000000000000000000006', decimals: 18 },
    { symbol: 'USDT', address: '0x9e5AAC1Ba1a2e6aEd6b32689DFcF62A509Ca96f3', decimals: 18 },
  ],
  [CHAIN_BSC_TESTNET]: [
    { symbol: 'WBNB', address: '0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd', decimals: 18 },
    { symbol: 'USDT', address: '0x337610d27c682E347C9cD60BD4b3b107C9d34dDd', decimals: 18 },
  ],
  [CHAIN_OPBNB_TESTNET]: [
    { symbol: 'WBNB', address: '0x4200000000000000000000000000000000000006', decimals: 18 },
  ],
};

/** Well-known BNB Chain / opBNB spenders for single-RTT BEP-20 allowance auditing. */
export const BNB_COMMON_SPENDERS: Readonly<Record<number, readonly SpenderInfo[]>> = {
  [CHAIN_BSC]: [
    { label: 'PancakeSwap V2 Router', address: '0x10ED43C718714eb63d5aA57B78B54704E256024E' },
    { label: 'Permit2', address: '0x000000000022D473030F116dDEE9F6B43aC78BA3' },
  ],
  [CHAIN_OPBNB]: [
    { label: 'PancakeSwap V3 SmartRouter', address: '0x678Aa4bF4E210cf2166753e054d5b7c31cc7fa86' },
    { label: 'Permit2', address: '0x000000000022D473030F116dDEE9F6B43aC78BA3' },
  ],
  [CHAIN_BSC_TESTNET]: [
    { label: 'PancakeSwap V2 Testnet Router', address: '0xD99D1c33F9fC3444f8101754aBC46c52416550D1' },
  ],
  [CHAIN_OPBNB_TESTNET]: [],
};

const ERC20_READ_ABI = parseAbi([
  'function balanceOf(address owner) view returns (uint256)',
  'function allowance(address owner, address spender) view returns (uint256)',
]);

const MULTICALL3_AGGREGATE3_ABI = parseAbi([
  'function getEthBalance(address addr) view returns (uint256 balance)',
  'function aggregate3((address target, bool allowFailure, bytes callData)[] calls) payable returns ((bool success, bytes returnData)[] returnData)',
]);

export interface PortfolioMulticallPlan {
  to: `0x${string}`;
  data: `0x${string}`;
  subcallCount: number;
  tokens: readonly Bep20TokenInfo[];
  spenders: readonly SpenderInfo[];
}

export interface TokenBalanceEntry {
  symbol: string;
  address: `0x${string}`;
  decimals: number;
  rawBalance: string;
  formatted: string;
  ok: boolean;
}

export interface TokenAllowanceEntry {
  symbol: string;
  tokenAddress: `0x${string}`;
  spenderLabel: string;
  spenderAddress: `0x${string}`;
  rawAllowance: string;
  formatted: string;
  ok: boolean;
}

export interface AccountPortfolioResult {
  chainId: number;
  account: string;
  nativeBalanceWei: string;
  nativeBalanceFormatted: string;
  tokens: TokenBalanceEntry[];
  allowances: TokenAllowanceEntry[];
  subcallCount: number;
  rpcRequestsUsed: 1;
}

/**
 * Encodes a single-account `Multicall3.aggregate3` payload reading native BNB + all configured
 * BEP-20 token balances + optional spender allowances in ONE single JSON-RPC round trip.
 *
 * All sub-calls target the same single `account`, so Deadrop's `--strict` policy allows this
 * single-RTT read on `account`'s isolated Read lane while continuing to block cross-account multicalls.
 */
export function encodeSingleAccountMulticall3Portfolio(opts: {
  account: `0x${string}`;
  tokens: readonly Bep20TokenInfo[];
  spenders?: readonly SpenderInfo[];
}): PortfolioMulticallPlan {
  const spenders = opts.spenders ?? [];
  const calls: Array<{ target: `0x${string}`; allowFailure: boolean; callData: `0x${string}` }> = [
    {
      target: MULTICALL3_ADDRESS as `0x${string}`,
      allowFailure: true,
      callData: encodeFunctionData({
        abi: MULTICALL3_AGGREGATE3_ABI,
        functionName: 'getEthBalance',
        args: [opts.account],
      }),
    },
  ];

  for (const token of opts.tokens) {
    calls.push({
      target: token.address,
      allowFailure: true,
      callData: encodeFunctionData({
        abi: ERC20_READ_ABI,
        functionName: 'balanceOf',
        args: [opts.account],
      }),
    });
  }

  for (const token of opts.tokens) {
    for (const spender of spenders) {
      calls.push({
        target: token.address,
        allowFailure: true,
        callData: encodeFunctionData({
          abi: ERC20_READ_ABI,
          functionName: 'allowance',
          args: [opts.account, spender.address],
        }),
      });
    }
  }

  const data = encodeFunctionData({
    abi: MULTICALL3_AGGREGATE3_ABI,
    functionName: 'aggregate3',
    args: [calls],
  });

  return {
    to: MULTICALL3_ADDRESS as `0x${string}`,
    data,
    subcallCount: calls.length,
    tokens: opts.tokens,
    spenders,
  };
}

function decodeUint256OrZero(returnData: `0x${string}`): bigint {
  if (!returnData || returnData === '0x' || returnData.length < 66) return 0n;
  return BigInt(returnData.slice(0, 66));
}

/** Decodes the `Multicall3.aggregate3` response produced by `encodeSingleAccountMulticall3Portfolio`. */
export function decodeSingleAccountMulticall3Portfolio(opts: {
  chainId: number;
  account: string;
  rawResult: `0x${string}`;
  plan: PortfolioMulticallPlan;
}): AccountPortfolioResult {
  const decoded = decodeFunctionResult({
    abi: MULTICALL3_AGGREGATE3_ABI,
    functionName: 'aggregate3',
    data: opts.rawResult,
  }) as ReadonlyArray<{ success: boolean; returnData: `0x${string}` }>;

  let idx = 0;
  const nativeRes = decoded[idx++];
  const nativeWei = nativeRes?.success ? decodeUint256OrZero(nativeRes.returnData) : 0n;

  const tokens: TokenBalanceEntry[] = opts.plan.tokens.map((t) => {
    const r = decoded[idx++];
    const ok = Boolean(r?.success && r.returnData && r.returnData.length >= 66);
    const val = ok ? decodeUint256OrZero(r!.returnData) : 0n;
    return {
      symbol: t.symbol,
      address: t.address,
      decimals: t.decimals,
      rawBalance: val.toString(),
      formatted: formatUnits(val, t.decimals),
      ok,
    };
  });

  const allowances: TokenAllowanceEntry[] = [];
  for (const t of opts.plan.tokens) {
    for (const s of opts.plan.spenders) {
      const r = decoded[idx++];
      const ok = Boolean(r?.success && r.returnData && r.returnData.length >= 66);
      const val = ok ? decodeUint256OrZero(r!.returnData) : 0n;
      allowances.push({
        symbol: t.symbol,
        tokenAddress: t.address,
        spenderLabel: s.label,
        spenderAddress: s.address,
        rawAllowance: val.toString(),
        formatted: formatUnits(val, t.decimals),
        ok,
      });
    }
  }

  return {
    chainId: opts.chainId,
    account: opts.account.toLowerCase(),
    nativeBalanceWei: nativeWei.toString(),
    nativeBalanceFormatted: formatUnits(nativeWei, 18),
    tokens,
    allowances,
    subcallCount: opts.plan.subcallCount,
    rpcRequestsUsed: 1,
  };
}

/**
 * Reads native BNB + BEP-20 token balances + optional spender allowances for ONE account
 * in 1 single `Multicall3.aggregate3` RTT through a Nym EIP-1193 provider.
 */
export async function readAccountPortfolioOverNym(
  provider: EIP1193Provider,
  opts: {
    chainId: number;
    account: `0x${string}`;
    tokens?: readonly Bep20TokenInfo[];
    spenders?: readonly SpenderInfo[];
    includeAllowances?: boolean;
  },
): Promise<AccountPortfolioResult> {
  const tokens = opts.tokens ?? BNB_STACK_TOKENS[opts.chainId] ?? [];
  const spenders = opts.includeAllowances ? (opts.spenders ?? BNB_COMMON_SPENDERS[opts.chainId] ?? []) : [];
  const plan = encodeSingleAccountMulticall3Portfolio({ account: opts.account, tokens, spenders });
  const rawResult = (await provider.request({
    method: 'eth_call',
    params: [{ to: plan.to, data: plan.data }, 'latest'],
  } as never)) as `0x${string}`;
  return decodeSingleAccountMulticall3Portfolio({
    chainId: opts.chainId,
    account: opts.account,
    rawResult,
    plan,
  });
}

/** Canonical PancakeSwap V2 Router on BSC Mainnet (56) for read-only quote verification over Nym. */
export const PANCAKESWAP_V2_ROUTER_BSC = '0x10ED43C718714eb63d5aA57B78B54704E256024E' as const;

const PANCAKE_V2_QUOTE_ABI = parseAbi([
  'function getAmountsOut(uint256 amountIn, address[] path) view returns (uint256[] amounts)',
]);

export interface PancakeQuoteResult {
  chainId: number;
  router: `0x${string}`;
  amountInWbnb: string;
  amountOutUsdt: string;
  rawAmountOut: string;
}

/**
 * Reads a live read-only PancakeSwap V2 `getAmountsOut(1 WBNB -> USDT)` quote on BSC Mainnet (56)
 * strictly through a Nym EIP-1193 provider (zero keys, zero swaps, pure eth_call).
 */
export async function readPancakeV2BnbUsdtQuoteOverNym(
  provider: EIP1193Provider,
  amountInWei: bigint = 1_000_000_000_000_000_000n,
): Promise<PancakeQuoteResult> {
  const wbnb = BNB_STACK_TOKENS[CHAIN_BSC]![0]!.address;
  const usdt = BNB_STACK_TOKENS[CHAIN_BSC]![1]!.address;
  const data = encodeFunctionData({
    abi: PANCAKE_V2_QUOTE_ABI,
    functionName: 'getAmountsOut',
    args: [amountInWei, [wbnb, usdt]],
  });
  const raw = (await provider.request({
    method: 'eth_call',
    params: [{ to: PANCAKESWAP_V2_ROUTER_BSC, data }, 'latest'],
  } as never)) as `0x${string}`;
  const amounts = decodeFunctionResult({
    abi: PANCAKE_V2_QUOTE_ABI,
    functionName: 'getAmountsOut',
    data: raw,
  }) as readonly bigint[];
  const out = amounts[1] ?? 0n;
  return {
    chainId: CHAIN_BSC,
    router: PANCAKESWAP_V2_ROUTER_BSC,
    amountInWbnb: formatUnits(amountInWei, 18),
    amountOutUsdt: Number(formatUnits(out, 18)).toFixed(2),
    rawAmountOut: out.toString(),
  };
}

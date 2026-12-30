import { keccak256, toHex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

export interface PublicJudgeDemoSlot {
  slot: number;
  label: string;
  address: `0x${string}`;
  privateKey: `0x${string}`;
}

/**
 * Deterministic, intentionally PUBLIC, zero-value BSC Testnet (Chain 97) demo accounts
 * so judges without a browser wallet or faucet funds can run a live 1-click Read -> Offline Sign
 * -> Isolated Broadcast transaction on Chain 97.
 *
 * SECURITY NOTICE: These keys are intentionally public and MUST NEVER hold real mainnet assets.
 * If slot 1 is depleted, the UI automatically rotates to slot 2, then slot 3, or falls back to
 * an ephemeral RAM burner wallet.
 */
const PUBLIC_TESTNET_SEEDS = [
  'deadrop-public-bsc-testnet-97-judge-demo-slot-1',
  'deadrop-public-bsc-testnet-97-judge-demo-slot-2',
  'deadrop-public-bsc-testnet-97-judge-demo-slot-3',
] as const;

export const PUBLIC_JUDGE_TESTNET_SLOTS: readonly PublicJudgeDemoSlot[] = PUBLIC_TESTNET_SEEDS.map((seed, idx) => {
  const privateKey = keccak256(toHex(seed));
  const acc = privateKeyToAccount(privateKey);
  return {
    slot: idx + 1,
    label: `Public Testnet-97 Judge Key #${idx + 1}`,
    address: acc.address,
    privateKey,
  };
});

/** Minimum balance (0.00005 tBNB) required for a 21,000-gas testnet demo transfer. */
export const MIN_JUDGE_DEMO_WEI = 50_000_000_000_000n;

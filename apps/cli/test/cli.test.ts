import { describe, expect, it } from 'vitest';
import { parseCliArgs, runCli } from '../src/cli.ts';

describe('@deadrop/cli', () => {
  it('parses probe, dual-check, verify-bypass, and benchmark flags cleanly', () => {
    expect(parseCliArgs(['probe', '--role', 'broadcast', '--chain', '5611', '--no-ws'])).toMatchObject({
      command: 'probe',
      role: 'broadcast',
      chainId: 5611,
      includeWs: false,
    });
    expect(parseCliArgs(['benchmark', '--runs', '20', '--retries', '3'])).toMatchObject({
      command: 'benchmark',
      runs: 20,
      maxRetries: 3,
    });
    expect(parseCliArgs(['verify-bypass', '--negative'])).toMatchObject({
      command: 'verify-bypass',
      negativeControl: true,
    });
  });

  it('negative bypass control catches deliberate direct TCP + UDP leak and exits 0 (CAUGHT_FAIL)', async () => {
    const code = await runCli(['verify-bypass', '--negative']);
    expect(code).toBe(0);
  });

  it('help prints cleanly and exits 0', async () => {
    const code = await runCli(['help']);
    expect(code).toBe(0);
  });
});

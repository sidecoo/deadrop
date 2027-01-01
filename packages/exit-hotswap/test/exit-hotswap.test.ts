import { describe, expect, it } from 'vitest';
import {
  checkExitDisjoint,
  ipv4Subnet24,
  runDualIsolatedLanes,
  runWithExitHotSwap,
  type HotSwapAttemptContext,
  type HotSwapAttemptOutcome,
  type HotSwapExitInfo,
} from '../src/index.ts';

const EXIT_US: HotSwapExitInfo = { ip: '152.53.82.11', subnet24: '152.53.82.0/24', nodeId: 2989, location: 'US', matchedDirectory: true };
const EXIT_UA: HotSwapExitInfo = { ip: '185.254.197.159', subnet24: '185.254.197.0/24', nodeId: 3484, location: 'UA', matchedDirectory: true };
const EXIT_FI: HotSwapExitInfo = { ip: '185.100.86.109', subnet24: '185.100.86.0/24', nodeId: 2927, location: 'FI', matchedDirectory: true };
const EXIT_NL: HotSwapExitInfo = { ip: '185.246.188.205', subnet24: '185.246.188.0/24', nodeId: 3116, location: 'NL', matchedDirectory: true };
const EXIT_DE: HotSwapExitInfo = { ip: '202.61.201.53', subnet24: '202.61.201.0/24', nodeId: 2233, location: 'DE', matchedDirectory: true };
const EXIT_BAD1: HotSwapExitInfo = { ip: '198.51.100.10', subnet24: '198.51.100.0/24', nodeId: 9001, location: 'XX', matchedDirectory: true };
const EXIT_BAD2: HotSwapExitInfo = { ip: '203.0.113.20', subnet24: '203.0.113.0/24', nodeId: 9002, location: 'YY', matchedDirectory: true };

describe('@deadrop/exit-hotswap', () => {
  it('computes IPv4 /24 subnets and rejects IP, /24, nodeId, and missing-nodeId collisions', () => {
    expect(ipv4Subnet24('152.53.82.11')).toBe('152.53.82.0/24');
    expect(ipv4Subnet24('not-an-ip')).toBeNull();

    expect(checkExitDisjoint(EXIT_US, [EXIT_FI]).ok).toBe(true);
    expect(checkExitDisjoint(EXIT_US, [EXIT_US]).ok).toBe(false);
    expect(
      checkExitDisjoint({ ip: '152.53.82.99', nodeId: 7777 }, [EXIT_US]).ok,
    ).toBe(false);
    expect(
      checkExitDisjoint({ ip: '99.99.99.1', nodeId: EXIT_US.nodeId }, [EXIT_US]).ok,
    ).toBe(false);
    expect(
      checkExitDisjoint({ ip: '99.99.99.1' }, [EXIT_US], { requireNodeId: true }).ok,
    ).toBe(false);
  });

  it('retries dead or non-forwarding exits up to 3 distinct exits and excludes failed IPs, /24s, and nodeIds', async () => {
    const seenContexts: HotSwapAttemptContext[] = [];
    const outcomes: Array<HotSwapAttemptOutcome<string>> = [
      { ok: false, exit: EXIT_BAD1, error: 'Query Refused (dead exit #1)' },
      { ok: true, exit: EXIT_BAD2, forwardingVerified: false, error: 'ready but forwarding probe timed out' },
      { ok: true, exit: EXIT_US, forwardingVerified: true, value: 'block#142534666', setupMs: 4200 },
    ];

    const res = await runWithExitHotSwap(async (ctx) => {
      seenContexts.push(ctx);
      return outcomes[ctx.attempt - 1]!;
    }, { maxAttempts: 3, laneLabel: 'Account A' });

    expect(res.ok).toBe(true);
    expect(res.attempts).toBe(3);
    expect(res.value).toBe('block#142534666');
    expect(res.exit?.nodeId).toBe(2989);
    expect(seenContexts[0]!.excludeExitIps).toEqual([]);
    expect(seenContexts[1]!.excludeExitIps).toEqual([EXIT_BAD1.ip]);
    expect(seenContexts[1]!.excludeNodeIds).toEqual([EXIT_BAD1.nodeId]);
    expect(seenContexts[2]!.excludeExitIps).toEqual([EXIT_BAD1.ip, EXIT_BAD2.ip]);
    expect(seenContexts[2]!.excludeSubnets24).toEqual([EXIT_BAD1.subnet24, EXIT_BAD2.subnet24]);
    expect(seenContexts[2]!.excludeNodeIds).toEqual([EXIT_BAD1.nodeId, EXIT_BAD2.nodeId]);
  });

  it('retries BOTH Account A and Account B independently up to 3 distinct exits', async () => {
    const aSeen: HotSwapAttemptContext[] = [];
    const bSeen: HotSwapAttemptContext[] = [];

    const res = await runDualIsolatedLanes<string>(
      async (ctx) => {
        aSeen.push(ctx);
        if (ctx.attempt === 1) return { ok: false, exit: EXIT_BAD1, error: 'Query Refused' };
        if (ctx.attempt === 2) return { ok: false, exit: EXIT_BAD2, error: 'operation timed out' };
        return { ok: true, exit: EXIT_US, value: 'acctA-ok', setupMs: 4800 };
      },
      async (ctx) => {
        bSeen.push(ctx);
        if (ctx.attempt === 1) return { ok: false, exit: EXIT_UA, error: 'all RPC endpoints failed' };
        return { ok: true, exit: EXIT_FI, value: 'acctB-ok', setupMs: 5100 };
      },
      { maxAttemptsPerLane: 3 },
    );

    expect(res.verdict).toBe('ISOLATED');
    expect(res.isolated).toBe(true);
    expect(res.distinctIp).toBe(true);
    expect(res.distinctSubnet24).toBe(true);
    expect(res.distinctNodeId).toBe(true);
    expect(res.laneA.ok).toBe(true);
    expect(res.laneA.attempts).toBe(3);
    expect(res.laneB.ok).toBe(true);
    expect(res.laneB.attempts).toBe(2);
    expect(aSeen[2]!.excludeNodeIds).toEqual([EXIT_BAD1.nodeId, EXIT_BAD2.nodeId]);
    expect(bSeen[1]!.excludeNodeIds).toEqual([EXIT_UA.nodeId]);
  });

  it('auto-rotates Lane B when both parallel lanes initially land on the same /24 subnet or nodeId', async () => {
    const sameSubnetAsUs: HotSwapExitInfo = {
      ip: '152.53.82.44',
      subnet24: '152.53.82.0/24',
      nodeId: 9999,
      location: 'US',
      matchedDirectory: true,
    };
    let bCalls = 0;

    const res = await runDualIsolatedLanes<string>(
      async () => ({ ok: true, exit: EXIT_US, value: 'A', setupMs: 4100 }),
      async (ctx) => {
        bCalls += 1;
        if (bCalls === 1) {
          return { ok: true, exit: sameSubnetAsUs, value: 'B-collided', setupMs: 4000 };
        }
        // On collision rotation, Lane A's exit must be excluded
        expect(ctx.excludeExitIps).toContain(EXIT_US.ip);
        expect(ctx.excludeNodeIds).toContain(EXIT_US.nodeId);
        return { ok: true, exit: EXIT_NL, value: 'B-rotated', setupMs: 4600 };
      },
      { maxAttemptsPerLane: 3, collisionRetries: 2 },
    );

    expect(res.verdict).toBe('ISOLATED');
    expect(res.collisionRotations).toBe(1);
    expect(res.laneA.exit?.nodeId).toBe(EXIT_US.nodeId);
    expect(res.laneB.exit?.nodeId).toBe(EXIT_NL.nodeId);
    expect(res.laneB.value).toBe('B-rotated');
  });

  it('fails closed honestly when a lane exhausts all 3 exits (never fabricates success)', async () => {
    const res = await runDualIsolatedLanes<string>(
      async (ctx) => ({ ok: false, exit: [EXIT_BAD1, EXIT_BAD2, EXIT_DE][ctx.attempt - 1], error: `dead exit #${ctx.attempt}` }),
      async () => ({ ok: true, exit: EXIT_FI, value: 'B-ok', setupMs: 3900 }),
      { maxAttemptsPerLane: 3 },
    );

    expect(res.verdict).toBe('INCOMPLETE');
    expect(res.isolated).toBe(false);
    expect(res.laneA.ok).toBe(false);
    expect(res.laneA.attempts).toBe(3);
    expect(res.laneA.attemptsLog).toHaveLength(3);
    expect(res.laneA.error).toContain('dead exit #3');
    expect(res.laneB.ok).toBe(true);
  });
});

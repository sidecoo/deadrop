import { ExitIsolationViolation } from './errors.ts';

export interface NymDescribedNodeRaw {
  node_id: number;
  description?: {
    last_polled?: string;
    host_information?: {
      ip_address?: string[];
      hostname?: string | null;
      keys?: { ed25519?: string };
    };
    declared_role?: {
      mixnode?: boolean;
      entry?: boolean;
      exit_ipr?: boolean;
      exit_nr?: boolean;
    };
    auxiliary_details?: {
      location?: string | null;
    };
    ip_packet_router?: {
      address?: string | null;
    } | null;
    mixnet_websockets?: {
      ws_port?: number | null;
      wss_port?: number | null;
    } | null;
  };
}

export interface ExitIdentity {
  ip: string;
  subnet24: string | null;
  nodeId?: number;
  hostname?: string;
  location?: string;
  ed25519?: string;
  iprAddress?: string;
  matchedDirectory: boolean;
}

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

/** Returns canonical `/24` subnet prefix for an IPv4 address (e.g. `38.45.82.0/24`), or null for non-IPv4. */
export function ipv4Subnet24(ip: string): string | null {
  const m = IPV4_RE.exec(ip.trim());
  if (!m) return null;
  const parts = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (parts.some((n) => n < 0 || n > 255)) return null;
  return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
}

/** Attributes an observed exit IP against `validator.nymtech.net/api/v1/nym-nodes/described`. */
export function attributeExitNode(exitIp: string, nodes: readonly NymDescribedNodeRaw[]): ExitIdentity {
  const ip = exitIp.trim();
  const subnet24 = ipv4Subnet24(ip);
  const found = nodes.find(
    (n) =>
      n.description?.declared_role?.exit_ipr === true &&
      (n.description?.host_information?.ip_address ?? []).includes(ip),
  );
  if (!found) {
    return { ip, subnet24, matchedDirectory: false };
  }
  return {
    ip,
    subnet24,
    nodeId: found.node_id,
    hostname: found.description?.host_information?.hostname ?? undefined,
    location: found.description?.auxiliary_details?.location ?? undefined,
    ed25519: found.description?.host_information?.keys?.ed25519 ?? undefined,
    iprAddress: found.description?.ip_packet_router?.address ?? undefined,
    matchedDirectory: true,
  };
}

/**
 * Enforces strong cross-context exit isolation:
 * refuses if the current context shares an exact IP, an IPv4 `/24` subnet, OR a Nym `node_id`
 * with any peer context exit.
 *
 * When `opts.requireNodeId` is `true` (default in strict proxy/worker isolation), missing Nym
 * validator directory attribution (`matchedDirectory === false` or `nodeId === undefined`) fails
 * closed with `missing-node-id` rather than skipping `node_id` comparison.
 */
export function assertExitIsolated(
  current: ExitIdentity,
  peers: readonly ExitIdentity[],
  opts?: { requireNodeId?: boolean },
): void {
  const curIp = current.ip.trim();
  const curSub = current.subnet24 ?? ipv4Subnet24(curIp);
  if (opts?.requireNodeId && (!current.matchedDirectory || current.nodeId === undefined)) {
    throw new ExitIsolationViolation(
      'missing-node-id',
      `exit ${curIp} lacks verified Nym validator node_id attribution; refusing fail-open startup`,
    );
  }
  for (const peer of peers) {
    const peerIp = peer.ip.trim();
    if (curIp === peerIp) {
      throw new ExitIsolationViolation('same-ip', `exit IP ${curIp} collides with peer context exit`);
    }
    const peerSub = peer.subnet24 ?? ipv4Subnet24(peerIp);
    if (curSub && peerSub && curSub === peerSub) {
      throw new ExitIsolationViolation(
        'same-subnet24',
        `exit ${curIp} (${curSub}) shares /24 subnet with peer exit ${peerIp}`,
      );
    }
    if (opts?.requireNodeId && peer.nodeId === undefined) {
      throw new ExitIsolationViolation(
        'missing-node-id',
        `peer exit ${peerIp} lacks verified Nym validator node_id attribution; refusing fail-open comparison`,
      );
    }
    if (current.nodeId !== undefined && peer.nodeId !== undefined && current.nodeId === peer.nodeId) {
      throw new ExitIsolationViolation(
        'same-node-id',
        `exit node_id #${current.nodeId} (${curIp}) collides with peer context exit node #${peer.nodeId}`,
      );
    }
  }
}

/**
 * Extracts topology-verified WSS-enabled Nym Entry Gateway hostnames and IP addresses
 * (port 9001) for pinning the Node-side egress guard.
 */
export function extractVerifiedEntryGateways(nodes: readonly NymDescribedNodeRaw[]): string[] {
  const hosts = new Set<string>();
  for (const n of nodes) {
    if (n.description?.declared_role?.entry !== true) continue;
    const wssPort = n.description?.mixnet_websockets?.wss_port;
    if (wssPort !== 9001 && wssPort !== 9000) continue;
    const hostname = n.description?.host_information?.hostname?.trim().toLowerCase();
    if (hostname) hosts.add(hostname);
    for (const ip of n.description?.host_information?.ip_address ?? []) {
      const clean = ip.trim().toLowerCase();
      if (clean) hosts.add(clean);
    }
  }
  return [...hosts];
}

/**
 * Picks an alternative IPR exit address outside the excluded IPs, `/24` subnets, and `node_id`s.
 * When `exclude.preferNodeIds` is provided (e.g. active high-performance `ExitGateway` nodes from
 * `/api/v1/unstable/nym-nodes/skimmed`), prefers those active exits first and falls back to the
 * full described IPR pool only if none remain.
 */
export function selectAlternativeIpr(
  nodes: readonly NymDescribedNodeRaw[],
  exclude: {
    ips?: readonly string[];
    nodeIds?: readonly number[];
    preferNodeIds?: ReadonlySet<number> | readonly number[];
  } = {},
): { nodeId: number; iprAddress: string; ip: string; hostname?: string } | null {
  const badIps = new Set((exclude.ips ?? []).map((s) => s.trim()));
  const badSubnets = new Set((exclude.ips ?? []).map((s) => ipv4Subnet24(s)).filter((s): s is string => s !== null));
  const badNodes = new Set(exclude.nodeIds ?? []);
  const preferSet =
    exclude.preferNodeIds instanceof Set
      ? exclude.preferNodeIds
      : Array.isArray(exclude.preferNodeIds)
        ? new Set(exclude.preferNodeIds)
        : undefined;

  const preferredCandidates: Array<{ nodeId: number; iprAddress: string; ip: string; hostname?: string }> = [];
  const fallbackCandidates: Array<{ nodeId: number; iprAddress: string; ip: string; hostname?: string }> = [];
  for (const n of nodes) {
    if (n.description?.declared_role?.exit_ipr !== true) continue;
    if (badNodes.has(n.node_id)) continue;
    const iprAddress = n.description?.ip_packet_router?.address?.trim();
    if (!iprAddress) continue;
    const ips = n.description?.host_information?.ip_address ?? [];
    const ipv4 = ips.find((x) => IPV4_RE.test(x.trim()));
    if (!ipv4) continue;
    const sub = ipv4Subnet24(ipv4);
    if (badIps.has(ipv4) || (sub && badSubnets.has(sub))) continue;
    const entry = {
      nodeId: n.node_id,
      iprAddress,
      ip: ipv4,
      hostname: n.description?.host_information?.hostname ?? undefined,
    };
    if (preferSet && preferSet.has(n.node_id)) {
      preferredCandidates.push(entry);
    } else {
      fallbackCandidates.push(entry);
    }
  }
  const pool = preferredCandidates.length > 0 ? preferredCandidates : fallbackCandidates;
  if (pool.length === 0) return null;
  const buf = new Uint32Array(1);
  globalThis.crypto.getRandomValues(buf);
  return pool[buf[0]! % pool.length]!;
}

/**
 * Bounded rejection-sampled exponential (Poisson inter-arrival) delay for decorrelating
 * transaction broadcast timing from preceding sync/read activity (aligned with Nym `nym-swizzle`).
 * Use strictly before broadcast submission — never globally on bulk RPC reads.
 */
export function sampleBroadcastDelayMs(opts: { meanMs?: number; minMs?: number; maxMs?: number } = {}): number {
  const meanMs = opts.meanMs ?? 600;
  const minMs = opts.minMs ?? 150;
  const maxMs = opts.maxMs ?? 2500;
  if (maxMs <= minMs) return minMs;
  const buf = new Uint32Array(1);
  for (let attempt = 0; attempt < 32; attempt++) {
    globalThis.crypto.getRandomValues(buf);
    const u = Math.max(1e-6, (buf[0]! + 1) / 4294967297);
    const sample = Math.round(-Math.log(u) * meanMs);
    if (sample >= minMs && sample <= maxMs) return sample;
  }
  return minMs + Math.round((maxMs - minMs) / 2);
}

export async function waitBroadcastDelay(opts?: { meanMs?: number; minMs?: number; maxMs?: number }): Promise<number> {
  const ms = sampleBroadcastDelayMs(opts);
  await new Promise<void>((resolve) => setTimeout(resolve, ms));
  return ms;
}

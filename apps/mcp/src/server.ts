import { recoverTransactionAddress, type TransactionSerialized } from 'viem';
import {
  CHAIN_BSC,
  CHAIN_OPBNB,
  DEFAULT_PAD_BYTES,
  assertExitIsolated,
  defaultDohForRole,
  defaultRpcUrlsForRole,
  evaluateStrictLinkagePolicy,
  executeDecoyRead,
  generateLocalRingSalt,
  getEpochIndex,
  inspectRpcAccountLinkage,
  padJsonRpcBody,
  type ExitIdentity,
} from '../../../packages/nym-transport/src/index.ts';
import { SubprocessNymProxyRouter, type LaneSnapshot, type ProxyRouterBackend } from '../../cli/src/proxy.ts';

export const MCP_PROTOCOL_VERSION = '2025-03-26';
export const MCP_SERVER_INFO = {
  name: '@deadrop/mcp',
  version: '0.2.0',
};

const ALLOWED_READ_CHAINS = new Set([97, 5611, 56, 204]);
const ALLOWED_BROADCAST_CHAINS = new Set([97, 5611]);
const ETH_ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
const HEX_DATA_RE = /^0x([0-9a-fA-F]{2})*$/;
const FORBIDDEN_SECRET_KEYS = new Set([
  'privatekey',
  'private_key',
  'pk',
  'mnemonic',
  'seedphrase',
  'seed_phrase',
  'secretkey',
  'secret_key',
  'walletsecret',
]);

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export const DEADROP_MCP_TOOLS: readonly McpToolDefinition[] = [
  {
    name: 'deadrop_read_balance',
    description:
      'Reads native BNB/tBNB balance and optional nonce strictly through an account-isolated Read Nym context (Quad9 9.9.9.10 + Read RPC operator + 2048B padding; optional experimental decoy ring via kAnon). Never shares a tunnel with Broadcast.',
    inputSchema: {
      type: 'object',
      properties: {
        address: { type: 'string', description: '0x-prefixed 20-byte EVM address to query' },
        chainId: { type: 'number', enum: [97, 5611, 56, 204], default: 97 },
        includeNonce: { type: 'boolean', default: false },
        kAnon: { type: 'number', minimum: 0, maximum: 32, default: 0 },
      },
      required: ['address'],
      additionalProperties: false,
    },
  },
  {
    name: 'deadrop_read_contract',
    description:
      'Executes a read-only eth_call strictly through an account-partitioned Read Nym context. Allows verified single-account Multicall3 BEP-20 reads while hard-refusing cross-account Multicall3 aggregation in strict mode; never accepts private keys.',
    inputSchema: {
      type: 'object',
      properties: {
        to: { type: 'string', description: 'Target contract 0x address' },
        data: { type: 'string', description: '0x-prefixed ABI-encoded calldata (minimum 4-byte selector)' },
        chainId: { type: 'number', enum: [97, 5611, 56, 204], default: 97 },
        blockTag: { type: 'string', enum: ['latest', 'safe', 'finalized'], default: 'latest' },
      },
      required: ['to', 'data'],
      additionalProperties: false,
    },
  },
  {
    name: 'deadrop_broadcast_raw_tx',
    description:
      'Broadcasts an already offline-signed raw transaction (0x...) strictly through a sender-isolated Broadcast Nym context (AdGuard 94.140.14.140 + distinct Broadcast RPC operator + bounded Poisson delay + distinct /24 & node_id). Holds zero private keys; BSC mainnet (56) is read-only.',
    inputSchema: {
      type: 'object',
      properties: {
        rawTx: { type: 'string', description: '0x-prefixed RLP-encoded signed raw transaction' },
        chainId: { type: 'number', enum: [97, 5611], default: 97 },
        waitForReceipt: { type: 'boolean', default: false },
      },
      required: ['rawTx'],
      additionalProperties: false,
    },
  },
  {
    name: 'deadrop_audit_routing',
    description:
      'Returns live dual-channel routing telemetry: active Read vs Broadcast lanes, DoH operators, RPC operators, padding bucket size, and request counts.',
    inputSchema: {
      type: 'object',
      properties: {
        chainId: { type: 'number', enum: [97, 5611, 56, 204], default: 97 },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'deadrop_verify_isolation',
    description:
      'Structurally verifies 5-dimension Read vs Broadcast isolation invariants (distinct exit IP, distinct /24 subnet, distinct Nym node_id when present, distinct DoH operators, distinct RPC operators).',
    inputSchema: {
      type: 'object',
      properties: {
        chainId: { type: 'number', enum: [97, 5611], default: 97 },
        readExit: {
          type: 'object',
          properties: {
            ip: { type: 'string' },
            subnet24: { type: 'string' },
            nodeId: { type: 'number' },
            matchedDirectory: { type: 'boolean' },
          },
          required: ['ip', 'subnet24'],
        },
        broadcastExit: {
          type: 'object',
          properties: {
            ip: { type: 'string' },
            subnet24: { type: 'string' },
            nodeId: { type: 'number' },
            matchedDirectory: { type: 'boolean' },
          },
          required: ['ip', 'subnet24'],
        },
      },
      additionalProperties: false,
    },
  },
];

export interface DeadropMcpOptions {
  defaultChainId?: number;
  padBytes?: number;
  strict?: boolean;
  epoch?: number;
  ringSalt?: string;
  decoyPool?: readonly string[];
  maxReadLanes?: number;
  maxBroadcastLanes?: number;
  router?: ProxyRouterBackend;
}

export interface JsonRpcMessage {
  jsonrpc: '2.0';
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

function rejectSecretArgs(args: Record<string, unknown>): void {
  for (const key of Object.keys(args)) {
    if (FORBIDDEN_SECRET_KEYS.has(key.toLowerCase())) {
      throw new Error(`Zero-key invariant violation: parameter "${key}" is forbidden in @deadrop/mcp`);
    }
  }
}

function formatToolResult(payload: unknown, isError = false) {
  return {
    content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
    isError,
  };
}

async function tryRecoverSender(rawTx: string): Promise<string | undefined> {
  try {
    const addr = await recoverTransactionAddress({ serializedTransaction: rawTx as TransactionSerialized });
    return addr.toLowerCase();
  } catch {
    return undefined;
  }
}

/**
 * Zero-key, dual-channel isolated MCP server enforcing Deadrop's 5-dimension Read/Broadcast split
 * for AI agents on BNB Smart Chain (97 / 56 read-only) and opBNB (5611).
 */
export class DeadropMcpServer {
  readonly #defaultChainId: number;
  readonly #padBytes: number;
  readonly #strict: boolean;
  readonly #epoch?: number;
  readonly #ringSalt: string;
  readonly #decoyPool?: readonly string[];
  readonly #maxReadLanes: number;
  readonly #maxBroadcastLanes: number;
  readonly #router: ProxyRouterBackend;
  readonly #readAccountLanes = new Map<string, string>();
  readonly #broadcastAccountLanes = new Map<string, string>();
  readonly #counts = { readCalls: 0, broadcastCalls: 0, decoyQueries: 0, blockedCalls: 0 };

  constructor(opts: DeadropMcpOptions = {}) {
    this.#defaultChainId = opts.defaultChainId ?? 97;
    this.#padBytes = opts.padBytes ?? DEFAULT_PAD_BYTES;
    this.#strict = opts.strict ?? true;
    this.#epoch = opts.epoch;
    this.#ringSalt = opts.ringSalt ?? generateLocalRingSalt();
    this.#decoyPool = opts.decoyPool;
    this.#maxReadLanes = Math.max(1, opts.maxReadLanes ?? 4);
    this.#maxBroadcastLanes = Math.max(1, opts.maxBroadcastLanes ?? 4);
    this.#router = opts.router ?? new SubprocessNymProxyRouter({ padBytes: this.#padBytes });
  }

  #resolveReadLane(account?: string): { laneId: string; pinnedAccount?: string } {
    if (!account) return { laneId: 'read:mcp-global' };
    const norm = account.toLowerCase();
    const existing = this.#readAccountLanes.get(norm);
    if (existing) return { laneId: existing, pinnedAccount: norm };
    if (this.#readAccountLanes.size >= this.#maxReadLanes) {
      throw new Error(`Maximum isolated MCP Read lanes (${this.#maxReadLanes}) reached; refusing unbounded lane creation`);
    }
    const laneId = `read:mcp-acct-${this.#readAccountLanes.size + 1}-${norm.slice(2, 10)}`;
    this.#readAccountLanes.set(norm, laneId);
    return { laneId, pinnedAccount: norm };
  }

  #resolveBroadcastLane(sender?: string): { laneId: string; pinnedAccount?: string } {
    if (!sender) return { laneId: 'broadcast:mcp-primary' };
    const norm = sender.toLowerCase();
    const existing = this.#broadcastAccountLanes.get(norm);
    if (existing) return { laneId: existing, pinnedAccount: norm };
    if (this.#broadcastAccountLanes.size >= this.#maxBroadcastLanes) {
      throw new Error(`Maximum isolated MCP Broadcast lanes (${this.#maxBroadcastLanes}) reached`);
    }
    const laneId = `broadcast:mcp-acct-${this.#broadcastAccountLanes.size + 1}-${norm.slice(2, 10)}`;
    this.#broadcastAccountLanes.set(norm, laneId);
    return { laneId, pinnedAccount: norm };
  }

  async #dispatchPadded(opts: {
    role: 'read' | 'broadcast';
    laneId: string;
    pinnedAccount?: string;
    chainId: number;
    method: string;
    params: unknown[];
  }): Promise<unknown> {
    const rawBody = JSON.stringify({ jsonrpc: '2.0', id: 1, method: opts.method, params: opts.params });
    const paddedBody = this.#padBytes >= 64 ? padJsonRpcBody(rawBody, this.#padBytes) : rawBody;
    return this.#router.dispatch({
      ...opts,
      paddedBody,
      padBytes: this.#padBytes,
    });
  }

  async callTool(name: string, rawArgs: Record<string, unknown> = {}) {
    try {
      rejectSecretArgs(rawArgs);
    } catch (e) {
      this.#counts.blockedCalls += 1;
      return formatToolResult({ ok: false, error: (e as Error).message }, true);
    }

    if (name === 'deadrop_read_balance') {
      const address = String(rawArgs.address ?? '');
      if (!ETH_ADDR_RE.test(address)) {
        this.#counts.blockedCalls += 1;
        return formatToolResult({ ok: false, error: 'Invalid 0x address' }, true);
      }
      const chainId = Number(rawArgs.chainId ?? this.#defaultChainId);
      if (!ALLOWED_READ_CHAINS.has(chainId)) {
        this.#counts.blockedCalls += 1;
        return formatToolResult({ ok: false, error: `Unsupported read chainId: ${chainId}` }, true);
      }
      const includeNonce = Boolean(rawArgs.includeNonce ?? false);
      const kAnon = rawArgs.kAnon !== undefined ? Number(rawArgs.kAnon) : 0;
      if (!Number.isInteger(kAnon) || (kAnon !== 0 && (kAnon < 2 || kAnon > 32))) {
        this.#counts.blockedCalls += 1;
        return formatToolResult({ ok: false, error: `Invalid kAnon value: ${kAnon}` }, true);
      }

      let lane: { laneId: string; pinnedAccount?: string };
      try {
        lane = this.#resolveReadLane(address);
      } catch (e) {
        this.#counts.blockedCalls += 1;
        return formatToolResult({ ok: false, error: (e as Error).message }, true);
      }

      this.#counts.readCalls += 1;
      const readField = async (method: 'eth_getBalance' | 'eth_getTransactionCount'): Promise<string> => {
        if (kAnon >= 2) {
          const outcome = await executeDecoyRead({
            chainId,
            targetAddress: address,
            k: kAnon,
            epoch: this.#epoch ?? getEpochIndex(),
            salt: this.#ringSalt,
            decoyPool: this.#decoyPool,
            fetchAddress: async (addr) =>
              String(
                await this.#dispatchPadded({
                  role: 'read',
                  laneId: lane.laneId,
                  pinnedAccount: lane.pinnedAccount,
                  chainId,
                  method,
                  params: [addr, 'latest'],
                }),
              ),
          });
          this.#counts.decoyQueries += outcome.ringSize - 1;
          return outcome.result;
        }
        return String(
          await this.#dispatchPadded({
            role: 'read',
            laneId: lane.laneId,
            pinnedAccount: lane.pinnedAccount,
            chainId,
            method,
            params: [address, 'latest'],
          }),
        );
      };

      try {
        const balanceHex = await readField('eth_getBalance');
        const nonceHex = includeNonce ? await readField('eth_getTransactionCount') : undefined;
        return formatToolResult({
          ok: true,
          channel: 'read',
          laneId: lane.laneId,
          chainId,
          address: address.toLowerCase(),
          balanceHex,
          balanceWei: BigInt(balanceHex).toString(),
          ...(nonceHex !== undefined ? { nonceHex, nonce: parseInt(nonceHex, 16) } : {}),
          kAnon,
          padBytes: this.#padBytes,
          dohOperator: defaultDohForRole('read').operator,
          rpcOperator: defaultRpcUrlsForRole(chainId, 'read')[0]
            ? new URL(defaultRpcUrlsForRole(chainId, 'read')[0]!).hostname
            : '',
        });
      } catch (e) {
        return formatToolResult({ ok: false, error: String((e as Error)?.message ?? e) }, true);
      }
    }

    if (name === 'deadrop_read_contract') {
      const to = String(rawArgs.to ?? '');
      const data = String(rawArgs.data ?? '');
      const chainId = Number(rawArgs.chainId ?? this.#defaultChainId);
      const blockTag = String(rawArgs.blockTag ?? 'latest');
      if (!ALLOWED_READ_CHAINS.has(chainId)) {
        this.#counts.blockedCalls += 1;
        return formatToolResult({ ok: false, error: `Unsupported read chainId: ${chainId}` }, true);
      }
      if (!ETH_ADDR_RE.test(to)) {
        this.#counts.blockedCalls += 1;
        return formatToolResult({ ok: false, error: 'Invalid target contract address' }, true);
      }
      if (!HEX_DATA_RE.test(data) || data.length < 10) {
        this.#counts.blockedCalls += 1;
        return formatToolResult({ ok: false, error: 'Calldata must be 0x-hex with at least a 4-byte selector' }, true);
      }
      if (!['latest', 'safe', 'finalized'].includes(blockTag)) {
        this.#counts.blockedCalls += 1;
        return formatToolResult({ ok: false, error: 'blockTag must be latest, safe, or finalized' }, true);
      }
      const inspection = inspectRpcAccountLinkage('eth_call', [{ to, data }, blockTag]);
      if (this.#strict) {
        const verdict = evaluateStrictLinkagePolicy([{ method: 'eth_call', params: [{ to, data }, blockTag] }]);
        if (!verdict.allowed) {
          this.#counts.blockedCalls += 1;
          return formatToolResult({ ok: false, blocked: true, code: verdict.code, error: verdict.reason }, true);
        }
      }
      let lane: { laneId: string; pinnedAccount?: string };
      try {
        lane = this.#resolveReadLane(inspection.accounts[0]);
      } catch (e) {
        this.#counts.blockedCalls += 1;
        return formatToolResult({ ok: false, error: (e as Error).message }, true);
      }
      this.#counts.readCalls += 1;
      try {
        const result = await this.#dispatchPadded({
          role: 'read',
          laneId: lane.laneId,
          pinnedAccount: lane.pinnedAccount,
          chainId,
          method: 'eth_call',
          params: [{ to, data }, blockTag],
        });
        return formatToolResult({
          ok: true,
          channel: 'read',
          laneId: lane.laneId,
          chainId,
          to: to.toLowerCase(),
          result,
          padBytes: this.#padBytes,
          dohOperator: defaultDohForRole('read').operator,
        });
      } catch (e) {
        return formatToolResult({ ok: false, error: String((e as Error)?.message ?? e) }, true);
      }
    }

    if (name === 'deadrop_broadcast_raw_tx') {
      const rawTx = String(rawArgs.rawTx ?? '');
      const chainId = Number(rawArgs.chainId ?? this.#defaultChainId);
      const waitForReceipt = Boolean(rawArgs.waitForReceipt ?? false);
      if (chainId === CHAIN_BSC || chainId === CHAIN_OPBNB || !ALLOWED_BROADCAST_CHAINS.has(chainId)) {
        this.#counts.blockedCalls += 1;
        return formatToolResult(
          { ok: false, error: `Broadcast refused on chainId ${chainId} (BSC Mainnet 56 & opBNB Mainnet 204 are read-only; allowed: 97, 5611)` },
          true,
        );
      }
      if (!HEX_DATA_RE.test(rawTx) || rawTx.length < 20) {
        this.#counts.blockedCalls += 1;
        return formatToolResult({ ok: false, error: 'rawTx must be a valid 0x-prefixed signed transaction hex' }, true);
      }
      const recoveredSender = await tryRecoverSender(rawTx);
      let bcastLane: { laneId: string; pinnedAccount?: string };
      try {
        bcastLane = this.#resolveBroadcastLane(recoveredSender);
      } catch (e) {
        this.#counts.blockedCalls += 1;
        return formatToolResult({ ok: false, error: (e as Error).message }, true);
      }
      this.#counts.broadcastCalls += 1;
      try {
        const txHash = String(
          await this.#dispatchPadded({
            role: 'broadcast',
            laneId: bcastLane.laneId,
            pinnedAccount: bcastLane.pinnedAccount,
            chainId,
            method: 'eth_sendRawTransaction',
            params: [rawTx],
          }),
        );
        let receipt: unknown = null;
        if (waitForReceipt) {
          for (let i = 0; i < 20; i++) {
            receipt = await this.#dispatchPadded({
              role: 'broadcast',
              laneId: bcastLane.laneId,
              pinnedAccount: bcastLane.pinnedAccount,
              chainId,
              method: 'eth_getTransactionReceipt',
              params: [txHash],
            });
            if (receipt) break;
            await new Promise((r) => setTimeout(r, 1500));
          }
        }
        return formatToolResult({
          ok: true,
          channel: 'broadcast',
          laneId: bcastLane.laneId,
          chainId,
          txHash,
          receipt,
          padBytes: this.#padBytes,
          dohOperator: defaultDohForRole('broadcast').operator,
          rpcOperator: defaultRpcUrlsForRole(chainId, 'broadcast')[0]
            ? new URL(defaultRpcUrlsForRole(chainId, 'broadcast')[0]!).hostname
            : '',
        });
      } catch (e) {
        return formatToolResult({ ok: false, error: String((e as Error)?.message ?? e) }, true);
      }
    }

    if (name === 'deadrop_audit_routing') {
      const chainId = Number(rawArgs.chainId ?? this.#defaultChainId);
      const lanes: LaneSnapshot[] = this.#router.listLanes();
      const readRpc = defaultRpcUrlsForRole(chainId, 'read')[0] ?? '';
      const bcastRpc = defaultRpcUrlsForRole(chainId, 'broadcast')[0] ?? '';
      return formatToolResult({
        ok: true,
        server: MCP_SERVER_INFO,
        zeroKeyInvariant: true,
        strictMode: this.#strict,
        padBytes: this.#padBytes,
        chainId,
        defaults: {
          readDoh: defaultDohForRole('read').operator,
          broadcastDoh: defaultDohForRole('broadcast').operator,
          readRpcOperator: readRpc ? new URL(readRpc).hostname : '',
          broadcastRpcOperator: bcastRpc ? new URL(bcastRpc).hostname : '',
        },
        counts: { ...this.#counts },
        lanes,
      });
    }

    if (name === 'deadrop_verify_isolation') {
      const chainId = Number(rawArgs.chainId ?? this.#defaultChainId);
      const lanes = this.#router.listLanes();
      const readLane = lanes.find((l) => l.role === 'read');
      const bcastLane = lanes.find((l) => l.role === 'broadcast');
      const readExit = (rawArgs.readExit as ExitIdentity | undefined) ?? readLane?.exit;
      const broadcastExit = (rawArgs.broadcastExit as ExitIdentity | undefined) ?? bcastLane?.exit;

      const readDoh = defaultDohForRole('read').operator;
      const broadcastDoh = defaultDohForRole('broadcast').operator;
      const readRpc = defaultRpcUrlsForRole(chainId, 'read')[0] ?? '';
      const bcastRpc = defaultRpcUrlsForRole(chainId, 'broadcast')[0] ?? '';
      const distinctDohOperators = readDoh !== broadcastDoh;
      const distinctRpcOperators = Boolean(readRpc && bcastRpc && new URL(readRpc).hostname !== new URL(bcastRpc).hostname);

      if (!readExit || !broadcastExit) {
        return formatToolResult(
          {
            ok: false,
            error: 'Both readExit and broadcastExit identities are required (either active lanes or explicit inputs)',
            distinctDohOperators,
            distinctRpcOperators,
          },
          true,
        );
      }

      try {
        assertExitIsolated(broadcastExit, [readExit]);
        const bothHaveNodeIds = readExit.nodeId !== undefined && broadcastExit.nodeId !== undefined;
        return formatToolResult({
          ok: true,
          isolated: true,
          distinctIp: readExit.ip !== broadcastExit.ip,
          distinctSubnet24: readExit.subnet24 !== broadcastExit.subnet24,
          distinctNodeId: bothHaveNodeIds ? readExit.nodeId !== broadcastExit.nodeId : null,
          distinctDohOperators,
          distinctRpcOperators,
          readExit,
          broadcastExit,
        });
      } catch (e) {
        return formatToolResult(
          {
            ok: false,
            isolated: false,
            error: String((e as Error)?.message ?? e),
            distinctDohOperators,
            distinctRpcOperators,
            readExit,
            broadcastExit,
          },
          true,
        );
      }
    }

    return formatToolResult({ ok: false, error: `Unknown tool: ${name}` }, true);
  }

  /** Handles a single MCP JSON-RPC 2.0 request message and returns a response (or null for notifications). */
  async handleMessage(msg: JsonRpcMessage): Promise<Record<string, unknown> | null> {
    const id = msg.id ?? null;
    if (!msg.method) {
      return { jsonrpc: '2.0', id, error: { code: -32600, message: 'Invalid MCP request' } };
    }
    if (msg.method === 'notifications/initialized' || msg.method.startsWith('notifications/')) {
      return null;
    }
    if (msg.method === 'ping') {
      return { jsonrpc: '2.0', id, result: {} };
    }
    if (msg.method === 'initialize') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: { tools: { listChanged: false } },
          serverInfo: MCP_SERVER_INFO,
        },
      };
    }
    if (msg.method === 'tools/list') {
      return {
        jsonrpc: '2.0',
        id,
        result: { tools: DEADROP_MCP_TOOLS },
      };
    }
    if (msg.method === 'tools/call') {
      const toolName = String(msg.params?.name ?? '');
      const toolArgs = (msg.params?.arguments ?? {}) as Record<string, unknown>;
      const result = await this.callTool(toolName, toolArgs);
      return { jsonrpc: '2.0', id, result };
    }
    return {
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${msg.method}` },
    };
  }

  async close(): Promise<void> {
    await this.#router.close();
  }
}

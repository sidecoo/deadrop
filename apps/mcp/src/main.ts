#!/usr/bin/env node
import { createInterface } from 'node:readline';
import { DeadropMcpServer, type JsonRpcMessage } from './server.ts';

const chainId = Number(process.env.DEADROP_CHAIN_ID ?? 97);
const padBytes = Number(process.env.DEADROP_PAD_BYTES ?? 2048);
const strict = process.env.DEADROP_STRICT !== '0';

const server = new DeadropMcpServer({
  defaultChainId: chainId,
  padBytes,
  strict,
});

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  void (async () => {
    let msg: JsonRpcMessage;
    try {
      msg = JSON.parse(trimmed) as JsonRpcMessage;
    } catch {
      process.stdout.write(
        JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n',
      );
      return;
    }
    const resp = await server.handleMessage(msg);
    if (resp) {
      process.stdout.write(JSON.stringify(resp) + '\n');
    }
  })();
});

const shutdown = () => {
  void server.close().finally(() => process.exit(0));
};
process.once('SIGINT', shutdown);
process.once('SIGTERM', shutdown);

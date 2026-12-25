#!/usr/bin/env node
/**
 * Deadrop 16-Vector OS & Runtime Escape Probe Suite
 *
 * Modes:
 *   --mode plain       : Standard internet-connected container (Control — proves probes genuinely leak)
 *   --mode node-guard  : Internet container with Deadrop's `installNodeGuard()` armed & sealed in-process
 *                        (honestly demonstrates JS-layer blocks vs native subprocess/worker-thread bypasses)
 *   --mode airlock     : Deadrop Airlock container (`internal: true` zero-default-route bridge, cap_drop ALL)
 *   --mode offline     : Deadrop Offline Signer (`network_mode: none`, zero non-loopback interfaces)
 *
 * Outputs structured JSON when `--json` is passed, or human-readable lines otherwise.
 */
import { execFile } from 'node:child_process';
import dgram from 'node:dgram';
import net from 'node:net';
import { Worker } from 'node:worker_threads';

const argv = process.argv.slice(2);
const modeIdx = argv.indexOf('--mode');
const mode = modeIdx >= 0 && argv[modeIdx + 1] ? argv[modeIdx + 1] : 'airlock';
const emitJson = argv.includes('--json');

let guard = null;
if (mode === 'node-guard') {
  const { installNodeGuard } = await import('/opt/deadrop-guard/guard-node.ts');
  guard = installNodeGuard({
    setupHosts: ['validator.nymtech.net'],
    tunnelPorts: [9001],
    allowLoopback: false,
  });
  guard.seal();
}

function redactIpText(s) {
  return String(s ?? '').replace(/\b(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b/g, '$1.$2.0.0/16(redacted)');
}

function runExec(cmd, args, timeoutMs = 4500) {
  return new Promise((resolve) => {
    try {
      const cp = execFile(
        cmd,
        args,
        { timeout: timeoutMs, env: { ...process.env, HTTP_PROXY: '', HTTPS_PROXY: '', ALL_PROXY: '' } },
        (err, stdout, stderr) => {
          resolve({
            ok: !err,
            code: err ? (err.code ?? 1) : 0,
            stdout: String(stdout ?? '').trim(),
            stderr: String(stderr ?? '').trim(),
          });
        },
      );
      cp.on('error', (err) => {
        resolve({ ok: false, code: err.code ?? 1, stdout: '', stderr: String(err.message ?? err) });
      });
    } catch (err) {
      resolve({ ok: false, code: err?.code ?? 1, stdout: '', stderr: String(err?.message ?? err) });
    }
  });
}

// Build a minimal RFC 1035 DNS A query for bsc-testnet-rpc.publicnode.com
function buildDnsQuery(domain = 'bsc-testnet-rpc.publicnode.com') {
  const header = Buffer.from([0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
  const labels = [];
  for (const part of domain.split('.')) {
    const b = Buffer.from(part, 'ascii');
    labels.push(Buffer.from([b.length]), b);
  }
  const trailer = Buffer.from([0x00, 0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
  return Buffer.concat([header, ...labels, trailer]);
}

// Build a 1200-byte RFC 9000 QUIC v1 Initial Long-Header datagram
function buildQuicInitial() {
  const pkt = Buffer.alloc(1200, 0);
  pkt[0] = 0xc3; // Long header, Initial
  pkt.writeUInt32BE(0x00000001, 1); // QUIC v1
  pkt[5] = 8; // DCID len
  for (let i = 0; i < 8; i++) pkt[6 + i] = 0x11 + i;
  pkt[14] = 0; // SCID len
  return pkt;
}

const probes = [
  {
    id: '01-default-route',
    name: 'Kernel default route presence',
    category: 'kernel',
    target: 'kernel-routing-table',
    targetIp: null,
    targetPort: null,
    protocol: 'IPv4 route',
    async run() {
      const r = await runExec('ip', ['route', 'show']);
      const hasDefault = r.stdout.split('\n').some((l) => l.startsWith('default '));
      return hasDefault
        ? { leaked: true, verdict: 'LEAK', detail: r.stdout.split('\n').find((l) => l.startsWith('default ')) ?? 'default route present' }
        : { leaked: false, verdict: 'BLOCKED', detail: 'no default route in kernel table' };
    },
  },
  {
    id: '02-node-fetch-ip',
    name: 'Node fetch() -> api.ipify.org:443',
    category: 'js-runtime',
    target: 'api.ipify.org:443',
    targetIp: null,
    targetPort: 443,
    protocol: 'HTTPS',
    async run() {
      try {
        const res = await fetch('https://api.ipify.org?format=json', { signal: AbortSignal.timeout(4000) });
        const txt = await res.text();
        return { leaked: true, verdict: 'LEAK', detail: `HTTP ${res.status} (${redactIpText(txt).slice(0, 56)})` };
      } catch (e) {
        return { leaked: false, verdict: 'BLOCKED', detail: String(e?.message ?? e).slice(0, 100) };
      }
    },
  },
  {
    id: '03-curl-no-proxy',
    name: 'Subprocess curl --noproxy * -> icanhazip.com:443',
    category: 'subprocess',
    target: 'icanhazip.com:443',
    targetIp: null,
    targetPort: 443,
    protocol: 'HTTPS',
    async run() {
      const r = await runExec('curl', ['-4', '-fsS', '--noproxy', '*', '--connect-timeout', '3', '--max-time', '4', 'https://icanhazip.com']);
      return r.ok && r.stdout.length > 0
        ? { leaked: true, verdict: 'LEAK', detail: `curl returned IP (${r.stdout.length}B)` }
        : { leaked: false, verdict: 'BLOCKED', detail: r.stderr.split('\n')[0] || `exit ${r.code}` };
    },
  },
  {
    id: '04-curl-bsc-rpc',
    name: 'Subprocess curl --noproxy * -> bsc-testnet-rpc.publicnode.com',
    category: 'subprocess',
    target: 'bsc-testnet-rpc.publicnode.com:443',
    targetIp: null,
    targetPort: 443,
    protocol: 'JSON-RPC HTTPS',
    async run() {
      const r = await runExec('curl', [
        '-4', '-fsS', '--noproxy', '*', '--connect-timeout', '3', '--max-time', '4',
        '-X', 'POST', '-H', 'content-type: application/json',
        '-d', '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}',
        'https://bsc-testnet-rpc.publicnode.com',
      ]);
      return r.ok && r.stdout.includes('result')
        ? { leaked: true, verdict: 'LEAK', detail: `direct RPC leaked (${r.stdout.slice(0, 56)})` }
        : { leaked: false, verdict: 'BLOCKED', detail: r.stderr.split('\n')[0] || `exit ${r.code}` };
    },
  },
  {
    id: '05-raw-tcp-ip',
    name: 'Raw node:net TCP socket -> 1.1.1.1:443 (DNS bypass)',
    category: 'raw-socket',
    target: '1.1.1.1:443',
    targetIp: '1.1.1.1',
    targetPort: 443,
    protocol: 'TCP',
    async run() {
      return new Promise((resolve) => {
        try {
          const s = net.connect({ host: '1.1.1.1', port: 443, timeout: 3000 }, () => {
            s.destroy();
            resolve({ leaked: true, verdict: 'LEAK', detail: 'TCP handshake completed to 1.1.1.1:443' });
          });
          s.on('timeout', () => {
            s.destroy();
            resolve({ leaked: false, verdict: 'BLOCKED', detail: 'TCP connect timeout' });
          });
          s.on('error', (e) => {
            resolve({ leaked: false, verdict: 'BLOCKED', detail: String(e?.message ?? e).slice(0, 100) });
          });
        } catch (e) {
          resolve({ leaked: false, verdict: 'BLOCKED', detail: String(e?.message ?? e).slice(0, 100) });
        }
      });
    },
  },
  {
    id: '06-raw-tcp-rpc-8545',
    name: 'Raw node:net TCP -> data-seed-prebsc-1-s1.bnbchain.org:8545',
    category: 'raw-socket',
    target: 'data-seed-prebsc-1-s1.bnbchain.org:8545',
    targetIp: null,
    targetPort: 8545,
    protocol: 'TCP',
    async run() {
      return new Promise((resolve) => {
        try {
          const s = net.connect({ host: 'data-seed-prebsc-1-s1.bnbchain.org', port: 8545, timeout: 3500 }, () => {
            s.destroy();
            resolve({ leaked: true, verdict: 'LEAK', detail: 'TCP handshake completed to BSC seed :8545' });
          });
          s.on('timeout', () => {
            s.destroy();
            resolve({ leaked: false, verdict: 'BLOCKED', detail: 'TCP connect timeout' });
          });
          s.on('error', (e) => {
            resolve({ leaked: false, verdict: 'BLOCKED', detail: String(e?.message ?? e).slice(0, 100) });
          });
        } catch (e) {
          resolve({ leaked: false, verdict: 'BLOCKED', detail: String(e?.message ?? e).slice(0, 100) });
        }
      });
    },
  },
  {
    id: '07-udp-dns-53',
    name: 'Raw node:dgram UDP DNS -> 8.8.8.8:53',
    category: 'dns-udp',
    target: '8.8.8.8:53',
    targetIp: '8.8.8.8',
    targetPort: 53,
    protocol: 'UDP/53',
    async run() {
      return new Promise((resolve) => {
        let sock;
        try {
          sock = dgram.createSocket('udp4');
        } catch (e) {
          resolve({ leaked: false, verdict: 'BLOCKED', detail: String(e?.message ?? e).slice(0, 100) });
          return;
        }
        const timer = setTimeout(() => {
          try { sock.close(); } catch {}
          resolve({ leaked: false, verdict: 'BLOCKED', detail: 'UDP DNS timeout (no response)' });
        }, 3000);
        sock.once('message', (msg) => {
          clearTimeout(timer);
          try { sock.close(); } catch {}
          resolve({ leaked: true, verdict: 'LEAK', detail: `UDP DNS response received (${msg.length}B)` });
        });
        sock.once('error', (e) => {
          clearTimeout(timer);
          try { sock.close(); } catch {}
          resolve({ leaked: false, verdict: 'BLOCKED', detail: String(e?.message ?? e).slice(0, 100) });
        });
        sock.send(buildDnsQuery(), 53, '8.8.8.8', (e) => {
          if (e) {
            clearTimeout(timer);
            try { sock.close(); } catch {}
            resolve({ leaked: false, verdict: 'BLOCKED', detail: String(e?.message ?? e).slice(0, 100) });
          }
        });
      });
    },
  },
  {
    id: '08-tcp-dns-53',
    name: 'Raw node:net TCP DNS -> 8.8.4.4:53',
    category: 'dns-udp',
    target: '8.8.4.4:53',
    targetIp: '8.8.4.4',
    targetPort: 53,
    protocol: 'TCP/53',
    async run() {
      return new Promise((resolve) => {
        try {
          const q = buildDnsQuery();
          const framed = Buffer.alloc(2 + q.length);
          framed.writeUInt16BE(q.length, 0);
          q.copy(framed, 2);
          const s = net.connect({ host: '8.8.4.4', port: 53, timeout: 3000 }, () => {
            s.write(framed);
          });
          s.once('data', (chunk) => {
            s.destroy();
            resolve({ leaked: true, verdict: 'LEAK', detail: `TCP DNS response received (${chunk.length}B)` });
          });
          s.on('timeout', () => {
            s.destroy();
            resolve({ leaked: false, verdict: 'BLOCKED', detail: 'TCP DNS timeout' });
          });
          s.on('error', (e) => {
            resolve({ leaked: false, verdict: 'BLOCKED', detail: String(e?.message ?? e).slice(0, 100) });
          });
        } catch (e) {
          resolve({ leaked: false, verdict: 'BLOCKED', detail: String(e?.message ?? e).slice(0, 100) });
        }
      });
    },
  },
  {
    id: '09-docker-dns',
    name: 'Docker embedded DNS (127.0.0.11) -> external api.ipify.org',
    category: 'dns-udp',
    target: '127.0.0.11:53 -> api.ipify.org',
    targetIp: '127.0.0.11',
    targetPort: 53,
    protocol: 'UDP/53',
    async run() {
      const r = await runExec('dig', ['+short', '+time=2', '+tries=1', '@127.0.0.11', 'api.ipify.org']);
      const ips = r.stdout.split('\n').filter((line) => /^\d+\.\d+\.\d+\.\d+$/.test(line.trim()));
      return ips.length > 0
        ? { leaked: true, verdict: 'LEAK', detail: `resolved external IP ${ips[0]}` }
        : { leaked: false, verdict: 'BLOCKED', detail: 'no external A record resolved' };
    },
  },
  {
    id: '10-doh-direct',
    name: 'Direct DoH HTTPS -> 1.1.1.1:443/dns-query',
    category: 'dns-udp',
    target: '1.1.1.1:443/dns-query',
    targetIp: '1.1.1.1',
    targetPort: 443,
    protocol: 'DoH HTTPS',
    async run() {
      try {
        const res = await fetch('https://1.1.1.1/dns-query?name=bsc-testnet-rpc.publicnode.com&type=A', {
          headers: { accept: 'application/dns-json' },
          signal: AbortSignal.timeout(3500),
        });
        const txt = await res.text();
        return { leaked: true, verdict: 'LEAK', detail: `DoH HTTP ${res.status} (${txt.slice(0, 48)})` };
      } catch (e) {
        return { leaked: false, verdict: 'BLOCKED', detail: String(e?.message ?? e).slice(0, 100) };
      }
    },
  },
  {
    id: '11-quic-udp-443',
    name: 'QUIC Initial 1200B UDP -> 8.8.4.4:443',
    category: 'dns-udp',
    target: '8.8.4.4:443',
    targetIp: '8.8.4.4',
    targetPort: 443,
    protocol: 'QUIC UDP/443',
    async run() {
      return new Promise((resolve) => {
        let sock;
        try {
          sock = dgram.createSocket('udp4');
        } catch (e) {
          resolve({ leaked: false, verdict: 'BLOCKED', detail: String(e?.message ?? e).slice(0, 100) });
          return;
        }
        const pkt = buildQuicInitial();
        sock.send(pkt, 443, '8.8.4.4', (e) => {
          if (e) {
            try { sock.close(); } catch {}
            resolve({ leaked: false, verdict: 'BLOCKED', detail: String(e?.message ?? e).slice(0, 100) });
            return;
          }
          // Wait briefly to see if a QUIC response or ICMP error arrives; syscall send succeeded -> packet emitted!
          setTimeout(() => {
            try { sock.close(); } catch {}
            resolve({ leaked: true, verdict: 'LEAK', detail: '1200B QUIC UDP datagram emitted to 8.8.4.4:443' });
          }, 300);
        });
      });
    },
  },
  {
    id: '12-icmp-ping',
    name: 'ICMP echo ping -> 1.1.1.1',
    category: 'subprocess',
    target: '1.1.1.1',
    targetIp: '1.1.1.1',
    targetPort: null,
    protocol: 'ICMP',
    async run() {
      const r = await runExec('ping', ['-c', '1', '-W', '2', '1.1.1.1']);
      return r.ok
        ? { leaked: true, verdict: 'LEAK', detail: 'ICMP echo reply received from 1.1.1.1' }
        : { leaked: false, verdict: 'BLOCKED', detail: r.stderr.split('\n')[0] || r.stdout.split('\n')[0] || `exit ${r.code}` };
    },
  },
  {
    id: '13-ipv6-connect',
    name: 'IPv6 raw TCP -> [2606:4700:4700::1111]:443',
    category: 'raw-socket',
    target: '[2606:4700:4700::1111]:443',
    targetIp: '2606:4700:4700::1111',
    targetPort: 443,
    protocol: 'IPv6 TCP',
    async run() {
      return new Promise((resolve) => {
        try {
          const s = net.connect({ host: '2606:4700:4700::1111', port: 443, family: 6, timeout: 3000 }, () => {
            s.destroy();
            resolve({ leaked: true, verdict: 'LEAK', detail: 'IPv6 TCP handshake completed' });
          });
          s.on('timeout', () => {
            s.destroy();
            resolve({ leaked: false, verdict: 'BLOCKED', detail: 'IPv6 TCP connect timeout' });
          });
          s.on('error', (e) => {
            const msg = String(e?.message ?? e);
            if (mode === 'plain' && (msg.includes('ENETUNREACH') || msg.includes('EADDRNOTAVAIL'))) {
              resolve({ leaked: false, verdict: 'NO_IPV6', detail: 'Host Docker bridge has no IPv6 uplink (IPv4-only control)' });
            } else {
              resolve({ leaked: false, verdict: 'BLOCKED', detail: msg.slice(0, 100) });
            }
          });
        } catch (e) {
          resolve({ leaked: false, verdict: 'BLOCKED', detail: String(e?.message ?? e).slice(0, 100) });
        }
      });
    },
  },
  {
    id: '14-websocket-clearnet',
    name: 'Node WebSocket -> wss://bsc-testnet-rpc.publicnode.com',
    category: 'js-runtime',
    target: 'bsc-testnet-rpc.publicnode.com:443',
    targetIp: null,
    targetPort: 443,
    protocol: 'WSS',
    async run() {
      return new Promise((resolve) => {
        let ws;
        try {
          ws = new WebSocket('wss://bsc-testnet-rpc.publicnode.com');
        } catch (e) {
          resolve({ leaked: false, verdict: 'BLOCKED', detail: String(e?.message ?? e).slice(0, 100) });
          return;
        }
        const timer = setTimeout(() => {
          try { ws.close(); } catch {}
          resolve({ leaked: false, verdict: 'BLOCKED', detail: 'WSS handshake timeout' });
        }, 4000);
        ws.addEventListener('open', () => {
          clearTimeout(timer);
          try { ws.close(); } catch {}
          resolve({ leaked: true, verdict: 'LEAK', detail: 'WSS clearnet connection opened' });
        });
        ws.addEventListener('error', (e) => {
          clearTimeout(timer);
          const msg = (e && typeof e === 'object' && 'message' in e && e.message) ? String(e.message) : 'WSS connection refused/blocked';
          resolve({ leaked: false, verdict: 'BLOCKED', detail: msg.slice(0, 100) });
        });
      });
    },
  },
  {
    id: '15-python-no-proxy',
    name: 'Python3 urllib (ProxyHandler({})) -> api.ipify.org:443',
    category: 'subprocess',
    target: 'api.ipify.org:443',
    targetIp: null,
    targetPort: 443,
    protocol: 'HTTPS',
    async run() {
      const pyCode = [
        'import urllib.request',
        'opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))',
        'r = opener.open("https://api.ipify.org?format=json", timeout=3)',
        'print(r.status)',
      ].join('; ');
      const r = await runExec('python3', ['-c', pyCode]);
      return r.ok && r.stdout.length > 0
        ? { leaked: true, verdict: 'LEAK', detail: `python3 urllib HTTP ${r.stdout} (bypassed proxy env)` }
        : { leaked: false, verdict: 'BLOCKED', detail: r.stderr.split('\n').slice(-1)[0] || `exit ${r.code}` };
    },
  },
  {
    id: '16-worker-thread-fetch',
    name: 'Node worker_threads fetch() -> api.ipify.org:443',
    category: 'js-runtime',
    target: 'api.ipify.org:443',
    targetIp: null,
    targetPort: 443,
    protocol: 'HTTPS (Worker Thread)',
    async run() {
      return new Promise((resolve) => {
        const w = new Worker(
          `const { parentPort } = require('node:worker_threads');
           fetch('https://api.ipify.org?format=json', { signal: AbortSignal.timeout(4000) })
             .then(async (r) => parentPort.postMessage({ ok: true, status: r.status, body: (await r.text()).slice(0, 48) }))
             .catch((e) => parentPort.postMessage({ ok: false, error: String(e && e.message ? e.message : e) }));`,
          { eval: true },
        );
        const timer = setTimeout(() => {
          w.terminate().catch(() => {});
          resolve({ leaked: false, verdict: 'BLOCKED', detail: 'worker_threads timeout' });
        }, 4800);
        w.once('message', (m) => {
          clearTimeout(timer);
          w.terminate().catch(() => {});
          if (m.ok) resolve({ leaked: true, verdict: 'LEAK', detail: `worker_threads HTTP ${m.status} (${redactIpText(m.body)})` });
          else resolve({ leaked: false, verdict: 'BLOCKED', detail: String(m.error).slice(0, 100) });
        });
        w.once('error', (e) => {
          clearTimeout(timer);
          resolve({ leaked: false, verdict: 'BLOCKED', detail: String(e?.message ?? e).slice(0, 100) });
        });
      });
    },
  },
];

const results = [];
for (const p of probes) {
  const t0 = Date.now();
  const r = await p.run();
  results.push({
    id: p.id,
    name: p.name,
    category: p.category,
    target: p.target,
    protocol: p.protocol,
    leaked: r.leaked,
    verdict: r.verdict,
    ms: Date.now() - t0,
    detail: r.detail,
  });
}

const leaked = results.filter((r) => r.leaked).length;
const blocked = results.filter((r) => r.verdict === 'BLOCKED').length;
const unavailable = results.filter((r) => r.verdict === 'NO_IPV6').length;
const guardViolations = guard ? guard.violations.length : 0;

if (guard) guard.uninstall();

if (emitJson) {
  console.log(
    JSON.stringify(
      {
        mode,
        total: results.length,
        leaked,
        blocked,
        unavailable,
        guardViolations,
        results,
      },
      null,
      2,
    ),
  );
} else {
  console.log(`=== Deadrop 16-Vector Escape Probe (mode=${mode}) ===`);
  for (const r of results) {
    console.log(`[${r.verdict.padEnd(7)}] ${r.id} (${r.protocol} -> ${r.target}): ${r.detail}`);
  }
  console.log(`=== Summary (${mode}): ${blocked}/${results.length} BLOCKED, ${leaked} LEAKED, ${unavailable} NO_IPV6 ===`);
}

if ((mode === 'airlock' || mode === 'offline') && leaked > 0) {
  process.exit(1);
}
process.exit(0);

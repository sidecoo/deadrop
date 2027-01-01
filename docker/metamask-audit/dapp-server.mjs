#!/usr/bin/env node
/**
 * Minimal loopback test dApp server (http://127.0.0.1:4173) for driving real MetaMask
 * via `window.ethereum` inside Docker Chromium across all 3 tcpdump capture rounds.
 */
import { createServer } from 'node:http';

const PORT = Number(process.env.DAPP_PORT ?? '4173');

const HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Deadrop MetaMask Side-Channel Audit dApp</title>
</head>
<body>
  <h1>Deadrop MetaMask Side-Channel Audit Harness</h1>
  <pre id="log">ready</pre>
  <script>
    const logEl = document.getElementById('log');
    function log(msg) {
      logEl.textContent += '\\n' + msg;
    }
    window.__deadropAudit = {
      async waitForProvider(timeoutMs = 20000) {
        const start = Date.now();
        while (!window.ethereum && Date.now() - start < timeoutMs) {
          await new Promise((r) => setTimeout(r, 200));
        }
        if (!window.ethereum) throw new Error('window.ethereum not injected by MetaMask');
        return { isMetaMask: Boolean(window.ethereum.isMetaMask) };
      },
      async request(method, params = []) {
        if (!window.ethereum) throw new Error('no provider');
        log('RPC -> ' + method);
        const res = await window.ethereum.request({ method, params });
        log('RPC <- ' + method + ' = ' + JSON.stringify(res));
        return res;
      }
    };
  </script>
</body>
</html>`;

const server = createServer((req, res) => {
  res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
  res.end(HTML);
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`[dapp-server] listening on http://127.0.0.1:${PORT}`);
});

#!/usr/bin/env node
/**
 * Deadrop Real Chromium + UNMODIFIED Official MetaMask v13.61.1 Driver
 *
 * Supports two clean phases on a persistent Chromium profile (`--profile-dir`):
 *   --phase setup   : Onboards MetaMask v13.61.1, applies round privacy/telemetry toggles
 *                     (Round 1: shipped defaults; Round 2 & 3: MetaMetrics OFF + Basic Functionality OFF),
 *                     imports ephemeral BSC Mainnet account (0x7276…8cD8), and configures BNB Chain (56)
 *                     custom RPC (`http://deadrop-exit:8545` in Round 2 & 3). Runs BEFORE tcpdump so
 *                     steady-state measurements have zero onboarding-window contamination.
 *   --phase measure : Runs INSIDE the tcpdump capture window. Launches Chromium with the already-configured
 *                     profile, unlocks MetaMask, connects loopback test dApp (http://127.0.0.1:4173),
 *                     switches to BSC Mainnet (0x38), runs identical 5-call wallet RPC read suite, dwells
 *                     20s in MetaMask UI (Tokens/Activity), and (when `--send-usdt` is set in Round 3)
 *                     signs & broadcasts a live 0.50 USDT BSC Mainnet transfer through MetaMask -> deadrop proxy!
 *
 * Uses pure CDP DOM/Input commands on MetaMask extension pages so LavaMoat scuttling is never touched
 * and the official MetaMask v13.61.1 extension executes 100% unmodified.
 */
import { spawn } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { chromium } from 'playwright-core';
import { encodeFunctionData, parseAbi, parseUnits } from 'viem';

const argv = process.argv.slice(2);
const getFlag = (name, defVal = undefined) => {
  const i = argv.indexOf(name);
  return i >= 0 ? argv[i + 1] : defVal;
};
const hasFlag = (name) => argv.includes(name);

const phase = getFlag('--phase', 'measure'); // 'setup' | 'measure'
const roundNum = Number(getFlag('--round', '1'));
const customRpcUrl = getFlag('--rpc-url', '');
const disableTelemetry = hasFlag('--disable-telemetry');
const sendUsdt = hasFlag('--send-usdt');
const usdtRecipient = getFlag('--usdt-recipient', '0xb892BaBCccf960df10f84830060B5287416e2939');
const usdtAmountStr = getFlag('--usdt-amount', '0.5');
const dwellMs = Number(getFlag('--dwell-ms', '20000'));
const outPath = getFlag('--out', '/tmp/round-result.json');
const setupMetaPath = getFlag('--setup-meta', '/tmp/setup-meta.json');
const walletFile = getFlag('--wallet-file', '/run/secrets/wallet.json');
const extPath = getFlag('--ext-path', '/tmp/mm-ext');
const profileDir = getFlag('--profile-dir', `/tmp/mm-profile-r${roundNum}`);

const BSC_USDT = '0x55d398326f99059fF775485246999027B3197955';
const ERC20_ABI = parseAbi([
  'function balanceOf(address owner) view returns (uint256)',
  'function transfer(address to, uint256 amount) returns (bool)',
]);

const wallet = JSON.parse(readFileSync(walletFile, 'utf8'));
const targetAddress = wallet.address;
const targetPrivateKey = wallet.privateKey;
const MM_PASSWORD = 'DeadropAudit2027!#';

const log = (...args) => console.error(`[mm-r${roundNum}:${phase}]`, ...args);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// --- Pure CDP DOM Helpers (Zero JS injection into LavaMoat-scuttled extension pages) ---
function attrsObj(arr = []) {
  const o = {};
  for (let i = 0; i + 1 < arr.length; i += 2) o[arr[i]] = arr[i + 1];
  return o;
}

function stripTags(html) {
  return String(html || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
}

async function createCdp(context, page) {
  const cdp = await context.newCDPSession(page);
  await cdp.send('DOM.enable');
  return cdp;
}

async function cdpQueryNodes(cdp, selector) {
  try {
    const { root } = await cdp.send('DOM.getDocument', { depth: 1 });
    const { nodeIds } = await cdp.send('DOM.querySelectorAll', { nodeId: root.nodeId, selector });
    const out = [];
    for (const nid of nodeIds) {
      try {
        const { attributes } = await cdp.send('DOM.getAttributes', { nodeId: nid });
        const attrs = attrsObj(attributes);
        const { outerHTML } = await cdp.send('DOM.getOuterHTML', { nodeId: nid });
        out.push({ nodeId: nid, attrs, text: stripTags(outerHTML), outerHTML });
      } catch {}
    }
    return out;
  } catch {
    return [];
  }
}

async function cdpFind(cdp, selector, textFilter = null, opts = {}) {
  const allowHiddenCheckbox = opts.allowHiddenCheckbox === true;
  const nodes = await cdpQueryNodes(cdp, selector);
  for (const n of nodes) {
    if ('disabled' in n.attrs || n.attrs['aria-disabled'] === 'true') continue;
    if (textFilter) {
      const ok =
        typeof textFilter === 'string'
          ? n.text.toLowerCase().includes(textFilter.toLowerCase())
          : textFilter.test(n.text);
      if (!ok) continue;
    }
    try {
      await cdp.send('DOM.scrollIntoViewIfNeeded', { nodeId: n.nodeId }).catch(() => {});
      const bm = await cdp.send('DOM.getBoxModel', { nodeId: n.nodeId });
      const q = bm.model.content;
      const w = q[2] - q[0];
      const h = q[5] - q[1];
      if ((w > 0 && h > 0) || (allowHiddenCheckbox && w >= 0 && h >= 0)) {
        return {
          ...n,
          x: (q[0] + q[2]) / 2,
          y: (q[1] + q[5]) / 2,
          w,
          h,
        };
      }
    } catch {}
  }
  return null;
}

async function cdpClick(cdp, page, selector, textFilter = null, timeout = 12000, opts = {}) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    const f = await cdpFind(cdp, selector, textFilter, opts);
    if (f) {
      const clickX = f.x + (opts.offsetX ?? 0);
      const clickY = f.y + (opts.offsetY ?? 0);
      await page.mouse.click(clickX, clickY);
      return true;
    }
    await sleep(300);
  }
  return false;
}

async function cdpType(cdp, page, selector, value, timeout = 12000, opts = {}) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    const f = await cdpFind(cdp, selector, opts.text ?? null);
    if (f) {
      await page.mouse.click(f.x, f.y);
      await sleep(120);
      await page.keyboard.press('Control+a');
      await page.keyboard.press('Backspace');
      await cdp.send('Input.insertText', { text: value });
      return true;
    }
    await sleep(300);
  }
  return false;
}

async function cdpDumpShort(cdp, tag) {
  const nodes = await cdpQueryNodes(cdp, 'button, input, label, [data-testid]');
  const summary = [];
  for (const n of nodes.slice(0, 70)) {
    const tid = n.attrs['data-testid'];
    const isInteractive =
      n.outerHTML.startsWith('<button') || n.outerHTML.startsWith('<input') || n.outerHTML.startsWith('<label');
    if (!isInteractive && !tid) continue;
    summary.push({
      tag: n.outerHTML.match(/^<([a-z0-9-]+)/i)?.[1],
      testid: tid || null,
      text: n.text.slice(0, 70),
      disabled: 'disabled' in n.attrs || n.attrs['aria-disabled'] === 'true',
      checked: 'checked' in n.attrs,
    });
  }
  log(`DUMP[${tag}]:`, JSON.stringify(summary.slice(0, 35)));
}

async function waitForExtensionId(context, timeoutMs = 45000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    for (const sw of context.serviceWorkers()) {
      const m = sw.url().match(/^chrome-extension:\/\/([a-z]+)\//);
      if (m) return m[1];
    }
    for (const p of context.pages()) {
      const m = p.url().match(/^chrome-extension:\/\/([a-z]+)\//);
      if (m) return m[1];
    }
    await sleep(300);
  }
  throw new Error('Timed out waiting for MetaMask extension');
}

async function approvePopupLoop(context, extId, label, opts = {}) {
  const maxWaitMs = opts.maxWaitMs ?? 60000;
  const isDone = opts.isDone ?? (() => false);
  const start = Date.now();
  let clicks = 0;
  let fallbackNotifPage = null;
  let openedFallback = false;

  try {
    while (Date.now() - start < maxWaitMs && !isDone()) {
      let popup = context
        .pages()
        .find(
          (p) =>
            !p.isClosed() &&
            (p.url().includes(`chrome-extension://${extId}/notification.html`) ||
              p.url().includes(`chrome-extension://${extId}/home.html#confirm`) ||
              p.url().includes(`chrome-extension://${extId}/home.html#connect`)),
        );

      if (!popup && !openedFallback && Date.now() - start > 2500) {
        openedFallback = true;
        log(`Opening direct notification.html tab for [${label}]`);
        fallbackNotifPage = await context.newPage();
        await fallbackNotifPage.goto(`chrome-extension://${extId}/notification.html`, { waitUntil: 'domcontentloaded' });
        await sleep(1200);
        popup = fallbackNotifPage;
      }

      if (!popup) {
        if (clicks > 0 && isDone()) return clicks;
        await sleep(300);
        continue;
      }

      try {
        await popup.bringToFront().catch(() => {});
        await sleep(600);
        if (isDone()) return clicks;
        const pcdp = await createCdp(context, popup);

        const didClick =
          (await cdpClick(pcdp, popup, '[data-testid="confirm-btn"]', null, 900)) ||
          (await cdpClick(pcdp, popup, '[data-testid="confirm-footer-button"]', null, 900)) ||
          (await cdpClick(pcdp, popup, '[data-testid="page-container-footer-next"]', null, 900)) ||
          (await cdpClick(pcdp, popup, 'button', 'Confirm', 700)) ||
          (await cdpClick(pcdp, popup, 'button', 'Connect', 700)) ||
          (await cdpClick(pcdp, popup, 'button', 'Approve', 700)) ||
          (await cdpClick(pcdp, popup, 'button', 'Switch network', 700)) ||
          (await cdpClick(pcdp, popup, 'button', 'Next', 700));

        if (didClick) {
          clicks += 1;
          log(`Popup [${label}] clicked confirmation step #${clicks} (url=${popup.url()})`);
          await sleep(1400);
        } else {
          await cdpDumpShort(pcdp, `popup-${label}`);
          await sleep(1200);
        }
        await pcdp.detach().catch(() => {});
      } catch {
        if (clicks > 0 && isDone()) return clicks;
        await sleep(400);
      }
    }
    return clicks;
  } finally {
    if (fallbackNotifPage && !fallbackNotifPage.isClosed()) {
      await fallbackNotifPage.close().catch(() => {});
    }
  }
}

async function runWithPopupApproval(context, extId, label, promise, maxWaitMs = 60000) {
  let done = false;
  promise.finally(() => {
    done = true;
  });
  const loopPromise = approvePopupLoop(context, extId, label, { maxWaitMs, isDone: () => done });
  const res = await promise;
  done = true;
  await loopPromise.catch(() => {});
  return res;
}

mkdirSync(profileDir, { recursive: true });

// Start local loopback dApp server only in measure phase
let dappProc = null;
if (phase === 'measure') {
  dappProc = spawn(process.execPath, ['/opt/metamask-audit/dapp-server.mjs'], {
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  await new Promise((res) => {
    dappProc.stdout.on('data', (d) => {
      if (String(d).includes('listening')) res();
    });
    setTimeout(res, 1500);
  });
}

const context = await chromium.launchPersistentContext(profileDir, {
  headless: false,
  executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || '/usr/bin/chromium',
  viewport: { width: 1280, height: 900 },
  args: [
    '--no-sandbox',
    '--disable-setuid-sandbox',
    '--disable-dev-shm-usage',
    '--disable-gpu',
    '--no-first-run',
    '--no-default-browser-check',
    `--disable-extensions-except=${extPath}`,
    `--load-extension=${extPath}`,
  ],
});

try {
  const extId = await waitForExtensionId(context);
  log('MetaMask v13.61.1 loaded, extId =', extId);

  if (phase === 'setup') {
    const telemetryActions = [];
    let mmPage = null;
    for (let i = 0; i < 40 && !mmPage; i++) {
      mmPage = context.pages().find((x) => x.url().startsWith(`chrome-extension://${extId}/`));
      if (!mmPage) await sleep(500);
    }
    if (!mmPage) {
      mmPage = await context.newPage();
      await mmPage.goto(`chrome-extension://${extId}/home.html`, { waitUntil: 'domcontentloaded' });
    }
    await mmPage.bringToFront();
    const cdp = await createCdp(context, mmPage);

    log('Onboarding MetaMask v13.61.1...');
    if (!(await cdpClick(cdp, mmPage, '[data-testid="onboarding-create-wallet"]', null, 35000))) {
      throw new Error('Failed to click onboarding-create-wallet');
    }
    await cdpClick(cdp, mmPage, '[data-testid="onboarding-create-with-srp-button"]', null, 15000);
    await cdpType(cdp, mmPage, '[data-testid="create-password-new-input"]', MM_PASSWORD, 15000);
    await cdpType(cdp, mmPage, '[data-testid="create-password-confirm-input"]', MM_PASSWORD, 15000);
    await cdpClick(cdp, mmPage, 'input[type="checkbox"]', null, 10000);
    await sleep(300);
    await cdpClick(cdp, mmPage, '[data-testid="create-password-submit"]', null, 10000);
    await cdpClick(cdp, mmPage, '[data-testid="passkey-maybe-later-button"]', null, 15000);
    await cdpClick(cdp, mmPage, '[data-testid="recovery-phrase-remind-later"]', null, 15000);
    await sleep(1200);

    // MetaMetrics onboarding screen
    if (disableTelemetry) {
      const mmBoxes = await cdpQueryNodes(cdp, 'input[type="checkbox"]');
      for (const box of mmBoxes) {
        if ('checked' in box.attrs) {
          const bm = await cdp.send('DOM.getBoxModel', { nodeId: box.nodeId }).catch(() => null);
          if (bm) {
            const q = bm.model.content;
            await mmPage.mouse.click((q[0] + q[2]) / 2, (q[1] + q[5]) / 2);
            telemetryActions.push('onboarding:unchecked-metametrics-basic-usage-data');
            await sleep(300);
          }
        }
      }
    } else {
      telemetryActions.push('onboarding:kept-shipped-default-metametrics-checked');
    }
    await cdpClick(cdp, mmPage, '[data-testid="metametrics-i-agree"]', null, 15000);
    await cdpClick(cdp, mmPage, '[data-testid="onboarding-complete-done"]', null, 15000);
    await sleep(3500);

    // Privacy settings hardening (Round 2 & 3)
    if (disableTelemetry) {
      log('Hardening Privacy settings (turning OFF Basic Functionality + verifying MetaMetrics OFF)...');
      await mmPage.goto(`chrome-extension://${extId}/home.html#settings`, { waitUntil: 'domcontentloaded' });
      await sleep(1500);
      await cdpClick(cdp, mmPage, '[data-testid="settings-tab-item-privacy"]', null, 8000);
      await sleep(1500);

      const bfInput = await cdpFind(cdp, '[data-testid="basic-functionality-toggle"]', null, { allowHiddenCheckbox: true });
      if (bfInput) {
        await mmPage.mouse.click(bfInput.x + 20, bfInput.y);
        await sleep(1200);
        // MetaMask v13.61.1 pops up "Turn off basic functionality" modal with "I understand and want to continue" checkbox!
        const checkedAck =
          (await cdpClick(cdp, mmPage, 'label', 'I understand', 3000)) ||
          (await cdpClick(cdp, mmPage, 'input[type="checkbox"]', null, 1500));
        await sleep(500);
        const confirmedOff =
          (await cdpClick(cdp, mmPage, 'button', 'Turn off', 4000)) ||
          (await cdpClick(cdp, mmPage, 'button', 'Confirm', 2000));
        if (!confirmedOff) {
          await cdpDumpShort(cdp, 'basic-func-modal');
        }
        telemetryActions.push(`settings-privacy:basic-functionality-off(ack=${checkedAck},confirmed=${confirmedOff})`);
        log('Basic functionality toggle off:', { checkedAck, confirmedOff });
        await sleep(1200);
      }

      // Check remaining privacy toggles (only click if enabled; MetaMetrics was unchecked during onboarding)
      for (const [tid, label] of [
        ['participate-in-meta-metrics-input', 'metametrics'],
        ['data-collection-for-marketing-input', 'marketing-data'],
      ]) {
        const el = await cdpFind(cdp, `[data-testid="${tid}"]`, null, { allowHiddenCheckbox: true });
        if (el && ('checked' in el.attrs || el.attrs['aria-checked'] === 'true')) {
          await mmPage.mouse.click(el.x + 20, el.y);
          telemetryActions.push(`settings-privacy:${label}-toggled-off`);
          await sleep(400);
        } else if (el) {
          telemetryActions.push(`settings-privacy:${label}-confirmed-off`);
        }
      }
    }

    // Import ephemeral BSC Mainnet account (`0x7276...8cD8`)
    log('Importing ephemeral BSC Mainnet account...');
    await mmPage.goto(`chrome-extension://${extId}/home.html`, { waitUntil: 'domcontentloaded' });
    await sleep(1800);
    await cdpClick(cdp, mmPage, '[data-testid="account-menu-icon"]', null, 10000);
    await sleep(1200);
    await cdpClick(cdp, mmPage, '[data-testid="account-list-add-wallet-button"]', null, 10000);
    await sleep(1200);
    await cdpClick(cdp, mmPage, '[data-testid="choose-wallet-type-import-account"]', null, 10000);
    await sleep(1200);
    if (!(await cdpType(cdp, mmPage, 'input[type="password"]', targetPrivateKey, 10000))) {
      throw new Error('Failed to enter private key');
    }
    await sleep(500);
    if (!(await cdpClick(cdp, mmPage, '[data-testid="import-account-confirm-button"]', null, 10000))) {
      throw new Error('Failed to click Import button');
    }
    await sleep(2500);

    // Configure BNB Chain (eip155:56) custom RPC if requested
    let configuredRpcMode = 'default-metamask-bsc-infura';
    if (customRpcUrl) {
      log(`Configuring BNB Chain (56) custom RPC -> ${customRpcUrl}...`);
      await mmPage.goto(`chrome-extension://${extId}/home.html#/networks`, { waitUntil: 'domcontentloaded' });
      await sleep(1800);
      await cdpClick(cdp, mmPage, '[data-testid="network-list-item-options-button-eip155:56"]', null, 10000);
      await sleep(800);
      await cdpClick(cdp, mmPage, '[data-testid="network-list-item-options-edit"]', null, 8000);
      await sleep(1200);
      await cdpClick(cdp, mmPage, '[data-testid="test-add-rpc-drop-down"]', null, 8000);
      await sleep(1000);
      const clickedAddRpc =
        (await cdpClick(cdp, mmPage, '[data-testid="add-rpc-url-button"]', null, 4000)) ||
        (await cdpClick(cdp, mmPage, 'button', 'Add RPC URL', 4000));
      if (!clickedAddRpc) throw new Error('Could not find Add RPC URL button');
      await sleep(1000);
      const typedRpc =
        (await cdpType(cdp, mmPage, '[data-testid="rpc-url-input-test"]', customRpcUrl, 6000)) ||
        (await cdpType(cdp, mmPage, 'input[type="text"]', customRpcUrl, 6000));
      if (!typedRpc) throw new Error('Could not find RPC URL input');
      await sleep(800);
      const addedUrl =
        (await cdpClick(cdp, mmPage, 'button', 'Add URL', 15000)) ||
        (await cdpClick(cdp, mmPage, 'button', 'Add', 5000));
      if (!addedUrl) throw new Error('Could not confirm Add URL');
      await sleep(1500);
      const saved =
        (await cdpClick(cdp, mmPage, '[data-testid="page-container-footer-next"]', null, 10000)) ||
        (await cdpClick(cdp, mmPage, 'button', 'Save', 5000));
      if (!saved) throw new Error('Could not save BNB Chain network');
      await sleep(2000);
      configuredRpcMode = `custom-rpc:${customRpcUrl}`;
    }

    writeFileSync(
      setupMetaPath,
      JSON.stringify(
        {
          round: roundNum,
          extId,
          configuredRpcMode,
          disableTelemetry,
          telemetryActions,
          walletAddress: targetAddress,
          setupCompletedAt: new Date().toISOString(),
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    log('Setup complete! Closing browser cleanly before tcpdump capture window.');
  } else {
    // --- MEASURE PHASE (Runs 100% INSIDE the tcpdump capture window!) ---
    const startedAt = new Date().toISOString();
    let setupMeta = {};
    try {
      setupMeta = JSON.parse(readFileSync(setupMetaPath, 'utf8'));
    } catch {}

    const mmPage = await context.newPage();
    await mmPage.goto(`chrome-extension://${extId}/home.html`, { waitUntil: 'domcontentloaded' });
    await mmPage.bringToFront();
    const cdp = await createCdp(context, mmPage);

    // Unlock MetaMask
    log('Unlocking MetaMask...');
    if (await cdpFind(cdp, '[data-testid="unlock-password"]')) {
      await cdpType(cdp, mmPage, '[data-testid="unlock-password"]', MM_PASSWORD, 15000);
      await sleep(300);
      await cdpClick(cdp, mmPage, '[data-testid="unlock-submit"]', null, 10000);
      await sleep(3000);
    } else {
      // Wait up to 20s in case unlock form is still hydrating
      if (await cdpType(cdp, mmPage, '[data-testid="unlock-password"]', MM_PASSWORD, 20000)) {
        await sleep(300);
        await cdpClick(cdp, mmPage, '[data-testid="unlock-submit"]', null, 10000);
        await sleep(3000);
      }
    }

    // Open local loopback test dApp (http://127.0.0.1:4173) and connect MetaMask
    log('Connecting local loopback dApp (127.0.0.1:4173) to MetaMask...');
    const dappPage = await context.newPage();
    await dappPage.goto('http://127.0.0.1:4173/', { waitUntil: 'domcontentloaded' });
    await dappPage.evaluate(() => window.__deadropAudit.waitForProvider(20000));

    const accounts = await runWithPopupApproval(
      context,
      extId,
      'connect',
      dappPage.evaluate(() => window.__deadropAudit.request('eth_requestAccounts', [])),
      45000,
    );
    log('Connected accounts:', JSON.stringify(accounts));

    // Switch to BSC Mainnet (0x38)
    await runWithPopupApproval(
      context,
      extId,
      'switch-chain',
      dappPage.evaluate(() =>
        window.__deadropAudit.request('wallet_switchEthereumChain', [{ chainId: '0x38' }]),
      ),
      20000,
    );

    // Execute identical 5-call BSC Mainnet wallet RPC read suite
    log('Executing 5-call BSC Mainnet wallet RPC read suite...');
    const usdtBalCalldata = encodeFunctionData({
      abi: ERC20_ABI,
      functionName: 'balanceOf',
      args: [targetAddress],
    });
    const rpcResults = {};
    rpcResults.eth_chainId = await dappPage.evaluate(() => window.__deadropAudit.request('eth_chainId', []));
    rpcResults.eth_blockNumber = await dappPage.evaluate(() => window.__deadropAudit.request('eth_blockNumber', []));
    rpcResults.eth_getBalance = await dappPage.evaluate(
      (addr) => window.__deadropAudit.request('eth_getBalance', [addr, 'latest']),
      targetAddress,
    );
    rpcResults.eth_call_usdt_balanceOf = await dappPage.evaluate(
      ([to, data]) => window.__deadropAudit.request('eth_call', [{ to, data }, 'latest']),
      [BSC_USDT, usdtBalCalldata],
    );
    rpcResults.eth_getTransactionCount = await dappPage.evaluate(
      (addr) => window.__deadropAudit.request('eth_getTransactionCount', [addr, 'latest']),
      targetAddress,
    );

    const blockNum = parseInt(rpcResults.eth_blockNumber, 16);
    const bnbBal = Number(BigInt(rpcResults.eth_getBalance)) / 1e18;
    const usdtBal = Number(BigInt(rpcResults.eth_call_usdt_balanceOf)) / 1e18;
    const nonceVal = parseInt(rpcResults.eth_getTransactionCount, 16);
    log(`BSC Mainnet Reads OK -> chain=${rpcResults.eth_chainId} block=#${blockNum} BNB=${bnbBal} USDT=${usdtBal} nonce=${nonceVal}`);

    // Dwell 20s across MetaMask UI so steady-state background telemetry/polling fires identically across all 3 rounds
    log(`Dwelling ${dwellMs}ms in MetaMask Home/Activity UI...`);
    await mmPage.bringToFront();
    await mmPage.goto(`chrome-extension://${extId}/home.html`, { waitUntil: 'domcontentloaded' });
    await sleep(Math.floor(dwellMs / 2));
    await cdpClick(cdp, mmPage, '[data-testid="main-nav-activity"]', null, 3000).catch(() => {});
    await sleep(Math.floor(dwellMs / 4));
    await cdpClick(cdp, mmPage, '[data-testid="main-nav-home"]', null, 3000).catch(() => {});
    await sleep(Math.floor(dwellMs / 4));

    // Optional live BSC Mainnet 0.50 USDT transfer signed by real MetaMask v13.61.1!
    let txOutcome = null;
    if (sendUsdt) {
      log(`Executing LIVE BSC Mainnet ${usdtAmountStr} USDT transfer via MetaMask -> ${usdtRecipient}...`);
      await dappPage.bringToFront();
      const gasPriceHex = await dappPage.evaluate(() => window.__deadropAudit.request('eth_gasPrice', []));
      const liveGasWei = BigInt(gasPriceHex);
      const effectiveGasWei = liveGasWei > 100_000_000n ? liveGasWei : 100_000_000n;
      if (effectiveGasWei > 2_000_000_000n) {
        throw new Error(`Gas price ${effectiveGasWei} exceeds safety cap 2 gwei`);
      }
      const transferData = encodeFunctionData({
        abi: ERC20_ABI,
        functionName: 'transfer',
        args: [usdtRecipient, parseUnits(usdtAmountStr, 18)],
      });
      const txParams = {
        from: targetAddress,
        to: BSC_USDT,
        data: transferData,
        value: '0x0',
        gas: '0x11170', // 70,000 gas
        gasPrice: '0x' + effectiveGasWei.toString(16),
      };
      const txHash = await runWithPopupApproval(
        context,
        extId,
        'send-usdt-tx',
        dappPage.evaluate((p) => window.__deadropAudit.request('eth_sendTransaction', [p]), txParams),
        120000,
      );
      log('MetaMask returned BSC Mainnet txHash:', txHash);

      let receipt = null;
      for (let i = 0; i < 45; i++) {
        try {
          const r = await dappPage.evaluate(
            (h) => window.__deadropAudit.request('eth_getTransactionReceipt', [h]),
            txHash,
          );
          if (r && r.blockNumber) {
            receipt = r;
            break;
          }
        } catch (e) {
          log('Receipt poll retry:', String(e));
        }
        await sleep(2000);
      }
      if (!receipt || receipt.status !== '0x1') {
        throw new Error(`Transaction ${txHash} did not confirm with status 0x1`);
      }
      txOutcome = {
        txHash,
        from: targetAddress,
        to: usdtRecipient,
        token: BSC_USDT,
        usdtAmount: usdtAmountStr,
        blockNumber: parseInt(receipt.blockNumber, 16),
        gasUsed: BigInt(receipt.gasUsed).toString(),
        gasPriceWei: effectiveGasWei.toString(),
        status: receipt.status,
        explorerUrl: `https://bscscan.com/tx/${txHash}`,
        client: 'MetaMask Chrome Extension v13.61.1 inside Docker Chromium (pure-CDP confirmation)',
      };
      log('CONFIRMED ON BSC MAINNET:', JSON.stringify(txOutcome));
    }

    const output = {
      round: roundNum,
      startedAt,
      completedAt: new Date().toISOString(),
      metamaskVersion: '13.61.1',
      extensionId: extId,
      configuredRpcMode: setupMeta.configuredRpcMode ?? (customRpcUrl ? `custom-rpc:${customRpcUrl}` : 'default-metamask-bsc-infura'),
      disableTelemetry: setupMeta.disableTelemetry ?? disableTelemetry,
      telemetryActions: setupMeta.telemetryActions ?? [],
      walletAddress: targetAddress,
      connectedAccounts: accounts,
      rpcResults: {
        eth_chainId: rpcResults.eth_chainId,
        eth_blockNumber: rpcResults.eth_blockNumber,
        blockNumber: blockNum,
        bnbBalanceWei: BigInt(rpcResults.eth_getBalance).toString(),
        bnbBalanceFormatted: bnbBal.toFixed(6),
        usdtBalanceUnits: BigInt(rpcResults.eth_call_usdt_balanceOf).toString(),
        usdtBalanceFormatted: usdtBal.toFixed(4),
        nonce: nonceVal,
      },
      dwellMs,
      transaction: txOutcome,
      ok: true,
    };
    writeFileSync(outPath, JSON.stringify(output, null, 2) + '\n', 'utf8');
    log('Measure phase complete! Wrote', outPath);
  }
} finally {
  await context.close().catch(() => {});
  if (dappProc) dappProc.kill();
}

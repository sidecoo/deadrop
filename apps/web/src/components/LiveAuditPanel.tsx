import { useState } from 'react';
import {
  generateEphemeralBurner,
  runBlobWorkerCspProbe,
  runEgressPolicyProbes,
  runIframeBroadcastRawTx,
  runIframeReadAccount,
  runLiveBrowserNymAudit,
  runMainThreadGuardProbes,
  signTestnetTransferOffline,
  type BrowserGuardProbeResult,
  type BrowserResourceLedger,
  type ChainAuditEntry,
  type ContextRole,
  type CspWorkerProbeResult,
  type ExitIdentity,
  type IframeBroadcastResult,
  type IframeReadResult,
  type LiveBrowserAuditResult,
  type PlantedPolicyProbe,
} from '../lib/nym-bridge.ts';
import { MIN_JUDGE_DEMO_WEI, PUBLIC_JUDGE_TESTNET_SLOTS } from '../lib/judge-faucet-keys.ts';
import {
  AIRLOCK_AUDIT,
  BENCHMARK_SUMMARY,
  BYPASS_3PHASE,
  DEPLOYMENT_PROOF,
  MAINNET_MULTICHAIN_8004,
  MAINNET_PROOF,
  METAMASK_SIDECHANNEL,
  PQ_ATTESTATION_PROOF,
  WALLET_MAINNET_SESSION,
} from '../data/captures.ts';
import { RpcPerspectivePanel } from './RpcPerspectivePanel.tsx';
import { MetaMaskComparePanel } from './MetaMaskComparePanel.tsx';
import { PortfolioInspectorPanel } from './PortfolioInspectorPanel.tsx';
import { EscapeMatrixPanel } from './EscapeMatrixPanel.tsx';

interface LiveAuditPanelProps {
  onAuditComplete?: (res: LiveBrowserAuditResult) => void;
  onLedgerChange?: (ledger: BrowserResourceLedger) => void;
}

function renderChainStatus(entry: ChainAuditEntry) {
  if (entry.ok && entry.blockNumber !== undefined) {
    return (
      <>
        <span className="badge badge--deposit">OK</span>{' '}
        <span>
          block #{entry.blockNumber.toLocaleString()} ({entry.ms} ms)
        </span>
      </>
    );
  }
  return (
    <>
      <span className="badge badge--danger">FAILED</span>{' '}
      <span className="text-danger">{entry.error ?? 'unreachable'} ({entry.ms} ms)</span>
    </>
  );
}

export function LiveAuditPanel({ onAuditComplete, onLedgerChange }: LiveAuditPanelProps) {
  const [role, setRole] = useState<ContextRole>('read');
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState<string | null>(null);
  const [auditResult, setAuditResult] = useState<LiveBrowserAuditResult | null>(null);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [runCount, setRunCount] = useState(0);
  const [previousExits, setPreviousExits] = useState<ExitIdentity[]>([]);

  const [cspResult, setCspResult] = useState<CspWorkerProbeResult | null>(null);
  const [guardResults, setGuardResults] = useState<BrowserGuardProbeResult[] | null>(null);
  const [policyResults, setPolicyResults] = useState<PlantedPolicyProbe[] | null>(null);

  // Interactive Dual-Iframe Dual-Context Transfer state (moved up front for judges)
  const [txChainId, setTxChainId] = useState<number>(97);
  const [activeJudgeSlot, setActiveJudgeSlot] = useState<number>(1);
  const [burnerAddress, setBurnerAddress] = useState<string>(PUBLIC_JUDGE_TESTNET_SLOTS[0]!.address);
  const [burnerPk, setBurnerPk] = useState<string>(PUBLIC_JUDGE_TESTNET_SLOTS[0]!.privateKey);
  const [recipient, setRecipient] = useState<string>('0x000000000000000000000000000000000000dEaD');
  const [valueBnb, setValueBnb] = useState<string>('0.00001');
  const [rawTxInput, setRawTxInput] = useState<string>('');
  const [oneClickBusy, setOneClickBusy] = useState(false);
  const [iframeReadBusy, setIframeReadBusy] = useState(false);
  const [iframeReadRes, setIframeReadRes] = useState<IframeReadResult | null>(null);
  const [iframeBcastBusy, setIframeBcastBusy] = useState(false);
  const [iframeBcastRes, setIframeBcastRes] = useState<IframeBroadcastResult | null>(null);
  const [iframeNotice, setIframeNotice] = useState<string | null>(null);

  const handleRunLiveAudit = async (hotSwapExit = false) => {
    setRunning(true);
    setAuditError(null);
    setProgress(
      hotSwapExit
        ? 'Hot-swapping Nym exit inside a fresh isolated /tunnel-frame iframe (no page reload)…'
        : 'Starting ephemeral Nym WASM tunnel inside isolated /tunnel-frame iframe…',
    );
    try {
      const res = await runLiveBrowserNymAudit(
        role,
        (step) => setProgress(step),
        hotSwapExit && previousExits.length > 0 ? { excludeExits: previousExits.slice(-6) } : undefined,
      );
      setAuditResult(res);
      setCspResult(res.cspProbe);
      setGuardResults(res.guardProbes);
      setRunCount((c) => c + 1);
      setPreviousExits((prev) => [...prev, res.exit]);

      if (res.allChainsVerified) {
        setProgress(
          `${res.chainsVerifiedCount}/${res.chainsTotalCount} chains verified via Nym exit ${res.exit.ip} — ephemeral iframe destroyed & IndexedDB wipe ${res.indexedDbWiped ? 'verified' : 'requested'}.`,
        );
      } else {
        setProgress(
          `Partial: ${res.chainsVerifiedCount}/${res.chainsTotalCount} chains verified (${res.failedChainSummaries.join('; ')}). Click Hot-Swap Exit & Re-Run to try a fresh Nym exit without reloading.`,
        );
      }
      onAuditComplete?.(res);
    } catch (err) {
      setAuditError(err instanceof Error ? err.message : String(err));
      setProgress(null);
    } finally {
      setRunning(false);
    }
  };

  const handleRunOfflineProbes = async () => {
    setGuardResults(await runMainThreadGuardProbes());
    setCspResult(await runBlobWorkerCspProbe());
    setPolicyResults(runEgressPolicyProbes(role));
  };

  const handleSelectJudgeSlot = (slotNum: number) => {
    const found = PUBLIC_JUDGE_TESTNET_SLOTS.find((s) => s.slot === slotNum) ?? PUBLIC_JUDGE_TESTNET_SLOTS[0]!;
    setActiveJudgeSlot(found.slot);
    setBurnerAddress(found.address);
    setBurnerPk(found.privateKey);
    setRawTxInput('');
    setIframeNotice(
      `Loaded ${found.label} (${found.address}) — public zero-value BSC Testnet-97 key (no wallet extension required).`,
    );
  };

  const handleGenerateBurner = () => {
    const b = generateEphemeralBurner();
    setActiveJudgeSlot(0);
    setBurnerAddress(b.address);
    setBurnerPk(b.privateKey);
    setRawTxInput('');
    setIframeNotice(
      `Generated fresh ephemeral testnet burner ${b.address} in browser RAM (never leaves device). Fund via BSC/opBNB faucet or pick a public judge testnet key.`,
    );
  };

  /**
   * One-click Chain-97 dual-context send for judges with no wallet installed:
   * auto-rotates across PUBLIC_JUDGE_TESTNET_SLOTS until it finds one with >= MIN_JUDGE_DEMO_WEI,
   * signs locally offline in browser RAM, and broadcasts via a second disjoint Nym exit iframe.
   */
  const handleOneClickJudgeSend = async () => {
    setOneClickBusy(true);
    setTxChainId(97);
    setIframeBcastRes(null);
    try {
      let chosenSlot = PUBLIC_JUDGE_TESTNET_SLOTS[0]!;
      let chosenRead: IframeReadResult | null = null;

      for (const slot of PUBLIC_JUDGE_TESTNET_SLOTS) {
        setActiveJudgeSlot(slot.slot);
        setBurnerAddress(slot.address);
        setBurnerPk(slot.privateKey);
        setIframeNotice(
          `[Auto-Key ${slot.slot}/${PUBLIC_JUDGE_TESTNET_SLOTS.length}] Checking ${slot.label} via Isolated Iframe A (Quad9 9.9.9.10)…`,
        );
        const readRes = await runIframeReadAccount(97, slot.address);
        setIframeReadRes(readRes);
        if (readRes.ok && BigInt(readRes.balanceWei ?? '0') >= MIN_JUDGE_DEMO_WEI) {
          chosenSlot = slot;
          chosenRead = readRes;
          break;
        }
      }

      if (!chosenRead || !chosenRead.ok || !chosenRead.exit || chosenRead.nonce === undefined || !chosenRead.gasPriceWei) {
        setIframeNotice(
          `All ${PUBLIC_JUDGE_TESTNET_SLOTS.length} public Testnet-97 judge demo slots are currently below 0.00005 tBNB. Refill with \`DEADROP_TESTNET_PK=0x... node scripts/fund-judge-keys.mjs --yes\` or paste your own funded testnet key below.`,
        );
        return;
      }

      setIframeNotice(
        `Signing 0.00001 tBNB transfer offline in browser RAM with ${chosenSlot.label} (nonce ${chosenRead.nonce})…`,
      );
      const signed = await signTestnetTransferOffline({
        privateKey: chosenSlot.privateKey,
        chainId: 97,
        to: recipient.trim() as `0x${string}`,
        valueBnb: '0.00001',
        nonce: chosenRead.nonce,
        gasPriceWei: BigInt(chosenRead.gasPriceWei),
      });
      setRawTxInput(signed);

      setIframeNotice(
        `Broadcasting via Isolated Iframe B (AdGuard 94.140.14.140 · distinct exit ≠ #${chosenRead.exit.nodeId})…`,
      );
      const bcastRes = await runIframeBroadcastRawTx(97, signed, chosenRead.exit);
      setIframeBcastRes(bcastRes);
      if (bcastRes.ok) {
        const statusSummary =
          bcastRes.status === 'confirmed'
            ? `confirmed (block #${bcastRes.blockNumber ?? '?'})`
            : 'broadcast submitted (receipt pending — verify on explorer)';
        setIframeNotice(
          `One-click Chain-97 dual-context send ${statusSummary}! Read exit #${chosenRead.exit.nodeId} (${chosenRead.exit.location ?? '?'}) ≠ Broadcast exit #${bcastRes.exit?.nodeId} (${bcastRes.exit?.location ?? '?'}) · tx ${bcastRes.txHash}`,
        );
      } else {
        setIframeNotice(`Iframe B broadcast error: ${bcastRes.error}`);
      }
    } catch (e) {
      setIframeNotice(`One-click judge send failed: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setOneClickBusy(false);
    }
  };

  const handleIframeRead = async () => {
    setIframeReadBusy(true);
    setIframeNotice('Booting Isolated Iframe A (Read Context · Quad9 Unfiltered 9.9.9.10)…');
    try {
      const r = await runIframeReadAccount(txChainId, burnerAddress);
      setIframeReadRes(r);
      if (r.ok) {
        setIframeNotice(
          `Iframe A Read complete via ${r.exit?.ip} (nym-node #${r.exit?.nodeId}, ${r.rpcOperator}). Balance: ${(Number(r.balanceWei ?? '0') / 1e18).toFixed(6)} tBNB · Nonce: ${r.nonce}. Sign offline below, then broadcast via Isolated Iframe B.`,
        );
      } else {
        setIframeNotice(`Iframe A error: ${r.error}`);
      }
    } catch (e) {
      setIframeNotice(`Iframe A failed: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setIframeReadBusy(false);
    }
  };

  const handleOfflineSign = async () => {
    if (!iframeReadRes?.ok || iframeReadRes.nonce === undefined || !iframeReadRes.gasPriceWei) {
      setIframeNotice('Run Step 1 (Isolated Iframe A Read) first so nonce & gasPrice come strictly from the Read Nym context.');
      return;
    }
    if (!/^0x[0-9a-fA-F]{64}$/.test(burnerPk.trim())) {
      setIframeNotice('Paste a 0x-prefixed 32-byte testnet private key (or paste an already-signed rawTx directly into Step 3).');
      return;
    }
    try {
      const signed = await signTestnetTransferOffline({
        privateKey: burnerPk.trim() as `0x${string}`,
        chainId: txChainId,
        to: recipient.trim() as `0x${string}`,
        valueBnb,
        nonce: iframeReadRes.nonce,
        gasPriceWei: BigInt(iframeReadRes.gasPriceWei),
      });
      setRawTxInput(signed);
      setIframeNotice('Transaction signed locally offline in browser RAM. Ready to broadcast through Isolated Iframe B (distinct Nym exit + distinct RPC + AdGuard DoH).');
    } catch (e) {
      setIframeNotice(`Offline sign error: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const handleIframeBroadcast = async () => {
    if (!iframeReadRes?.ok || !iframeReadRes.exit) {
      setIframeNotice('Run Step 1 (Isolated Iframe A Read) first so Iframe B can enforce assertExitIsolated() against the Read exit.');
      return;
    }
    if (!/^0x[0-9a-fA-F]+$/.test(rawTxInput.trim())) {
      setIframeNotice('Sign offline in Step 2 or paste a signed 0x-prefixed rawTx first.');
      return;
    }
    setIframeBcastBusy(true);
    setIframeNotice('Booting Isolated Iframe B (Broadcast Context · AdGuard Unfiltered 94.140.14.140 · distinct exit /24 & node_id)…');
    try {
      const r = await runIframeBroadcastRawTx(txChainId, rawTxInput.trim(), iframeReadRes.exit);
      setIframeBcastRes(r);
      if (r.ok) {
        setIframeNotice(
          `Broadcast complete via ${r.exit?.ip} (nym-node #${r.exit?.nodeId}, ${r.rpcOperator})! Tx: ${r.txHash} (block ${r.blockNumber ?? 'pending'}).`,
        );
      } else {
        setIframeNotice(`Iframe B error: ${r.error}`);
      }
    } catch (e) {
      setIframeNotice(`Iframe B failed: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setIframeBcastBusy(false);
    }
  };

  const explorerTxBase = txChainId === 5611 ? 'https://opbnb-testnet.bscscan.com/tx/' : 'https://testnet.bscscan.com/tx/';
  const matrixSummary = (AIRLOCK_AUDIT as { matrix?: { totalVectors: number; summary: { deadropAirlock: { leaked: number } } } }).matrix;
  const airlockBadgeText = matrixSummary
    ? `${matrixSummary.summary.deadropAirlock.leaked}/${matrixSummary.totalVectors} Escape Leaks`
    : '0/16 Escape Leaks';

  const statusCalloutClass = !auditResult
    ? 'callout callout--deposit'
    : auditResult.allChainsVerified
      ? 'callout callout--deposit'
      : auditResult.chainsVerifiedCount > 0
        ? 'callout callout--spend'
        : 'callout callout--danger';

  return (
    <div className="tabpanel-inner">
      {/* 1. Above-the-Fold Hero Proof: Empirical 3-Round MetaMask v13.61.1 tcpdump Comparison + Interactive Domain Inspector */}
      <MetaMaskComparePanel />

      {/* 2. Live RPC's-Eye View: Account A vs Account B Dual-Exit Nym Split + Fail-Closed Drill + ResourceTiming Ledger */}
      <RpcPerspectivePanel onLedgerChange={onLedgerChange} />

      {/* 2. Elevated Mainnet Proof Overview Strip + Live Mainnet Cards Directly Below Hero */}
      <section className="grid-4" aria-label="Verified network privacy metrics">
        <div className="kpi-card">
          <span className="kpi-label">100% Nym On-Chain Proof</span>
          <span className="kpi-value kpi-value--deposit">
            {DEPLOYMENT_PROOF.totalOnChainTxs} Live Txs
          </span>
          <span className="kpi-note">
            6 Mainnet (BSC 56 + opBNB 204) + 8 Testnet · 3× Sourcify exact_match · 0 clearnet RPCs
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Mainnet Multi-Chain + 8004</span>
          <span className="kpi-value kpi-value--mainnet">opBNB 204 · #426304</span>
          <span className="kpi-note">
            <a href={MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.explorerUrl} target="_blank" rel="noopener noreferrer">
              opBNBScan ↗
            </a>{' '}
            ·{' '}
            <a href={MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.explorerUrl} target="_blank" rel="noopener noreferrer">
              ERC-8004 ↗
            </a>{' '}
            · 4-Lane USDT (US/UA/FI/NL)
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">MetaMask 3-Round tcpdump</span>
          <span className="kpi-value kpi-value--deposit">29 → 13 → 0</span>
          <span className="kpi-note">
            v13.61.1 clearnet domains: 2,044 → 506 → 0 pkts · {airlockBadgeText} · Node {BYPASS_3PHASE.positiveVerdict}
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Post-Quantum + 20-Run</span>
          <span className="kpi-value kpi-value--spend">ML-DSA-65 Live</span>
          <span className="kpi-note">
            BEP-736 0x71 (9k gas) · {BENCHMARK_SUMMARY.succeeded}/{BENCHMARK_SUMMARY.totalRuns} bench · deadrop wrap
          </span>
        </div>
      </section>

      <section className="panel" aria-labelledby="v4-highlights-heading">
        <div className="panel-header">
          <div>
            <h2 id="v4-highlights-heading" className="panel-title">
              Verified Live Mainnet &amp; Technical Proofs — MetaMask v13.61.1 Airlock <code>0.50 USDT</code>, opBNB (204), BSC (56) ERC-8004 <code>#426304</code>, 4-Lane USDT &amp; BEP-736 <code>0x71</code> PQ
            </h2>
            <p className="panel-subtitle">
              All {DEPLOYMENT_PROOF.totalOnChainTxs} live BNB Chain &amp; opBNB transactions (6 Mainnet + 8 Testnet), empirical 3-round Docker Chrome + MetaMask v13.61.1 <code>tcpdump</code> captures, kernel-level container airlock captures, and SHA-256 digests are verified in 1 command via <code>node scripts/verify-submission.mjs</code>. Deadrop protects network-layer metadata (IP, DNS, timing, RPC/account linkage); on-chain address privacy is explicitly out of scope per Nym track rules.
            </p>
          </div>
          <span className="badge badge--deposit">0 Clearnet RPCs · 0 External CDNs</span>
        </div>

        <div className="grid-3">
          <div className="ctx-card ctx-card--deposit">
            <div className="btn-row flex-between">
              <strong>opBNB Mainnet (204) Dual-Context Tx</strong>
              <a
                href={MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.explorerUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="badge badge--mainnet"
              >
                opBNBScan ↗
              </a>
            </div>
            <dl className="kv-list">
              <dt>Mainnet Tx</dt>
              <dd className="mono">
                <a
                  href={MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.explorerUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.txHash.slice(0, 14)}…
                  {MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.txHash.slice(-6)} ↗
                </a>{' '}
                (#{MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.blockNumber.toLocaleString()})
              </dd>
              <dt>Read Exit (DE)</dt>
              <dd className="mono">
                {MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.isolation.readLane.exit.subnet24} (#
                {MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.isolation.readLane.exit.nodeId}) ·{' '}
                {MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.isolation.readLane.rpcOperator}
              </dd>
              <dt>Broadcast Exit (#2193)</dt>
              <dd className="mono">
                {MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.isolation.broadcastLane.exit.subnet24} (#
                {MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.isolation.broadcastLane.exit.nodeId},{' '}
                {MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.isolation.broadcastLane.exit.hostname}; dir location unset) ·{' '}
                {MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.isolation.broadcastLane.rpcOperator}
              </dd>
              <dt>Isolation &amp; Fee</dt>
              <dd className="mono">
                {MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.isolation.stats.paddedPayloads} of{' '}
                {MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.isolation.stats.totalRequests} 2048B pad (6 Read + 5 Bcast; 4 on final Bcast lane) · 21,000 gas ·{' '}
                {MAINNET_MULTICHAIN_8004.legs.opbnbMainnet204.l2FeeBnb} BNB
              </dd>
            </dl>
          </div>

          <div className="ctx-card ctx-card--spend">
            <div className="btn-row flex-between">
              <strong>BSC Mainnet (56) ERC-8004 <code>#{MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.agentId}</code></strong>
              <a
                href={MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.explorerUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="badge badge--mainnet"
              >
                BscScan ↗
              </a>
            </div>
            <dl className="kv-list">
              <dt>Mint Tx</dt>
              <dd className="mono">
                <a
                  href={MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.explorerUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.txHash.slice(0, 14)}…
                  {MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.txHash.slice(-6)} ↗
                </a>{' '}
                (#{MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.blockNumber.toLocaleString()})
              </dd>
              <dt>Official Registry</dt>
              <dd className="mono">
                <a
                  href={MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.registryExplorerUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.registryAddress.slice(0, 14)}…
                  {MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.registryAddress.slice(-6)} ↗
                </a>
              </dd>
              <dt>Read ≠ Broadcast</dt>
              <dd className="mono">
                CA #{MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.isolation.readLane.exit.nodeId} (
                {MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.isolation.readLane.exit.subnet24}) ≠ DE #
                {MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.isolation.broadcastLane.exit.nodeId} (
                {MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.isolation.broadcastLane.exit.subnet24})
              </dd>
              <dt>Isolation &amp; Fee</dt>
              <dd className="mono">
                {MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.isolation.stats.paddedPayloads} of{' '}
                {MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.isolation.stats.totalRequests} 2048B pad · 661,510 gas ·{' '}
                {MAINNET_MULTICHAIN_8004.legs.bscMainnet56Erc8004.totalFeeBnb} BNB
              </dd>
            </dl>
          </div>

          <div className="ctx-card ctx-card--deposit">
            <div className="btn-row flex-between">
              <strong>4-Lane Dual-Account BSC Mainnet USDT</strong>
              <span className="badge badge--deposit">4 Countries · 4 Exits</span>
            </div>
            <dl className="kv-list">
              <dt>Acct A (0xD422…700b)</dt>
              <dd className="mono">
                US #{WALLET_MAINNET_SESSION.accountLaneMap.accountA.readExit.nodeId} ≠ UA #
                {WALLET_MAINNET_SESSION.accountLaneMap.accountA.broadcastExit.nodeId} ·{' '}
                <a
                  href={WALLET_MAINNET_SESSION.transactions[0]!.explorerUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  Tx A #{WALLET_MAINNET_SESSION.transactions[0]!.blockNumber.toLocaleString()} ↗
                </a>
              </dd>
              <dt>Acct B (0x9EbC…80Fd)</dt>
              <dd className="mono">
                FI #{WALLET_MAINNET_SESSION.accountLaneMap.accountB.readExit.nodeId} ≠ NL #
                {WALLET_MAINNET_SESSION.accountLaneMap.accountB.broadcastExit.nodeId} ·{' '}
                <a
                  href={WALLET_MAINNET_SESSION.transactions[1]!.explorerUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  Tx B #{WALLET_MAINNET_SESSION.transactions[1]!.blockNumber.toLocaleString()} ↗
                </a>
              </dd>
              <dt>Strict 4-Lane Proof</dt>
              <dd className="mono">
                exactFourLanesVerified=true · extraGlobalLaneSpawned=false
              </dd>
              <dt>Padding &amp; Topology</dt>
              <dd className="mono">
                {WALLET_MAINNET_SESSION.stats.paddedPayloads} of {WALLET_MAINNET_SESSION.stats.totalRequests} 2048B pad · A→A &amp; B→B (0.01 USDT)
              </dd>
            </dl>
          </div>
        </div>

        <div className="grid-3 mt-md">
          <div className="ctx-card ctx-card--deposit">
            <div className="btn-row flex-between">
              <strong>BSC Mainnet (Chain 56) Dual-Context Proof</strong>
              <a
                href={MAINNET_PROOF.explorerUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="badge badge--mainnet"
              >
                BscScan Mainnet ↗
              </a>
            </div>
            <dl className="kv-list">
              <dt>Mainnet Tx</dt>
              <dd className="mono">
                {MAINNET_PROOF.txHash.slice(0, 14)}…{MAINNET_PROOF.txHash.slice(-6)} (#{MAINNET_PROOF.blockNumber.toLocaleString()})
              </dd>
              <dt>Read Exit (AU)</dt>
              <dd className="mono">
                {MAINNET_PROOF.readContext.exit.ip} (#{MAINNET_PROOF.readContext.exit.nodeId}) · {MAINNET_PROOF.readContext.rpcOperator}
              </dd>
              <dt>Broadcast Exit (NL)</dt>
              <dd className="mono">
                {MAINNET_PROOF.broadcastContext.exit.ip} (#{MAINNET_PROOF.broadcastContext.exit.nodeId}) · {MAINNET_PROOF.broadcastContext.rpcOperator}
              </dd>
              <dt>Isolation &amp; Fee</dt>
              <dd className="mono">
                {MAINNET_PROOF.fiveDimensionIsolation.padBytes}B pad · {MAINNET_PROOF.fiveDimensionIsolation.broadcastDelayMs} ms jitter · {MAINNET_PROOF.totalFeeBnb} BNB · 0 bypasses
              </dd>
            </dl>
          </div>

          <div className="ctx-card ctx-card--spend">
            <div className="btn-row flex-between">
              <strong>BEP-736 <code>0x71</code> ML-DSA-65 Attestation</strong>
              <a
                href={PQ_ATTESTATION_PROOF.sourcifyUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="badge badge--deposit"
              >
                Sourcify #{PQ_ATTESTATION_PROOF.sourcifyMatchId} ↗
              </a>
            </div>
            <dl className="kv-list">
              <dt>Contract (BSC 97)</dt>
              <dd className="mono">{PQ_ATTESTATION_PROOF.contractAddress}</dd>
              <dt>Precompile</dt>
              <dd className="mono">
                0x71 · {PQ_ATTESTATION_PROOF.algorithm} · {PQ_ATTESTATION_PROOF.fixedVerificationGas.toLocaleString()} gas
              </dd>
              <dt>3-Country Exits</dt>
              <dd className="mono">
                DE #{PQ_ATTESTATION_PROOF.readExit.nodeId} · CH #{PQ_ATTESTATION_PROOF.deployExit.nodeId} · AT #{PQ_ATTESTATION_PROOF.attestExit.nodeId}
              </dd>
              <dt>Live Txs</dt>
              <dd className="mono">
                <a href={PQ_ATTESTATION_PROOF.deployExplorerUrl} target="_blank" rel="noopener noreferrer">
                  Deploy #{PQ_ATTESTATION_PROOF.deployBlock} ↗
                </a>{' '}
                ·{' '}
                <a href={PQ_ATTESTATION_PROOF.attestExplorerUrl} target="_blank" rel="noopener noreferrer">
                  Attest #{PQ_ATTESTATION_PROOF.attestBlock} ↗
                </a>
              </dd>
            </dl>
          </div>

          <div className="ctx-card ctx-card--deposit">
            <div className="btn-row flex-between">
              <strong>Real MetaMask v13.61.1 Airlock · 0.50 USDT</strong>
              <a
                href={METAMASK_SIDECHANNEL.rounds.round3DeadropAirlock.driver.transaction.explorerUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="badge badge--mainnet"
              >
                BscScan Mainnet ↗
              </a>
            </div>
            <dl className="kv-list">
              <dt>Mainnet Tx</dt>
              <dd className="mono">
                <a
                  href={METAMASK_SIDECHANNEL.rounds.round3DeadropAirlock.driver.transaction.explorerUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {METAMASK_SIDECHANNEL.summary.round3DeadropAirlock.mainnetUsdtTxHash.slice(0, 14)}…
                  {METAMASK_SIDECHANNEL.summary.round3DeadropAirlock.mainnetUsdtTxHash.slice(-6)} ↗
                </a>{' '}
                (#{METAMASK_SIDECHANNEL.summary.round3DeadropAirlock.mainnetUsdtBlock.toLocaleString()})
              </dd>
              <dt>3-Round tcpdump</dt>
              <dd className="mono">
                R1 {METAMASK_SIDECHANNEL.summary.round1DefaultMetaMask.distinctExternalDomains} domains ({METAMASK_SIDECHANNEL.summary.round1DefaultMetaMask.externalClearnetPackets.toLocaleString()} pkts) → R2 {METAMASK_SIDECHANNEL.summary.round2ProxyPlusTelemetryOff.distinctExternalDomains} ({METAMASK_SIDECHANNEL.summary.round2ProxyPlusTelemetryOff.externalClearnetPackets} pkts, 0 BNB RPC) → <strong>R3 0 domains / 0 pkts</strong>
              </dd>
              <dt>Read ≠ Broadcast</dt>
              <dd className="mono">
                IT #2782 / HU #2785 / CA #3070 (Quad9 + PublicNode) ≠ SE #2822 (AdGuard + BNB Official)
              </dd>
              <dt>Exit Capture &amp; Pad</dt>
              <dd className="mono">
                {METAMASK_SIDECHANNEL.summary.round3DeadropAirlock.deadropProxyMeasurePaddedPayloads}/
                {METAMASK_SIDECHANNEL.summary.round3DeadropAirlock.deadropProxyMeasureRequests} 2048B pad · 0 non-Nym exit pkts ({METAMASK_SIDECHANNEL.rounds.round3DeadropAirlock.exitNamespacePcap.totalPacketsCaptured.toLocaleString()} total)
              </dd>
            </dl>
          </div>
        </div>
      </section>

      {/* 3. 1-RTT Single-Account Multicall3 Private BNB Portfolio & Allowance Inspector + PancakeSwap V2 Quote */}
      <PortfolioInspectorPanel />

      {/* 3. Front-Row Interactive Dual-Context Send (Read -> Offline Sign -> Isolated Broadcast + One-Click Judge Auto-Key) */}
      <section className="panel" aria-labelledby="dual-iframe-heading">
        <div className="panel-header">
          <div>
            <h2 id="dual-iframe-heading" className="panel-title">
              Read → Offline Sign → Isolated Broadcast (Two Independent Nym WASM Iframes)
            </h2>
            <p className="panel-subtitle">
              <strong>Iframe A (Read · Quad9 9.9.9.10 · RPC A)</strong> fetches nonce &amp; balance, signing happens offline in local RAM, and{' '}
              <strong>Iframe B (Broadcast · AdGuard 94.140.14.140 · RPC B)</strong> enforces distinct <code>/24</code> &amp; <code>node_id</code> isolation and polls the receipt strictly over Nym. Judges without a wallet can use the 3 public zero-value BSC Testnet-97 auto-switching demo keys.
            </p>
          </div>
          <div className="btn-row">
            <select
              aria-label="Testnet Chain"
              className="btn"
              value={txChainId}
              onChange={(e) => setTxChainId(Number(e.target.value))}
              disabled={oneClickBusy}
            >
              <option value={97}>BSC Testnet (97)</option>
              <option value={5611}>opBNB Testnet (5611)</option>
            </select>
            <button
              type="button"
              className="btn btn--spend"
              onClick={handleOneClickJudgeSend}
              disabled={oneClickBusy || iframeReadBusy || iframeBcastBusy}
            >
              {oneClickBusy ? 'Running Auto-Key Dual-Iframe Send…' : 'One-Click Judge Testnet Send (Chain 97)'}
            </button>
            <button type="button" className="btn" onClick={handleGenerateBurner} disabled={oneClickBusy}>
              Generate Burner
            </button>
          </div>
        </div>

        <div className="btn-row mb-sm" role="group" aria-label="Public zero-value BSC Testnet-97 demo keys">
          <span className="kpi-label">Public Testnet-97 Demo Keys (Zero Value):</span>
          {PUBLIC_JUDGE_TESTNET_SLOTS.map((slot) => (
            <button
              key={slot.slot}
              type="button"
              className={`btn ${activeJudgeSlot === slot.slot ? 'btn--deposit' : ''}`}
              onClick={() => handleSelectJudgeSlot(slot.slot)}
              disabled={oneClickBusy}
            >
              Key #{slot.slot} ({slot.address.slice(0, 6)}…{slot.address.slice(-4)})
            </button>
          ))}
        </div>

        <div className="form-grid">
          <div className="field">
            <label htmlFor="burner-addr">Account Address (Queried via Iframe A Read)</label>
            <input
              id="burner-addr"
              className="mono"
              value={burnerAddress}
              onChange={(e) => setBurnerAddress(e.target.value)}
              placeholder="0x..."
            />
          </div>
          <div className="field">
            <label htmlFor="recipient-addr">Recipient Address (Testnet)</label>
            <input
              id="recipient-addr"
              className="mono"
              value={recipient}
              onChange={(e) => setRecipient(e.target.value)}
              placeholder="0x..."
            />
          </div>
          <div className="field">
            <label htmlFor="value-bnb">Amount (tBNB)</label>
            <input
              id="value-bnb"
              className="mono"
              value={valueBnb}
              onChange={(e) => setValueBnb(e.target.value)}
            />
          </div>
        </div>

        <div className="form-grid mt-sm">
          <div className="field">
            <label htmlFor="burner-pk">Testnet Private Key (Local RAM Only — Never Leaves Device)</label>
            <input
              id="burner-pk"
              type="password"
              className="mono"
              value={burnerPk}
              onChange={(e) => setBurnerPk(e.target.value)}
              placeholder="0x... (optional if pasting pre-signed rawTx)"
            />
          </div>
          <div className="field">
            <label htmlFor="raw-tx-input">Signed Raw Transaction (Offline Signed or Pasted)</label>
            <input
              id="raw-tx-input"
              className="mono"
              value={rawTxInput}
              onChange={(e) => setRawTxInput(e.target.value)}
              placeholder="0x02... or 0xf8..."
            />
          </div>
        </div>

        <div className="btn-row mt-sm">
          <button type="button" className="btn btn--deposit" onClick={handleIframeRead} disabled={iframeReadBusy || oneClickBusy}>
            {iframeReadBusy ? 'Iframe A Reading over Nym…' : '1. Read State via Iframe A (Quad9 + RPC A)'}
          </button>
          <button type="button" className="btn" onClick={handleOfflineSign} disabled={!iframeReadRes?.ok || oneClickBusy}>
            2. Sign Tx Offline (Local RAM)
          </button>
          <button
            type="button"
            className="btn btn--spend"
            onClick={handleIframeBroadcast}
            disabled={iframeBcastBusy || oneClickBusy || !iframeReadRes?.ok || !rawTxInput.trim()}
          >
            {iframeBcastBusy ? 'Iframe B Broadcasting over Nym…' : '3. Broadcast & Poll Receipt via Iframe B (AdGuard + RPC B)'}
          </button>
        </div>

        {iframeNotice && (
          <div className="callout callout--deposit mt-sm" role="status">
            <span className="mono">{iframeNotice}</span>
          </div>
        )}

        {(iframeReadRes || iframeBcastRes) && (
          <div className="grid-2 mt-sm">
            {iframeReadRes?.ok && (
              <div className="ctx-card ctx-card--deposit">
                <div className="btn-row flex-between">
                  <strong>Iframe A · Read Context (Quad9 9.9.9.10)</strong>
                  <span className="badge badge--deposit">
                    {iframeReadRes.indexedDbWiped ? 'IDB Wipe Verified' : 'Closed'}
                  </span>
                </div>
                <dl className="kv-list">
                  <dt>Exit IP &amp; /24</dt>
                  <dd className="mono">
                    {iframeReadRes.exit?.ip} ({iframeReadRes.exit?.subnet24})
                  </dd>
                  <dt>Validator Node</dt>
                  <dd className="mono">
                    nym-node #{iframeReadRes.exit?.nodeId} ({iframeReadRes.exit?.location ?? '?'})
                  </dd>
                  <dt>RPC Operator</dt>
                  <dd className="mono">{iframeReadRes.rpcOperator}</dd>
                  <dt>Balance / Nonce</dt>
                  <dd className="mono">
                    {(Number(iframeReadRes.balanceWei ?? '0') / 1e18).toFixed(6)} tBNB · nonce {iframeReadRes.nonce}
                  </dd>
                  <dt>Setup / Block</dt>
                  <dd className="mono">
                    {iframeReadRes.setupMs} ms · block #{iframeReadRes.blockNumber}
                  </dd>
                </dl>
              </div>
            )}

            {iframeBcastRes?.ok && (
              <div className="ctx-card ctx-card--spend">
                <div className="btn-row flex-between">
                  <strong>Iframe B · Broadcast Context (AdGuard 94.140.14.140)</strong>
                  <span className="badge badge--spend">
                    {iframeBcastRes.indexedDbWiped ? 'IDB Wipe Verified' : 'Closed'}
                  </span>
                </div>
                <dl className="kv-list">
                  <dt>Exit IP &amp; /24</dt>
                  <dd className="mono">
                    {iframeBcastRes.exit?.ip} ({iframeBcastRes.exit?.subnet24})
                  </dd>
                  <dt>Validator Node</dt>
                  <dd className="mono">
                    nym-node #{iframeBcastRes.exit?.nodeId} ({iframeBcastRes.exit?.location ?? '?'})
                  </dd>
                  <dt>RPC Operator</dt>
                  <dd className="mono">{iframeBcastRes.rpcOperator}</dd>
                  <dt>Broadcast Tx</dt>
                  <dd className="mono">
                    <a href={`${explorerTxBase}${iframeBcastRes.txHash}`} target="_blank" rel="noopener noreferrer">
                      {iframeBcastRes.txHash?.slice(0, 18)}… ↗
                    </a>
                  </dd>
                  <dt>Delay / Status</dt>
                  <dd className="mono">
                    Poisson {iframeBcastRes.delayMs} ms · {iframeBcastRes.status} (block #{iframeBcastRes.blockNumber ?? '?'})
                  </dd>
                </dl>
              </div>
            )}
          </div>
        )}
      </section>

      {/* 4. Live 4-Chain Nym Mixnet Audit + 9-Vector Guard + Blob Worker CSP */}
      <section className="panel" aria-labelledby="live-audit-heading">
        <div className="panel-header">
          <div>
            <h2 id="live-audit-heading" className="panel-title">
              Live In-Browser Nym Mixnet Audit (Real WASM · All 4 BNB Chains · Reload-Free Exit Hot-Swap)
            </h2>
            <p className="panel-subtitle">
              Page load sends <strong>zero</strong> external requests. Clicking <strong>Run Live Nym Audit</strong> spawns a throwaway same-origin <code>/tunnel-frame</code> WASM iframe (workaround for <code>nymtech/nym#7548</code> so you can re-run or hot-swap exits without reloading), queries BSC 97, opBNB 5611, BSC 56 RO, and opBNB 204 RO, runs <code>mixDNS</code> and <code>MixWebSocket</code>, tests the 9-vector guard &amp; CSP, and destroys the iframe.
            </p>
          </div>
          <div className="btn-row">
            <label htmlFor="audit-role-select" className="visually-hidden">
              Context Role
            </label>
            <select
              id="audit-role-select"
              value={role}
              onChange={(e) => setRole(e.target.value as ContextRole)}
              disabled={running}
              className="btn"
            >
              <option value="read">read · Quad9 Unfiltered (9.9.9.10)</option>
              <option value="broadcast">broadcast · AdGuard Unfiltered (94.140.14.140)</option>
              <option value="readonly">readonly · Quad9 Unfiltered (9.9.9.10)</option>
            </select>
            <button
              type="button"
              className="btn btn--deposit"
              onClick={() => handleRunLiveAudit(runCount > 0)}
              disabled={running}
            >
              {running
                ? 'Running Live Nym Audit…'
                : runCount > 0
                  ? 'Hot-Swap Exit & Re-Run (No Reload)'
                  : 'Run Live Nym Audit'}
            </button>
            <button
              type="button"
              className="btn btn--spend"
              onClick={handleRunOfflineProbes}
              disabled={running}
            >
              Run Offline Guard + CSP Probes (0 Packets)
            </button>
          </div>
        </div>

        {progress && (
          <div className={statusCalloutClass} role="status">
            <span className="mono">{progress}</span>
          </div>
        )}

        {auditError && (
          <div className="callout callout--danger" role="alert">
            <strong>Audit error:</strong> {auditError}
          </div>
        )}

        {auditResult && (
          <div className="grid-2 mt-md">
            <div className="ctx-card ctx-card--deposit">
              <div className="btn-row flex-between">
                <strong>
                  Live Ephemeral Tunnel Result {runCount > 1 ? `(Run #${runCount} · Reload-Free)` : ''}
                </strong>
                <span className="badge badge--deposit">
                  {auditResult.indexedDbWiped ? 'IndexedDB Wipe Verified' : 'Iframe Destroyed'}
                </span>
              </div>
              <dl className="kv-list">
                <dt>Client ID</dt>
                <dd className="mono">{auditResult.clientId}</dd>
                <dt>DoH Operator</dt>
                <dd className="mono">{auditResult.privacyConfig.dohOperator}</dd>
                <dt>Setup Time</dt>
                <dd className="mono">{auditResult.setupMs} ms</dd>
                <dt>Exit IP &amp; /24</dt>
                <dd className="mono">
                  {auditResult.exit.ip} ({auditResult.exit.subnet24 ?? 'n/a'})
                </dd>
                <dt>Validator Node</dt>
                <dd className="mono">
                  {auditResult.exit.nodeId !== undefined
                    ? `nym-node #${auditResult.exit.nodeId} (${auditResult.exit.location ?? '?'})`
                    : 'Unmatched'}
                </dd>
                <dt>Pinned Gateways</dt>
                <dd className="mono">
                  {auditResult.verifiedGatewayCount} verified :9001 gateways synced · forceTls=true · coverTraffic=ON · poisson=ON
                </dd>
              </dl>
            </div>

            <div className="ctx-card ctx-card--spend">
              <div className="btn-row flex-between">
                <strong>4-Chain &amp; Tri-Transport Proof</strong>
                <span
                  className={`badge ${
                    auditResult.allChainsVerified
                      ? 'badge--deposit'
                      : auditResult.chainsVerifiedCount > 0
                        ? 'badge--spend'
                        : 'badge--danger'
                  }`}
                >
                  {auditResult.allChainsVerified
                    ? `${auditResult.chainsVerifiedCount}/${auditResult.chainsTotalCount} Chains Verified`
                    : `Partial: ${auditResult.chainsVerifiedCount}/${auditResult.chainsTotalCount} Chains`}
                </span>
              </div>
              <dl className="kv-list">
                <dt>BSC Testnet (97)</dt>
                <dd className="mono">{renderChainStatus(auditResult.chains.bscTestnet97)}</dd>
                <dt>opBNB Testnet (5611)</dt>
                <dd className="mono">{renderChainStatus(auditResult.chains.opBnbTestnet5611)}</dd>
                <dt>BSC Mainnet (56 RO)</dt>
                <dd className="mono">{renderChainStatus(auditResult.chains.bscMainnet56ReadOnly)}</dd>
                <dt>opBNB Mainnet (204 RO)</dt>
                <dd className="mono">{renderChainStatus(auditResult.chains.opBnbMainnet204ReadOnly)}</dd>
                <dt>mixDNS</dt>
                <dd className="mono">
                  {auditResult.mixDns ? (
                    <>
                      <span className="badge badge--deposit">OK</span>{' '}
                      {auditResult.mixDns.hostname} → {auditResult.mixDns.resolvedIp} ({auditResult.mixDns.ms} ms)
                    </>
                  ) : (
                    <>
                      <span className="badge badge--spend">SKIPPED</span>{' '}
                      {auditResult.mixDnsError ?? 'unavailable'}
                    </>
                  )}
                </dd>
                <dt>MixWebSocket</dt>
                <dd className="mono">
                  {auditResult.mixWebSocket ? (
                    <>
                      <span className="badge badge--deposit">OK</span>{' '}
                      newHeads [{auditResult.mixWebSocket.heads.join(', ')}] ({auditResult.mixWebSocket.ms} ms)
                    </>
                  ) : (
                    <>
                      <span className="badge badge--neutral">
                        {auditResult.role === 'broadcast' ? 'ROLE BLOCKED' : 'TIMED OUT'}
                      </span>{' '}
                      {auditResult.role === 'broadcast'
                        ? 'eth_subscribe refused in broadcast role'
                        : auditResult.mixWebSocketError ?? 'unavailable'}
                    </>
                  )}
                </dd>
              </dl>
            </div>
          </div>
        )}
      </section>

      {/* Zero-Packet 9-Vector Browser Guard + Blob Worker CSP + EgressPolicy Verification */}
      {(guardResults || cspResult || policyResults) && (
        <section className="panel" aria-labelledby="probe-results-heading">
          <div className="panel-header">
            <div>
              <h2 id="probe-results-heading" className="panel-title">
                Live In-Browser Enforcement Proof (0 Packets Left Device)
              </h2>
              <p className="panel-subtitle">
                Every probe targets RFC 2606 <code>csp-probe.invalid</code> or runs offline policy checks — proving both the 9-vector main-thread guard (including <code>SharedWorker</code> and Trojan <code>:9001</code> host pinning) and browser-kernel CSP inheritance inside an unguarded <code>blob:</code> Web Worker.
              </p>
            </div>
          </div>

          <div className="grid-2">
            {guardResults && (
              <div className="ctx-card ctx-card--deposit">
                <div className="btn-row flex-between">
                  <strong>{guardResults.length}-Vector Main-Thread Browser Guard</strong>
                  <span
                    className={`badge ${
                      guardResults.every((g) => g.blocked) ? 'badge--deposit' : 'badge--danger'
                    }`}
                  >
                    {guardResults.filter((g) => g.blocked).length}/{guardResults.length} Blocked
                  </span>
                </div>
                <div className="table-wrapper" tabIndex={0}>
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th scope="col">Vector</th>
                        <th scope="col">Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {guardResults.map((g) => (
                        <tr key={g.vector}>
                          <td className="mono">{g.vector}</td>
                          <td>
                            <span className={`badge ${g.blocked ? 'badge--deposit' : 'badge--danger'}`}>
                              {g.blocked ? 'BLOCKED' : 'LEAKED'}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {cspResult && (
              <div className="ctx-card ctx-card--spend">
                <strong>Unguarded blob: Web Worker CSP Proof (wss://*:9001)</strong>
                <dl className="kv-list">
                  <dt>Worker clearnet fetch</dt>
                  <dd>
                    <span className={`badge ${cspResult.fetchBlocked ? 'badge--deposit' : 'badge--danger'}`}>
                      {cspResult.fetchBlocked ? 'BLOCKED BY CSP' : 'ALLOWED'}
                    </span>{' '}
                    <span className="mono">{cspResult.fetchError}</span>
                  </dd>
                  <dt>Worker wss:443 bypass</dt>
                  <dd>
                    <span className={`badge ${cspResult.ws443Blocked ? 'badge--deposit' : 'badge--danger'}`}>
                      {cspResult.ws443Blocked ? 'BLOCKED BY CSP' : 'ALLOWED'}
                    </span>{' '}
                    <span className="mono">{cspResult.ws443Error}</span>
                  </dd>
                  <dt>CSP Violations Fired</dt>
                  <dd className="mono">
                    {cspResult.violations.length > 0
                      ? cspResult.violations
                          .map((v) => `${v.effectiveDirective || v.violatedDirective} -> ${v.blockedURI || 'blocked'}`)
                          .join(' | ')
                      : 'Blocked before network dispatch (CSP enforced at worker boundary)'}
                  </dd>
                </dl>
              </div>
            )}
          </div>

          {policyResults && (
            <div className="table-wrapper mt-md" tabIndex={0}>
              <table className="data-table">
                <caption>EgressPolicy Role &amp; Selector Probes (dapp mode matches real tunnels; strict mode adds address-bearing ERC-20 &amp; epoch locks)</caption>
                <thead>
                  <tr>
                    <th scope="col">Mode</th>
                    <th scope="col">Planted Leak</th>
                    <th scope="col">Method</th>
                    <th scope="col">Target</th>
                    <th scope="col">Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {policyResults.map((p) => (
                    <tr key={p.id}>
                      <td>
                        <span className={`badge ${p.mode === 'dapp' ? 'badge--deposit' : 'badge--neutral'}`}>
                          {p.mode}
                        </span>
                      </td>
                      <td>{p.label}</td>
                      <td className="mono">{p.method}</td>
                      <td className="mono">{p.target}</td>
                      <td>
                        <span className={`badge ${p.refused ? 'badge--deposit' : 'badge--danger'}`}>
                          {p.refused ? 'REFUSED' : 'ALLOWED'}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* 5. Interactive 16-Vector x 4-Mode Escape Matrix + Independent Resilience Check #17 */}
      <EscapeMatrixPanel />
    </div>
  );
}

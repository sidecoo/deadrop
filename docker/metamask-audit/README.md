# Deadrop Real Docker Chromium + Official MetaMask v13.61.1 3-Round `tcpdump` Audit

Reproducible side-channel capture harness running **real Chromium (Debian 156)** + **unmodified official MetaMask Chrome Extension `v13.61.1`** (downloaded directly from `MetaMask/metamask-extension` GitHub releases into gitignored `.work/metamask/` and SHA-256 verified — never committed to git) across three controlled `tcpdump 4.99.5` capture rounds on **BNB Smart Chain Mainnet (Chain 56)**.

## Clean Two-Phase Steady-State Methodology

Every round uses a fresh container (`--dns-search=.`) and separates **profile setup** from **steady-state measurement** so onboarding traffic never contaminates the steady-state packet comparison:

1. **Phase A (`--phase setup`, before `tcpdump`)**: Onboards MetaMask `v13.61.1` via pure-CDP DOM/Input clicks (zero JS injection into MetaMask's LavaMoat-scuttled extension realm), applies that round's privacy settings, imports the isolated ephemeral BSC Mainnet account, configures custom RPC (Rounds 2 & 3), and closes Chromium cleanly.
2. **Phase B (`--phase measure`, inside `tcpdump -i any -s 0 -nn -U -w roundN.pcap`)**: Launches Chromium with the configured profile, unlocks MetaMask, connects a loopback test dApp (`http://127.0.0.1:4173`), switches to BSC Mainnet (`0x38`), executes the identical 5-call wallet RPC suite (`eth_chainId`, `eth_blockNumber`, `eth_getBalance`, `USDT.balanceOf`, `eth_getTransactionCount`), and dwells 20 s across MetaMask Home/Activity views. In Round 3 with `--send-usdt`, MetaMask additionally signs and broadcasts a live BSC Mainnet BEP-20 USDT transfer through `deadrop proxy` over the live Nym Mixnet.

## Reproducible Commands

```bash
# 3-round read-only tcpdump comparison (0 on-chain spend):
bash docker/metamask-audit/run-metamask-audit.sh

# Full 3-round audit + live BSC Mainnet USDT tx signed by MetaMask inside the airlock:
bash docker/metamask-audit/run-metamask-audit.sh --send-usdt
```

Output artifact: [`evidence/metamask-sidechannel.json`](../../evidence/metamask-sidechannel.json) (registered in [`evidence/checksums.json`](../../evidence/checksums.json) and verified by `node scripts/verify-submission.mjs`).

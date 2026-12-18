# approval-watch

**Watch-only EVM token-approval monitor.** It scans a wallet's
`Approval` / `ApprovalForAll` events (ERC-20, ERC-721 single-token and
collection-wide) plus Permit2 `Approval` / `Permit` / `Lockdown`
events, flags unlimited and NFT-wide approvals, and — with a local
state file — only alerts when a **new** risky approval appears. Built
to run unattended on cron. (v0.6.0)

No private keys. No signing. No account. No dependencies (Python 3.10+
standard library only). It never revokes anything: revoking is a
transaction only your own wallet should sign.

> 中文简介：只读监控你钱包的代币授权（approve，含 ERC-721 单枚授权与
> Permit2 授权）。发现新的无限授权 / NFT 全授权就告警，适合挂定时任务。
> 不需要私钥、不签名、不注册账号。它只报警不代操作——撤销授权请用自己
> 钱包在 Revoke.cash 或区块浏览器上签。

## Why this exists (demand check, 2026-12-18)

- Stale/unlimited approvals are a documented drain vector: approvals have
  no expiry, cover *future* balance, and a later exploit of the approved
  contract exposes everyone who ever approved it. Secondary reporting
  citing Scam Sniffer put 2025 EVM wallet-drainer phishing losses at
  $83.85M across 106,106 victims
  (https://coinlab.info/en/articles/revoke-token-approvals/).
- The incumbent fix, Revoke.cash, is a manual web tool (80+ networks,
  check-and-revoke by hand; same source as above, and
  https://cryptostoryline.com/how-to-revoke-smart-contract-access-in-minutes-before-old-approvals-drain-your-wallet/).
  The gap this fills: **self-hosted, scheduled, diff-based alerting** —
  you don't have to remember to go check; the cron job notices the new
  unlimited approval the day it happens (including ones a phish tricked
  you into signing).
- Honest limits: this is a niche free tool. Free tools usually earn $0
  directly; the asset is users/reputation plus the paid tier below.

## Quick start (30 seconds)

One file, no install, no dependencies (Python 3.10+):

```bash
curl -O https://raw.githubusercontent.com/zxxsnfjenxd-glitch/approval-watch/main/approval_watch.py

# Watch ALL your wallets on ALL supported chains in one run:
python3 approval_watch.py \
  --address 0xYourMainWallet,0xYourHotWallet \
  --chain all \
  --state ~/.approval-watch/state.json --quiet --fail-on-high
echo $?   # 2 = a NEW high-risk approval appeared; 0 = nothing new
```

First run audits the last 50,000 blocks per chain and remembers what it
saw; later runs only report what is **new**. For a first full audit of an
old wallet, widen it once: `--lookback 1000000` (slower; progress is
printed while scanning). `--quiet` is cron mode: silence means all clear.

Offline demo (no network, sample data):

```bash
python3 approval_watch.py --address 0x1111111111111111111111111111111111111111 \
  --demo examples/sample-logs.json
```

Real scan (public RPC, read-only):

```bash
# first run: audit the last 200k blocks, remember state
python3 approval_watch.py --address 0xYourWallet --chain ethereum \
  --lookback 200000 --state ~/.approval-watch/state.json

# later runs resume from the state file and only report what's new
python3 approval_watch.py --address 0xYourWallet --chain ethereum \
  --state ~/.approval-watch/state.json --fail-on-high
echo $?   # 2 = a NEW high-risk approval appeared (wire this to your alerter)
```

Chains: `ethereum`, `base`, `arbitrum`, `optimism`, `polygon`, `bsc`
(public RPC defaults with automatic failover between endpoints and
chunk auto-shrink for free nodes that cap `eth_getLogs` ranges;
override with `--rpc`).

Live-verified 2026-12-18 on Base mainnet: a real wallet scan
(2,000-block lookback) decoded an actual on-chain `Approval` event
end-to-end through the default public endpoints. Other chains use the
same code path but were not individually live-verified that day. `--allowlist file` lists
spender addresses you trust (downgraded, never hidden). `--json` for
machine-readable output.

Push alerts to your own Telegram bot / Discord / Slack (v0.6): the
alert fires only on **new** approvals (high-risk by default,
`--alert-on new` for all), carries spender + explorer + revoke links,
and nothing is sent on a quiet run. Your bot token stays in your own
URL/environment and is never logged; if delivery fails the state file
is **not** saved, so the next cron run retries instead of swallowing
the alert.

```bash
export APPROVAL_WATCH_WEBHOOK="https://api.telegram.org/bot<TOKEN>/sendMessage"
export APPROVAL_WATCH_TELEGRAM_CHAT_ID=<CHAT_ID>
python3 approval_watch.py --address 0xYourWallet --chain all \
  --state ~/.approval-watch/state.json --quiet --fail-on-high \
  --webhook-format telegram
# Discord/Slack: --webhook-url <their webhook> --webhook-format discord|slack
```

Cron example (hourly, alert only on new high-risk):

```cron
0 * * * * python3 ~/approval_watch.py \
  --address 0xYourMainWallet,0xYourHotWallet --chain all \
  --state ~/.approval-watch/state.json --quiet --fail-on-high \
  >> ~/.approval-watch/log.txt 2>&1 || \
  echo "new high-risk approval - see ~/.approval-watch/log.txt" | \
  mail -s approval-watch you@example.com
```

## FAQ

- **Is it safe?** It only reads public chain data (`eth_getLogs`). It
  never asks for keys, never signs, never connects to your wallet.
- **How is this different from Revoke.cash?** Revoke.cash is where you
  go to *revoke*; it is manual and per-wallet. This is the smoke alarm:
  self-hosted, scheduled, multi-wallet/multi-chain, and it only speaks
  when a *new* risky approval appears -- including one a phishing site
  tricked you into signing yesterday.
- **It flagged a spender I trust.** Put the address in a file and pass
  `--allowlist trusted.txt`; it is downgraded, never hidden.
- **A scan is slow.** Public RPCs cap `eth_getLogs` ranges; the tool
  fails over between endpoints and shrinks chunks automatically, and
  prints progress. For big first audits, pass your own `--rpc` URL
  (single-chain runs) from any provider.
- **What does HIGH mean?** "Look at this now", not "this is a scam".
  Unlimited allowances and NFT-wide approvals are the ones that drain
  wallets when a spender contract is later exploited.

## What it does / doesn't do

- ✅ Decodes ERC-20 `Approval`, ERC-721 single-token `Approval`
  (indexed tokenId — v0.3 misread these as zero-value ERC-20, i.e.
  invisible and acting as a revoke), NFT `ApprovalForAll`, and
  Permit2 `Approval` / `Permit` / `Lockdown` via `eth_getLogs`
  (chunked; pure-Python Keccak-256, zero dependencies). A Permit2
  signature that was submitted on-chain emits `Permit`, so it is seen.
- ✅ Collapses events to the *current* allowance per token/spender —
  a later revoke (value 0), ERC-721 re-approval to the zero address,
  or a Permit2 `Lockdown` clears the entry; expired Permit2
  allowances (which expire silently, no event) are pruned each run.
- ✅ Risk scoring: unlimited (incl. Permit2 uint160-max) /
  ApprovalForAll to a non-allowlisted spender = high; ERC-721
  single-token and finite allowances = medium (Permit2 expiration
  over a year out scores extra); allowlisted = downgraded but listed.
- ✅ State diff: new approvals, allowance *increases*, ERC-721
  re-approval to a different spender, and Permit2 expiration
  extensions are reported; unchanged ones stay quiet. State writes
  are atomic and the block cursor never moves backwards.
- ❌ Does not see approvals granted before your first scan window
  (widen `--lookback` for the first audit), signatures never
  submitted on-chain, ERC-721 approvals silently cleared by a
  `Transfer` of the NFT (the stale entry stays listed until a new
  approval event for that tokenId), or non-EVM chains.
- ❌ Not a security guarantee and not financial advice. Verify before
  revoking; a "high" flag means "look at this", not "this is a scam".

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Monetization path （变现路径）

1. **Free open-source core** (this repo) → users, stars, reputation.
2. **Crypto donations**: a USDC/USDT tip address in the README
   (see Support section below — crypto only, no fiat rail).
   README tip jars for OSS are an established pattern (e.g.
   https://shieldz.cash/for-open-source describes non-custodial
   README donate links settling straight to the maintainer's wallet).
   Expected value is small and uncertain — treat as bonus, not salary.
3. **Paid hosted alerts** (the real product if traction appears):
   multi-wallet/multi-chain monitoring with Telegram/email alerts
   (self-hosted Telegram/Discord/Slack push shipped in v0.6; hosted =
   no cron/RPC babysitting),
   billed in USDC (crypto-only, no card/KYC payout rail needed on our
   side). The self-hosted CLI stays free; hosting + alerting is the
   convenience people pay for.
4. Later options: allowlist/risk data feed, team wallets,
   multi-wallet/multi-chain single run.


AI disclosure: this tool was built with AI assistance; review before
relying on it for security decisions.

## Support / Donations 捐赠支持

If this tool saved you time or money, a crypto tip is welcome — it
funds further maintenance. / 如果这个工具帮你省了时间或钱，欢迎加密
货币打赏，支持后续维护。

- **USDC / USDT on Base** (EVM): `0xA1F1941506de0ba53f35EEF613EEB40AB5a38CAf`
- **USDT on TRON (TRC-20)**: `TDu5so5PQ1myMa8BCm77onFMkUWFXh3ie2`

Please double-check the chain before sending — funds sent on the
wrong chain may be unrecoverable. / 发送前请核对链，错链转账可能
无法找回。

## License

MIT — see `LICENSE`.

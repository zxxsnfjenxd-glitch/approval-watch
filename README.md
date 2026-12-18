# approval-watch

**Watch-only EVM token-approval monitor.** It scans a wallet's
`Approval` / `ApprovalForAll` events, flags unlimited and NFT-wide
approvals, and — with a local state file — only alerts when a **new**
risky approval appears. Built to run unattended on cron.

No private keys. No signing. No account. No dependencies (Python 3.10+
standard library only). It never revokes anything: revoking is a
transaction only your own wallet should sign.

> 中文简介：只读监控你钱包的代币授权（approve）。发现新的无限授权 /
> NFT 全授权就告警，适合挂定时任务。不需要私钥、不签名、不注册账号。
> 它只报警不代操作——撤销授权请用自己钱包在 Revoke.cash 或区块浏览器上签。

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

## Quick start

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

Cron example (hourly, alert only on new high-risk):

```cron
0 * * * * cd /path/to/approval-watch && python3 approval_watch.py \
  --address 0xYourWallet --state ~/.approval-watch/state.json \
  --fail-on-high >> ~/.approval-watch/log.txt 2>&1 || \
  echo "new high-risk approval" | mail -s approval-watch you@example.com
```

## What it does / doesn't do

- ✅ Decodes ERC-20 `Approval` and NFT `ApprovalForAll` events via
  `eth_getLogs` (chunked; pure-Python Keccak-256, zero dependencies).
- ✅ Collapses events to the *current* allowance per token/spender —
  a later revoke (value 0) clears the entry.
- ✅ Risk scoring: unlimited / ApprovalForAll to a non-allowlisted
  spender = high; finite = medium; allowlisted = downgraded but listed.
- ✅ State diff: new approvals and allowance *increases* are reported;
  unchanged ones stay quiet.
- ❌ Does not see approvals granted before your first scan window
  (widen `--lookback` for the first audit), Permit/Permit2 signatures
  that never emitted an `Approval` event, or non-EVM chains.
- ❌ Not a security guarantee and not financial advice. Verify before
  revoking; a "high" flag means "look at this", not "this is a scam".

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Monetization path （变现路径）

1. **Free open-source core** (this repo) → users, stars, reputation.
2. **Crypto donations**: a USDC/USDT tip address in the README.
   README tip jars for OSS are an established pattern (e.g.
   https://shieldz.cash/for-open-source describes non-custodial
   README donate links settling straight to the maintainer's wallet).
   Expected value is small and uncertain — treat as bonus, not salary.
3. **Paid hosted alerts** (the real product if traction appears):
   multi-wallet/multi-chain monitoring with Telegram/email alerts,
   billed in USDC (crypto-only, no card/KYC payout rail needed on our
   side). The self-hosted CLI stays free; hosting + alerting is the
   convenience people pay for.
4. Later options: allowlist/risk data feed, team wallets, Permit2
   coverage as a paid tier.

## Steps that need the owner （将来哪一步需要用户）

Nothing is published yet. In order, when/if we choose to proceed:

1. **Approve publishing** this directory to the owner's GitHub
   (one approval; all files are prepared locally).
2. **Provide a crypto receiving address** for the donation line —
   only when actually publishing, and only an address the owner
   controls. (Per owner's rule: payout details come when there's
   something to receive.)
3. **Approve any hosted deployment / public announcement** before it
   happens; no accounts are registered and nobody is contacted
   without that approval.

Until then: iterate locally, add chains/Permit2, keep tests green.

## License

MIT — see `LICENSE`.

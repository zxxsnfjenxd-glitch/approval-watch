# approval-watch v0.6.0 — Telegram/webhook alerts (2026-12-19)

Demand basis: 2026-12-19 research -- approval-alert category already
has crypto-paying incumbents (Revoke.cash Premium, USDC/USDT only);
the gap for a new tool is read-only/no-wallet-connect + Telegram
alerting, not another manual checker.
- `--webhook-url` (or `APPROVAL_WATCH_WEBHOOK`) POSTs alerts to the
  user's own endpoint: `--webhook-format generic|discord|slack|telegram`
  (+ `--telegram-chat-id` / `APPROVAL_WATCH_TELEGRAM_CHAT_ID` for the
  user's own bot). No default destination; quiet run sends nothing.
- Fires only on NEW approvals: high-risk by default, `--alert-on new`
  for every new approval. Body: risk, chain, token, spender, amount,
  wallet, explorer spender/tx links, revoke guidance.
- Delivery failure: exit 1, state NOT saved (next cron run retries
  the alert instead of the cursor moving past it); error message
  never echoes the webhook URL (it embeds a secret token).
  Misconfiguration (telegram without chat id, non-http(s) URL,
  format without URL) fails before scanning.
- Tests 45 -> 51, all green. Telegram format verified end-to-end
  against a local receiver (3 high alerts, correct chat_id; no real
  bot token used).

# approval-watch v0.5.0 — flagship polish (local, ready to push)

User-perspective pass (ran demo, live Base scan, error paths):
- Multi-wallet + multi-chain in ONE run: `--address a,b --chain all`
  (repeatable/comma-separated; state already keyed per chain|wallet).
  Previously: one cron line per wallet per chain.
- `--quiet` cron mode: silence = all clear; only NEW approvals print.
- Permit2 expiration shown as a date ("expires 2100-01-01 (in 26676d)")
  instead of a raw epoch.
- Every high-risk report ends with revoke guidance (Revoke.cash +
  the chain's explorer); summary shows high count and scanned range.
- Scan progress on stderr (a live 2,000-block Base scan took ~100s on
  public RPC with zero feedback before -- looked hung).
- README: 30-second curl-one-file start, multi-wallet example, FAQ,
  Revoke.cash differentiation; removed stale owner-steps section.
- JSON: single wallet+chain keeps the original flat shape; multi runs
  return {"results": [...]}. Unknown chain names are rejected clearly.
- Tests 40 -> 45, all green. Live-verified again on Base mainnet.

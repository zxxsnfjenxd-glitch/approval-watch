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

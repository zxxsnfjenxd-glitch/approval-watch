# Show HN draft (owner must rewrite in own words before posting)

Title: Show HN: approval-watch – a cron smoke alarm for EVM token approvals

Revoke.cash is great when you remember to check. I wanted the opposite:
something self-hosted that watches all my wallets on all chains and only
speaks when a NEW unlimited/NFT-wide/Permit2 approval appears (including
one a phish tricked me into signing). One Python file, stdlib only,
read-only eth_getLogs, state-file diffing, exit code 2 for cron alerting.
It never signs or revokes anything -- revoking stays in your wallet.

Try the offline demo: python3 approval_watch.py --address 0x111...111
--demo examples/sample-logs.json

Honest limits: approvals from before your first scan window aren't seen
(widen --lookback once), never-submitted signatures aren't visible,
public RPCs can be slow on big first audits.

Repo: https://github.com/zxxsnfjenxd-glitch/approval-watch

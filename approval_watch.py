#!/usr/bin/env python3
"""approval-watch: watch-only EVM token-approval monitor (stdlib only).

Scans Approval / ApprovalForAll events (ERC-20, ERC-721 single-token and
collection-wide) plus Permit2 Approval / Permit / Lockdown events for a
wallet you own (or watch), flags unlimited / NFT-wide approvals, and diffs
against a local state file so it can run on cron and only speak up when
something NEW and risky appears.

No private keys. No signing. No account. Read-only JSON-RPC eth_getLogs.
It never revokes anything for you -- revoking is a transaction only your
own wallet should sign (e.g. via Revoke.cash or a block explorer).
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

VERSION = "0.6.0"

# ---------------------------------------------------------------- keccak-256
# Pure-Python Keccak-256 (Ethereum flavour, 0x01 padding -- not NIST SHA3).
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_RHO = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]
_MASK = (1 << 64) - 1


def _rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _MASK if n else x


def _keccak_f(state: list[int]) -> None:
    for rc in _RC:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
             for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(state[x + 5 * y], _RHO[x][y])
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ (
                    (~b[(x + 1) % 5 + 5 * y] & _MASK) & b[(x + 2) % 5 + 5 * y])
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    rate = 136  # 1088-bit rate for 256-bit output
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)
    state = [0] * 25
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], "little")
        _keccak_f(state)
    return b"".join(state[i].to_bytes(8, "little") for i in range(4))


def event_topic(signature: str) -> str:
    return "0x" + keccak256(signature.encode()).hex()


APPROVAL_TOPIC = event_topic("Approval(address,address,uint256)")
APPROVAL_FOR_ALL_TOPIC = event_topic("ApprovalForAll(address,address,bool)")
# Permit2 AllowanceTransfer events: owner/token/spender are all indexed and
# the amount is uint160 with a uint48 expiration. A signed Permit that is
# submitted on-chain emits Permit, so signature-granted allowances ARE
# visible here once used -- only never-submitted signatures are not.
PERMIT2_APPROVAL_TOPIC = event_topic(
    "Approval(address,address,address,uint160,uint48)")
PERMIT2_PERMIT_TOPIC = event_topic(
    "Permit(address,address,address,uint160,uint48,uint48)")
PERMIT2_LOCKDOWN_TOPIC = event_topic("Lockdown(address,address,address)")
ALL_TOPICS = [APPROVAL_TOPIC, APPROVAL_FOR_ALL_TOPIC,
              PERMIT2_APPROVAL_TOPIC, PERMIT2_PERMIT_TOPIC,
              PERMIT2_LOCKDOWN_TOPIC]
UNLIMITED_THRESHOLD = 1 << 255  # >= this is effectively unlimited
PERMIT2_UNLIMITED = (1 << 160) - 1  # uint160 max
ZERO_ADDRESS = "0x" + "0" * 40
PERMIT2_ADDRESS = "0x000000000022d473030f116ddee9f6b43ac78ba3"
EXPLORERS = {
    "ethereum": "https://etherscan.io", "base": "https://basescan.org",
    "arbitrum": "https://arbiscan.io", "optimism": "https://optimistic.etherscan.io",
    "polygon": "https://polygonscan.com", "bsc": "https://bscscan.com",
}

# Public RPC endpoints per chain, tried in order (failover). Free public
# nodes differ: some reject eth_getLogs without a contract-address filter,
# some cap the block range -- the client falls over to the next endpoint
# and scan() shrinks its chunk when a range cap is hit.
CHAINS = {
    "ethereum": ["https://ethereum-rpc.publicnode.com",
                 "https://eth.drpc.org", "https://cloudflare-eth.com"],
    "base": ["https://base-rpc.publicnode.com",
             "https://base.drpc.org", "https://mainnet.base.org"],
    "arbitrum": ["https://arbitrum-one-rpc.publicnode.com",
                 "https://arbitrum.drpc.org"],
    "optimism": ["https://optimism-rpc.publicnode.com",
                 "https://optimism.drpc.org"],
    "polygon": ["https://polygon-bor-rpc.publicnode.com",
                "https://polygon.drpc.org"],
    "bsc": ["https://bsc-rpc.publicnode.com", "https://bsc.drpc.org"],
}

_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def validate_address(addr: str) -> str:
    if not _ADDR_RE.match(addr or ""):
        raise ValueError(f"invalid EVM address: {addr!r}")
    return addr.lower()


def address_topic(addr: str) -> str:
    return "0x" + "0" * 24 + validate_address(addr)[2:]


def _topic_address(topic: str) -> str:
    return "0x" + topic[-40:].lower()


def _hex_int(value) -> int:
    if isinstance(value, int):
        return value
    return int(value, 16) if value not in (None, "", "0x") else 0


# ------------------------------------------------------------------ decoding
def decode_log(log: dict, chain: str) -> dict | None:
    """Decode one eth_getLogs entry; returns None for unrelated events."""
    topics = log.get("topics") or []
    if len(topics) < 3:
        return None
    topic0 = topics[0].lower()
    base = {
        "chain": chain,
        "token": (log.get("address") or "").lower(),
        "owner": _topic_address(topics[1]),
        "spender": _topic_address(topics[2]),
        "block": _hex_int(log.get("blockNumber")),
        "log_index": _hex_int(log.get("logIndex")),
        "tx": log.get("transactionHash"),
    }
    data = log.get("data") or "0x0"
    if topic0 == APPROVAL_TOPIC and len(topics) >= 4:
        # ERC-721 Approval(owner, approved, tokenId): tokenId is indexed
        # and data is empty. Treating this as ERC-20 read value 0 -- the
        # single-NFT approval was invisible AND acted as a revoke of any
        # remembered ERC-20 entry for the same token/spender.
        base.update(kind="erc721", token_id=_hex_int(topics[3]),
                    value=0 if base["spender"] == ZERO_ADDRESS else 1)
    elif topic0 == APPROVAL_TOPIC:
        base.update(kind="erc20", value=_hex_int(data))
    elif topic0 == APPROVAL_FOR_ALL_TOPIC:
        base.update(kind="approval_for_all", value=1 if _hex_int(data) else 0)
    elif topic0 in (PERMIT2_APPROVAL_TOPIC, PERMIT2_PERMIT_TOPIC,
                    PERMIT2_LOCKDOWN_TOPIC):
        if len(topics) < 4:
            return None
        # topics: owner, token, spender; emitting contract is Permit2.
        base.update(kind="permit2", contract=base["token"],
                    token=_topic_address(topics[2]),
                    spender=_topic_address(topics[3]))
        if topic0 == PERMIT2_LOCKDOWN_TOPIC:
            base.update(value=0, expiration=0)
        else:
            words = [data[2 + i * 64:2 + (i + 1) * 64]
                     for i in range(3)] if data.startswith("0x") else []
            if len(words) < 2 or not words[1]:
                return None  # malformed: amount+expiration must be present
            base.update(value=int(words[0] or "0", 16),
                        expiration=int(words[1], 16))
            if topic0 == PERMIT2_PERMIT_TOPIC and words[2]:
                base["nonce"] = int(words[2], 16)
    else:
        return None
    return base


def is_expired(approval: dict, now: float | None = None) -> bool:
    """Permit2 allowances die at their expiration with no event emitted,
    so remembered state must be re-checked against the clock each run."""
    if approval.get("kind") != "permit2":
        return False
    return approval.get("expiration", 0) <= (time.time() if now is None else now)


def is_active(approval: dict, now: float | None = None) -> bool:
    return (approval["value"] > 0
            and approval.get("spender") != ZERO_ADDRESS
            and not is_expired(approval, now))


def is_unlimited(approval: dict) -> bool:
    if approval["kind"] == "erc20":
        return approval["value"] >= UNLIMITED_THRESHOLD
    if approval["kind"] == "permit2":
        return approval["value"] >= PERMIT2_UNLIMITED
    return False


def approval_key(a: dict) -> str:
    if a["kind"] == "erc721":
        # One approved address per tokenId: a re-approval to someone else
        # (or to the zero address) replaces the previous entry, so the
        # spender must not be part of the key.
        return (f"{a['chain']}|{a['token']}|{a['owner']}|erc721"
                f"|{a.get('token_id')}")
    if a["kind"] == "permit2":
        return (f"{a['chain']}|{a['token']}|{a['owner']}|{a['spender']}"
                f"|permit2|{a.get('contract', '')}")
    return f"{a['chain']}|{a['token']}|{a['owner']}|{a['spender']}|{a['kind']}"


def assess(a: dict, allowlist: set[str] | None = None,
           now: float | None = None) -> dict:
    """Attach risk level + reasons. Allowlisted spenders are downgraded,
    never hidden: a trusted contract can still be exploited later."""
    allowlist = allowlist or set()
    reasons, score = [], 0
    if not is_active(a, now):
        why = ("Permit2 allowance expired" if is_expired(a, now)
               else "revoked / zero allowance")
        return {**a, "risk": "none", "score": 0, "reasons": [why]}
    if a["kind"] == "approval_for_all":
        score += 70
        reasons.append("ApprovalForAll: operator can move the whole NFT collection")
    elif a["kind"] == "erc721":
        score += 50
        reasons.append(f"ERC-721 approval: spender can move NFT "
                       f"#{a.get('token_id')} from this collection")
    elif is_unlimited(a):
        score += 70
        label = "Permit2" if a["kind"] == "permit2" else "ERC-20"
        reasons.append(f"unlimited {label} allowance (covers future balance too)")
    else:
        score += 20
        label = "Permit2" if a["kind"] == "permit2" else "ERC-20"
        reasons.append(f"finite {label} allowance")
    if a["kind"] == "permit2":
        now = time.time() if now is None else now
        if a.get("expiration", 0) > now + 365 * 86400:
            score += 10
            reasons.append("Permit2 expiration is over a year out "
                           "(effectively standing permission)")
    if a["spender"] in allowlist:
        score = max(5, score - 50)
        reasons.append("spender is on your allowlist (downgraded, still listed)")
    else:
        score += 20
        reasons.append("spender not on your allowlist")
    risk = "high" if score >= 80 else "medium" if score >= 40 else "low"
    return {**a, "risk": risk, "score": score, "reasons": reasons}


def latest_active(approvals: list[dict]) -> dict[str, dict]:
    """Collapse an event stream to the current allowance per token/spender.
    The newest event wins, so a later revoke (value 0) removes the entry."""
    latest: dict[str, dict] = {}
    for a in sorted(approvals, key=lambda x: (x["block"], x["log_index"])):
        latest[approval_key(a)] = a
    return {k: v for k, v in latest.items() if is_active(v)}


def merge_events(remembered: dict[str, dict],
                 events: list[dict]) -> dict[str, dict]:
    """Apply a scan window's events, in chain order, onto remembered state.

    Order matters: revoke-then-reapprove inside one window must end up
    ACTIVE (and diff as new), while approve-then-revoke must clear a
    remembered entry. Collapsing to latest-active first and then deleting
    every revoked key got the first case wrong and silently dropped the
    re-approval."""
    merged = dict(remembered)
    for a in sorted(events, key=lambda x: (x["block"], x["log_index"])):
        if is_active(a):
            merged[approval_key(a)] = a
        else:
            merged.pop(approval_key(a), None)
    return merged


def diff_new(previous: dict[str, dict], current: dict[str, dict]) -> list[dict]:
    """Approvals that are new, or whose allowance grew, since last run."""
    out = []
    for key, cur in current.items():
        prev = previous.get(key)
        if (prev is None or cur["value"] > prev.get("value", 0)
                # ERC-721 re-approved to a different spender, or a Permit2
                # allowance whose expiration was pushed out: same amount,
                # still a new grant worth alerting on.
                or cur.get("spender") != prev.get("spender")
                or cur.get("expiration", 0) > prev.get("expiration", 0)):
            out.append(cur)
    return sorted(out, key=lambda x: (x["block"], x["log_index"]))


# ---------------------------------------------------------------------- RPC
class RpcError(RuntimeError):
    pass


class RpcClient:
    """JSON-RPC client with endpoint failover + bounded retries.

    `urls` may be one URL or a list tried in order. A transport failure or
    an RPC error moves on to the next endpoint (the working one is then
    preferred for later calls); each endpoint gets `retries` attempts for
    transient network errors. `transport` (tests) is called as
    transport(url, payload) -- or transport(payload) for back-compat.
    """

    def __init__(self, urls, transport=None, timeout: float = 30.0,
                 retries: int = 2, sleep=None):
        self.urls = [urls] if isinstance(urls, str) else list(urls)
        if not self.urls:
            raise ValueError("at least one RPC URL required")
        self.transport, self.timeout, self.retries = transport, timeout, retries
        self._sleep = sleep or (lambda _s: None)
        self._id = 0
        self.url = self.urls[0]  # last endpoint that answered

    def _send(self, url, payload):
        if self.transport is not None:
            try:
                return self.transport(url, payload)
            except TypeError:
                return self.transport(payload)
        req = urllib.request.Request(
            url, data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json",
                     "User-Agent": f"approval-watch/{VERSION}"})
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return json.loads(r.read().decode())

    def call(self, method: str, params: list):
        self._id += 1
        payload = {"jsonrpc": "2.0", "id": self._id,
                   "method": method, "params": params}
        # Start from the endpoint that last worked, then the rest.
        order = [self.url] + [u for u in self.urls if u != self.url]
        errors = []
        for url in order:
            for attempt in range(self.retries + 1):
                try:
                    resp = self._send(url, payload)
                except (urllib.error.URLError, TimeoutError, OSError,
                        http.client.HTTPException, ValueError) as e:
                    errors.append(f"{url}: {e}")
                    if attempt < self.retries:
                        self._sleep(0.5 * (attempt + 1))
                        continue
                    break  # next endpoint
                if isinstance(resp, dict) and resp.get("error"):
                    errors.append(f"{url}: {resp['error']}")
                    # Demote: don't pay this endpoint's error on every chunk.
                    self.urls = [u for u in self.urls if u != url] + [url]
                    break  # RPC-level error: try next endpoint, no retry
                self.url = url
                return resp["result"]
        raise RpcError(f"{method} failed on all endpoints: "
                       + "; ".join(errors)
                       + ". Try --rpc with another public endpoint.")

    def block_number(self) -> int:
        return _hex_int(self.call("eth_blockNumber", []))

    def get_logs(self, owner: str, from_block: int, to_block: int) -> list[dict]:
        return self.call("eth_getLogs", [{
            "fromBlock": hex(from_block), "toBlock": hex(to_block),
            "topics": [ALL_TOPICS, address_topic(owner)],
        }]) or []


def chunk_ranges(start: int, end: int, size: int) -> list[tuple[int, int]]:
    if size <= 0:
        raise ValueError("chunk size must be positive")
    if end < start:
        return []
    return [(s, min(s + size - 1, end)) for s in range(start, end + 1, size)]


def scan(client: RpcClient, chain: str, owner: str,
         from_block: int, to_block: int, chunk: int = 2000,
         progress: bool = False) -> list[dict]:
    """Scan in chunks; if every endpoint rejects the range (free nodes cap
    eth_getLogs ranges, e.g. 100 blocks), halve the chunk and retry the
    same span instead of failing the whole run."""
    owner = validate_address(owner)
    found = []
    lo = from_block
    while lo <= to_block:
        hi = min(lo + chunk - 1, to_block)
        try:
            logs = client.get_logs(owner, lo, hi)
        except RpcError:
            if chunk <= 1:
                raise
            chunk = max(1, chunk // 2)
            continue
        for log in logs:
            decoded = decode_log(log, chain)
            if decoded and decoded["owner"] == owner:
                found.append(decoded)
        lo = hi + 1
        if progress:
            done = min(lo - from_block, to_block - from_block + 1)
            total = to_block - from_block + 1
            print(f"\rscanning {chain}: {done:,}/{total:,} blocks "
                  f"({done * 100 // max(total,1)}%)", end="",
                  file=sys.stderr, flush=True)
    if progress:
        print(file=sys.stderr)
    return found


# -------------------------------------------------------------------- state
def load_state(path: Path | None) -> dict:
    if path and path.exists():
        try:
            state = json.loads(path.read_text())
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise ValueError(
                f"state file {path} is corrupt ({e}); move it aside and "
                "re-run with a wide --lookback to rebuild it") from e
        if not isinstance(state, dict) or "approvals" not in state \
                or "last_block" not in state:
            raise ValueError(
                f"state file {path} has an unexpected shape; move it aside "
                "and re-run with a wide --lookback to rebuild it")
        return state
    return {"version": 1, "approvals": {}, "last_block": {}}


def save_state(path: Path, state: dict) -> None:
    # Atomic replace: a crash mid-write must not corrupt the only record
    # of what was already seen (corruption forces a wide rescan).
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n")
    tmp.replace(path)


def load_allowlist(path: Path | None) -> set[str]:
    if not path:
        return set()
    text = path.read_text().strip()
    items = json.loads(text) if text.startswith("[") else text.splitlines()
    return {validate_address(x.strip()) for x in items
            if x.strip() and not x.strip().startswith("#")}


# ---------------------------------------------------------------------- CLI
def _fmt_expiry(exp) -> str:
    """Epoch -> '2027-03-01 (in 412d)' so a human can judge standing risk."""
    if not exp:
        return "never (no expiration set)"
    try:
        import datetime
        dt = datetime.datetime.fromtimestamp(int(exp), datetime.timezone.utc)
    except (ValueError, OverflowError, OSError):
        return f"epoch {exp}"
    days = int((int(exp) - time.time()) // 86400)
    rel = f"in {days}d" if days >= 0 else f"{-days}d ago (expired)"
    return f"{dt:%Y-%m-%d} ({rel})"


def _split_multi(values: list[str]) -> list[str]:
    out: list[str] = []
    for v in values:
        out += [x.strip() for x in v.split(",") if x.strip()]
    return out


def _fmt(a: dict) -> str:
    amount = ("UNLIMITED" if is_unlimited(a) else
              "ALL (NFT)" if a["kind"] == "approval_for_all" else
              f"NFT #{a.get('token_id')}" if a["kind"] == "erc721" else
              str(a["value"]))
    if a["kind"] == "permit2":
        amount += f" via Permit2, expires {_fmt_expiry(a.get('expiration'))}"
    return (f"[{a['risk'].upper():6}] {a['chain']} token={a['token']} "
            f"spender={a['spender']} amount={amount} block={a['block']}\n"
            f"         " + "; ".join(a["reasons"]))


def alert_text(alerts: list[dict]) -> str:
    """Human alert body for webhook/Telegram. Public chain data only:
    wallet, token, spender, amount -- never keys (this tool has none)."""
    lines = [f"approval-watch: {len(alerts)} NEW approval(s) need a look"]
    for a in alerts:
        lines.append("NEW " + _fmt(a))
        lines.append(f"         wallet={a['owner']} "
                     f"check spender: {EXPLORERS[a['chain']]}/address/"
                     f"{a['spender']}")
        if a.get("tx"):
            lines.append(f"         tx: {EXPLORERS[a['chain']]}/tx/{a['tx']}")
    lines.append("To revoke, use your own wallet at https://revoke.cash "
                 "(pick the chain above). approval-watch never signs.")
    return "\n".join(lines)


def _cap(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    note = "\n... truncated; run approval-watch locally for the full list"
    return text[:limit - len(note)] + note


def send_webhook(url: str, alerts: list[dict], fmt: str = "generic",
                 telegram_chat_id=None, timeout: float = 10.0,
                 _open=None) -> int:
    """POST new-approval alerts to the user's OWN endpoint.

    For Telegram the URL is the user's own bot endpoint
    (https://api.telegram.org/bot<TOKEN>/sendMessage); the token stays
    in their command line / environment and is never logged here.
    No default destination exists: nothing is sent unless --webhook-url
    (or APPROVAL_WATCH_WEBHOOK) is set and an alert actually fires.
    """
    text = alert_text(alerts)
    if fmt == "telegram":
        if telegram_chat_id in (None, ""):
            raise ValueError("telegram format needs a chat id "
                             "(--telegram-chat-id)")
        payload = {"chat_id": telegram_chat_id, "text": _cap(text, 4096),
                   "disable_web_page_preview": True}
    elif fmt == "discord":
        payload = {"content": _cap(text, 1900)}
    elif fmt == "slack":
        payload = {"text": _cap(text, 4000)}
    else:
        payload = {"text": text, "tool": "approval-watch",
                   "version": VERSION, "alerts": alerts}
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json",
                 "User-Agent": f"approval-watch/{VERSION}"})
    opener = _open or urllib.request.urlopen
    with opener(req, timeout=timeout) as resp:
        resp.read()
        return resp.status


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Watch-only EVM approval monitor. No keys, no signing. "
                    "One run can watch many wallets on many chains.")
    p.add_argument("--address", required=True, action="append",
                   help="wallet to watch; repeat or comma-separate for several")
    p.add_argument("--chain", action="append", default=None,
                   help="chain name; repeat/comma-separate, or 'all' "
                        f"({', '.join(sorted(CHAINS))}; default ethereum)")
    p.add_argument("--rpc", help="override RPC URL (single-chain runs only)")
    p.add_argument("--lookback", type=int, default=50_000,
                   help="blocks to scan back on first run (default 50000)")
    p.add_argument("--from-block", type=int)
    p.add_argument("--to-block", type=int)
    p.add_argument("--chunk", type=int, default=2000,
                   help="eth_getLogs chunk size; lower it if your RPC errors")
    p.add_argument("--state", type=Path, help="state file for new-approval diffs")
    p.add_argument("--allowlist", type=Path,
                   help="file with trusted spender addresses (one per line or JSON list)")
    p.add_argument("--demo", type=Path,
                   help="offline: decode sample eth_getLogs JSON instead of RPC")
    p.add_argument("--json", action="store_true", dest="as_json")
    p.add_argument("--quiet", action="store_true",
                   help="cron mode: print only NEW approvals (nothing if none)")
    p.add_argument("--fail-on-high", action="store_true",
                   help="exit 2 if a NEW high-risk approval is found (for cron)")
    p.add_argument("--webhook-url",
                   default=os.environ.get("APPROVAL_WATCH_WEBHOOK"),
                   help="POST new-approval alerts to your own webhook "
                        "(Discord/Slack/your Telegram bot); or set "
                        "APPROVAL_WATCH_WEBHOOK. Nothing is sent when "
                        "there is no new alert.")
    p.add_argument("--webhook-format",
                   choices=("generic", "discord", "slack", "telegram"),
                   default="generic")
    p.add_argument("--telegram-chat-id",
                   default=os.environ.get("APPROVAL_WATCH_TELEGRAM_CHAT_ID"),
                   help="chat id for --webhook-format telegram (your own "
                        "bot); or set APPROVAL_WATCH_TELEGRAM_CHAT_ID")
    p.add_argument("--alert-on", choices=("high", "new"), default="high",
                   help="webhook fires on NEW high-risk approvals "
                        "(default) or on every NEW approval")
    p.add_argument("--version", action="version",
                   version=f"approval-watch {VERSION}")
    args = p.parse_args(argv)
    if args.lookback <= 0 or args.chunk <= 0:
        p.error("--lookback and --chunk must be positive")
    if (args.from_block is not None and args.to_block is not None
            and args.from_block > args.to_block):
        p.error("--from-block must not exceed --to-block")

    owners = list(dict.fromkeys(validate_address(a)
                                  for a in _split_multi(args.address)))
    chain_names = _split_multi(args.chain) if args.chain else ["ethereum"]
    if chain_names == ["all"]:
        chain_names = sorted(CHAINS)
    bad = [c for c in chain_names if c not in CHAINS]
    if bad:
        p.error(f"unknown chain(s): {', '.join(bad)} "
                f"(choose from {', '.join(sorted(CHAINS))}, or all)")
    if args.rpc and len(chain_names) > 1:
        p.error("--rpc only makes sense with a single --chain")
    # Webhook misconfiguration must fail before scanning, not after a
    # high-risk approval was found and the state cursor moved past it.
    if args.webhook_url and not args.webhook_url.startswith(
            ("https://", "http://")):
        p.error("--webhook-url must start with https:// (or http:// "
                "for a local receiver)")
    if args.webhook_format == "telegram" and not args.telegram_chat_id:
        p.error("--webhook-format telegram needs --telegram-chat-id "
                "(or APPROVAL_WATCH_TELEGRAM_CHAT_ID)")
    if (args.webhook_format != "generic" or args.telegram_chat_id) \
            and not args.webhook_url:
        p.error("--webhook-format/--telegram-chat-id need --webhook-url "
                "(or APPROVAL_WATCH_WEBHOOK)")

    if args.demo and len(chain_names) > 1:
        print("note: --demo sample logs are single-chain; "
              f"using {chain_names[0]} only", file=sys.stderr)
        chain_names = chain_names[:1]
    allowlist = load_allowlist(args.allowlist)
    state = load_state(args.state)
    results, any_new_high = [], False

    for chain in chain_names:
        for owner in owners:
            cursor = f"{chain}|{owner}"
            if args.demo:
                raw = json.loads(args.demo.read_text())
                events = [d for d in (decode_log(x, chain) for x in raw)
                          if d and d["owner"] == owner]
                to_block = max((e["block"] for e in events), default=0)
                from_block = min((e["block"] for e in events), default=0)
            else:
                client = RpcClient([args.rpc] if args.rpc else CHAINS[chain])
                to_block = (args.to_block if args.to_block is not None
                            else client.block_number())
                if args.from_block is not None:
                    from_block = args.from_block
                elif cursor in state["last_block"]:
                    from_block = state["last_block"][cursor] + 1
                else:
                    from_block = max(0, to_block - args.lookback + 1)
                events = scan(client, chain, owner, from_block, to_block,
                              args.chunk,
                              progress=not (args.quiet or args.as_json)
                              ) if from_block <= to_block else []

            merged = merge_events(state["approvals"], events)
            merged = {k: v for k, v in merged.items() if is_active(v)}
            current = {k: v for k, v in merged.items()
                       if v["chain"] == chain and v["owner"] == owner}
            new = [assess(a, allowlist)
                   for a in diff_new(state["approvals"], current)]
            active = sorted((assess(a, allowlist) for a in current.values()),
                            key=lambda x: -x["score"])
            any_new_high |= any(a["risk"] == "high" for a in new)
            if args.state:
                state["approvals"] = merged
                state["last_block"][cursor] = max(
                    state["last_block"].get(cursor, 0), to_block)
            results.append({"address": owner, "chain": chain,
                            "from_block": from_block, "to_block": to_block,
                            "new": new, "active": active})
    alerts = [a for r in results for a in r["new"]
              if args.alert_on == "new" or a["risk"] == "high"]
    if args.webhook_url and alerts:
        try:
            send_webhook(args.webhook_url, alerts, args.webhook_format,
                         args.telegram_chat_id)
        except Exception as e:  # noqa: BLE001 -- sanitized below
            # Never echo the URL: a Telegram/Discord webhook URL embeds
            # a secret token. And do NOT save state: the cursor must not
            # move past an alert nobody received, so the next cron run
            # retries delivery instead of silently swallowing it.
            detail = (f"HTTP {e.code}" if isinstance(
                e, urllib.error.HTTPError) else type(e).__name__)
            print(f"error: webhook delivery failed ({detail}); state "
                  "not saved, next run will retry the alert",
                  file=sys.stderr)
            return 1
        print(f"approval-watch: sent {len(alerts)} alert(s) to webhook",
              file=sys.stderr)
    if args.state:
        save_state(args.state, state)

    if args.as_json:
        # Single wallet+chain keeps the original flat shape for scripts.
        print(json.dumps(results[0] if len(results) == 1
                         else {"results": results}, indent=2))
    else:
        for r in results:
            new, active = r["new"], r["active"]
            if args.quiet and not new:
                continue
            hi = sum(1 for a in active if a["risk"] == "high")
            print(f"approval-watch  {r['chain']}  {r['address']}  "
                  f"blocks {r['from_block']}-{r['to_block']}")
            print(f"active approvals: {len(active)} ({hi} high)   "
                  f"new since last run: {len(new)}")
            for a in new:
                print("NEW " + _fmt(a))
            if not args.quiet:
                for a in active:
                    if a not in new:
                        print("    " + _fmt(a))
                if not active:
                    print("No active approvals found in the scanned window. "
                          "Note: approvals granted before the window are not "
                          "seen; widen --lookback for a first full audit.")
            if any(a["risk"] == "high" for a in active):
                print("To revoke: open https://revoke.cash (connect the "
                      "wallet, pick this chain) or check the spender on "
                      f"{EXPLORERS[r['chain']]}/address/  -- this tool "
                      "never signs anything for you.")
    return 2 if (args.fail_on_high and any_new_high) else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RpcError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)

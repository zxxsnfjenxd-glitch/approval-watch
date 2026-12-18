#!/usr/bin/env python3
"""approval-watch: watch-only EVM token-approval monitor (stdlib only).

Scans Approval / ApprovalForAll events for a wallet you own (or watch),
flags unlimited / NFT-wide approvals, and diffs against a local state file
so it can run on cron and only speak up when something NEW and risky appears.

No private keys. No signing. No account. Read-only JSON-RPC eth_getLogs.
It never revokes anything for you -- revoking is a transaction only your
own wallet should sign (e.g. via Revoke.cash or a block explorer).
"""
from __future__ import annotations

import argparse
import http.client
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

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
UNLIMITED_THRESHOLD = 1 << 255  # >= this is effectively unlimited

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
    if topic0 == APPROVAL_TOPIC:
        base.update(kind="erc20", value=_hex_int(data))
    elif topic0 == APPROVAL_FOR_ALL_TOPIC:
        base.update(kind="approval_for_all", value=1 if _hex_int(data) else 0)
    else:
        return None
    return base


def is_active(approval: dict) -> bool:
    return approval["value"] > 0


def is_unlimited(approval: dict) -> bool:
    return approval["kind"] == "erc20" and approval["value"] >= UNLIMITED_THRESHOLD


def approval_key(a: dict) -> str:
    return f"{a['chain']}|{a['token']}|{a['owner']}|{a['spender']}|{a['kind']}"


def assess(a: dict, allowlist: set[str] | None = None) -> dict:
    """Attach risk level + reasons. Allowlisted spenders are downgraded,
    never hidden: a trusted contract can still be exploited later."""
    allowlist = allowlist or set()
    reasons, score = [], 0
    if not is_active(a):
        return {**a, "risk": "none", "score": 0, "reasons": ["revoked / zero allowance"]}
    if a["kind"] == "approval_for_all":
        score += 70
        reasons.append("ApprovalForAll: operator can move the whole NFT collection")
    elif is_unlimited(a):
        score += 70
        reasons.append("unlimited ERC-20 allowance (covers future balance too)")
    else:
        score += 20
        reasons.append("finite ERC-20 allowance")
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


def diff_new(previous: dict[str, dict], current: dict[str, dict]) -> list[dict]:
    """Approvals that are new, or whose allowance grew, since last run."""
    out = []
    for key, cur in current.items():
        prev = previous.get(key)
        if prev is None or cur["value"] > prev.get("value", 0):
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
                     "User-Agent": "approval-watch/0.2"})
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
            "topics": [[APPROVAL_TOPIC, APPROVAL_FOR_ALL_TOPIC],
                       address_topic(owner)],
        }]) or []


def chunk_ranges(start: int, end: int, size: int) -> list[tuple[int, int]]:
    if size <= 0:
        raise ValueError("chunk size must be positive")
    if end < start:
        return []
    return [(s, min(s + size - 1, end)) for s in range(start, end + 1, size)]


def scan(client: RpcClient, chain: str, owner: str,
         from_block: int, to_block: int, chunk: int = 2000) -> list[dict]:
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
    return found


# -------------------------------------------------------------------- state
def load_state(path: Path | None) -> dict:
    if path and path.exists():
        return json.loads(path.read_text())
    return {"version": 1, "approvals": {}, "last_block": {}}


def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n")


def load_allowlist(path: Path | None) -> set[str]:
    if not path:
        return set()
    text = path.read_text().strip()
    items = json.loads(text) if text.startswith("[") else text.splitlines()
    return {validate_address(x.strip()) for x in items
            if x.strip() and not x.strip().startswith("#")}


# ---------------------------------------------------------------------- CLI
def _fmt(a: dict) -> str:
    amount = ("UNLIMITED" if is_unlimited(a) else
              "ALL (NFT)" if a["kind"] == "approval_for_all" else str(a["value"]))
    return (f"[{a['risk'].upper():6}] {a['chain']} token={a['token']} "
            f"spender={a['spender']} amount={amount} block={a['block']}\n"
            f"         " + "; ".join(a["reasons"]))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Watch-only EVM approval monitor. No keys, no signing.")
    p.add_argument("--address", required=True, help="wallet address to watch")
    p.add_argument("--chain", default="ethereum", choices=sorted(CHAINS))
    p.add_argument("--rpc", help="override RPC URL (any public endpoint)")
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
    p.add_argument("--fail-on-high", action="store_true",
                   help="exit 2 if a NEW high-risk approval is found (for cron)")
    args = p.parse_args(argv)

    owner = validate_address(args.address)
    allowlist = load_allowlist(args.allowlist)
    state = load_state(args.state)
    cursor = f"{args.chain}|{owner}"

    if args.demo:
        raw = json.loads(args.demo.read_text())
        events = [d for d in (decode_log(x, args.chain) for x in raw)
                  if d and d["owner"] == owner]
        to_block = max((e["block"] for e in events), default=0)
    else:
        client = RpcClient([args.rpc] if args.rpc else CHAINS[args.chain])
        to_block = args.to_block if args.to_block is not None else client.block_number()
        if args.from_block is not None:
            from_block = args.from_block
        elif cursor in state["last_block"]:
            from_block = state["last_block"][cursor] + 1
        else:
            from_block = max(0, to_block - args.lookback + 1)
        events = scan(client, args.chain, owner, from_block, to_block, args.chunk)

    # Merge with remembered approvals so a resumed scan still reports the
    # full active set, then diff for what is genuinely new.
    merged = dict(state["approvals"])
    for key, a in latest_active(events).items():
        merged[key] = a
    # A revoke seen in this window must clear a remembered approval.
    for a in events:
        if not is_active(a):
            merged.pop(approval_key(a), None)
    current = {k: v for k, v in merged.items()
               if v["chain"] == args.chain and v["owner"] == owner}
    new = [assess(a, allowlist) for a in diff_new(state["approvals"], current)]
    active = sorted((assess(a, allowlist) for a in current.values()),
                    key=lambda x: -x["score"])

    if args.state:
        state["approvals"] = merged
        state["last_block"][cursor] = to_block
        save_state(args.state, state)

    if args.as_json:
        print(json.dumps({"address": owner, "chain": args.chain,
                          "to_block": to_block, "new": new, "active": active},
                         indent=2))
    else:
        print(f"approval-watch  {args.chain}  {owner}  up to block {to_block}")
        print(f"active approvals: {len(active)}   new since last run: {len(new)}")
        for a in new:
            print("NEW " + _fmt(a))
        for a in active:
            if a not in new:
                print("    " + _fmt(a))
        if not active:
            print("No active approvals found in the scanned window. "
                  "Note: approvals granted before the window are not seen; "
                  "widen --lookback for a first full audit.")
    if args.fail_on_high and any(a["risk"] == "high" for a in new):
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RpcError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)

import http.client
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import approval_watch as aw

OWNER = "0x1111111111111111111111111111111111111111"
TOKEN = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
SPENDER = "0x2222222222222222222222222222222222222222"


def make_log(topic, data, block=100, idx=0, spender=SPENDER, token=TOKEN):
    return {"address": token,
            "topics": [topic, aw.address_topic(OWNER), aw.address_topic(spender)],
            "data": data, "blockNumber": hex(block), "logIndex": hex(idx),
            "transactionHash": "0x" + "ab" * 32}


class KeccakTests(unittest.TestCase):
    def test_empty_vector(self):
        self.assertEqual(
            aw.keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")

    def test_known_approval_topic(self):
        self.assertEqual(
            aw.APPROVAL_TOPIC,
            "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925")


class DecodeTests(unittest.TestCase):
    def test_decode_erc20(self):
        a = aw.decode_log(make_log(aw.APPROVAL_TOPIC, hex(500)), "ethereum")
        self.assertEqual((a["kind"], a["value"], a["owner"], a["spender"]),
                         ("erc20", 500, OWNER, SPENDER))

    def test_decode_approval_for_all(self):
        a = aw.decode_log(make_log(aw.APPROVAL_FOR_ALL_TOPIC, hex(1)), "base")
        self.assertEqual((a["kind"], a["value"]), ("approval_for_all", 1))

    def test_unrelated_event_ignored(self):
        self.assertIsNone(aw.decode_log(make_log("0x" + "00" * 32, hex(1)), "base"))

    def test_invalid_address_rejected(self):
        with self.assertRaises(ValueError):
            aw.validate_address("not-an-address")


class RiskTests(unittest.TestCase):
    def _a(self, value, kind="erc20"):
        return {"chain": "ethereum", "token": TOKEN, "owner": OWNER,
                "spender": SPENDER, "kind": kind, "value": value,
                "block": 1, "log_index": 0, "tx": None}

    def test_unlimited_unknown_is_high(self):
        self.assertEqual(aw.assess(self._a((1 << 256) - 1))["risk"], "high")

    def test_approval_for_all_unknown_is_high(self):
        self.assertEqual(aw.assess(self._a(1, "approval_for_all"))["risk"], "high")

    def test_finite_unknown_is_medium(self):
        self.assertEqual(aw.assess(self._a(1000))["risk"], "medium")

    def test_allowlist_downgrades_but_keeps_listed(self):
        r = aw.assess(self._a((1 << 256) - 1), {SPENDER})
        self.assertEqual(r["risk"], "low")
        self.assertTrue(any("allowlist" in x for x in r["reasons"]))

    def test_zero_is_revoked(self):
        self.assertEqual(aw.assess(self._a(0))["risk"], "none")


class StateTests(unittest.TestCase):
    def _events(self):
        return [aw.decode_log(make_log(aw.APPROVAL_TOPIC, hex(500), block=100), "ethereum"),
                aw.decode_log(make_log(aw.APPROVAL_TOPIC, hex(0), block=101), "ethereum")]

    def test_revoke_removes_active(self):
        self.assertEqual(aw.latest_active(self._events()), {})

    def test_diff_only_new_or_grown(self):
        cur = aw.latest_active(self._events()[:1])
        self.assertEqual(len(aw.diff_new({}, cur)), 1)
        self.assertEqual(aw.diff_new(cur, cur), [])
        grown = {k: {**v, "value": 900} for k, v in cur.items()}
        self.assertEqual(len(aw.diff_new(cur, grown)), 1)

    def test_chunk_ranges(self):
        self.assertEqual(aw.chunk_ranges(0, 4500, 2000),
                         [(0, 1999), (2000, 3999), (4000, 4500)])
        self.assertEqual(aw.chunk_ranges(10, 5, 100), [])


class ScanTests(unittest.TestCase):
    def test_scan_with_mock_transport(self):
        calls = []

        def transport(payload):
            calls.append(payload)
            if payload["method"] == "eth_blockNumber":
                return {"result": hex(3000)}
            return {"result": [make_log(aw.APPROVAL_TOPIC, "0x" + "f" * 64, block=2500)]}

        client = aw.RpcClient("http://example.invalid", transport=transport)
        self.assertEqual(client.block_number(), 3000)
        found = aw.scan(client, "ethereum", OWNER, 0, 3000, chunk=2000)
        self.assertEqual(len(found), 2)  # one per chunk from the mock
        self.assertTrue(all(aw.is_unlimited(a) for a in found))
        log_call = [c for c in calls if c["method"] == "eth_getLogs"][0]
        topics = log_call["params"][0]["topics"]
        self.assertEqual(topics[0], [aw.APPROVAL_TOPIC, aw.APPROVAL_FOR_ALL_TOPIC])
        self.assertEqual(topics[1], aw.address_topic(OWNER))

    def test_rpc_error_raises(self):
        client = aw.RpcClient("http://example.invalid",
                              transport=lambda p: {"error": {"message": "boom"}})
        with self.assertRaises(aw.RpcError):
            client.block_number()


class CliDemoTests(unittest.TestCase):
    def test_demo_and_state_roundtrip(self):
        sample = Path(__file__).resolve().parents[1] / "examples" / "sample-logs.json"
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / "state.json"
            rc = aw.main(["--address", OWNER, "--demo", str(sample),
                          "--state", str(state), "--fail-on-high"])
            self.assertEqual(rc, 2)  # new high-risk approvals in the sample
            saved = json.loads(state.read_text())
            self.assertEqual(len(saved["approvals"]), 2)  # revoked one excluded
            rc2 = aw.main(["--address", OWNER, "--demo", str(sample),
                           "--state", str(state), "--fail-on-high"])
            self.assertEqual(rc2, 0)  # nothing new on the second run


if __name__ == "__main__":
    unittest.main()


class FailoverTests(unittest.TestCase):
    def test_failover_to_second_endpoint(self):
        def transport(url, payload):
            if "bad" in url:
                return {"error": {"message": "specify an address"}}
            return {"result": hex(42)}
        client = aw.RpcClient(["http://bad.invalid", "http://good.invalid"],
                              transport=transport)
        self.assertEqual(client.block_number(), 42)
        self.assertEqual(client.url, "http://good.invalid")

    def test_network_retry_then_success(self):
        attempts = {"n": 0}
        def transport(url, payload):
            attempts["n"] += 1
            if attempts["n"] < 3:
                raise OSError("connection reset")
            return {"result": hex(7)}
        client = aw.RpcClient("http://flaky.invalid", transport=transport,
                              retries=2)
        self.assertEqual(client.block_number(), 7)

    def test_all_endpoints_fail_raises_with_details(self):
        client = aw.RpcClient(["http://a.invalid", "http://b.invalid"],
                              transport=lambda u, p: {"error": {"message": "no"}})
        with self.assertRaises(aw.RpcError) as ctx:
            client.block_number()
        self.assertIn("a.invalid", str(ctx.exception))
        self.assertIn("b.invalid", str(ctx.exception))

    def test_scan_shrinks_chunk_on_range_cap(self):
        ranges = []
        def transport(url, payload):
            f = int(payload["params"][0]["fromBlock"], 16)
            t = int(payload["params"][0]["toBlock"], 16)
            ranges.append(t - f + 1)
            if t - f + 1 > 125:
                return {"error": {"message": "ranges over 100 blocks not supported"}}
            return {"result": [make_log(aw.APPROVAL_TOPIC, hex(5), block=f)]}
        client = aw.RpcClient("http://capped.invalid", transport=transport)
        found = aw.scan(client, "base", OWNER, 0, 999, chunk=2000)
        self.assertEqual(len(found), 8)  # chunk halved 2000->125, 1000/125
        self.assertTrue(max(ranges[-8:]) <= 125)


class IncompleteReadTests(unittest.TestCase):
    def test_incomplete_read_is_retried_not_crash(self):
        n = {"c": 0}
        def transport(url, payload):
            n["c"] += 1
            if n["c"] == 1:
                raise http.client.IncompleteRead(b"partial")
            return {"result": hex(9)}
        client = aw.RpcClient("http://x.invalid", transport=transport)
        self.assertEqual(client.block_number(), 9)

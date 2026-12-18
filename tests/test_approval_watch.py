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
        self.assertEqual(topics[0], aw.ALL_TOPICS)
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
            # unlimited ERC-20 + ApprovalForAll + ERC-721 #7 + Permit2;
            # the revoked finite ERC-20 is excluded
            self.assertEqual(len(saved["approvals"]), 4)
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


PERMIT2 = "0x000000000022d473030f116ddee9f6b43ac78ba3"
FAR_FUTURE = 4_102_444_800  # 2100-01-01


def make_erc721_log(spender=SPENDER, token_id=7, block=100):
    return {"address": TOKEN,
            "topics": [aw.APPROVAL_TOPIC, aw.address_topic(OWNER),
                       aw.address_topic(spender),
                       "0x" + format(token_id, "064x")],
            "data": "0x", "blockNumber": hex(block), "logIndex": "0x0",
            "transactionHash": "0x" + "ab" * 32}


def make_permit2_log(topic=None, amount=500, expiration=FAR_FUTURE,
                     block=100, spender=SPENDER):
    data = "0x" + format(amount, "064x") + format(expiration, "064x")
    if topic == aw.PERMIT2_PERMIT_TOPIC:
        data += format(1, "064x")
    return {"address": PERMIT2,
            "topics": [topic or aw.PERMIT2_APPROVAL_TOPIC,
                       aw.address_topic(OWNER), aw.address_topic(TOKEN),
                       aw.address_topic(spender)],
            "data": data, "blockNumber": hex(block), "logIndex": "0x0",
            "transactionHash": "0x" + "ab" * 32}


class Erc721Tests(unittest.TestCase):
    def test_single_nft_approval_decoded_not_zero_erc20(self):
        a = aw.decode_log(make_erc721_log(), "ethereum")
        self.assertEqual((a["kind"], a["token_id"], a["value"]),
                         ("erc721", 7, 1))
        self.assertTrue(aw.is_active(a))
        self.assertEqual(aw.assess(a)["risk"], "medium")

    def test_erc721_does_not_revoke_remembered_erc20(self):
        erc20 = aw.decode_log(make_log(aw.APPROVAL_TOPIC, hex(500)), "ethereum")
        nft = aw.decode_log(make_erc721_log(block=101), "ethereum")
        merged = aw.merge_events({aw.approval_key(erc20): erc20}, [nft])
        self.assertEqual(len(merged), 2)

    def test_reapprove_to_other_spender_replaces_and_diffs(self):
        other = "0x3333333333333333333333333333333333333333"
        first = aw.decode_log(make_erc721_log(), "ethereum")
        second = aw.decode_log(make_erc721_log(spender=other, block=101),
                               "ethereum")
        cur = aw.latest_active([first, second])
        self.assertEqual([a["spender"] for a in cur.values()], [other])
        prev = aw.latest_active([first])
        self.assertEqual(len(aw.diff_new(prev, cur)), 1)

    def test_zero_address_approval_clears(self):
        first = aw.decode_log(make_erc721_log(), "ethereum")
        cleared = aw.decode_log(
            make_erc721_log(spender=aw.ZERO_ADDRESS, block=101), "ethereum")
        self.assertEqual(aw.merge_events(
            {aw.approval_key(first): first}, [cleared]), {})


class Permit2Tests(unittest.TestCase):
    def test_approval_decoded_with_token_and_expiration(self):
        a = aw.decode_log(make_permit2_log(), "base")
        self.assertEqual((a["kind"], a["token"], a["spender"], a["value"],
                          a["expiration"], a["contract"]),
                         ("permit2", TOKEN, SPENDER, 500, FAR_FUTURE, PERMIT2))

    def test_permit_event_and_unlimited_is_high(self):
        a = aw.decode_log(make_permit2_log(
            topic=aw.PERMIT2_PERMIT_TOPIC, amount=aw.PERMIT2_UNLIMITED), "base")
        self.assertTrue(aw.is_unlimited(a))
        self.assertEqual(a["nonce"], 1)
        self.assertEqual(aw.assess(a, now=1_700_000_000)["risk"], "high")

    def test_lockdown_clears_remembered(self):
        a = aw.decode_log(make_permit2_log(), "base")
        lock = aw.decode_log(make_permit2_log(
            topic=aw.PERMIT2_LOCKDOWN_TOPIC, amount=0, expiration=0,
            block=101), "base")
        self.assertEqual(aw.merge_events({aw.approval_key(a): a}, [lock]), {})

    def test_expired_is_inactive(self):
        a = aw.decode_log(make_permit2_log(expiration=1_600_000_000), "base")
        self.assertFalse(aw.is_active(a, now=1_700_000_000))
        r = aw.assess(a, now=1_700_000_000)
        self.assertEqual((r["risk"], r["reasons"]),
                         ("none", ["Permit2 allowance expired"]))

    def test_expiration_extension_diffs_as_new(self):
        a = aw.decode_log(make_permit2_log(expiration=1_800_000_000), "base")
        b = aw.decode_log(make_permit2_log(expiration=FAR_FUTURE, block=101),
                          "base")
        self.assertEqual(len(aw.diff_new({aw.approval_key(a): a},
                                         {aw.approval_key(b): b})), 1)

    def test_malformed_data_ignored(self):
        log = make_permit2_log()
        log["data"] = "0x1234"
        self.assertIsNone(aw.decode_log(log, "base"))


class StateRobustnessTests(unittest.TestCase):
    def test_save_state_atomic_no_tmp_left(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "sub" / "state.json"
            aw.save_state(path, {"version": 1, "approvals": {},
                                 "last_block": {}})
            self.assertTrue(path.exists())
            self.assertFalse(path.with_suffix(".json.tmp").exists())

    def test_cursor_never_moves_backwards(self):
        sample = Path(__file__).resolve().parents[1] / "examples" / "sample-logs.json"
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / "state.json"
            aw.main(["--address", OWNER, "--demo", str(sample),
                     "--state", str(state)])
            saved = json.loads(state.read_text())
            cursor = f"ethereum|{OWNER}"
            self.assertEqual(saved["last_block"][cursor], 105)
            saved["last_block"][cursor] = 999_999
            state.write_text(json.dumps(saved))
            aw.main(["--address", OWNER, "--demo", str(sample),
                     "--state", str(state)])
            self.assertEqual(json.loads(state.read_text())
                             ["last_block"][cursor], 999_999)

    def test_bad_ranges_exit_2(self):
        with self.assertRaises(SystemExit) as ctx:
            aw.main(["--address", OWNER, "--from-block", "10",
                     "--to-block", "5"])
        self.assertEqual(ctx.exception.code, 2)
        with self.assertRaises(SystemExit):
            aw.main(["--address", OWNER, "--lookback", "0"])


class MergeOrderTests(unittest.TestCase):
    """Regression: revoke-then-reapprove in one window must stay active."""

    def _ev(self, value, block, idx=0):
        return aw.decode_log(
            make_log(aw.APPROVAL_TOPIC, hex(value), block=block, idx=idx),
            "ethereum")

    def test_revoke_then_reapprove_stays_active_and_is_new(self):
        remembered = aw.latest_active([self._ev(500, 100)])
        events = [self._ev(0, 101), self._ev(2**256 - 1, 102)]
        merged = aw.merge_events(remembered, events)
        self.assertEqual(len(merged), 1)
        self.assertTrue(aw.is_unlimited(next(iter(merged.values()))))
        self.assertEqual(len(aw.diff_new(remembered, merged)), 1)

    def test_approve_then_revoke_clears_remembered(self):
        remembered = aw.latest_active([self._ev(500, 100)])
        merged = aw.merge_events(remembered,
                                 [self._ev(900, 101), self._ev(0, 102)])
        self.assertEqual(merged, {})

    def test_unordered_events_sorted_by_block_and_index(self):
        events = [self._ev(700, 102), self._ev(0, 101), self._ev(500, 100)]
        merged = aw.merge_events({}, events)
        self.assertEqual(next(iter(merged.values()))["value"], 700)
        same_block = [self._ev(0, 100, idx=1), self._ev(500, 100, idx=0)]
        self.assertEqual(aw.merge_events({}, same_block), {})

    def test_corrupt_state_is_clean_error(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "state.json"
            bad.write_text("{not json")
            with self.assertRaisesRegex(ValueError, "corrupt"):
                aw.load_state(bad)
            bad.write_text('{"unexpected": true}')
            with self.assertRaisesRegex(ValueError, "unexpected shape"):
                aw.load_state(bad)

    def test_version_flag(self):
        with self.assertRaises(SystemExit) as cm:
            aw.main(["--version"])
        self.assertEqual(cm.exception.code, 0)


class TestV050UserFacing(unittest.TestCase):
    def test_split_multi(self):
        self.assertEqual(aw._split_multi(["a,b", "c", " d "]),
                         ["a", "b", "c", "d"])

    def test_fmt_expiry_human(self):
        self.assertIn("2100-01-01", aw._fmt_expiry(4102444800))
        self.assertIn("never", aw._fmt_expiry(0))
        self.assertIn("expired", aw._fmt_expiry(1000000000))

    def test_multi_address_demo_json(self):
        import contextlib, io, json as _json
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = aw.main(["--address",
                          "0x1111111111111111111111111111111111111111,"
                          "0x2222222222222222222222222222222222222222",
                          "--demo", "examples/sample-logs.json", "--json"])
        self.assertEqual(rc, 0)
        data = _json.loads(buf.getvalue())
        self.assertEqual(len(data["results"]), 2)
        self.assertEqual(len(data["results"][0]["active"]), 4)
        self.assertEqual(len(data["results"][1]["active"]), 0)

    def test_quiet_and_fail_on_high(self):
        import contextlib, io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = aw.main(["--address",
                          "0x1111111111111111111111111111111111111111",
                          "--demo", "examples/sample-logs.json",
                          "--quiet", "--fail-on-high"])
        self.assertEqual(rc, 2)
        self.assertIn("revoke.cash", buf.getvalue())

    def test_unknown_chain_rejected(self):
        with self.assertRaises(SystemExit):
            aw.main(["--address",
                     "0x1111111111111111111111111111111111111111",
                     "--chain", "solana", "--demo",
                     "examples/sample-logs.json"])


class TestV060Webhook(unittest.TestCase):
    OWNER = "0x1111111111111111111111111111111111111111"

    def _alerts(self):
        import contextlib, io, json as _json
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            aw.main(["--address", self.OWNER, "--demo",
                     "examples/sample-logs.json", "--json"])
        return _json.loads(buf.getvalue())["new"]

    def _fake_open(self, captured):
        class Resp:
            status = 200
            def read(self): return b"{}"
            def __enter__(self): return self
            def __exit__(self, *a): return False
        def _open(req, timeout=None):
            import json as _json
            captured["url"] = req.full_url
            captured["payload"] = _json.loads(req.data.decode())
            return Resp()
        return _open

    def test_alert_text_has_spender_explorer_and_revoke(self):
        text = aw.alert_text(self._alerts())
        self.assertIn("NEW approval", text)
        self.assertIn("https://etherscan.io/address/0x", text)
        self.assertIn("https://revoke.cash", text)
        self.assertIn("never signs", text)

    def test_payload_formats(self):
        alerts = self._alerts()
        for fmt, key in [("generic", "alerts"), ("discord", "content"),
                         ("slack", "text")]:
            cap = {}
            self.assertEqual(aw.send_webhook(
                "https://example.invalid/hook", alerts, fmt,
                _open=self._fake_open(cap)), 200)
            self.assertIn(key, cap["payload"])
        cap = {}
        aw.send_webhook("https://api.telegram.org/botSECRET/sendMessage",
                        alerts, "telegram", telegram_chat_id="42",
                        _open=self._fake_open(cap))
        self.assertEqual(cap["payload"]["chat_id"], "42")
        self.assertLessEqual(len(cap["payload"]["text"]), 4096)
        with self.assertRaisesRegex(ValueError, "chat id"):
            aw.send_webhook("https://x.invalid", alerts, "telegram",
                            _open=self._fake_open({}))

    def test_main_alerts_high_only_by_default(self):
        import contextlib, io
        sent = []
        orig = aw.send_webhook
        aw.send_webhook = lambda url, alerts, fmt, chat: sent.append(alerts)
        try:
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                rc = aw.main(["--address", self.OWNER, "--demo",
                              "examples/sample-logs.json", "--quiet",
                              "--webhook-url", "https://example.invalid/h"])
                rc2 = aw.main(["--address", self.OWNER, "--demo",
                               "examples/sample-logs.json", "--quiet",
                               "--alert-on", "new",
                               "--webhook-url", "https://example.invalid/h"])
        finally:
            aw.send_webhook = orig
        self.assertEqual((rc, rc2), (0, 0))
        self.assertTrue(all(a["risk"] == "high" for a in sent[0]))
        self.assertGreater(len(sent[1]), len(sent[0]))

    def test_no_new_alert_sends_nothing(self):
        import contextlib, io
        sent = []
        orig = aw.send_webhook
        aw.send_webhook = lambda *a, **k: sent.append(a)
        try:
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                rc = aw.main(["--address",
                              "0x2222222222222222222222222222222222222222",
                              "--demo", "examples/sample-logs.json",
                              "--quiet", "--webhook-url",
                              "https://example.invalid/h"])
        finally:
            aw.send_webhook = orig
        self.assertEqual(rc, 0)
        self.assertEqual(sent, [])

    def test_delivery_failure_keeps_state_and_hides_token(self):
        import contextlib, io, tempfile
        from pathlib import Path
        orig = aw.send_webhook
        def boom(*a, **k):
            raise OSError("connection refused")
        aw.send_webhook = boom
        try:
            with tempfile.TemporaryDirectory() as td:
                state = Path(td) / "state.json"
                err = io.StringIO()
                with contextlib.redirect_stdout(io.StringIO()), \
                        contextlib.redirect_stderr(err):
                    rc = aw.main(
                        ["--address", self.OWNER, "--demo",
                         "examples/sample-logs.json", "--quiet",
                         "--state", str(state), "--webhook-format",
                         "telegram", "--telegram-chat-id", "42",
                         "--webhook-url",
                         "https://api.telegram.org/botSECRETTOKEN/sendMessage"])
                self.assertEqual(rc, 1)
                self.assertFalse(state.exists())  # retry next run
                self.assertNotIn("SECRETTOKEN", err.getvalue())
                self.assertIn("state not saved", err.getvalue())
        finally:
            aw.send_webhook = orig

    def test_webhook_misconfig_fails_before_scan(self):
        for argv in (
                ["--webhook-format", "telegram",
                 "--webhook-url", "https://example.invalid/h"],
                ["--webhook-url", "ftp://example.invalid/h"],
                ["--webhook-format", "discord"]):
            with self.assertRaises(SystemExit):
                aw.main(["--address", self.OWNER, "--demo",
                         "examples/sample-logs.json", *argv])

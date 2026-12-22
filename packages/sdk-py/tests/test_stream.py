# SPDX-License-Identifier: Apache-2.0 OR MIT
"""D-128 in the Python gate: an answer still open when its agent is switched off.

Real signed lists: the two fixtures are one passport with the registrar's status list before and after it was revoked.
``test_the_gap_itself`` is the control: the same switch-off, a gate without ``streams``, and the answer goes on."""

from __future__ import annotations

import asyncio
import threading
import base64
import json
import time
import unittest
import zlib
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ainra import AinraGate, AinraLinkGate, DecisionLog, StreamCut, Streams, Verifier, watch_passport
from ainra.decision import verify_chain
from ainra.stream import share_source
from ainra.verdict import Verdict

ROOT = Path(__file__).resolve().parents[3]
FX = ROOT / "packages" / "middleware" / "test" / "fixtures"
NOW = 1776729600
EVERY = 0.03


def _fx(name):
    return json.loads((FX / name).read_text())


def _served(b):
    return {"uri": b["status_uri"], "status_list_b64": b["status_list"], "bit_len": b["status_len"],
            "issued_at": b["status_issued_at"], "sig_ed25519": b["status_sig_ed25519"], "sig_mldsa65": b["status_sig_mldsa65"]}


VALID, GONE, ROOTS = _fx("bundle-valid.json"), _fx("bundle-revoked.json"), _fx("roots.json")
CLEAR, REVOKED = _served(VALID), _served(GONE)
_b64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")  # noqa: E731


def _verifier():
    return Verifier.from_directory(_fx("directory.json"), ROOTS["root_ed25519"], ROOTS["root_slh"])


async def _until(f, seconds=4.0):
    end = time.monotonic() + seconds
    while not f():
        if time.monotonic() > end:
            return False
        await asyncio.sleep(0.005)
    return True


class Talker:
    """An app that never stops talking, and remembers how it was stopped."""

    def __init__(self, silent=False):
        self.silent, self.stopped = silent, None

    async def __call__(self, scope, receive, send):
        try:
            if self.silent:
                await asyncio.sleep(60)
            await send({"type": "http.response.start", "status": 200, "headers": []})
            while True:
                await send({"type": "http.response.body", "body": b"word\n", "more_body": True})
                await asyncio.sleep(0.005)
        except BaseException as e:
            self.stopped = type(e).__name__
            raise


class Client:
    """What an ASGI server sees: the messages, and whether the app ended by itself or was torn down."""

    def __init__(self, gate, headers=None):
        self.sent, self.error = [], None
        scope = {"type": "http", "method": "GET", "path": "/answer", "headers": headers if headers is not None else
                 [(b"x-ainra-passport", _b64(json.dumps(VALID).encode()).encode())]}
        self.task = asyncio.ensure_future(self._run(gate, scope))

    async def _run(self, gate, scope):
        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(m):
            self.sent.append(m)

        try:
            await gate(scope, receive, send)
        except Exception as e:
            self.error = e

    status = property(lambda self: self.sent[0]["status"] if self.sent else None)
    whole = property(lambda self: bool(self.sent) and self.sent[-1]["type"] == "http.response.body"
                     and not self.sent[-1].get("more_body"))


class TestOpenAnswers(unittest.IsolatedAsyncioTestCase):
    async def test_the_gap_itself(self):
        c = Client(AinraGate(Talker(), _verifier(), now=NOW))
        await asyncio.sleep(EVERY * 5)
        before = len(c.sent)
        await asyncio.sleep(EVERY * 2)
        self.assertGreater(len(c.sent), before)
        c.task.cancel()

    async def test_switched_off_the_open_answer_is_dropped_unfinished_and_on_the_record(self):
        for kind in ("plain function", "coroutine"):
            lists, cuts, lines, app = [CLEAR], [], [], Talker()
            key = Ed25519PrivateKey.generate()
            pub = key.public_key().public_bytes_raw()

            async def later(uri):
                self.assertEqual(uri, VALID["status_uri"])
                return lists[0]

            source = later if kind == "coroutine" else (lambda uri: lists[0])
            gate = AinraGate(app, _verifier(), now=NOW, decisions=DecisionLog(pub, key.sign, lines.append),
                             streams=Streams(source, every=EVERY, on_cut=cuts.append))
            c = Client(gate)
            await asyncio.sleep(EVERY * 5)
            self.assertTrue(c.status == 200 and not c.task.done(), "an agent in good standing is not disturbed")
            lists[0] = REVOKED
            gate._news = share_source(source, 0)
            self.assertTrue(await _until(c.task.done), kind)
            self.assertIsInstance(c.error, StreamCut)
            self.assertEqual((c.error.reason, cuts, c.whole), ("revoked", ["revoked"], False))
            self.assertIn(app.stopped, ("CancelledError", "StreamCut"))
            self.assertEqual(verify_chain(lines, pub)["ok"], True)
            self.assertEqual([(json.loads(x)["verdict"], json.loads(x).get("reason")) for x in lines],
                             [("valid", None), ("invalid", "revoked")])

    async def test_a_source_that_lies_or_breaks_buys_time_only_until_the_last_genuine_list_is_too_old(self):
        async def silence(uri):
            await asyncio.sleep(60)

        def down(uri):
            raise OSError("down")

        lies = {
            "a forged all-clear": lambda u: {**CLEAR, "issued_at": NOW + 299, "status_list_b64": _b64(zlib.compress(bytes(512)))},
            "a revocation nobody signed": lambda u: {**REVOKED, "sig_ed25519": CLEAR["sig_ed25519"], "sig_mldsa65": CLEAR["sig_mldsa65"]},
            "a genuine list under another address": lambda u: {**REVOKED, "uri": REVOKED["uri"] + "x"},
            "an error": down, "silence": silence, "rubbish": lambda u: None,
        }

        async def one(what, source):
            clock = [NOW]
            w = watch_passport(_verifier(), VALID, share_source(source), lambda: clock[0], every=EVERY)
            looking = asyncio.ensure_future(w.run())
            await asyncio.sleep(0.4)
            self.assertIsNone(w.reason, f"{what}: still inside the freshness class (5 minutes)")
            clock[0] = NOW + 300
            self.assertTrue(await _until(lambda: w.reason is not None), what)
            self.assertEqual(w.reason, "stale_status", what)
            await looking

        await asyncio.gather(*(one(k, v) for k, v in lies.items()))

    async def test_cut_before_the_answer_began_is_a_clean_refusal(self):
        app = Talker(silent=True)
        c = Client(AinraGate(app, _verifier(), now=NOW, streams=Streams(lambda u: REVOKED, every=EVERY)))
        self.assertTrue(await _until(c.task.done))
        self.assertIsNone(c.error)
        self.assertEqual((c.status, c.whole, app.stopped), (403, True, "CancelledError"))
        head = dict(c.sent[0]["headers"])
        self.assertEqual(head[b"x-ainra-reason"], b"revoked")
        self.assertEqual(json.loads(head[b"x-ainra-verdict"])["status"], "invalid")

    async def test_a_finished_answer_is_whole_and_what_the_app_does_after_it_is_left_alone(self):
        asked, after = [], []

        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"whole"})
            await asyncio.sleep(EVERY * 5)
            after.append(scope["ainra"]["watch"].reason)

        c = Client(AinraGate(app, _verifier(), now=NOW, streams=Streams(lambda u: asked.append(u) or REVOKED, every=EVERY)))
        await c.task
        self.assertEqual((c.error, c.whole, asked, after), (None, True, [], [None]))

    async def test_the_apps_own_error_and_a_client_that_leaves(self):
        async def broken(scope, receive, send):
            raise RuntimeError("the app's own")

        streams = Streams(lambda u: CLEAR, every=EVERY)
        c = Client(AinraGate(broken, _verifier(), now=NOW, streams=streams))
        await c.task
        self.assertEqual(str(c.error), "the app's own")
        app = Talker()
        c = Client(AinraGate(app, _verifier(), now=NOW, streams=streams))
        await asyncio.sleep(EVERY * 2)
        c.task.cancel()
        self.assertTrue(await _until(lambda: app.stopped == "CancelledError"), "a cancelled request leaves nothing running")

    async def test_an_app_that_swallows_the_cut_does_not_end_the_answer_politely(self):
        lists = [CLEAR]

        async def stubborn(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            while True:
                try:
                    await send({"type": "http.response.body", "body": b"word\n", "more_body": True})
                    await asyncio.sleep(0.005)
                except (Exception, asyncio.CancelledError):
                    break
            try:
                await send({"type": "http.response.body", "body": b""})
            except Exception:
                pass

        gate = AinraGate(stubborn, _verifier(), now=NOW, streams=Streams(lambda u: lists[0], every=EVERY))
        gate._news = share_source(lambda u: lists[0], 0)
        c = Client(gate)
        await asyncio.sleep(EVERY * 3)
        lists[0] = REVOKED
        self.assertTrue(await _until(c.task.done))
        self.assertIsInstance(c.error, StreamCut)
        self.assertFalse(c.whole)

    async def test_the_running_copy_ends_the_verifier_is_replaced_and_a_process_that_slept(self):
        clock = [NOW]
        src = share_source(lambda u: CLEAR)
        w = watch_passport(_verifier(), {**VALID, "instance": {"exp": NOW + 60}}, src, lambda: clock[0], every=EVERY)
        looking = asyncio.ensure_future(w.run())
        await asyncio.sleep(EVERY * 4)
        self.assertIsNone(w.reason)
        clock[0] = NOW + 60
        await asyncio.wait_for(looking, 3)
        self.assertEqual(w.reason, "instance_expired")
        for odd in ({}, {"exp": True}, {"exp": "9999999999"}, []):
            w = watch_passport(_verifier(), {**VALID, "instance": odd}, src, lambda: NOW, every=EVERY)
            await asyncio.wait_for(w.run(), 3)
            self.assertEqual(w.reason, "instance_expired", "a credential with no end is not an endless one")

        v = [_verifier()]
        w = watch_passport(lambda: v[0], VALID, src, lambda: NOW, every=EVERY)
        looking = asyncio.ensure_future(w.run())
        await asyncio.sleep(EVERY * 4)
        self.assertIsNone(w.reason)
        v[0] = Verifier.from_directory(_fx("directory.json"), ROOTS["root_ed25519"], ROOTS["root_slh"], policy={"deny": ["registrar-07"]})
        await asyncio.wait_for(looking, 3)
        self.assertEqual(w.reason, "denied_by_policy")

        clock[0] = NOW
        w = watch_passport(_verifier(), VALID, src, lambda: clock[0], every=0.01)
        clock[0] = NOW + 3600
        time.sleep(0.03)  # the loop cannot run here
        self.assertFalse(w.check())
        self.assertEqual(w.reason, "stale_status")

    async def test_an_older_genuine_list_never_takes_the_place_of_a_newer_one(self):
        # No fixture holds one list signed twice, so the judge here is a plain one: every list is genuine for 300 seconds.
        class Plain:
            def verify(self, b, t):
                return Verdict(t - b["status_issued_at"] <= 300, None if t - b["status_issued_at"] <= 300 else "stale_status")

        clock, news, asked = [NOW + 200], [{**CLEAR, "issued_at": NOW + 200}], []

        async def source(uri):
            asked.append(uri)
            return news[0]

        async def looks(n):
            asked.clear()
            self.assertTrue(await _until(lambda: len(asked) >= n))

        w = watch_passport(Plain(), VALID, source, lambda: clock[0], every=EVERY)
        looking = asyncio.ensure_future(w.run())
        await looks(2)
        news[0] = CLEAR
        await looks(3)
        clock[0] = NOW + 450
        await looks(3)
        self.assertIsNone(w.reason, "judged by the newer list")
        clock[0] = NOW + 501
        await asyncio.wait_for(looking, 3)
        self.assertEqual(w.reason, "stale_status")

    async def test_many_answers_ask_the_source_once(self):
        asked = []
        src = share_source(lambda u: asked.append(u) or CLEAR)
        await asyncio.gather(*(src("a") for _ in range(50)), src("b"))
        self.assertEqual(sorted(asked), ["a", "b"])

    async def test_a_gate_that_could_never_hear_of_a_switch_off_does_not_start(self):
        with self.assertRaises(ValueError):
            AinraGate(Talker(), _verifier(), streams=Streams())
        with self.assertRaises(ValueError):
            Streams(lambda u: CLEAR, every=0)


class TestLinkMode(unittest.IsolatedAsyncioTestCase):
    async def test_a_link_answer_is_cut_too(self):
        from test_link_gate import _b64 as unb64, _served as served, _vec

        good, gone = _vec("l01-valid"), _vec("l05-link-revoked")  # one link, before and after it was switched off
        verifier = Verifier.from_directory(good["directory"], good["roots"]["root_ed25519"], good["roots"]["root_slh"])

        async def run(change):
            cuts, state = [], {"now": good["now"], "answer": served(good)}
            gate = AinraLinkGate(Talker(), verifier, lambda s, h: unb64(good["presented_key"]), lambda: state["answer"],
                                 now=lambda: state["now"], streams=Streams(every=EVERY, on_cut=cuts.append))
            gate._news = share_source(lambda _: state["answer"], 0)
            c = Client(gate, headers=[])
            await asyncio.sleep(EVERY * 5)
            self.assertTrue(c.status == 200 and not c.task.done())
            await change(state, c)
            self.assertTrue(await _until(c.task.done))
            self.assertIsInstance(c.error, StreamCut)
            self.assertFalse(c.whole)
            return cuts

        async def switched_off(state, c):
            state["answer"] = served(gone)

        async def registrar_gone(state, c):
            state["answer"] = None
            await asyncio.sleep(EVERY * 3)
            self.assertFalse(c.task.done(), "the last genuine list still counts")
            state["now"] += 301

        self.assertEqual(await run(switched_off), ["revoked"])
        self.assertEqual(await run(registrar_gone), ["stale_status"])

    async def test_an_older_list_never_replaces_a_newer_one_and_a_new_verifier_judges(self):
        from test_link_gate import _b64 as unb64, _served as served, _vec

        # No vector holds one list signed twice, so the judge here is a plain one: every list is genuine for 300 s.
        class Plain:
            def __init__(self, deny=False):
                self.deny = deny

            def verify_link(self, link, key, t, cap=None, issuer=None):
                if self.deny:
                    return {"verdict": "invalid", "reason": "denied_by_policy"}
                if t - link["status_issued_at"] > 300:
                    return {"verdict": "invalid", "reason": "stale_status"}
                return {"verdict": "valid", "passport": "p", "operator": "o"}

        good = _vec("l01-valid")
        t0 = good["now"]

        def at(t):
            index, status = served(good)
            return index, {**status, "issued_at": t}

        cuts, state, asked = [], {"now": t0 + 200, "answer": at(t0 + 200)}, []

        def source(_):
            asked.append(1)
            return state["answer"]

        gate = AinraLinkGate(Talker(), Plain(), lambda s, h: unb64(good["presented_key"]), lambda: state["answer"],
                             now=lambda: state["now"], streams=Streams(every=EVERY, on_cut=cuts.append))
        gate._news = share_source(source, 0)
        c = Client(gate, headers=[])

        async def looks(n):
            asked.clear()
            self.assertTrue(await _until(lambda: len(asked) >= n))

        await looks(2)
        self.assertEqual(c.status, 200)
        state["answer"] = at(t0)  # a mirror that fell behind
        await looks(3)
        state["now"] = t0 + 450
        await looks(3)
        self.assertFalse(c.task.done(), "judged by the newer list")
        gate.verifier = Plain(deny=True)  # the directory was refreshed
        self.assertTrue(await _until(c.task.done))
        self.assertEqual(cuts, ["denied_by_policy"])


class TestBlockingSource(unittest.TestCase):
    def test_one_that_hangs_takes_only_a_few_threads(self):
        """A thread cannot be stopped, and the pool belongs to the whole process: name lookups use it too."""
        go, asked = threading.Event(), []

        def hangs(uri):
            asked.append(uri)
            go.wait(5)
            return CLEAR

        async def run():
            src = share_source(hangs, 0)
            for _ in range(8):
                try:
                    await asyncio.wait_for(src("u"), 0.02)
                except (asyncio.TimeoutError, TimeoutError):
                    pass
            taken = len(asked)
            go.set()
            await asyncio.sleep(0.05)
            return taken, await asyncio.wait_for(src("u"), 1)

        self.assertEqual(asyncio.run(run()), (3, CLEAR), "and it is asked again once they are back")

    def test_one_list_that_hangs_does_not_silence_another(self):
        go, asked = threading.Event(), []

        def source(uri):
            asked.append(uri)
            if uri == "hangs":
                go.wait(5)
            return CLEAR

        async def run():
            src, heard = share_source(source, 0), 0
            for _ in range(12):
                try:
                    await asyncio.wait_for(src("hangs"), 0.01)
                except (asyncio.TimeoutError, TimeoutError):
                    pass
                heard += await asyncio.wait_for(src("honest"), 1) is CLEAR
            await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo("127.0.0.1", 80), 1)  # the process's own pool is free
            go.set()
            return heard

        self.assertEqual((asyncio.run(run()), asked.count("hangs")), (12, 3))


if __name__ == "__main__":
    unittest.main()

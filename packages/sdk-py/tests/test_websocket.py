# SPDX-License-Identifier: Apache-2.0 OR MIT
"""D-129: a WebSocket is a request too. Until 21 December 2026 both Python gates handed every WebSocket to the app
without looking at it, so an app that also served one was open there to anybody. Each test below failed on that code."""

from __future__ import annotations

import asyncio
import base64
import json
import time
import unittest
from pathlib import Path

from ainra import AinraGate, AinraLinkGate, PresentationStore, Verifier
from ainra.middleware import PRIME_PATH
from test_link_gate import _b64 as unb64, _served as served, _vec

FX = Path(__file__).resolve().parents[3] / "packages" / "middleware" / "test" / "fixtures"
NOW = 1776729600


def _fx(name):
    return json.loads((FX / name).read_text())


VALID, GONE, ROOTS = _fx("bundle-valid.json"), _fx("bundle-revoked.json"), _fx("roots.json")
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


class Socket:
    """One WebSocket handshake, as an ASGI server hands it over."""

    def __init__(self, gate, headers=(), extensions=None):
        self.sent, self.error = [], None
        scope = {"type": "websocket", "path": "/live", "query_string": b"", "headers": list(headers)}
        if extensions:
            scope["extensions"] = extensions
        self._gave = False
        self.task = asyncio.ensure_future(self._run(gate, scope))

    async def _run(self, gate, scope):
        async def receive():
            if not self._gave:
                self._gave = True
                return {"type": "websocket.connect"}
            await asyncio.sleep(60)

        async def send(m):
            self.sent.append(m)

        try:
            await gate(scope, receive, send)
        except Exception as e:
            self.error = e

    kinds = property(lambda self: [m["type"] for m in self.sent])


class App:
    def __init__(self):
        self.reached = 0

    async def __call__(self, scope, receive, send):
        self.reached += 1
        self.scope = scope
        assert (await receive())["type"] == "websocket.connect"
        await send({"type": "websocket.accept"})
        while True:
            await send({"type": "websocket.send", "text": "word"})
            await asyncio.sleep(0.005)


def _passport(b):
    return [(b"x-ainra-passport", _b64(json.dumps(b).encode()).encode())]


class TestWebSocket(unittest.IsolatedAsyncioTestCase):
    async def test_no_passport_a_revoked_one_and_rubbish_do_not_reach_the_app(self):
        for headers, reason in ((), "schema_violation"), (_passport(GONE), "revoked"), ([(b"x-ainra-passport", b"?")], "schema_violation"):
            app = App()
            s = Socket(AinraGate(app, _verifier(), now=NOW), headers)
            await asyncio.wait_for(s.task, 3)
            self.assertEqual((app.reached, s.kinds), (0, ["websocket.close"]))
            self.assertEqual((s.sent[0]["code"], s.sent[0]["reason"]), (1008, reason))

    async def test_a_server_that_can_answer_the_handshake_says_why(self):
        s = Socket(AinraGate(App(), _verifier(), now=NOW), _passport(GONE), {"websocket.http.response": {}})
        await asyncio.wait_for(s.task, 3)
        self.assertEqual(s.kinds, ["websocket.http.response.start", "websocket.http.response.body"])
        self.assertEqual(s.sent[0]["status"], 403)
        self.assertEqual(dict(s.sent[0]["headers"])[b"x-ainra-reason"], b"revoked")

    async def test_a_valid_passport_reaches_the_app_and_the_handshake_carries_the_verdict(self):
        app = App()
        s = Socket(AinraGate(app, _verifier(), now=NOW), _passport(VALID))
        self.assertTrue(await _until(lambda: len(s.sent) > 3))
        self.assertEqual((s.kinds[0], app.scope["ainra"]["event"]["status"]), ("websocket.accept", "valid"))
        self.assertEqual(json.loads(dict(s.sent[0]["headers"])[b"x-ainra-verdict"])["status"], "valid")
        s.task.cancel()

    async def test_with_signatures_required_an_unsigned_handshake_is_refused(self):
        app = App()
        s = Socket(AinraGate(app, _verifier(), now=NOW, require_signature=True), _passport(VALID))
        await asyncio.wait_for(s.task, 3)
        self.assertEqual((app.reached, s.sent[0]["reason"]), (0, "presentation_unsigned"))

    async def test_a_bundle_this_gate_was_never_sent(self):
        s = Socket(AinraGate(App(), _verifier(), now=NOW, store=PresentationStore()), [(b"x-ainra-passport", b"sha-256=:" + b"A" * 43 + b"=:")])
        await asyncio.wait_for(s.task, 3)
        self.assertEqual(s.sent[0]["reason"], "presentation_unknown")
        self.assertIsNone(s.error)
        self.assertTrue(PRIME_PATH)

    async def test_link_mode(self):
        v = _vec("l01-valid")
        verifier = Verifier.from_directory(v["directory"], v["roots"]["root_ed25519"], v["roots"]["root_slh"])
        for key, reached in ((None, 0), (bytes([3]) * 32, 0), (unb64(v["presented_key"]), 1)):
            app = App()
            s = Socket(AinraLinkGate(app, verifier, lambda sc, h: key, lambda: served(v), v["now"]))
            self.assertTrue(await _until(lambda: s.sent))
            self.assertEqual((app.reached, s.kinds[0]), (reached, "websocket.accept" if reached else "websocket.close"))
            s.task.cancel()

    async def test_startup_messages_pass_and_an_unknown_kind_of_scope_does_not(self):
        seen = []

        async def app(scope, receive, send):
            seen.append(scope["type"])

        for gate in (AinraGate(app, _verifier(), now=NOW), AinraLinkGate(app, _verifier(), lambda s, h: None, lambda: None)):
            await gate({"type": "lifespan"}, None, None)
            with self.assertRaises(NotImplementedError):
                await gate({"type": "telepathy"}, None, None)
        self.assertEqual(seen, ["lifespan", "lifespan"])


if __name__ == "__main__":
    unittest.main()

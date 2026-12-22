# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The ASGI gate: pass through on VALID, deny 403 fail-closed otherwise."""

from __future__ import annotations

import asyncio
import base64
import json
import unittest
from pathlib import Path

from ainra import AinraGate, PresentationStore, Verifier
from ainra.middleware import HEADER, PRIME_PATH

ROOT = Path(__file__).resolve().parents[3]
V1 = ROOT / "vectors" / "v1"


def _vec(name):
    return json.loads((V1 / f"{name}.json").read_text())


async def _call(gate, headers, body=b""):
    """Drive one HTTP request through an ASGI app; return (status, headers, body)."""
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/agent",
        "headers": [(k.encode("latin1"), v.encode("latin1")) for k, v in headers.items()],
    }
    sent = {"delivered": False}

    async def receive():
        if not sent["delivered"]:
            sent["delivered"] = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    out = {"status": None, "headers": {}, "body": b""}

    async def send(message):
        if message["type"] == "http.response.start":
            out["status"] = message["status"]
            out["headers"] = {
                k.decode("latin1").lower(): v.decode("latin1") for k, v in message["headers"]
            }
        elif message["type"] == "http.response.body":
            out["body"] += message.get("body", b"")

    await gate(scope, receive, send)
    return out


async def _ok_app(scope, receive, send):
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"served"})


class TestMiddleware(unittest.TestCase):
    def setUp(self):
        self.v = _vec("valid-0000")
        self.now = self.v["presentation"]["now"]
        self.verifier = Verifier(self.v["anchors"], unauthenticated_status=True)  # a vector: its status is an input

    def _gate(self):
        return AinraGate(_ok_app, self.verifier, now=self.now)

    def test_deny_without_passport(self):
        out = asyncio.run(_call(self._gate(), {}))
        self.assertEqual(out["status"], 403)
        self.assertIn("x-ainra-reason", out["headers"])
        self.assertEqual(out["body"], b'{"error":"forbidden","reason":"schema_violation"}')

    def test_deny_revoked(self):
        rv = _vec("revoked-0000")
        verifier = Verifier(rv["anchors"], unauthenticated_status=True)
        gate = AinraGate(_ok_app, verifier, now=rv["presentation"]["now"])
        b64 = base64.urlsafe_b64encode(
            json.dumps(rv["presentation"]).encode()
        ).rstrip(b"=").decode()
        out = asyncio.run(_call(gate, {HEADER: b64}))
        self.assertEqual(out["status"], 403)
        self.assertEqual(out["headers"]["x-ainra-reason"], "revoked")

    def test_allow_with_valid_header(self):
        b64 = base64.urlsafe_b64encode(
            json.dumps(self.v["presentation"]).encode()
        ).rstrip(b"=").decode()
        out = asyncio.run(_call(self._gate(), {HEADER: b64}))
        self.assertEqual(out["status"], 200)
        self.assertEqual(out["body"], b"served")
        event = json.loads(out["headers"]["x-ainra-verdict"])
        self.assertEqual(event["status"], "valid")

    def test_allow_with_body_field(self):
        body = json.dumps({"ainra_passport": self.v["presentation"]}).encode()
        out = asyncio.run(_call(self._gate(), {"content-type": "application/json"}, body))
        self.assertEqual(out["status"], 200)


class TestAfterTheBody(unittest.IsolatedAsyncioTestCase):
    """The gate reads the body, for the signature or for the passport in it, and hands the app a copy. What the app hears
    after that is the server itself. It used to be told at once that its client had left."""

    async def _through(self, app, *said):
        """A request with the passport in its body, to a server that then waits, and says ``said`` when ``left`` is set."""
        v = _vec("valid-0000")
        gate = AinraGate(app, Verifier(v["anchors"], unauthenticated_status=True), now=v["presentation"]["now"])
        self.body = json.dumps({"ainra_passport": v["presentation"]}).encode()
        self.left, self.parts, whole = asyncio.Event(), [], list(said) or [{"type": "http.request", "body": self.body, "more_body": False}]

        async def receive():
            if whole:
                return whole.pop(0)
            await self.left.wait()
            return {"type": "http.disconnect"}

        async def send(m):
            self.parts.append(m.get("body"))

        await gate({"type": "http", "method": "POST", "path": "/agent", "headers": []}, receive, send)

    async def test_an_answer_in_parts_goes_on_while_the_client_listens_and_ends_when_it_leaves(self):
        async def streams(scope, receive, send):  # as Starlette's StreamingResponse does it
            self.assertEqual(await receive(), {"type": "http.request", "body": self.body, "more_body": False})
            gone = asyncio.ensure_future(receive())
            await send({"type": "http.response.start", "status": 200, "headers": []})
            for i in range(6):
                await asyncio.sleep(0.002)
                if gone.done():
                    self.heard = gone.result()["type"]
                    return
                await send({"type": "http.response.body", "body": b"%d" % i, "more_body": True})
                if i == 3:
                    self.left.set()

        await self._through(streams)
        self.assertEqual(self.parts, [None, b"0", b"1", b"2", b"3"], "every part until the client left")
        self.assertEqual(self.heard, "http.disconnect")

    async def test_a_request_cut_off_in_the_middle_is_not_handed_on_as_a_whole_one(self):
        heard = []

        async def app(scope, receive, send):
            heard.append(await receive())
            heard.append(await receive())

        whole = json.dumps({"ainra_passport": _vec("valid-0000")["presentation"]}).encode()
        await self._through(app, {"type": "http.request", "body": whole, "more_body": True}, {"type": "http.disconnect"})
        self.assertEqual(heard, [{"type": "http.request", "body": whole, "more_body": True}, {"type": "http.disconnect"}])


class TestLongBodies(unittest.TestCase):
    """INC-2026-021: nobody was checked yet when the gate read a body of any size into memory."""

    def _ask(self, parts, length=None, **options):
        rv = _vec("valid-0000")
        read, out, path = [], [], options.pop("path", "/agent")
        left = list(parts)

        async def receive():
            read.append(len(left[0]))
            return {"type": "http.request", "body": left.pop(0), "more_body": bool(left)}

        async def send(m):
            out.append(m)

        scope = {"type": "http", "method": "POST", "path": path, "headers": [] if length is None else [(b"content-length", length)]}
        gate = AinraGate(_ok_app, Verifier(rv["anchors"], unauthenticated_status=True), now=rv["presentation"]["now"], **options)
        asyncio.run(gate(scope, receive, send))
        return out[0]["status"], sum(read)

    def test_it_is_refused_by_its_length_or_as_soon_as_it_is_too_long(self):
        part = b"x" * 1000
        self.assertEqual(self._ask([part] * 9, b"9000", max_body=2500), (413, 0))
        self.assertEqual(self._ask([part] * 9, max_body=2500), (413, 3000))
        self.assertEqual(self._ask([part] * 9, require_signature=True, max_body=2500), (413, 3000))
        self.assertEqual(self._ask([part] * 2, max_body=2500), (403, 2000), "short enough, and no passport in it")
        self.assertEqual(self._ask([part] * 9, store=PresentationStore(), path=PRIME_PATH, max_prime=2500), (413, 3000))
        self.assertEqual(self._ask([b"x" * (1 << 20), b"x"])[0], 413, "one mebibyte unless you say otherwise")


if __name__ == "__main__":
    unittest.main()

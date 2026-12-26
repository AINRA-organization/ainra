# SPDX-License-Identifier: Apache-2.0 OR MIT
"""A gate's and a verifier's settings, asked over real HTTP/1.1 and HTTP/2.

A setting written the wrong way used to be taken without a word. ``unauthenticated_status="false"`` switched the check
of the status list off, ``require_signature="false"`` switched signatures on and ``require_signature=0`` off, a deny
entry in capitals denied nobody, and ``max_body="1mb"`` failed at the first request with a body. Each setting is now
read once, when the gate or the verifier is made, and a wrong one stops the start with a sentence that names it.

The requests go over real connections when ``hypercorn`` and ``httpx`` are installed (an ASGI gate needs a server, and
the standard library has none). Without them those two tests are skipped, and the ones that ask only whether a gate
can be made still run.
"""

from __future__ import annotations

import asyncio
import base64
import json
import socket
import unittest
from pathlib import Path

from ainra import AinraGate, AinraLinkGate, PresentationStore, Verifier, ainra_gate
from ainra.directory import DirectoryHolder

try:
    import httpx
    import hypercorn.asyncio
    import hypercorn.config
    SERVER = True
except Exception:  # noqa: BLE001 - whatever is missing, the tests over a connection are skipped and say so
    SERVER = False
try:
    from ainra.stream import Streams
except ImportError:  # a line without open answers
    Streams = None

ROOT = Path(__file__).resolve().parents[3]
FX = ROOT / "packages" / "middleware" / "test" / "fixtures"
BIG = 1 << 18


def _fx(name):
    return json.loads((FX / name).read_text())


ROOTS, DIRECTORY, PASSPORT, NOW = _fx("roots.json"), _fx("directory.json"), _fx("bundle-valid.json"), _fx("meta.json")["now"]
HEADER = {"x-ainra-passport": base64.urlsafe_b64encode(json.dumps(PASSPORT).encode()).rstrip(b"=").decode()}


def _verifier(**settings):
    return Verifier.from_directory(DIRECTORY, ROOTS["root_ed25519"], ROOTS["root_slh"], **settings)


async def _later():  # a clock written as a coroutine: what it gives back is no number
    return NOW


async def _service(scope, receive, send):
    """What stands behind the gate: it says so when a request reaches it."""
    if scope["type"] == "http":
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": b"LET IN"})


def _ask(make, http2: bool, method: str = "GET", body: bytes | None = None) -> str:
    """One request over a real connection to a server in front of the gate ``make()`` gives."""
    try:
        app = make()
    except (ValueError, TypeError) as e:
        return f"no start: {e}"

    async def run() -> str:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        config = hypercorn.config.Config()
        config.bind = [f"127.0.0.1:{port}"]
        config.accesslog = config.errorlog = None
        config.h11_max_incomplete_size = config.h2_max_header_list_size = BIG
        stop = asyncio.Event()
        server = asyncio.create_task(hypercorn.asyncio.serve(app, config, shutdown_trigger=stop.wait))
        try:
            async with httpx.AsyncClient(http1=not http2, http2=http2, timeout=10) as client:
                for _ in range(200):
                    try:
                        r = await client.request(method, f"http://127.0.0.1:{port}/orders", headers={**HEADER, "host": "shop.example"}, content=body)
                        break
                    except httpx.ConnectError:
                        await asyncio.sleep(0.02)
                else:
                    return "no answer"
                if r.http_version != ("HTTP/2" if http2 else "HTTP/1.1"):
                    return f"answered over {r.http_version}"
                if r.text.startswith("LET IN"):
                    return "LET IN"
                try:
                    return f"refused {r.status_code}: {r.json().get('reason')}"
                except ValueError:
                    return f"refused {r.status_code}"
        finally:
            stop.set()
            await server

    return asyncio.run(run())


@unittest.skipUnless(SERVER, "hypercorn and httpx are not installed: nothing here was asked over a connection")
class OverRealHttp(unittest.TestCase):
    def test_a_deny_entry_that_can_match_no_passport_stops_the_start(self):
        gate = lambda policy: lambda: AinraGate(_service, _verifier(policy=policy), NOW)  # noqa: E731
        for http2 in (False, True):
            with self.subTest(http2=http2):
                self.assertEqual(_ask(gate(None), http2), "LET IN", "the passport itself is good")
                for right in ("registrar-07", "ainra:registrar-07:acme:invoicing", "ainra:registrar-07:acme:invoicing@1.0.0"):
                    self.assertEqual(_ask(gate({"deny": [right]}), http2), "refused 403: denied_by_policy", right)
                for wrong in ("REGISTRAR-07", "registrar-07 ", "acme:invoicing", "ainra:registrar-07:acme", "did:ainra:registrar-07:acme:invoicing",
                              "ainra:registrar-07:acme:*", "ainra:registrar-07:acme:invoicing@*", "", 7):
                    self.assertRegex(_ask(gate({"deny": [wrong]}), http2),
                                     r"^no start: Verifier\.from_directory: policy\['deny'\]\[0\] is .*, and that can match no passport\.", repr(wrong))

    def test_require_signature_is_true_or_false_and_a_limit_is_a_whole_number(self):
        v = _verifier()
        for http2 in (False, True):
            with self.subTest(http2=http2):
                self.assertEqual(_ask(lambda: AinraGate(_service, v, NOW, require_signature=True), http2), "refused 403: presentation_unsigned")
                self.assertEqual(_ask(lambda: AinraGate(_service, v, NOW, require_signature=False), http2), "LET IN")
                for wrong in ("true", "false", 1, 0, "", "yes", None):
                    self.assertRegex(_ask(lambda: AinraGate(_service, v, NOW, require_signature=wrong), http2),  # noqa: B023
                                     r"^no start: AinraGate: require_signature must be True or False\. .* was given\.$", repr(wrong))
                for wrong in ("1mb", "1000", 1.5, -1, True):
                    self.assertRegex(_ask(lambda: AinraGate(_service, v, NOW, max_body=wrong), http2, "POST", b"y" * 5000),  # noqa: B023
                                     r"^no start: AinraGate: max_body must be a whole number of bytes, 0 or more\. .* was given\.$", repr(wrong))


    def test_a_clock_that_gives_no_number(self):
        v, ten_years = _verifier(), NOW + 10 * 366 * 86400
        for http2 in (False, True):
            with self.subTest(http2=http2):
                self.assertEqual(_ask(lambda: AinraGate(_service, v, lambda: ten_years), http2), "refused 403: expired")
                self.assertRegex(_ask(lambda: AinraGate(_service, v, lambda: float("nan")), http2), r"^no start: AinraGate: now\(\) must give the time in seconds")
                asked = []
                later = lambda: NOW if not asked.append(1) and len(asked) == 1 else float("nan")  # noqa: E731 - right at the start, nan afterwards
                self.assertEqual(_ask(lambda: AinraGate(_service, v, later), http2), "refused 403: schema_violation")  # noqa: B023


class AtTheStart(unittest.TestCase):
    def test_verify_refuses_a_clock_that_is_no_number(self):
        v = _verifier()
        self.assertTrue(v.verify(PASSPORT, NOW).valid and v.verify(PASSPORT, NOW + 0.5).valid)
        self.assertEqual(v.verify(PASSPORT, 10 ** 400).reason, "expired", "a whole number of any size is a time")
        for clock in (float("nan"), float("inf"), float("-inf"), -1, True, None, "soon", str(NOW)):
            with self.subTest(clock=clock):
                verdict = v.verify(PASSPORT, clock)
                self.assertEqual((verdict.valid, verdict.reason), (False, "schema_violation"))

    def test_a_receipt_is_held_to_a_clock_that_is_a_number(self):
        r = json.loads((ROOT / "vectors" / "v1-decision" / "d28-receipt.json").read_text())
        v = Verifier.from_directory(r["directory"], r["roots"]["root_ed25519"], r["roots"]["root_slh"])
        key = base64.urlsafe_b64decode(r["gate_key"] + "=")
        self.assertEqual(v.verify_head_receipt(r["receipt"], key, r["now"])["verdict"], "valid")
        self.assertEqual(v.verify_head_receipt(r["receipt"], key, r["now"] + 0.5)["verdict"], "valid")
        self.assertEqual(v.verify_head_receipt(r["receipt"], key, r["now"] + 10 * 366 * 86400)["reason"], "checkpoint_invalid")
        for clock in (float("nan"), float("inf"), float("-inf"), -1, True, None, "soon", str(r["now"])):
            with self.subTest(clock=clock):
                self.assertEqual(v.verify_head_receipt(r["receipt"], key, clock), {"verdict": "invalid", "reason": "schema_violation"})

    def test_each_wrong_setting_is_named(self):
        v, key, source = _verifier(), (lambda scope, headers: None), (lambda: ({}, {}))
        for what, make, says in [
            ("the status check switched off by a word", lambda: Verifier({}, unauthenticated_status="false"), r'Verifier: unauthenticated_status must be True or False\. "false" \(text\) was given\.'),
            ("the status check as a number", lambda: Verifier({}, unauthenticated_status=1), r"unauthenticated_status must be True or False\. 1 \(a number\) was given\."),
            ("currency as text", lambda: _verifier(currency="false"), r'Verifier\.from_directory: currency must be True or False\. "false" \(text\) was given\.'),
            ("a class in small letters", lambda: _verifier(freshness="f1"), r'freshness must be "F1", "F2" or "F3"\. "f1" \(text\) was given\.'),
            ("a class of nothing much", lambda: _verifier(freshness=0), r'freshness must be "F1", "F2" or "F3"'),
            ("an audience that is no text", lambda: _verifier(audience={"deny": []}), r"audience must be text"),
            ("a policy that is no dict", lambda: _verifier(policy=("registrar-07",)), r"policy must be a dict"),
            ("a deny that is no list", lambda: _verifier(policy={"deny": "registrar-07"}), r"policy\['deny'\] must be a list"),
            ("a directory's age as text", lambda: _verifier(policy={"max_directory_age_s": "3600"}), r"policy\['max_directory_age_s'\] must be a whole number of seconds, 0 or more"),
            ("a nonce cache that nothing would ask", lambda: AinraGate(_service, v, seen_nonce=lambda n: False), r"AinraGate: seen_nonce is given and require_signature is not True"),
            ("the same, where the gate is described", lambda: ainra_gate(v, seen_nonce=lambda n: False), r"seen_nonce is given and require_signature is not True"),
            ("a limit as text, where the gate is described", lambda: ainra_gate(v, max_body="1mb"), r"max_body must be a whole number of bytes"),
            ("a prime limit below nothing", lambda: AinraGate(_service, v, max_prime=-1), r"max_prime must be a whole number of bytes, 0 or more"),
            ("a store that is none", lambda: AinraGate(_service, v, store={}), r"store must be an object with get\(\) and put\(\)"),
            ("a log that is none", lambda: AinraGate(_service, v, decisions={}), r"decisions must be an object with record\(\)"),
            ("a prime path that is no path", lambda: AinraGate(_service, v, prime_path="prime"), r'prime_path must be a path that begins with "/"'),
            ("a clock as text", lambda: AinraGate(_service, v, "noon"), r"now must be a function, or a number of seconds"),
            ("a clock that gives nan", lambda: AinraGate(_service, v, lambda: float("nan")), r"AinraGate: now\(\) must give the time in seconds, a number, as time\.time\(\) does\. nan \(a number\) was given back\."),
            ("a clock that gives nothing", lambda: AinraGate(_service, v, lambda: None), r"now\(\) must give the time in seconds"),
            ("an async clock", lambda: AinraGate(_service, v, _later), r"now\(\) must give the time in seconds.*a coroutine was given back"),
            ("a link gate's clock that gives nan", lambda: AinraLinkGate(_service, v, key, source, lambda: float("nan")), r"AinraLinkGate: now\(\) must give the time in seconds"),
            ("a verifier that is none", lambda: AinraGate(_service, object()), r"AinraGate: the verifier must be a Verifier"),
            ("the class where its object should stand", lambda: AinraGate(_service, Verifier), r"AinraGate: the verifier must be a Verifier"),
            ("a store that is the class", lambda: AinraGate(_service, v, store=PresentationStore), r"store must be an object with get\(\) and put\(\)"),
            ("the signature setting of nothing", lambda: AinraGate(_service, v, require_signature=None), r"require_signature must be True or False\. nothing was given\."),
            ("a blank audience", lambda: _verifier(audience=" "), r"audience must be text.*not blank"),
            ("no verifier", lambda: AinraGate(_service, None), r"AinraGate: the verifier must be a Verifier\. nothing was given"),
            ("a link gate without a source", lambda: AinraLinkGate(_service, v, key, None), r"AinraLinkGate: source must be a function"),
            ("a store of text", lambda: PresentationStore("2"), r'PresentationStore: max_entries must be a whole number of bundles, 1 or more\. "2" \(text\) was given\.'),
            ("a store of nothing", lambda: PresentationStore(0), r"max_entries must be a whole number of bundles, 1 or more"),
            ("a floor as text", lambda: DirectoryHolder(ROOTS["root_ed25519"], ROOTS["root_slh"], "3"), r'DirectoryHolder: min_epoch must be a whole number of epochs, 0 or more\. "3" \(text\) was given\.'),
        ] + ([
            ("streams as a dict", lambda: AinraGate(_service, v, streams={"source": source}), r"AinraGate: streams must be an ainra\.stream\.Streams\. a dict was given\."),
            ("a link gate whose streams bring a source nobody would ask", lambda: AinraLinkGate(_service, v, key, source, streams=Streams(source=lambda uri: {})), r"AinraLinkGate: streams must have no source of its own"),
            ("a period that is a yes", lambda: Streams(every=True), r"every must be a positive number of seconds"),
            ("a source that is no function", lambda: Streams(source="https://registrar.example/status-list"), r"Streams: source must be a function"),
        ] if Streams else []):
            with self.subTest(what=what):
                self.assertRaisesRegex(ValueError, says, make)

    def test_every_setting_that_was_right_is_taken_as_before(self):
        v, key, source = _verifier(), (lambda scope, headers: None), (lambda: ({}, {}))
        for settings in ({}, {"freshness": "F1"}, {"freshness": None, "policy": None}, {"currency": True, "audience": "https://shop.example"},
                         {"policy": {"deny": ["registrar-08", "ainra:registrar-08:acme:x", "ainra:registrar-08:acme:x@2.1"], "max_directory_age_s": 0}}):
            with self.subTest(settings=settings):
                self.assertIsNotNone(_verifier(**settings))
        self.assertFalse(Verifier({}, unauthenticated_status=True)._status_mandatory)
        self.assertTrue(Verifier({})._status_mandatory and Verifier({}, unauthenticated_status=False)._status_mandatory)
        self.assertIsInstance(AinraGate(_service, v), AinraGate)
        self.assertIsInstance(AinraGate(_service, v, NOW + 0.5, max_body=0, max_prime=0), AinraGate, "a fraction is a time, and a limit of nothing is a limit")
        self.assertIsInstance(AinraGate(_service, v, lambda: NOW + 0.5), AinraGate)
        self.assertIsInstance(AinraGate(_service, v, lambda: NOW, require_signature=True, seen_nonce=lambda n: False, store=PresentationStore(2),
                                        prime_path="/prime", decisions=None, max_body=1, max_prime=1024), AinraGate)
        self.assertIsInstance(ainra_gate(v, NOW, require_signature=True)(_service), AinraGate)
        self.assertIsInstance(AinraLinkGate(_service, v, key, source, NOW, capability=lambda scope: None), AinraLinkGate)
        self.assertIsInstance(AinraLinkGate(_service, v, None, source, verified_token=lambda scope, headers: None), AinraLinkGate)
        if Streams:
            self.assertIsInstance(AinraGate(_service, v, streams=Streams(source=lambda uri: {}, every=0.5, on_cut=lambda r: None)), AinraGate)
            self.assertIsInstance(AinraLinkGate(_service, v, key, source, streams=Streams(every=2)), AinraLinkGate)
        self.assertEqual((PresentationStore()._max, PresentationStore(7)._max), (1024, 7))
        self.assertEqual((DirectoryHolder(ROOTS["root_ed25519"], ROOTS["root_slh"]).floor, DirectoryHolder(ROOTS["root_ed25519"], ROOTS["root_slh"], 3).floor), (0, 3))


if __name__ == "__main__":
    unittest.main()

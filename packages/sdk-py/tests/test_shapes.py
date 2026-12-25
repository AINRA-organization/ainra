# SPDX-License-Identifier: Apache-2.0 OR MIT
"""D-133: a presentation is read as what it is or refused. ``make shapes`` asks the three gates about signed records too;
this holds the package alone, with no other tool, to the parts anybody can write, and to the vectors that carry the cases
another implementation is most likely to get wrong. Those are gate vectors g59 to g79, decision vectors d33 to d35 and
link vectors l95 to l97 of the main line (the last of each for D-145); on the 0.10 line they stand beside this test, and
the published corpus is unchanged."""

import asyncio
import json
import unittest
from pathlib import Path

from ainra import AinraGate, PresentationStore, Verifier
from ainra._b64 import decode as b64d
from ainra._b64 import encode as b64e
from ainra._canon import CanonError, canonicalize
from ainra.conformance import run_decision_vector, run_gate_vector, run_link_vector
from ainra.decision import verify_chain, verify_head_statement
from ainra.middleware import parse_bundle
from ainra.presentation import PRIME_PATH, presentation_ref

ART = Path(__file__).resolve().parents[3] / "kits/verifier/sample-artifacts"
DATA = Path(__file__).resolve().parent / "data"
OWN = ("now", "audience", "freshness", "revoked_delegates", "mandate_revocations")


def fx(name):
    return json.loads((ART / name).read_text())


def main_line(*names):
    """Vectors of the main line, by the start of their names."""
    return [json.loads(p.read_text()) for n in names for p in sorted(DATA.glob(f"{n}-*.json"))]


class MainLineVectors(unittest.TestCase):
    def test_every_question_gets_the_answer_of_the_main_line(self):
        gate, decision, link = main_line("g59", "g6?", "g7?"), main_line("d3?"), main_line("l9?")
        self.assertEqual((len(gate), len(decision), len(link)), (21, 3, 3))
        for run, vectors in ((run_gate_vector, gate), (run_decision_vector, decision), (run_link_vector, link)):
            for v in vectors:
                with self.subTest(v["name"]):
                    self.assertEqual(run(v), v["expect"])

    def test_a_directory_that_pins_a_status_list_is_refused_whole(self):
        """g47 of the main line: the root has distrusted a registrar and pinned its last honest status list (D-130), and a
        thief shows a clean one. This line does not know that member. Up to 0.10.2 this package skipped it and took the
        thief's list; the table is closed, so now such a directory accredits nobody, as the core always answered."""
        (v,) = main_line("g47")
        self.assertIn("distrust_status", v["directory"]["entries"][0])
        self.assertEqual(run_gate_vector(v), {"verdict": "no_gate"})

    def test_a_list_that_cannot_be_read_is_stale_before_the_time_window(self):
        """The core reads the signed list (`readable`) before it asks whether the passport is in its time window."""
        for v in main_line("g73", "g74"):
            claims = json.loads(b64d(v["bundle"]["claims"]))
            for now in (claims["nbf"] - 10, claims["exp"] + 10, v["now"]):
                self.assertEqual(run_gate_vector({**v, "now": now})["reason"], "stale_status", (v["name"], now))


class Shapes(unittest.TestCase):
    def setUp(self):
        roots = fx("roots.json")
        self.gate = Verifier.from_directory(fx("directory.json"), roots["root_ed25519"], roots["root_slh"])
        self.valid, self.now = fx("bundle-valid.json"), fx("meta.json")["now"]

    def say(self, bundle):
        r = self.gate.verify(bundle, self.now)
        return "valid" if r.valid else r.reason

    def test_an_object_written_as_a_list_is_not_the_object(self):
        for k, order in (("checkpoint", ("origin", "size", "root")), ("issuer_sig", ("ed25519", "mldsa65")),
                         ("checkpoint_sig", ("mode", "slh", "cert", "sig_ed25519"))):
            listed = [self.valid[k].get(m) for m in order]
            self.assertEqual(self.say({**self.valid, k: listed}), "schema_violation", k)

    def test_no_member_of_the_wrong_type_is_accepted_and_none_is_an_exception(self):
        for k in ("claims", "issuer_sig", "chain_keys", "hop_proofs", "status_list", "status_len", "status_issued_at",
                  "checkpoint", "checkpoint_sig", "leaf_index", "inclusion_proof"):
            self.assertEqual(self.say({m: x for m, x in self.valid.items() if m != k}), "schema_violation", f"{k} left out")
            for odd in (None, True, -1, 1.5, [1], {"a": 1}):
                self.assertEqual(self.say({**self.valid, k: odd}), "schema_violation", f"{k}: {odd!r}")
        for k in OWN:  # the verifier's own to choose, so never read
            self.assertEqual(self.say({m: x for m, x in self.valid.items() if m != k}), "valid", f"{k} left out")
            for odd in (None, True, -1, 1.5, "x", [1], {}):
                self.assertEqual(self.say({**self.valid, k: odd}), "valid", f"{k}: {odd!r}")
        for whole in (None, True, 0, "x", [], [self.valid], {}):
            self.assertEqual(self.say(whole), "schema_violation", repr(whole)[:30])

    def test_half_a_surrogate_pair_and_a_nesting_past_127_levels_are_refused_wherever_they_are_read(self):
        for half in ("\ud83d", "\ude00"):
            with self.assertRaises(CanonError):
                canonicalize({"a": [half]})
            self.assertEqual(self.say({**self.valid, "status_uri": half}), "schema_violation")
            self.assertEqual(self.say({**self.valid, "zzz": half}), "valid")  # nobody named it, so nobody reads it
            line = json.dumps({"v": half})
            self.assertEqual(verify_chain([line], bytes(32))["problem"], "schema")
            self.assertEqual(verify_head_statement(line, bytes(32))["reason"], "schema_violation")
        nested = []
        for _ in range(126):
            nested = [nested]
        canonicalize(nested)
        with self.assertRaises(CanonError):
            canonicalize([nested])
        self.assertEqual(self.say({**self.valid, "zzz": [nested]}), "valid")

    def test_the_name_of_a_member_nobody_named_is_text(self):
        for k in (None, "checkpoint", "issuer_sig", "checkpoint_sig"):
            odd = {**(self.valid[k] if k else self.valid), "\ud83d": 1}
            self.assertEqual(self.say({**self.valid, k: odd} if k else odd), "schema_violation", k)

    def test_a_line_nested_deeper_than_json_loads_goes_is_answered(self):
        line = "[" * 100_000 + "]" * 100_000
        self.assertEqual(verify_chain([line], bytes(32))["problem"], "schema")
        self.assertEqual(verify_head_statement(line, bytes(32))["reason"], "schema_violation")

    def door(self, value=None, body=None, field=None, store=None, more=()):
        """One request at the ASGI gate: the passport in the header, or in a JSON body, or `body` sent once to the prime path."""
        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"{}"})

        async def receive():
            return {"type": "http.request", "body": json.dumps(field).encode() if field else body or b"", "more_body": False}
        out = {}

        async def send(m):
            if "status" in m:
                out.update(status=m["status"], reason=dict(m["headers"]).get(b"x-ainra-reason", b"").decode())
        headers = [*([] if value is None else [(b"x-ainra-passport", value.encode("latin1"))]), *more]
        scope = {"type": "http", "method": "GET" if body is None else "POST", "headers": headers, "query_string": b"",
                 "path": "/" if body is None else PRIME_PATH}
        asyncio.run(AinraGate(app, self.gate, now=self.now, store=store or PresentationStore())(scope, receive, send))
        return f"{out['status']} {out['reason']}".strip()

    def test_one_way_to_write_it_and_everything_else_refused_by_name(self):
        text = json.dumps(self.valid)
        text += " " * ((1 - len(text)) % 3)  # so that base64 pads
        good = b64e(text.encode())
        self.assertEqual(self.door(good), "200")
        self.assertEqual(self.door(text.rstrip()), "200")
        self.assertEqual(self.door(body=text.encode()), "201")
        for t in ("null", "true", "7", '"x"', "[]", "{}"):
            self.assertEqual(self.door(b64e(t.encode())), "403 schema_violation", t)
            self.assertEqual(self.door(body=t.encode()), "403 schema_violation", t)
        for what, raw in (("a byte order mark", b"\xef\xbb\xbf" + text.encode()), ("UTF-16", text.encode("utf-16-le")),
                          ("UTF-16 with its mark", text.encode("utf-16")), ("NaN", text.rstrip()[:-1].encode() + b',"zzz":NaN}')):
            self.assertEqual(self.door(b64e(raw)), "403 schema_violation", what)
            self.assertEqual(self.door(body=raw), "403 schema_violation", what)
        self.assertEqual(self.door(good + "=="), "403 schema_violation", "padded")
        # The body's own field, and what is no text there costs nothing: bytes(10**12) would be a million million zeros.
        for odd in (10 ** 12, 0, -1, 1.5, True, None, [1], ["x"], {}, "", "null"):
            self.assertIsNone(parse_bundle(odd) or None, repr(odd))
            self.assertEqual(self.door(field={"ainra_passport": odd}), "403 schema_violation", repr(odd))
        self.assertEqual(self.door(field={"ainra_passport": self.valid}), "200")

    def test_the_spaces_a_server_leaves_around_a_field_are_not_part_of_it(self):
        # uvicorn on httptools, which it picks by itself where that is installed, hands over what stands after a value.
        good, store = b64e(json.dumps(self.valid).encode()), PresentationStore()
        self.assertEqual(self.door(body=json.dumps(self.valid).encode(), store=store), "201")
        for before, after in (("", " "), (" ", ""), ("", " \t "), ("\t", "")):
            self.assertEqual(self.door(before + good + after), "200", repr((before, after)))
            self.assertEqual(self.door(before + presentation_ref(self.valid) + after, store=store), "200", repr((before, after)))
        self.assertEqual(self.door(good + "\xa0"), "403 schema_violation", "a no-break space is a letter like another")

    def test_the_header_is_the_presentation_when_there_is_one_and_the_body_field_is_read_the_same_way(self):
        good, store, ref = b64e(json.dumps(self.valid).encode()), PresentationStore(), presentation_ref(self.valid)
        self.assertEqual(self.door("not one", field={"ainra_passport": self.valid}), "403 schema_violation")
        self.assertEqual(self.door("", field={"ainra_passport": self.valid}), "403 schema_violation")
        self.assertEqual(self.door(field={"ainra_passport": good}), "200")
        self.assertEqual(self.door(field={"ainra_passport": ref}, store=store), "428 presentation_unknown")
        self.assertEqual(self.door(body=json.dumps(self.valid).encode(), store=store), "201")
        self.assertEqual(self.door(field={"ainra_passport": ref}, store=store), "200")

    def test_a_proof_nobody_can_read_is_refused_beside_a_passport_that_needs_none(self):
        store, ref = PresentationStore(), presentation_ref(self.valid)
        self.assertEqual(self.door(body=json.dumps(self.valid).encode(), store=store), "201")
        for t, want in (("not json", "403 schema_violation"), ("null", "200"), ("7", "200"), ("{}", "200")):
            self.assertEqual(self.door(ref, store=store, more=[(b"x-ainra-pop", b64e(t.encode()).encode())]), want, t)
        self.assertEqual(self.door(ref, store=store, more=[(b"x-ainra-pop", b"7")]), "403 schema_violation")

    def test_what_has_no_digest_cannot_be_sent_once(self):
        for odd in ("1.5", '"\\ud83d"', "1e999", "9" * 5000, "[" * 200 + "]" * 200):
            text = json.dumps(self.valid)[:-1] + f',"zzz":{odd}}}'
            self.assertEqual(self.door(b64e(text.encode())), "200", f"{odd[:20]}: nobody named it, so nobody reads it")
            self.assertEqual(self.door(body=text.encode()), "403 schema_violation", odd[:20])


if __name__ == "__main__":
    unittest.main()

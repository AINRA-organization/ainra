# SPDX-License-Identifier: Apache-2.0 OR MIT
"""D-145: a passport, a link and a receipt are proven to the log of the registrar that made them, ``ainra-log/<registrar>``,
and to no other, whoever signed the checkpoint.

WITNESS: up to 0.10.3 this package answered ``valid`` to every refusal below. Take ``of_registrar`` out of one of the
three checks (``verify.py``, ``link.py``, ``decision.py``) and the test for that one goes red.
"""

from __future__ import annotations

import base64
import json
import pathlib
import unittest

from ainra import Verifier

HERE = pathlib.Path(__file__).resolve()
REFUSED = {"verdict": "invalid", "reason": "checkpoint_invalid"}


def vec(corpus: str, name: str) -> dict:
    # On the 0.10 line the main line's vectors stand beside this test, and the published corpus is unchanged.
    beside = HERE.parent / "data" / f"{name}.json"
    return json.loads((beside if beside.exists() else HERE.parents[3] / "vectors" / corpus / f"{name}.json").read_text())


def gate_of(v: dict) -> Verifier:
    return Verifier.from_directory(v["directory"], v["roots"]["root_ed25519"], v["roots"]["root_slh"],
                                   audience=v.get("audience", ""), freshness=v.get("freshness", "F2"))


def key(b64u: str) -> bytes:
    return base64.urlsafe_b64decode(b64u + "=" * (-len(b64u) % 4))


class TestLogName(unittest.TestCase):
    def test_a_passport_from_a_log_that_is_not_its_registrars_own(self):
        for name in ("g75-log-of-another-accredited-registrar", "g76-log-nobody-watches",
                     "g77-two-logs-under-one-key", "g78-pinned-head-under-another-log-name"):
            v = vec("v1-gate", name)
            r = gate_of(v).verify(v["bundle"], v["now"])
            with self.subTest(name):
                self.assertEqual((r.valid, r.reason), (False, "checkpoint_invalid"))
        own = vec("v1-gate", "g79-own-log-beside-another-registrar")
        self.assertTrue(gate_of(own).verify(own["bundle"], own["now"]).valid)

    def test_a_link_from_a_log_that_is_not_its_registrars_own(self):
        for name in ("l95-log-of-another-accredited-registrar", "l96-log-nobody-watches",
                     "l97-pinned-head-under-another-log-name"):
            v = vec("v1-link", name)
            with self.subTest(name):
                self.assertEqual(gate_of(v).verify_link(v["link"], key(v["presented_key"]), v["now"]), REFUSED)

    def test_a_receipt_from_a_log_that_is_not_its_registrars_own(self):
        for name in ("d34-receipt-from-another-registrars-log", "d35-receipt-from-a-log-nobody-watches"):
            v = vec("v1-decision", name)
            with self.subTest(name):
                self.assertEqual(gate_of(v).verify_head_receipt(v["receipt"], key(v["gate_key"]), v["now"]), REFUSED)
        own = vec("v1-decision", "d28-receipt")
        r = gate_of(own).verify_head_receipt(own["receipt"], key(own["gate_key"]), own["now"])
        self.assertEqual(r["verdict"], "valid")

    def test_the_name_is_one_string(self):
        # Under a pinned head nobody asks for the log key's signature (D-111), so any name can be tried without the key.
        v = vec("v1-gate", "g78-pinned-head-under-another-log-name")
        gate, own = gate_of(v), "ainra-log/registrar-01"

        def answer(origin: str):
            r = gate.verify({**v["bundle"], "checkpoint": {**v["bundle"]["checkpoint"], "origin": origin}}, v["now"])
            return "valid" if r.valid else r.reason

        self.assertEqual(answer(own), "valid")
        names = {"", "x", "registrar-01", "ainra-log/registrar-02", own.upper(), own + "\x00", own + "\u200b",
                 "ainra-log/registrar%2D01", "ainra-log%2Fregistrar-01", own.replace("0", "\uff10")}
        for i in range(len(own) + 1):
            names.add(own[:i] + own[i + 1:])
            for c in " /1":
                names |= {own[:i] + c + own[i:], own[:i] + c + own[i + 1:]}
        names.discard(own)
        self.assertGreater(len(names), 100)
        for name in sorted(names):
            with self.subTest(name):
                self.assertEqual(answer(name), "checkpoint_invalid")


if __name__ == "__main__":
    unittest.main()

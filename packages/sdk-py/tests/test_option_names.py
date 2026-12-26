# SPDX-License-Identifier: Apache-2.0 OR MIT
"""A gate and its verifier read their options once, when they are made. A name they do not know stops the start with a
sentence that names it. Until 26 December 2026 a policy was a dict read with ``.get``: ``{"freshness": "F1"}`` left
the verifier at five minutes, ``{"maxDirectoryAgeS": 3600}`` left it with no limit at all, and nobody was told."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from ainra import AinraGate, AinraLinkGate, PresentationStore, Verifier, ainra_gate
from ainra.stream import Streams

ROOT = Path(__file__).resolve().parents[3]
FX = ROOT / "packages" / "middleware" / "test" / "fixtures"


def _fx(name):
    return json.loads((FX / name).read_text())


ROOTS, DIRECTORY, VALID, NOW = _fx("roots.json"), _fx("directory.json"), _fx("bundle-valid.json"), _fx("meta.json")["now"]


def _make(policy, directory=DIRECTORY):
    return Verifier.from_directory(directory, ROOTS["root_ed25519"], ROOTS["root_slh"], policy=policy)


async def _app(scope, receive, send):  # never reached: no gate here is asked anything
    raise AssertionError("the app was called")


class OptionNames(unittest.TestCase):
    def test_a_policy_name_the_verifier_does_not_know_stops_the_start(self):
        forged = {**DIRECTORY, "epoch": int(DIRECTORY["epoch"]) + 1}
        for policy, says in [
            ({"freshness": "F1"}, r'"freshness" is no policy option\. A policy knows: deny, max_directory_age_s\. "freshness" is an argument of the verifier itself\.'),
            ({"denny": ["registrar-08"]}, r'"denny" is no policy option'),
            ({"deny": ["registrar-08"], "maxDirectoryAgeS": 60}, r'"maxDirectoryAgeS" is no policy option\. A policy knows: deny, max_directory_age_s\.'),
            ({"deny": "registrar-08"}, r"policy\['deny'\] must be a list"),
            ({"deny": [7]}, r"policy\['deny'\]\[0\] is 7 \(a number\), and that can match no passport"),
            ({"max_directory_age_s": "60"}, r"must be a whole number of seconds"),
            ({"max_directory_age_s": -1}, r"must be a whole number of seconds"),
            ({"max_directory_age_s": True}, r"must be a whole number of seconds"),
            (["deny"], r"policy must be a dict"),
        ]:
            with self.subTest(policy=policy):
                self.assertRaisesRegex(ValueError, says, _make, policy)
                # under a directory that does not verify too: the policy is wrong whatever the directory is
                self.assertRaisesRegex(ValueError, says, _make, policy, forged)
                self.assertRaisesRegex(ValueError, says, Verifier, {}, policy=policy)

    def test_every_name_a_policy_knows_is_taken_and_does_what_it_did(self):
        for policy in (None, {}, {"deny": []}, {"deny": None, "max_directory_age_s": None}, {"max_directory_age_s": 0},
                       {"deny": ("registrar-08",), "max_directory_age_s": 10 ** 9}):
            with self.subTest(policy=policy):
                self.assertIsNotNone(_make(policy))
        self.assertTrue(_make({}).verify(VALID, NOW).valid)
        refused = _make({"deny": ["registrar-07"]}).verify(VALID, NOW)
        self.assertEqual((refused.valid, refused.reason), (False, "denied_by_policy"))
        self.assertIsNone(_make({}, {**DIRECTORY, "epoch": int(DIRECTORY["epoch"]) + 1}), "a good policy does not make a forged directory a verifier")

    def test_an_option_name_a_gate_does_not_know_stops_the_start(self):
        v = _make(None)
        # the factory, where the gate is described and before there is an app
        self.assertRaisesRegex(TypeError, "require_signatur", ainra_gate, v, require_signatur=True)
        self.assertRaisesRegex(TypeError, "freshness", ainra_gate, v, freshness="F1")
        # the gates themselves take their options by name
        self.assertRaisesRegex(TypeError, "require_signatur", AinraGate, _app, v, require_signatur=True)
        self.assertRaisesRegex(TypeError, "freshness", AinraGate, _app, v, freshness="F1")
        self.assertRaisesRegex(TypeError, "capabilty", AinraLinkGate, _app, v, lambda *_: None, lambda: ({}, {}), capabilty=lambda _: "read")
        self.assertRaisesRegex(TypeError, "every_ms", Streams, source=lambda uri: {}, every_ms=1000)
        self.assertRaisesRegex(TypeError, "max", PresentationStore, max=2)

    def test_every_name_a_gate_knows_is_taken(self):
        v = _make(None)
        known = dict(require_signature=True, seen_nonce=lambda n: False, store=PresentationStore(max_entries=2), prime_path="/prime", decisions=None,
                     streams=Streams(source=lambda uri: {}, every=1, on_cut=lambda r: None), max_body=1024, max_prime=1024)
        self.assertIsInstance(ainra_gate(v, now=NOW, **known)(_app), AinraGate)
        self.assertIsInstance(AinraGate(_app, v, NOW, **known), AinraGate)
        self.assertIsInstance(AinraLinkGate(_app, v, lambda *_: None, lambda: ({}, {}), NOW, capability=None, decisions=None, verified_token=None,
                                            streams=Streams(every=1)), AinraLinkGate)


if __name__ == "__main__":
    unittest.main()

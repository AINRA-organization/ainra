# SPDX-License-Identifier: Apache-2.0 OR MIT
"""D-133: a presentation is read as what it is or refused. ``make shapes`` asks the three gates about signed records too;
this holds the package alone, with no other tool, to the parts anybody can write."""

import json
import unittest
from pathlib import Path

from ainra import Verifier
from ainra._canon import CanonError, canonicalize
from ainra.decision import verify_chain, verify_head_statement

ART = Path(__file__).resolve().parents[3] / "kits/verifier/sample-artifacts"
OWN = ("now", "audience", "freshness", "revoked_delegates", "mandate_revocations")


def fx(name):
    return json.loads((ART / name).read_text())


class Shapes(unittest.TestCase):
    def setUp(self):
        roots = fx("roots.json")
        self.gate = Verifier.from_directory(fx("directory.json"), roots["root_ed25519"], roots["root_slh"])
        self.valid, self.now = fx("bundle-valid.json"), fx("meta.json")["now"]

    def say(self, bundle):
        r = self.gate.verify(bundle, self.now)
        return "valid" if r.valid else r.reason

    def test_what_is_the_verifiers_own_to_choose_is_never_read(self):
        self.assertEqual(self.say(self.valid), "valid")
        for k in OWN:
            for odd in (None, True, -1, 1.5, "x", [1], {}):
                self.assertEqual(self.say({**self.valid, k: odd}), "valid", f"{k}: {odd!r}")
            self.assertEqual(self.say({m: x for m, x in self.valid.items() if m != k}), "valid", f"{k} left out")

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


if __name__ == "__main__":
    unittest.main()

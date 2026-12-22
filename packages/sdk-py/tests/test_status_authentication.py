# SPDX-License-Identifier: Apache-2.0 OR MIT
"""D-020 in the Python SDK: the status list must be AUTHENTICATED before a revocation bit is trusted.

This file exists because it did not. The M5 adversarial review found a presenter could forge an all-clear status
bitmap and make a REVOKED passport verify VALID; TS and Rust closed it then, and this SDK shipped without the
layer entirely. The M30 review demonstrated the bypass end to end through the shipped middleware.

WITNESS — could these fail? Each was RED against the code as it stood:
  · truncate the status list  → was VALID (out-of-range read as "not revoked"); now stale_status
  · forge an all-clear bitmap → was VALID (nothing checked the registrar's signature); now stale_status
Remove the length guard in verify.py or `_authenticate_status` in verifier.py and the matching test goes red.
"""

from __future__ import annotations

import base64
import json
import pathlib
import unittest
import zlib

from ainra._canon import canon_bytes
from ainra import Verifier
from ainra.verify import verify as verify_primitive

ROOT = pathlib.Path(__file__).resolve().parents[3]
V1 = ROOT / "vectors" / "v1"
ART = ROOT / "kits" / "verifier" / "sample-artifacts"
_b64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")  # noqa: E731


class TestStatusCannotBeForged(unittest.TestCase):
    def setUp(self) -> None:
        self.vec = json.loads((V1 / "instance-passport-revoked-0000.json").read_text())
        self.pres = self.vec["presentation"]
        self.anchors = self.vec["anchors"]
        self.now = self.pres["now"]

    def _verdict(self, pres):
        r = verify_primitive(self.anchors, pres, self.now)
        return "valid" if r.valid else r.reason

    def test_the_fixture_is_genuinely_revoked(self):
        """Otherwise the two attacks below prove nothing."""
        self.assertEqual(self._verdict(self.pres), "revoked")

    def test_a_truncated_status_list_fails_closed(self):
        """A presenter declares a long bit_len and delivers a short list.

        ainra-core maps every out-of-range index to Revoked (status.rs:136-141). This SDK read `else 0` — NOT
        revoked — handing out a free all-clear for every index past the bytes actually sent.
        """
        attack = dict(self.pres, status_list=_b64(zlib.compress(b"")))
        self.assertEqual(self._verdict(attack), "stale_status")

    def test_a_decompression_bomb_is_refused(self):
        """A 64 KB header that inflates to 64 MB of zeros.

        `decompressobj.decompress(data, max_length)` TRUNCATES rather than raising, and the budget here was a flat
        2 MiB regardless of `bit_len` — so the oversize never surfaced and the huge all-clear bitmap made a REVOKED
        passport verify VALID. Found by the M30 review one layer below the short-list guard added earlier in the
        same milestone, which bounded only from below. ainra-core caps at `need + 8` (status.rs:117); so does TS.
        """
        bomb = zlib.compress(bytes(64 * 1024 * 1024))
        attack = dict(self.pres, status_list=_b64(bomb))
        self.assertEqual(self._verdict(attack), "stale_status")

    def test_an_over_long_but_small_list_is_refused(self):
        """The same rule without the amplification: more bytes than the declared length can hold."""
        n = self.pres["status_len"]
        over = zlib.compress(bytes((n + 7) // 8 + 64))
        self.assertEqual(self._verdict(dict(self.pres, status_list=_b64(over))), "stale_status")

    def test_the_honest_list_still_verifies(self):
        """Otherwise the two bounds above could be passing by refusing everything."""
        self.assertEqual(self._verdict(self.pres), "revoked")

    def test_an_all_clear_forgery_is_refused_by_a_directory_built_verifier(self):
        """Same declared length, every bit clear — the M5 bypass.

        Driven through `from_directory`, the documented production path. The plain constructor is covered by
        `TestThePlainConstructorFailsClosed` below (D-075).
        """
        directory = json.loads((ART / "directory.json").read_text())
        roots = json.loads((ART / "roots.json").read_text())
        revoked = json.loads((ART / "bundle-revoked.json").read_text())
        now = json.loads((ART / "meta.json").read_text())["now"]
        v = Verifier.from_directory(directory, roots["root_ed25519"], roots["root_slh"])

        self.assertEqual(v.verify(revoked, now).reason, "revoked", "the fixture must genuinely be revoked")

        n = revoked["status_len"]
        forged = dict(revoked, status_list=_b64(zlib.compress(bytes((n + 7) // 8))))
        r = v.verify(forged, now)
        self.assertFalse(r.valid, "an all-clear forgery was accepted — the M5 bypass is open")
        self.assertEqual(r.reason, "stale_status")


class TestThePlainConstructorFailsClosed(unittest.TestCase):
    """D-075 — `Verifier(anchors)` used to skip status authentication whenever the anchors carried no status key.

    It was called the trusted-input mode and it was documented; it was also the first constructor anyone reaches
    for, and a verifier built that way believed whatever status list a presenter handed over. Now the default
    authenticates or refuses, and believing the bundle has to be asked for by name.

    WITNESS — could these fail? Pass `self._anchors_authenticated` to `_authenticate_status` again, as before
    D-075, and the first test goes red: both bundles read `valid`.
    """

    def setUp(self) -> None:
        self.directory = json.loads((ART / "directory.json").read_text())
        self.valid = json.loads((ART / "bundle-valid.json").read_text())
        self.revoked = json.loads((ART / "bundle-revoked.json").read_text())
        self.now = json.loads((ART / "meta.json").read_text())["now"]
        e = self.directory["entries"][0]
        self.bare = {e["registrar"]: {"issuer_key": {"ed25519": e["issuer_ed25519"], "mldsa65": e["issuer_mldsa65"]},
                                      "log_root_key": e["log_root_slh"]}}
        self.pinned = {e["registrar"]: dict(self.bare[e["registrar"]], status_ed25519=e["status_ed25519"],
                                            status_mldsa65=e["status_mldsa65"], status_uri=e["status_uri"])}

    def test_anchors_with_no_status_key_refuse_every_passport(self):
        v = Verifier(self.bare)
        self.assertEqual(v.verify(self.valid, self.now).reason, "stale_status")
        vec = json.loads((V1 / "valid-0000.json").read_text())
        r = Verifier(vec["anchors"]).verify(vec["presentation"], vec["presentation"]["now"])
        self.assertEqual(r.reason, "stale_status", "a vector's status is unsigned: the default must not believe it")

    def test_believing_the_bundle_has_to_be_asked_for_by_name(self):
        vec = json.loads((V1 / "valid-0000.json").read_text())
        v = Verifier(vec["anchors"], unauthenticated_status=True)
        self.assertTrue(v.verify(vec["presentation"], vec["presentation"]["now"]).valid)

    def test_pinned_anchors_that_carry_the_status_key_authenticate(self):
        v = Verifier(self.pinned)
        self.assertTrue(v.verify(self.valid, self.now).valid)
        self.assertEqual(v.verify(self.revoked, self.now).reason, "revoked")
        redated = dict(self.revoked, status_list=self.valid["status_list"], status_issued_at=self.now)
        self.assertEqual(v.verify(redated, self.now).reason, "stale_status")
        # ... and the opt-out does not switch authentication off where a key IS present.
        loose = Verifier(self.pinned, unauthenticated_status=True)
        self.assertEqual(loose.verify(redated, self.now).reason, "stale_status")


class TestDirectoryPolicyIsCarried(unittest.TestCase):
    """`from_directory` dropped three fields, and each drop had a consequence."""

    def setUp(self) -> None:
        self.directory = json.loads((ART / "directory.json").read_text())
        self.roots = json.loads((ART / "roots.json").read_text())

    def test_status_key_uri_and_distrust_cutoff_all_survive(self):
        v = Verifier.from_directory(self.directory, self.roots["root_ed25519"], self.roots["root_slh"])
        self.assertIsNotNone(v)
        for reg, info in v._anchors.items():
            self.assertIn("status_ed25519", info, f"{reg}: status key dropped — revocations cannot be authenticated")
            self.assertIn("status_uri", info, f"{reg}: status URI dropped — the triple binding cannot be checked")
            self.assertIn("distrust_from_leaf", info, f"{reg}: D-044 graduated-distrust cutoff dropped")

    def test_no_field_of_a_directory_entry_is_dropped(self):
        # A field the root signs and this package never copies is a rule nobody applies (D-131). The names on the right
        # are where each one goes.
        kept = {"registrar": None, "issuer_ed25519": "issuer_key", "issuer_mldsa65": "issuer_key",
                "log_root_slh": "log_root_key"}
        v = Verifier.from_directory(self.directory, self.roots["root_ed25519"], self.roots["root_slh"])
        info = next(iter(v._anchors.values()))
        rust = (ROOT / "crates/ainra-core/src/directory.rs").read_text()
        body = rust.split("pub struct DirectoryEntry {", 1)[1].split("\n}", 1)[0]
        fields = [ln.split("pub ", 1)[1].split(":", 1)[0] for ln in body.splitlines() if ln.strip().startswith("pub ")]
        self.assertGreaterEqual(len(fields), 11)
        for f in fields:
            where = kept.get(f, f)
            if where is not None:
                self.assertIn(where, info, f"{f}: the core's directory entry has it and from_directory drops it")

    def test_a_malformed_log_position_refuses_the_directory(self):
        # The roots here are the test's own, so that a directory with a malformed entry is truly signed.
        from unittest import mock
        import ainra.directory as d
        for field in ("distrust_from_leaf", "chains_bound_from_leaf"):
            # null is the core's `None`: read as left out, which is also the form the roots must have signed (D-133).
            for value, good in ((None, True), ("0", False), (-1, False), (True, False), (1.5, False), (2 ** 64, False),
                                (0, True), (7, True)):
                doc = json.loads(json.dumps(self.directory))
                doc["entries"][0][field] = value
                with mock.patch.object(d, "canon_bytes", lambda _: b"m"), \
                        mock.patch.object(d, "ed25519_verify", lambda *_: True), \
                        mock.patch.object(d, "slh_dsa_sha2_128s_verify", lambda *_: True):
                    v = Verifier.from_directory(doc, self.roots["root_ed25519"], self.roots["root_slh"])
                self.assertEqual(v is not None, good, f"{field}: {value!r}")

    def test_a_status_member_of_the_wrong_shape_is_an_answer_and_not_an_exception(self):
        v = Verifier.from_directory(self.directory, self.roots["root_ed25519"], self.roots["root_slh"])
        now = json.loads((ART / "meta.json").read_text())["now"]
        bundle = json.loads((ART / "bundle-valid.json").read_text())
        c = json.loads(base64.urlsafe_b64decode(bundle["claims"] + "=="))
        ref = c["status"]["status_list"]
        for status in ("x", ["a"], 5, {"status_list": "x"}, {}, *({"status_list": {**ref, **odd}} for odd in (
                {"idx": -1}, {"idx": True}, {"idx": "0"}, {"uri": 5}))):
            # Canonical, or the bytes alone would be refused and the member never looked at.
            claims = base64.urlsafe_b64encode(canon_bytes({**c, "status": status})).rstrip(b"=").decode()
            for forged in ({}, {"status_sig_ed25519": bundle["status_sig_mldsa65"][:86]}):
                for cur in (False, True):
                    w = Verifier.from_directory(self.directory, self.roots["root_ed25519"], self.roots["root_slh"],
                                                currency=cur)
                    got = w.verify({**bundle, **forged, "claims": claims}, now).reason
                    # The passport's own shape first, as the core and TypeScript read it: never stale_status.
                    self.assertEqual(got, "schema_violation", (status, forged, cur))

    def test_a_pinned_list_is_read_as_the_core_reads_it(self):
        import hashlib
        g = json.loads((ROOT / "vectors" / "v1-gate" / "g49-status-pinned-honest-work-stands.json").read_text())

        def pinned(b):
            v = Verifier.from_directory(g["directory"], g["roots"]["root_ed25519"], g["roots"]["root_slh"],
                                        freshness=g["freshness"])
            pub = {"bit_len": b["status_len"], "issued_at": b["status_issued_at"], "status_list": b["status_list"],
                   "uri": b["status_uri"]}
            for info in v._anchors.values():  # the root would sign the same digest
                if info.get("distrust_status"):
                    info["distrust_status"] = base64.urlsafe_b64encode(
                        hashlib.sha256(canon_bytes(pub)).digest()).rstrip(b"=").decode()
            return v.verify(b, g["now"])

        self.assertTrue(pinned(g["bundle"]).valid)
        padded = {**g["bundle"], "status_list": g["bundle"]["status_list"] + "="}
        self.assertEqual(pinned(padded).reason, "stale_status")
        self.assertEqual(pinned({**g["bundle"], "status_len": 0}).reason, "revoked")
        self.assertEqual(pinned({**g["bundle"], "status_sig_ed25519": "\ud800"}).reason, "schema_violation")

    def test_an_unreadable_pinned_list_is_stale_before_the_time_window(self):
        """The core reads the root's list (`readable`) before it asks whether the passport is in its time window."""
        import hashlib
        import zlib
        g = json.loads((ROOT / "vectors" / "v1-gate" / "g49-status-pinned-honest-work-stands.json").read_text())
        b64 = lambda x: base64.urlsafe_b64encode(x).rstrip(b"=").decode()  # noqa: E731
        lists = {"padded": g["bundle"]["status_list"] + "=", "not zlib": b64(b"junk"),
                 "shorter than declared": b64(zlib.compress(b""))}
        c = json.loads(base64.urlsafe_b64decode(g["bundle"]["claims"] + "=="))
        for what, listed in lists.items():
            bad = {**g["bundle"], "status_list": listed}
            v = Verifier.from_directory(g["directory"], g["roots"]["root_ed25519"], g["roots"]["root_slh"],
                                        freshness=g["freshness"])
            pub = {"bit_len": bad["status_len"], "issued_at": bad["status_issued_at"], "status_list": listed,
                   "uri": bad["status_uri"]}
            for info in v._anchors.values():
                if info.get("distrust_status"):
                    info["distrust_status"] = b64(hashlib.sha256(canon_bytes(pub)).digest())
            for now in (c["nbf"] - 10, c["exp"] + 10, g["now"]):
                self.assertEqual(v.verify(bad, now).reason, "stale_status", (what, now))

    def test_a_field_nobody_defined_is_refused(self):
        v = Verifier.from_directory(self.directory, self.roots["root_ed25519"], self.roots["root_slh"])
        now = json.loads((ART / "meta.json").read_text())["now"]
        bundle = json.loads((ART / "bundle-valid.json").read_text())
        c = json.loads(base64.urlsafe_b64decode(bundle["claims"] + "=="))
        for where in ("top", "authority", "status", "status_list", "log", "keys"):
            d = json.loads(json.dumps(c))
            {"top": d, "authority": d["authority"], "status": d["status"], "status_list": d["status"]["status_list"],
             "log": d["log"], "keys": d["keys"][0]}[where]["zz_extra"] = 1
            claims = base64.urlsafe_b64encode(canon_bytes(d)).rstrip(b"=").decode()
            self.assertEqual(v.verify({**bundle, "claims": claims}, now).reason, "schema_violation", where)

    def test_a_member_of_the_wrong_type_is_refused_as_the_core_refuses_it(self):
        """Every member typed as passport.rs's serde structs type it, before the status list or any signature is read:
        with an honest list and with a forged one, the answer is the core's schema_violation."""
        v = Verifier.from_directory(self.directory, self.roots["root_ed25519"], self.roots["root_slh"])
        now = json.loads((ART / "meta.json").read_text())["now"]
        bundle = json.loads((ART / "bundle-valid.json").read_text())
        forged = {**bundle, "status_sig_ed25519": "A" * 86}
        c = json.loads(base64.urlsafe_b64decode(bundle["claims"] + "=="))
        hop = {"from": c["sub"], "to": c["sub"], "granted": [], "exp": c["exp"], "sig_ed25519": "AA",
               "sig_mldsa65": "AA", "sig_child_ed25519": "AA", "sig_child_mldsa65": "AA", "log_leaf": "AA"}
        cases = {
            "keys []": {"keys": []},
            "a key without mldsa65": {"keys": [{"ed25519": c["keys"][0]["ed25519"]}]},
            "capabilities [5]": {"capabilities": [5]},
            "log.leaf 5": {"log": {**c["log"], "leaf": 5}},
            "authority without principal_proof": {"authority": {"class": c["authority"]["class"]}},
            "mandates null": {"mandates": None},
            "mandates {}": {"mandates": {}},
            "transfer_history null": {"transfer_history": None},
            "act_chain null": {"act_chain": None},
            "scope_ceiling missing": {"scope_ceiling": "__drop__"},
            "cnf missing": {"cnf": "__drop__"},
            "iss 5": {"iss": 5},
            "tier 5": {"tier": 5},
            "status_list.idx text": {"status": {"status_list": {**c["status"]["status_list"], "idx": "0"}}},
            "a hop's exp text": {"act_chain": [{**hop, "exp": "1"}]},
            "a hop's grant [5]": {"act_chain": [{**hop, "granted": [5]}]},
            "a hop without log_leaf": {"act_chain": [{k: x for k, x in hop.items() if k != "log_leaf"}]},
            "a mandate's id 5": {"mandates": [{"id": 5}]},
            "a mandate's parent 5": {"mandates": [{"id": "a", "parent": 5}]},
            "prev_leaf 5": {"prev_leaf": 5},
            "exp at nbf": {"exp": c["nbf"]},
            "a bad subject and capabilities [5]": {"sub": "x", "capabilities": [5]},
        }
        for name, change in cases.items():
            d = {**c, **change}
            d = {k: x for k, x in d.items() if x != "__drop__"}
            claims = base64.urlsafe_b64encode(canon_bytes(d)).rstrip(b"=").decode()
            for b in (bundle, forged):
                self.assertEqual(v.verify({**b, "claims": claims}, now).reason, "schema_violation", name)
        # validate_structure comes after the typed decode and checks the names first, as the core does
        for name, change in {"a bad subject and keys []": {"sub": "x", "keys": []},
                             "a bad subject and exp before nbf": {"sub": "x", "exp": c["nbf"] - 1},
                             "a well-typed hop with a bad name": {"act_chain": [{**hop, "from": "x"}]}}.items():
            claims = base64.urlsafe_b64encode(canon_bytes({**c, **change})).rstrip(b"=").decode()
            self.assertEqual(v.verify({**bundle, "claims": claims}, now).reason, "name_malformed", name)

    def test_a_status_field_of_the_wrong_type_is_malformed_before_anything_else(self):
        v = Verifier.from_directory(self.directory, self.roots["root_ed25519"], self.roots["root_slh"])
        now = json.loads((ART / "meta.json").read_text())["now"]
        bundle = json.loads((ART / "bundle-valid.json").read_text())
        for field, value in (("status_len", "8"), ("status_issued_at", -1), ("status_issued_at", 1.5),
                             ("status_list", None), ("status_uri", 5), ("status_sig_ed25519", "\ud800"),
                             ("status_len", True)):
            self.assertEqual(v.verify({**bundle, field: value}, now).reason, "schema_violation", (field, value))

    def test_the_shipped_verifier_kit_bundle_verifies(self):
        """The artifacts an external verifier is handed must actually verify in this SDK."""
        v = Verifier.from_directory(self.directory, self.roots["root_ed25519"], self.roots["root_slh"])
        bundle = json.loads((ART / "bundle-valid.json").read_text())
        now = json.loads((ART / "meta.json").read_text())["now"]
        r = v.verify(bundle, now)
        self.assertTrue(r.valid, f"the shipped sample bundle was refused: {r.reason}")

    def test_the_shipped_revoked_bundle_is_refused(self):
        v = Verifier.from_directory(self.directory, self.roots["root_ed25519"], self.roots["root_slh"])
        bundle = json.loads((ART / "bundle-revoked.json").read_text())
        now = json.loads((ART / "meta.json").read_text())["now"]
        r = v.verify(bundle, now)
        self.assertFalse(r.valid)
        self.assertEqual(r.reason, "revoked")


if __name__ == "__main__":
    unittest.main()

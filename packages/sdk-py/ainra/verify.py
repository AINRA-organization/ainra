# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The nine-step AINRA passport verify — independent implementation.

Consumes a presentation bundle + trust anchors + a caller-supplied ``now`` and
returns a :class:`Verdict`. Written from ``docs/AINRA_I_The_Standard.md`` §8,
``docs/AINRA_Master_Technical_Specification_v1.md`` (§8 hot path, §14 crypto,
§15 data model), the frozen reasons (``docs/reasons.json`` / D-004), and the CC2
conformance vectors as the correctness reference (their recorded verdicts are the
ground truth) — not by transliterating the Rust core or the TS SDK. Fail closed
everywhere; never raise on hostile input.

Reason precedence (earliest wins), from ``docs/reasons.json``:
schema_violation → name_malformed → unknown_registrar → not_yet_valid → expired
→ sig_invalid / alg_downgrade → ceiling_exceeded → chain_widening → chain_expired
→ stale_status → revoked → mandate_revoked → not_logged → checkpoint_invalid
"""

from __future__ import annotations

import zlib

from . import reasons as R
from ._b64 import decode as b64d
from ._b64 import decode_fixed as b64f
from ._b64 import encode as b64e
from ._canon import CanonError, canon_bytes, canonicalize
from ._crypto import (
    ED25519_SIG_LEN,
    MLDSA65_SIG_LEN,
    SLH_DSA_SHA2_128S_SIG_LEN,
    ed25519_verify,
    mldsa65_verify,
    sha256,
    slh_dsa_sha2_128s_verify,
)
from ._merkle import leaf_hash, root_from_inclusion
from ._name import parse_issuer, parse_issuer_parts, parse_subject
from .verdict import Verdict, invalid, valid

VCT = "ainra/passport/v1"
FRESHNESS = {"F1": 30, "F2": 300, "F3": 86400}
MAX_STATUS_BITS = 2**24
TIERS = frozenset(("L0", "L1", "L2", "L3", "L4"))
CLASSES = frozenset(("A1", "A2", "A3", "A4"))
CHECKPOINT_SCOPE = "checkpoint-daily"
# ADR-002: a delegate cert lives at most 92 days. Rust (`DelegateCert::verify`) and TypeScript (`verifyDelegateCert`)
# always refused a longer one; this package did not, and no vector had one (found in PLAN-M51 step 1).
DELEGATE_CERT_MAX_SECS = 92 * 24 * 60 * 60

# Mirrors ainra-core's FORBIDDEN_KEYS (passport.rs) exactly. This list held ten of the thirty-nine until D-102's
# vectors found it: a passport carrying `fee`, `wallet` or `karma` verified here and was refused by Rust and TS.
_FORBIDDEN_KEYS = frozenset(
    (
        # personal data
        "email", "phone", "name", "full_name", "given_name", "family_name", "surname", "address", "street",
        "city", "postcode", "zip", "ssn", "national_id", "dob", "birthdate", "gender", "photo", "ip", "geolocation",
        # reputation / scoring
        "score", "trust_score", "reputation", "rating", "ranking", "karma", "credit_score",
        # money / pricing
        "price", "amount", "fee", "cost", "payment", "balance", "invoice_total", "currency", "wallet", "iban",
    )
)
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
# Fields that reserve a future mode we cannot yet evaluate soundly (D-013):
# present ⇒ reject rather than silently honour.
_RESERVED_KEYS = frozenset(("mandates_root", "mandates_size"))


def _forbidden_present(node: object) -> bool:
    if isinstance(node, dict):
        for k, v in node.items():
            # ASCII case-insensitive, exactly as Rust's to_ascii_lowercase (never Unicode lowercasing).
            if isinstance(k, str) and k.translate(_ASCII_LOWER) in _FORBIDDEN_KEYS:
                return True
            if _forbidden_present(v):
                return True
    elif isinstance(node, (list, tuple)):
        for x in node:
            if _forbidden_present(x):
                return True
    return False


def _hop_body(hop: dict) -> object:
    return {k: hop.get(k) for k in ("from", "to", "granted", "exp")}


def pinned_head_holds(anchor: dict, checkpoint: dict):
    """D-111 (PLAN-M53 R1), mirroring ``verify::pinned_head_holds``. ``True``: the registrar is distrusted with a
    pinned head and this checkpoint is that head (the pin stands in for the registrar's signature). ``False``: no pin;
    check the checkpoint as always. A reason string: ``registrar_distrusted`` when a pin exists and this checkpoint is
    not it, ``schema_violation`` when the pin itself is malformed (not 32 bytes, or no cutoff beside it)."""
    if anchor.get("distrust_root") is None:
        return False
    pin = b64f(anchor.get("distrust_root"), 32)
    cutoff = anchor.get("distrust_from_leaf")
    if pin is None or not isinstance(cutoff, int) or isinstance(cutoff, bool):
        return R.SCHEMA_VIOLATION
    if checkpoint.get("size") == cutoff and b64f(checkpoint.get("root"), 32) == pin:
        return True
    return R.REGISTRAR_DISTRUSTED


def pinned_status_holds(anchor: dict, claimed_uri, pub: dict):
    """D-130, mirroring the pin in ``authenticate_publication``. ``False``: the root pinned no status publication of this
    registrar; authenticate the list as always. ``True``: it pinned one and this is it, so the list stands without the
    registrar's signature, without an age of its own (it counts for as long as the directory does) and without a fresh
    head. A reason string: ``registrar_distrusted`` for any other list, whoever signed it (the registrar's status key may
    be in a thief's hands); ``stale_status`` when the credential names another status URI than the directory does."""
    if anchor.get("distrust_status") is None:
        return False
    uri = anchor.get("status_uri")
    if claimed_uri != uri:
        return R.STALE_STATUS
    try:
        digest = sha256(canon_bytes({"bit_len": pub.get("status_len"), "issued_at": pub.get("status_issued_at"),
                                     "status_list": pub.get("status_list"), "uri": uri}))
    except Exception:  # CanonError, and e.g. a lone surrogate that cannot be encoded as UTF-8
        return R.REGISTRAR_DISTRUSTED
    if pub.get("status_uri") != uri or digest != b64f(anchor.get("distrust_status"), 32):
        return R.REGISTRAR_DISTRUSTED
    # The registrar's signature is not needed, but one that is not even text makes the bundle malformed, as at the edge.
    if any(not (pub.get(k) is None or well_formed(pub.get(k))) for k in ("status_sig_ed25519", "status_sig_mldsa65")):
        return R.SCHEMA_VIOLATION
    return True


def verify(anchors: dict, presentation: dict, now: int) -> Verdict:
    """Verify a passport presentation, returning a :class:`Verdict`."""
    try:
        return _verify(anchors, presentation, now)
    except Exception:
        # A verifier must never throw: any unforeseen structural break is an
        # invalid verdict, never a crash and never a wrong `valid`.
        return invalid(R.SCHEMA_VIOLATION)


# The fields each claims object may carry: anything else is refused, as the core's serde structs refuse it.
_ALLOWED_TOP = frozenset(("vct", "iss", "sub", "nbf", "exp", "authority", "tier", "capabilities", "scope_ceiling",
                          "keys", "cnf", "status", "log", "act_chain", "mandates", "mandates_root", "mandates_size",
                          "transfer_history", "prev_leaf"))
_ALLOWED = {"authority": frozenset(("class", "principal_proof")), "key": frozenset(("ed25519", "mldsa65")),
            "status": frozenset(("status_list",)), "ref": frozenset(("idx", "uri")),
            "log": frozenset(("leaf", "root", "checkpoint")),
            "hop": frozenset(("from", "to", "granted", "exp", "sig_ed25519", "sig_mldsa65", "sig_child_ed25519",
                              "sig_child_mldsa65", "log_leaf")),
            "mandate": frozenset(("id", "parent"))}


def _only(o, kind: str) -> bool:
    return isinstance(o, dict) and all(k in _ALLOWED[kind] for k in o)


def well_formed(s) -> bool:
    """Text JSON can carry: the core's parser refuses a lone surrogate."""
    if not isinstance(s, str):
        return False
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def status_shape_error(pres: dict):
    """The status fields typed as the core's ``WirePresentation`` types them; a wrong type is malformed, first."""
    def n(x):
        return isinstance(x, int) and not isinstance(x, bool) and 0 <= x < 2 ** 64

    def opt(x):
        return x is None or well_formed(x)
    if not (well_formed(pres.get("status_list")) and n(pres.get("status_len")) and n(pres.get("status_issued_at"))
            and opt(pres.get("status_uri")) and opt(pres.get("status_sig_ed25519"))
            and opt(pres.get("status_sig_mldsa65"))):
        return invalid(R.SCHEMA_VIOLATION)
    return None


def claims_error(presentation: dict):
    """Steps 1 and 2 alone (decode, schema, names): what TypeScript and the core refuse before they look at status."""
    try:
        return _verify(None, presentation, 0, only_claims=True)
    except Exception:
        return invalid(R.SCHEMA_VIOLATION)


def _verify(anchors: dict, presentation: dict, now: int, only_claims: bool = False) -> Verdict:
    if not isinstance(presentation, dict):
        return invalid(R.SCHEMA_VIOLATION)

    # ── Step 1: decode + schema ───────────────────────────────────────────
    claims_raw = b64d(presentation.get("claims"))
    if claims_raw is None:
        return invalid(R.SCHEMA_VIOLATION)
    try:
        import json

        claims = json.loads(claims_raw.decode("utf-8"))
    except Exception:
        return invalid(R.SCHEMA_VIOLATION)
    if not isinstance(claims, dict):
        return invalid(R.SCHEMA_VIOLATION)
    # Canonical-divergence guard (D-010): floats / non-ASCII keys / >2^53 ints. And D-118: the signed bytes must
    # already be canonical (as a link's and a decision record's are, D-029): json.loads keeps the LAST copy of a
    # repeated key and other parsers the first, so non-canonical bytes could show two verifiers two passports under
    # one signature. The canonical form of what was parsed holds each key once, so a repeated key cannot pass.
    try:
        if canonicalize(claims).encode("utf-8") != claims_raw:
            return invalid(R.SCHEMA_VIOLATION)
    except CanonError:
        return invalid(R.SCHEMA_VIOLATION)
    if _forbidden_present(claims):
        return invalid(R.SCHEMA_VIOLATION)
    if any(k in claims for k in _RESERVED_KEYS) or any(k not in _ALLOWED_TOP for k in claims):
        return invalid(R.SCHEMA_VIOLATION)
    if claims.get("vct") != VCT:
        return invalid(R.SCHEMA_VIOLATION)

    # `act_chain` is NOT required. ainra-core declares it `#[serde(default)]` (passport.rs:141) — a root-issued
    # passport with no delegation may omit it entirely, and Rust and the TS SDK both accept that. This SDK
    # required it, so it rejected, with `schema_violation`, the very bundle shipped in the external verifier kit
    # (kits/verifier/sample-artifacts/bundle-valid.json, which has no act_chain). The passport corpus cannot
    # catch it: the generator always emits the field, even when empty, so the omitted case is never on the wire.
    # Found by the M30 policy-parity harness — see docs/POLICY-PARITY.md.
    required = (
        "iss", "sub", "nbf", "exp", "authority", "tier", "capabilities",
        "scope_ceiling", "keys", "status", "log", "cnf",
    )
    for f in required:
        if f not in claims:
            return invalid(R.SCHEMA_VIOLATION)
    nbf, exp = claims["nbf"], claims["exp"]
    # u64 in Rust: a bool, a negative number or a float does not decode there (D-104).
    if any(isinstance(x, bool) or not isinstance(x, int) or x < 0 for x in (nbf, exp)):
        return invalid(R.SCHEMA_VIOLATION)
    authority = claims["authority"]
    caps = claims["capabilities"]
    ceiling = claims["scope_ceiling"]
    act_chain = claims.get("act_chain", [])
    if not (
        isinstance(authority, dict)
        and isinstance(caps, list)
        and isinstance(ceiling, list)
        and isinstance(act_chain, list)
        and isinstance(claims.get("status"), dict)
        and isinstance(claims.get("log"), dict)
    ):
        return invalid(R.SCHEMA_VIOLATION)
    if not (_only(authority, "authority") and all(_only(k, "key") for k in (claims["keys"] if isinstance(
            claims["keys"], list) else [None])) and _only(claims["status"], "status") and _only(claims["log"], "log")
            and all(_only(h, "hop") for h in act_chain)
            and all(_only(m, "mandate") for m in (claims.get("mandates") if isinstance(claims.get("mandates"), list)
                                                  else []))):
        return invalid(R.SCHEMA_VIOLATION)
    # Where the passport's own revocation bit is: its shape is the schema's business in Rust and TypeScript too.
    ref = claims["status"].get("status_list")
    if not _only(ref, "ref") or not isinstance(ref.get("uri"), str) or isinstance(ref.get("idx"), bool) \
            or not isinstance(ref.get("idx"), int) or ref["idx"] < 0:
        return invalid(R.SCHEMA_VIOLATION)
    tier = claims["tier"]
    if tier not in TIERS or authority.get("class") not in CLASSES:
        return invalid(R.SCHEMA_VIOLATION)

    # prev_leaf (ADR-017): null == absent; present ⇒ strict 32 bytes.
    if "prev_leaf" in claims and claims["prev_leaf"] is not None:
        if b64f(claims["prev_leaf"], 32) is None:
            return invalid(R.SCHEMA_VIOLATION)

    # act_chain party-key count (D-011 schema gate).
    chain_keys = presentation.get("chain_keys") or []
    n_hops = len(act_chain)
    if not only_claims and (len(chain_keys) != 0 if n_hops == 0 else len(chain_keys) != n_hops + 1):
        return invalid(R.SCHEMA_VIOLATION)

    # Identity for the verdict event (best-effort, populated as we learn it).
    sub_name = parse_subject(claims.get("sub"))
    name = claims.get("sub") if isinstance(claims.get("sub"), str) else None
    number = sub_name.number if sub_name else None
    tier_out = tier
    status_issued_at = presentation.get("status_issued_at")
    freshness_age = (
        now - status_issued_at if isinstance(status_issued_at, int) else None
    )

    def ident():
        return dict(name=name, number=number, tier=tier_out, freshness_age_s=freshness_age)

    # ── Step 2: name grammar ──────────────────────────────────────────────
    reg = parse_issuer(claims.get("iss"))
    if sub_name is None or reg is None:
        return invalid(R.NAME_MALFORMED, **ident())
    # The subject names the registrar, operator and lineage that signed it (D-104): trust comes from the issuer alone.
    if (sub_name.registrar, sub_name.operator, sub_name.lineage) != parse_issuer_parts(claims.get("iss")):
        return invalid(R.NAME_MALFORMED, **ident())
    # Delegation hop endpoints must also be grammatical subject names.
    for hop in act_chain:
        if not isinstance(hop, dict):
            return invalid(R.SCHEMA_VIOLATION, **ident())
        if parse_subject(hop.get("from")) is None or parse_subject(hop.get("to")) is None:
            return invalid(R.NAME_MALFORMED, **ident())
    # The chain is linked: each hop starts where the last ended, and the last hop's delegate is this subject
    # (passport.rs validate_structure; found missing here by the 2026-11-07 review).
    for h0, h1 in zip(act_chain, act_chain[1:]):
        if h1.get("from") != h0.get("to"):
            return invalid(R.SCHEMA_VIOLATION, **ident())
    if act_chain and act_chain[-1].get("to") != claims.get("sub"):
        return invalid(R.SCHEMA_VIOLATION, **ident())

    if only_claims:
        return None

    # ── Step 3: registrar known ───────────────────────────────────────────
    anchor = anchors.get(reg) if isinstance(anchors, dict) else None
    if not isinstance(anchor, dict):
        return invalid(R.UNKNOWN_REGISTRAR, **ident())

    # ── Step 4/5: validity window (exact; nbf inclusive, exp exclusive) ────
    if now < nbf:
        return invalid(R.NOT_YET_VALID, **ident())
    if now >= exp:
        return invalid(R.EXPIRED, **ident())

    # ── Step 6/7: hybrid signatures (issuer, then each delegation hop) ─────
    issuer_key = anchor.get("issuer_key") or {}
    iss_ed_pub = b64d(issuer_key.get("ed25519")) or b""
    iss_ml_pub = b64d(issuer_key.get("mldsa65")) or b""
    isig = presentation.get("issuer_sig") or {}
    iss_ed_sig = b64f(isig.get("ed25519"), ED25519_SIG_LEN)
    iss_ml_sig = b64f(isig.get("mldsa65"), MLDSA65_SIG_LEN)
    if iss_ed_sig is None or iss_ml_sig is None:
        return invalid(R.ALG_DOWNGRADE, **ident())
    if not ed25519_verify(iss_ed_pub, iss_ed_sig, claims_raw) or not mldsa65_verify(
        iss_ml_pub, iss_ml_sig, claims_raw
    ):
        return invalid(R.SIG_INVALID, **ident())

    hop_bodies = [canon_bytes(_hop_body(h)) for h in act_chain]
    for i, hop in enumerate(act_chain):
        p_ed = b64f(hop.get("sig_ed25519"), ED25519_SIG_LEN)
        p_ml = b64f(hop.get("sig_mldsa65"), MLDSA65_SIG_LEN)
        c_ed = b64f(hop.get("sig_child_ed25519"), ED25519_SIG_LEN)
        c_ml = b64f(hop.get("sig_child_mldsa65"), MLDSA65_SIG_LEN)
        if None in (p_ed, p_ml, c_ed, c_ml):
            return invalid(R.ALG_DOWNGRADE, **ident())
        parent = chain_keys[i]
        child = chain_keys[i + 1]
        p_ed_k = b64d(parent.get("ed25519")) or b""
        p_ml_k = b64d(parent.get("mldsa65")) or b""
        c_ed_k = b64d(child.get("ed25519")) or b""
        c_ml_k = b64d(child.get("mldsa65")) or b""
        body = hop_bodies[i]
        if not (
            ed25519_verify(p_ed_k, p_ed, body)
            and mldsa65_verify(p_ml_k, p_ml, body)
            and ed25519_verify(c_ed_k, c_ed, body)
            and mldsa65_verify(c_ml_k, c_ml, body)
        ):
            return invalid(R.SIG_INVALID, **ident())

    # ── Step 8: scope ceiling ─────────────────────────────────────────────
    ceiling_set = set(ceiling)
    if not set(caps).issubset(ceiling_set):
        return invalid(R.CEILING_EXCEEDED, **ident())

    # ── Step 9: delegation narrowing (authority may only shrink) ──────────
    allowed = ceiling_set
    for hop in act_chain:
        granted = set(hop.get("granted") or [])
        if not granted.issubset(allowed):
            return invalid(R.CHAIN_WIDENING, **ident())
        allowed = granted
    if act_chain and not set(caps).issubset(allowed):
        return invalid(R.CHAIN_WIDENING, **ident())

    # ── Step 10: delegation expiry (each hop ≤ its delegator; the PASSPORT within the chain) ──
    #
    # D-052. This rule used to run in the opposite direction from ``ainra_core::chain::narrow`` and the TS SDK:
    # it seeded ``prev_exp`` with the PASSPORT's ``exp`` and required each hop to expire before it, where the other
    # two seed with the FIRST HOP's ``exp`` and require the passport to expire before the chain. Those are inverted
    # rules, and a passport outliving the delegation that authorises it is the direction that matters — it is a
    # credential claiming authority past the grant's end. Python accepted that; Rust and TS refuse it.
    #
    # No vector could see the split, and it is worth naming why: the generator sets every hop's ``exp`` equal to
    # the passport's, and at equality both rules agree. A four-way differential over the whole passport corpus proved agreement
    # on every byte it was given and had nothing to say about the case nobody generated.
    if act_chain:
        eff_exp = act_chain[0].get("exp")
        if not isinstance(eff_exp, int) or isinstance(eff_exp, bool):
            return invalid(R.CHAIN_EXPIRED, **ident())
        for hop in act_chain[1:]:
            h_exp = hop.get("exp")
            if not isinstance(h_exp, int) or isinstance(h_exp, bool) or h_exp > eff_exp:
                return invalid(R.CHAIN_EXPIRED, **ident())
            eff_exp = h_exp
        # The passport may not outlive its chain. With `now < exp` already enforced at step 3, this also makes an
        # already-expired hop unreachable — so the explicit `now >= h_exp` test the old rule needed is not a check
        # that was dropped, it is a check this rule makes impossible to fail.
        if exp > eff_exp:
            return invalid(R.CHAIN_EXPIRED, **ident())

    # ── Step 11: status freshness (fail closed) ───────────────────────────
    fclass = presentation.get("freshness")
    threshold = FRESHNESS.get(fclass)
    if threshold is None or not isinstance(status_issued_at, int):
        return invalid(R.STALE_STATUS, **ident())
    age = now - status_issued_at
    if age < 0 or age > threshold:
        return invalid(R.STALE_STATUS, **ident())

    # ── Step 12: revocation bit ───────────────────────────────────────────
    status_len = presentation.get("status_len")
    idx = ((claims.get("status") or {}).get("status_list") or {}).get("idx")
    if not isinstance(status_len, int) or not isinstance(idx, int):
        return invalid(R.STALE_STATUS, **ident())
    if status_len > MAX_STATUS_BITS or idx < 0:
        return invalid(R.STALE_STATUS, **ident())
    packed = b64d(presentation.get("status_list"))
    if packed is None:
        return invalid(R.STALE_STATUS, **ident())
    # BOUND THE INFLATE BY WHAT THE LIST DECLARES, both ways.
    #
    # `ainra-core` caps the output at `need + 8` (status.rs:117) and the TS SDK at `maxOutputLength: need + 8`
    # (index.ts:300). This capped at a flat 2 MiB regardless of `bit_len`, AND `decompressobj.decompress(data,
    # max_length)` TRUNCATES rather than raising — so the oversize never surfaced. A 64 KB header inflating to
    # 64 MB of zeros therefore delivered a huge all-clear bitmap: the revoked bit read 0 and a REVOKED passport
    # verified VALID, on top of the memory amplification. The M30 review found this one layer below the
    # short-list guard that was added earlier in the same milestone — a fix that bounded only from below.
    declared_bytes = (int(status_len) + 7) // 8
    budget = declared_bytes + 8
    try:
        d = zlib.decompressobj()
        bits = d.decompress(packed, budget)
        # Anything still buffered means the stream wanted MORE than the declared list can hold. Truncation is
        # silent here, so the leftover is the only signal that it happened.
        if d.unconsumed_tail or not d.eof:
            return invalid(R.STALE_STATUS, **ident())
    except Exception:
        return invalid(R.STALE_STATUS, **ident())
    # FAIL CLOSED past the delivered bytes: `ainra-core` maps every out-of-range index to Revoked
    # (status.rs:136-141). This read `else 0` — NOT revoked — so declaring a long `bit_len` and delivering a
    # short list bought a free all-clear for every index past the bytes actually sent.
    if len(bits) < declared_bytes:
        return invalid(R.STALE_STATUS, **ident())
    # Past the list's declared length is revoked too, as in the core (status.rs): never a free all-clear.
    byte_idx = idx // 8
    bit = (bits[byte_idx] >> (idx % 8)) & 1 if byte_idx < len(bits) and idx < status_len else 1
    if bit:
        return invalid(R.REVOKED, **ident())

    # ── Step 13: mandate subtree revocation ───────────────────────────────
    mandates = claims.get("mandates")
    if isinstance(mandates, list) and mandates:
        revoked = set(presentation.get("mandate_revocations") or [])
        for m in mandates:
            if isinstance(m, dict) and m.get("id") in revoked:
                return invalid(R.MANDATE_REVOKED, **ident())

    # ── Step 14: checkpoint signature (root or delegate) ──────────────────
    # The signed checkpoint is authenticated FIRST — it establishes the trusted
    # (root, size) the inclusion proof is checked against. A checkpoint whose
    # contents were changed after signing fails here (checkpoint_invalid) before
    # its now-inconsistent size can be mistaken for a logging failure.
    checkpoint = presentation.get("checkpoint") or {}
    # D-111 (PLAN-M53 R1): a registrar distrusted with a pinned head is proven against that head and no other. The
    # pin is the root's statement, so it stands in for the registrar's checkpoint signature; any other checkpoint is
    # refused (a forked history signed by the registrar's own log key).
    pinned = pinned_head_holds(anchor, checkpoint)
    if isinstance(pinned, str):
        return invalid(pinned, **ident())
    if not pinned:
        cp_msg = canon_bytes(checkpoint)
        log_root_slh = b64d(anchor.get("log_root_key")) or b""
        cs = presentation.get("checkpoint_sig") or {}
        mode = cs.get("mode")
        if mode == "root":
            slh = b64f(cs.get("slh"), SLH_DSA_SHA2_128S_SIG_LEN)
            if slh is None or not slh_dsa_sha2_128s_verify(log_root_slh, slh, cp_msg):
                return invalid(R.CHECKPOINT_INVALID, **ident())
        elif mode == "delegate":
            if not _verify_delegate_checkpoint(cs, log_root_slh, cp_msg, now, presentation):
                return invalid(R.CHECKPOINT_INVALID, **ident())
        else:
            return invalid(R.CHECKPOINT_INVALID, **ident())
    cp_root = b64f(checkpoint.get("root"), 32)
    size = checkpoint.get("size")
    if cp_root is None or not isinstance(size, int):
        return invalid(R.CHECKPOINT_INVALID, **ident())

    # ── Step 15: logged-before-valid (RFC 6962 inclusion to the checkpoint) ─
    log = claims["log"]
    leaf = b64f(log.get("leaf"), 32)
    if leaf is None:
        return invalid(R.NOT_LOGGED, **ident())
    body_no_log = {k: v for k, v in claims.items() if k != "log"}
    if leaf_hash(canon_bytes(body_no_log)) != leaf:
        return invalid(R.NOT_LOGGED, **ident())  # leaf doesn't bind this body
    # `log.root` is the issuance-time root. Inclusion is proven against the presented, SIGNED checkpoint, which may be
    # newer (a registrar presents against its current one, M35); Rust and TS do not compare the two, and this check
    # refused every such bundle here (2026-11-07 review; D-104).
    proof = _decode_proof(presentation.get("inclusion_proof"))
    if proof is None or root_from_inclusion(leaf, presentation.get("leaf_index"), size, proof) != cp_root:
        return invalid(R.NOT_LOGGED, **ident())
    # D-044 graduated distrust — AFTER inclusion, and the order is load-bearing. ``leaf_index`` is only a proven
    # fact once inclusion has shown the leaf really sits there; testing the cutoff earlier would let a presenter
    # claim a low index to slip under it. Mirrors verify.rs and sdk-ts exactly.
    cutoff = anchor.get("distrust_from_leaf")
    if cutoff is not None and int(presentation.get("leaf_index") or 0) >= int(cutoff):
        return invalid(R.REGISTRAR_DISTRUSTED, **ident())
    # Each delegation hop must also prove inclusion under the same checkpoint.
    hop_proofs = presentation.get("hop_proofs") or []
    if len(hop_proofs) != n_hops:
        return invalid(R.NOT_LOGGED, **ident())
    for i, hop in enumerate(act_chain):
        h_leaf = b64f(hop.get("log_leaf"), 32)
        if h_leaf is None or h_leaf != leaf_hash(hop_bodies[i]):
            return invalid(R.NOT_LOGGED, **ident())
        hp = hop_proofs[i] or {}
        hp_proof = _decode_proof(hp.get("proof"))
        if hp_proof is None or root_from_inclusion(h_leaf, hp.get("leaf_index"), size, hp_proof) != cp_root:
            return invalid(R.NOT_LOGGED, **ident())
        if cutoff is not None and int(hp.get("leaf_index") or 0) >= int(cutoff):
            return invalid(R.REGISTRAR_DISTRUSTED, **ident())

    # ── Step 15d: D-113 (PLAN-M53 R2) — bound delegation parties ──────────
    # Only now is ``leaf_index`` proven, so only now is it known whether the directory's rule covers this passport.
    # Mirrors verify.rs ``check_parties`` and sdk-ts ``checkParties``.
    bad_parties = _check_parties(
        presentation, claims, act_chain, chain_keys, anchor, reg, now, size, cp_root, cutoff
    )
    if bad_parties is not None:
        return invalid(bad_parties, **ident())

    # 10. ADR-019 / D-047 — the instance rung, LAST and deliberately so. Everything above establishes that this
    #     passport is real, unexpired, in scope, unrevoked and logged; only then is it worth asking whether the
    #     presenter may speak for it. The ordering is what makes passport revocation kill every instance under it
    #     with ``revoked`` from step 7, rather than an instance-layer reason pointing at the container.
    inst = presentation.get("instance")
    if inst is not None:
        bad_inst = _verify_instance(inst, claims, leaf, now, presentation.get("audience") or "")
        if bad_inst is not None:
            return invalid(bad_inst, **ident())

    return valid(**ident())


#: ≤1 h instance-credential ceiling (ADR-019) — mirrors ``ainra_core::consts::INSTANCE_CRED_DEFAULT_SECS``.
INSTANCE_CRED_DEFAULT_SECS = 60 * 60
#: PoP timestamp tolerance — mirrors ``ainra_core::instance::POP_MAX_SKEW_SECS``. A FRESHNESS-layer tolerance
#: (ADR-016), never applied to a validity window: the instance window is compared exactly, like the passport's.
POP_MAX_SKEW_SECS = 30

#: How far a PoP may be dated into the FUTURE — clock skew only (D-050). Mirrors
#: ``ainra_core::instance::POP_MAX_FUTURE_SECS``.
POP_MAX_FUTURE_SECS = 5

#: Longest ``iid`` a verifier will look at (D-053). Mirrors ``ainra_core::instance::MAX_IID_LEN``.
MAX_IID_LEN = 64

#: Most capabilities either side of the ∩ check may carry (D-053). Mirrors
#: ``ainra_core::instance::MAX_CAPABILITIES`` — the subset test is O(n×m).
MAX_CAPABILITIES = 256


def _instance_signing_bytes(ic: dict) -> bytes:
    """Canonical bytes the passport's control key signs.

    Field order mirrors ``InstanceCredential::signing_bytes`` in ainra-core byte-for-byte; the four-way
    differential is what keeps the three implementations honest about it.
    """
    ikey = ic.get("ikey") or {}
    return canon_bytes(
        {
            "aud": ic.get("aud"),
            "capabilities": ic.get("capabilities"),
            "exp": ic.get("exp"),
            "iid": ic.get("iid"),
            "ikey": {"ed25519": ikey.get("ed25519"), "mldsa65": ikey.get("mldsa65")},
            "nbf": ic.get("nbf"),
            "passport_leaf": ic.get("passport_leaf"),
            "sub": ic.get("sub"),
        }
    )


def _pop_signing_bytes(pop: dict, ic: dict) -> bytes:
    """Canonical bytes the INSTANCE key signs.

    ``cred`` binds the proof to ONE credential (D-049). Before it existed the body was ``{aud, nonce, ts}``, which
    named neither the credential nor the instance — so a PoP captured from an honest presentation could be
    forwarded with a different credential minted to the same instance key at the same audience. A nonce cache does
    not help; the forwarded PoP is fresh and has never been seen.
    """
    return canon_bytes(
        {
            "aud": pop.get("aud"),
            "cred": b64e(sha256(_instance_signing_bytes(ic))),
            "nonce": pop.get("nonce"),
            "ts": pop.get("ts"),
        }
    )


def _hybrid_ok(pub_ed, pub_ml, sig, msg: bytes) -> bool:
    """Both signatures or invalid — the same rule as every other signature in the system."""
    if pub_ed is None or pub_ml is None or not isinstance(sig, dict):
        return False
    sig_ed = b64f(sig.get("ed25519"), 64)
    sig_ml = b64d(sig.get("mldsa65"))
    if sig_ed is None or sig_ml is None:
        return False
    return ed25519_verify(pub_ed, sig_ed, msg) and mldsa65_verify(pub_ml, sig_ml, msg)


def _party_claims(raw):
    """A party passport's claims, held to the same schema gate as a presented one, or ``None``."""
    import json

    try:
        c = json.loads(raw.decode("utf-8"))
        if canonicalize(c).encode("utf-8") != raw:  # D-118: canonical bytes only, so no repeated key
            return None
    except Exception:
        return None
    if not isinstance(c, dict) or c.get("vct") != VCT or _forbidden_present(c):
        return None
    if any(k in c for k in _RESERVED_KEYS):
        return None
    for f in ("iss", "sub", "nbf", "exp", "authority", "tier", "capabilities", "scope_ceiling", "keys", "status", "log", "cnf"):
        if f not in c:
            return None
    if any(isinstance(x, bool) or not isinstance(x, int) or x < 0 for x in (c["nbf"], c["exp"])):
        return None
    if not isinstance(c["keys"], list) or not c["keys"] or not all(isinstance(k, dict) for k in c["keys"]):
        return None
    return c


def _has_key(keys, key) -> bool:
    if not isinstance(key, dict):
        return False
    ed, ml = b64d(key.get("ed25519")), b64d(key.get("mldsa65"))
    if ed is None or ml is None:
        return False
    return any(b64d(k.get("ed25519")) == ed and b64d(k.get("mldsa65")) == ml for k in keys if isinstance(k, dict))


def _check_parties(presentation, claims, act_chain, chain_keys, anchor, reg, now, size, cp_root, cutoff):
    """D-113: ``None`` when the chain's parties are bound or the rule does not apply; else the reason."""
    parties = presentation.get("chain_parties") or []
    if not isinstance(parties, list):
        return R.SCHEMA_VIOLATION
    bound_from = anchor.get("chains_bound_from_leaf")
    bound = bound_from is not None and int(presentation.get("leaf_index") or 0) >= int(bound_from)
    if not bound or not act_chain:
        # Party passports belong only where the rule asks for them: one shape per rule.
        return R.SCHEMA_VIOLATION if parties else None
    if len(parties) != len(act_chain):
        return R.SCHEMA_VIOLATION
    unbound = R.CHAIN_PARTY_UNBOUND
    issuer_key = anchor.get("issuer_key") or {}
    iss_ed_pub = b64d(issuer_key.get("ed25519")) or b""
    iss_ml_pub = b64d(issuer_key.get("mldsa65")) or b""
    for i, hop in enumerate(act_chain):
        party = parties[i] if isinstance(parties[i], dict) else {}
        raw = b64d(party.get("claims"))
        q = _party_claims(raw) if raw is not None else None
        if q is None:
            return unbound
        if parse_issuer(q.get("iss")) != reg or q.get("sub") != hop.get("from"):
            return unbound
        sig = party.get("issuer_sig") or {}
        s_ed = b64f(sig.get("ed25519"), ED25519_SIG_LEN)
        s_ml = b64f(sig.get("mldsa65"), MLDSA65_SIG_LEN)
        if s_ed is None or s_ml is None:
            return unbound
        if not ed25519_verify(iss_ed_pub, s_ed, raw) or not mldsa65_verify(iss_ml_pub, s_ml, raw):
            return unbound
        if now < q["nbf"] or now >= q["exp"]:
            return unbound
        idx = party.get("leaf_index")
        if isinstance(idx, bool) or not isinstance(idx, int) or idx < 0:
            return R.SCHEMA_VIOLATION
        leaf = leaf_hash(canon_bytes({k: v for k, v in q.items() if k != "log"}))
        proof = _decode_proof(party.get("inclusion_proof"))
        if proof is None or root_from_inclusion(leaf, idx, size, proof) != cp_root:
            return unbound
        if cutoff is not None and idx >= int(cutoff):
            return R.REGISTRAR_DISTRUSTED  # same cutoff, same reason, as every hop
        if not _has_key(q["keys"], chain_keys[i]):
            return unbound
    if not _has_key(claims.get("keys") or [], chain_keys[len(act_chain)]):
        return unbound
    return None


def _verify_instance(inst, claims: dict, passport_leaf: bytes, now: int, expected_aud: str):
    """The instance rung (ADR-019), fixed order, first-failure-wins.

    Returns a reason string, or ``None`` when it verifies. Order: binding -> window -> scope -> credential
    signature -> proof-of-possession. Binding first, because a credential minted for a different passport must be
    refused before any of its own claims are weighed; signature before PoP, because a PoP over a credential that
    was never validly minted proves nothing.

    Single-use of the nonce is NOT enforced here — that is caller state, and this SDK holds none by design.
    """
    if not isinstance(inst, dict):
        return R.SCHEMA_VIOLATION
    # (0) DECODE, strictly, before anything is weighed. D-029: a non-canonical base64url field is a decode
    #     failure, not a signature failure — core refuses it at the adapter gateway with ``schema_violation`` and
    #     the TS SDK does the same at ``decodePresentation``. The first version of this function returned
    #     ``instance_sig_invalid`` here and the four-way differential caught it: 985/1153, 24 disagreements, all
    #     ``instance-noncanon``. Decoding first is also what keeps the reason honest — "we could not read it" is a
    #     different fact from "it was signed by the wrong key".
    ikey = inst.get("ikey") or {}
    pop_in = inst.get("pop") or {}
    sig_in = inst.get("sig") or {}
    leaf = b64f(inst.get("passport_leaf"), 32)
    ik_ed = b64f(ikey.get("ed25519"), 32)
    ik_ml = b64d(ikey.get("mldsa65"))
    ic_sig_ed = b64f(sig_in.get("ed25519"), 64) if isinstance(sig_in, dict) else None
    ic_sig_ml = b64d(sig_in.get("mldsa65")) if isinstance(sig_in, dict) else None
    pop_sig = pop_in.get("sig") or {}
    pop_ed = b64f(pop_sig.get("ed25519"), 64) if isinstance(pop_sig, dict) else None
    pop_ml = b64d(pop_sig.get("mldsa65")) if isinstance(pop_sig, dict) else None
    if any(x is None for x in (leaf, ik_ed, ik_ml, ic_sig_ed, ic_sig_ml, pop_ed, pop_ml)):
        return R.SCHEMA_VIOLATION
    # (0b) SHAPE BOUNDS (D-053) — before anything reads, loops over, or logs these attacker-chosen fields.
    iid = inst.get("iid")
    inst_caps = inst.get("capabilities")
    if not isinstance(iid, str) or len(iid) > MAX_IID_LEN:
        return R.SCHEMA_VIOLATION
    if not isinstance(inst_caps, list) or len(inst_caps) > MAX_CAPABILITIES:
        return R.SCHEMA_VIOLATION
    if len(claims.get("capabilities") or []) > MAX_CAPABILITIES:
        return R.SCHEMA_VIOLATION
    # (1) binding — belongs to the passport actually presented and proven logged.
    if inst.get("sub") != claims.get("sub") or leaf != passport_leaf:
        return R.INSTANCE_SIG_INVALID
    # (2) window — exact, no skew, plus the ceiling enforced at VERIFY and not only at issuance.
    nbf, exp = inst.get("nbf"), inst.get("exp")
    # A field that is not an integer is a SCHEMA fault, not an expiry one (D-054). Saying "expired" about a float
    # sends an integrator to look at their clock when the problem is their serializer, and it is the one part of
    # the integer-syntax divergence in D-054 that is cheap to make honest.
    if not isinstance(nbf, int) or not isinstance(exp, int) or isinstance(nbf, bool) or isinstance(exp, bool):
        return R.SCHEMA_VIOLATION
    if exp <= nbf or exp - nbf > INSTANCE_CRED_DEFAULT_SECS:
        return R.INSTANCE_EXPIRED
    if now < nbf or now >= exp:
        return R.INSTANCE_EXPIRED
    # (3) scope — narrowing only. The intersection rule one rung down from the delegation chain.
    caps = inst.get("capabilities")
    passport_caps = claims.get("capabilities") or []
    if not isinstance(caps, list) or not all(c in passport_caps for c in caps):
        return R.INSTANCE_SCOPE_EXCEEDS
    # (4) credential signature under the PASSPORT's control key.
    pkeys = claims.get("keys") or []
    if not pkeys:
        return R.INSTANCE_SIG_INVALID
    try:
        msg = _instance_signing_bytes(inst)
    except CanonError:
        return R.INSTANCE_SIG_INVALID
    if not _hybrid_ok(
        b64f(pkeys[0].get("ed25519"), 32), b64d(pkeys[0].get("mldsa65")), inst.get("sig") or {}, msg
    ):
        return R.INSTANCE_SIG_INVALID
    # (5) proof-of-possession — audience, freshness, then the signature under the INSTANCE key.
    pop = inst.get("pop") or {}
    # The empty audience is a SENTINEL, not a value — see ainra-core's instance.rs. Equality made "" == "" pass,
    # so a credential minted with an empty aud was accepted by every verifier that had not named itself.
    if not expected_aud or not inst.get("aud") or not pop.get("aud"):
        return R.INSTANCE_POP_INVALID
    if inst.get("aud") != expected_aud or pop.get("aud") != expected_aud:
        return R.INSTANCE_POP_INVALID
    ts = pop.get("ts")
    # Age and clock skew are different quantities (D-050). ``abs`` gave a 61-second window the PRESENTER could
    # position by dating the PoP forward.
    if (
        not isinstance(ts, int)
        or isinstance(ts, bool)
        or now - ts > POP_MAX_SKEW_SECS
        or ts - now > POP_MAX_FUTURE_SECS
    ):
        return R.INSTANCE_POP_INVALID
    ikey = inst.get("ikey") or {}
    try:
        pop_msg = _pop_signing_bytes(pop, inst)
    except CanonError:
        return R.INSTANCE_POP_INVALID
    if not _hybrid_ok(
        b64f(ikey.get("ed25519"), 32), b64d(ikey.get("mldsa65")), pop.get("sig") or {}, pop_msg
    ):
        return R.INSTANCE_POP_INVALID
    return None


def _decode_proof(items: object) -> list[bytes] | None:
    if not isinstance(items, list):
        return None
    out = []
    for x in items:
        d = b64f(x, 32)
        if d is None:
            return None
        out.append(d)
    return out


def _verify_delegate_checkpoint(cs, log_root_slh, cp_msg, now, presentation) -> bool:
    cert = cs.get("cert") or {}
    delegate_ed = cert.get("delegate_ed25519")
    delegate_ed_pub = b64f(delegate_ed, 32)
    scopes = cert.get("scopes")
    c_nbf, c_exp = cert.get("nbf"), cert.get("exp")
    cert_slh = b64f(cert.get("sig_slh"), SLH_DSA_SHA2_128S_SIG_LEN)
    if (
        delegate_ed_pub is None
        or not isinstance(scopes, list)
        or not isinstance(c_nbf, int)
        or not isinstance(c_exp, int)
        or cert_slh is None
    ):
        return False
    try:
        cert_msg = canon_bytes(
            {"delegate": delegate_ed, "exp": c_exp, "nbf": c_nbf, "scopes": scopes}
        )
    except CanonError:
        return False
    # Cert must be root-SLH-signed, in-window, correctly scoped, not revoked.
    if not slh_dsa_sha2_128s_verify(log_root_slh, cert_slh, cert_msg):
        return False
    if CHECKPOINT_SCOPE not in scopes:
        return False
    if c_exp <= c_nbf or c_exp - c_nbf > DELEGATE_CERT_MAX_SECS:
        return False
    if now < c_nbf or now >= c_exp:
        return False
    fingerprint = b64e(sha256(cert_msg))
    if fingerprint in (presentation.get("revoked_delegates") or []):
        return False
    # The checkpoint itself must be signed by the delegate key.
    sig_ed = b64f(cs.get("sig_ed25519"), ED25519_SIG_LEN)
    if sig_ed is None or not ed25519_verify(delegate_ed_pub, sig_ed, cp_msg):
        return False
    return True

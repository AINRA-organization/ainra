# SPDX-License-Identifier: Apache-2.0 OR MIT
"""AINRA Link (D-078): who stands behind a key an agent already has, and whether that has been revoked.

A gate that has ALREADY verified a request's Ed25519 signature asks the question this module answers: which
accountable operator does this key act for, and is the link, or the operator, revoked? It attributes a genuine
request; it never makes one genuine.

Written from D-078 and the frozen order of ``ainra_core::link::verify_link``, independently of the TypeScript
SDK, and held to ``vectors/v1-link`` in ``make diff``. No I/O, no clock: the caller supplies ``now`` and every
artefact, and the trusted inputs come from a dual-root-signed directory (:meth:`Verifier.from_directory`).

Two kinds of link (D-110). A ``jwk`` link is for a key that signs requests. An ``issuer`` link is for a key that signs
tokens naming other agents, and carries the one issuer name (``iss``) it signs as. The key consents to one kind, and a
link presented for the other use is refused. An issuer link says who answers for the issuer; it does not say the key
belongs to that issuer (a gate learns that from the keys the issuer publishes, and finds the link by the key, never by
the name), and it says nothing about the agent a token names.
"""

from __future__ import annotations

import json
import zlib

from . import reasons as R
from ._b64 import decode as b64d
from ._b64 import encode as b64e
from ._canon import CanonError, canon_bytes
from ._crypto import (ED25519_SIG_LEN, MLDSA65_SIG_LEN, RSA_EXPONENT, RSA_MAX_BITS, RSA_MIN_BITS, ed25519_verify,
                      es256_verify, es256k_verify, mldsa65_verify, p256_point, rsa_spki_modulus, rsa_verify,
                      secp256k1_point, sha256)
from ._merkle import leaf_hash, root_from_inclusion
from .verify import (FRESHNESS, MAX_CAPABILITIES, MAX_STATUS_BITS, _decode_proof, _verify_delegate_checkpoint,
                     pinned_head_holds, pinned_status_holds)

LINK_V = "ainra-link-1"
LINK_POP_PURPOSE = "ainra-link-pop-1"
#: D-110: what an issuer key signs over. Not LINK_POP_PURPOSE: agreeing to be linked as itself is not agreeing to
#: answer for every token it signs, and the reverse.
ISSUER_LINK_POP_PURPOSE = "ainra-issuer-link-pop-1"
#: Longest issuer name a link may carry, in bytes.
MAX_ISSUER_LEN = 255
_TOP = frozenset(("v", "registrar", "passport", "subject", "scope", "nbf", "exp", "status", "passport_status",
                  "pop", "log"))
_SUBJECT = frozenset(("kind", "alg", "thumbprint"))
_SUBJECT_ISSUER = _SUBJECT | {"iss"}
_STATUSREF = frozenset(("uri", "idx"))
_LOG = frozenset(("leaf",))
#: The name grammar as the core states it (name.rs): 1–63 of a-z 0-9 '-', not starting or ending with '-'.
_MAX_LABEL = 63


class _Reject(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _u64(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 2**64


def _exact(obj: object, fields: frozenset) -> dict:
    """deny_unknown_fields + every field required — what serde does on the Rust side."""
    if not isinstance(obj, dict) or set(obj) != fields:
        raise _Reject(R.SCHEMA_VIOLATION)
    return obj


def _str(v: object) -> str:
    if not isinstance(v, str):
        raise _Reject(R.SCHEMA_VIOLATION)
    return v


def issuer_name_ok(iss: object) -> bool:
    """An issuer name a link may carry: 1 to 255 bytes of visible ASCII (0x21 to 0x7E). No space, no control
    character, nothing outside ASCII, so two names that look the same are the same bytes."""
    return isinstance(iss, str) and 0 < len(iss) <= MAX_ISSUER_LEN and all(0x21 <= ord(ch) <= 0x7E for ch in iss)


def _label(s: str) -> bool:
    return (0 < len(s) <= _MAX_LABEL and all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in s)
            and not s.startswith("-") and not s.endswith("-"))


def _version(s: str) -> bool:
    parts = s.split(".")
    return 1 <= len(parts) <= 3 and all(p.isascii() and p.isdigit() and (p == "0" or p[0] != "0") for p in parts)


def _passport_name(s: str) -> tuple[str, str] | None:
    """``ainra:{registrar}:{operator}:{lineage}@{version}`` → (registrar, operator), or None."""
    if not s.startswith("ainra:") or "@" not in s:
        return None
    body, _, version = s[len("ainra:"):].rpartition("@")
    parts = body.split(":")
    if len(parts) != 3 or not all(_label(p) for p in parts) or not _version(version):
        return None
    return parts[0], parts[1]


def _parse_checked(raw: bytes) -> dict:
    """The link schema gate, in ``LinkClaims::parse_checked``'s order."""
    try:
        o = json.loads(raw.decode("utf-8"))
    except Exception:
        raise _Reject(R.SCHEMA_VIOLATION) from None
    _exact(o, _TOP)
    # `iss` is the one optional member (D-110): with it the subject has four fields, without it three.
    subject = o["subject"]
    subject = _exact(subject, _SUBJECT_ISSUER if isinstance(subject, dict) and "iss" in subject else _SUBJECT)
    iss = subject.get("iss")
    if "iss" in subject:
        _str(iss)  # present, it is a string: null is not the canonical bytes of any link
    status = _exact(o["status"], _STATUSREF)
    pstatus = _exact(o["passport_status"], _STATUSREF)
    log = _exact(o["log"], _LOG)
    for v in (o["v"], o["registrar"], o["passport"], o["pop"], subject["kind"], subject["alg"],
              subject["thumbprint"], status["uri"], pstatus["uri"], log["leaf"]):
        _str(v)
    if not isinstance(o["scope"], list) or not all(isinstance(s, str) for s in o["scope"]):
        raise _Reject(R.SCHEMA_VIOLATION)
    if not all(_u64(x) for x in (o["nbf"], o["exp"], status["idx"], pstatus["idx"])):
        raise _Reject(R.SCHEMA_VIOLATION)
    # The signed bytes must already be canonical (D-029).
    try:
        if canon_bytes(o) != raw:
            raise _Reject(R.SCHEMA_VIOLATION)
    except CanonError:
        raise _Reject(R.SCHEMA_VIOLATION) from None
    rsa = subject["alg"] in ("RS256", "PS256")
    if o["v"] != LINK_V or not (rsa or subject["alg"] in ("Ed25519", "ES256K", "ES256")):
        raise _Reject(R.SCHEMA_VIOLATION)
    # A `jwk` link names no issuer; an `issuer` link names exactly one, well-formed (D-110).
    if not ((subject["kind"] == "jwk" and "iss" not in subject)
            or (subject["kind"] == "issuer" and issuer_name_ok(iss))):
        raise _Reject(R.SCHEMA_VIOLATION)
    tp, pop, leaf = b64d(subject["thumbprint"]), b64d(o["pop"]), b64d(log["leaf"])
    # The consent: 64 bytes for Ed25519 and the ECDSA algorithms; for RSA as long as a 2048- to 4096-bit modulus (its
    # exact length is checked against the key at the consent step, D-112).
    pop_ok = pop is not None and ((RSA_MIN_BITS // 8 <= len(pop) <= RSA_MAX_BITS // 8) if rsa else len(pop) == 64)
    if tp is None or len(tp) != 32 or not pop_ok or leaf is None or len(leaf) != 32:
        raise _Reject(R.SCHEMA_VIOLATION)
    if len(o["scope"]) > MAX_CAPABILITIES or any(not s or len(s.encode("utf-8")) > 128 for s in o["scope"]):
        raise _Reject(R.SCHEMA_VIOLATION)
    # Both bits live in the one list the registrar signs.
    if status["uri"] != pstatus["uri"] or status["idx"] == pstatus["idx"]:
        raise _Reject(R.SCHEMA_VIOLATION)
    if o["nbf"] >= o["exp"]:
        raise _Reject(R.SCHEMA_VIOLATION)
    name = _passport_name(o["passport"])
    if name is None:
        raise _Reject(R.NAME_MALFORMED)
    # A registrar links only passports it issued itself.
    if name[0] != o["registrar"]:
        raise _Reject(R.SCHEMA_VIOLATION)
    o["_operator"], o["_pop"], o["_leaf"] = name[1], pop, leaf
    return o


def jwk_thumbprint_es256k(pk: bytes) -> str | None:
    """RFC 7638 thumbprint of a secp256k1 key given as a 33-byte compressed point (D-082):
    base64url(SHA-256(``{"crv":"secp256k1","kty":"EC","x":"…","y":"…"}``)). None if it is not a point on the curve."""
    p = secp256k1_point(pk)
    if p is None:
        return None
    return b64e(sha256(canon_bytes({"crv": "secp256k1", "kty": "EC", "x": b64e(p[0]), "y": b64e(p[1])})))


def jwk_thumbprint_es256(pk: bytes) -> str | None:
    """RFC 7638 thumbprint of a P-256 key given as a 65-byte uncompressed point (D-108):
    base64url(SHA-256(``{"crv":"P-256","kty":"EC","x":"…","y":"…"}``)). None if it is not a point on the curve."""
    p = p256_point(pk)
    if p is None:
        return None
    return b64e(sha256(canon_bytes({"crv": "P-256", "kty": "EC", "x": b64e(p[0]), "y": b64e(p[1])})))


def jwk_thumbprint_rsa(pk: bytes) -> str | None:
    """RFC 7638 thumbprint of an RSA key given as its canonical DER SubjectPublicKeyInfo (D-112):
    base64url(SHA-256(``{"e":"AQAB","kty":"RSA","n":"…"}``)). None for anything that is not such a key."""
    n = rsa_spki_modulus(pk)
    if n is None:
        return None
    return b64e(sha256(canon_bytes({"e": b64e(RSA_EXPONENT), "kty": "RSA", "n": b64e(n)})))


def presented_key_thumbprint(pk: bytes) -> str | None:
    """The RFC 7638 thumbprint of a key a gate has verified, by length: 32 bytes Ed25519, 33 a compressed secp256k1
    point (ES256K, D-082), 65 an uncompressed P-256 point (ES256, D-108), anything longer an RSA key as its canonical
    DER SubjectPublicKeyInfo (D-112). None for anything else — a gate refuses that key (``sig_invalid``)."""
    if len(pk) == 32:
        return jwk_thumbprint_ed25519(pk)
    if len(pk) == 33:
        return jwk_thumbprint_es256k(pk)
    if len(pk) == 65:
        return jwk_thumbprint_es256(pk)
    if len(pk) > 65:
        return jwk_thumbprint_rsa(pk)
    return None


def presented_key_alg(pk: bytes) -> str | None:
    """Which Link algorithm a presented key belongs to, by length: 32 bytes is an Ed25519 key, 33 a compressed
    secp256k1 point, 65 an uncompressed P-256 point. None for anything else, and for 65 bytes that are not a point on
    P-256: no other 65-byte string is a key (an uncompressed secp256k1 point is malformed, vector l42)."""
    if len(pk) == 32:
        return "Ed25519"
    if len(pk) == 33:
        return "ES256K"
    if len(pk) == 65 and p256_point(pk) is not None:
        return "ES256"
    if len(pk) > 65 and rsa_spki_modulus(pk) is not None:
        return "RSA"
    return None


_presented_alg = presented_key_alg


def jwk_thumbprint_ed25519(pk: bytes) -> str:
    """RFC 7638 thumbprint of an Ed25519 key: base64url(SHA-256(``{"crv":"Ed25519","kty":"OKP","x":"…"}``))."""
    return b64e(sha256(canon_bytes({"crv": "Ed25519", "kty": "OKP", "x": b64e(pk)})))


def pop_signing_bytes(registrar: str, passport: str, thumbprint: str, nbf: int) -> bytes:
    """What the linked key signs to consent to a link (D-078). Frozen."""
    return canon_bytes({"purpose": LINK_POP_PURPOSE, "registrar": registrar, "passport": passport,
                        "thumbprint": thumbprint, "nbf": nbf})


def issuer_pop_signing_bytes(registrar: str, passport: str, thumbprint: str, iss: str, nbf: int) -> bytes:
    """What an issuer key signs to consent to an issuer link (D-110). Frozen. It names the issuer, so a consent given
    for one name is not a consent for another."""
    return canon_bytes({"purpose": ISSUER_LINK_POP_PURPOSE, "registrar": registrar, "passport": passport,
                        "thumbprint": thumbprint, "iss": iss, "nbf": nbf})


def _authenticate_publication(info: dict, claimed_uri: str, link: dict) -> bool:
    """The status publication must be the one the registrar signed (D-020), bound three ways by URI. ``True`` when it is
    instead the one the root pinned (D-130): that one has no age of its own."""
    if not info.get("status_ed25519") or not info.get("status_mldsa65"):
        raise _Reject(R.STALE_STATUS)
    pinned = pinned_status_holds(info, claimed_uri, link)
    if pinned is True:
        return True
    if pinned is not False:
        raise _Reject(pinned)
    uri, sig_ed, sig_ml = link.get("status_uri"), link.get("status_sig_ed25519"), link.get("status_sig_mldsa65")
    if not isinstance(uri, str) or not isinstance(sig_ed, str) or not isinstance(sig_ml, str):
        raise _Reject(R.STALE_STATUS)
    if uri != info.get("status_uri") or claimed_uri != info.get("status_uri"):
        raise _Reject(R.STALE_STATUS)
    ed, ml = b64d(sig_ed), b64d(sig_ml)
    pub_ed, pub_ml = b64d(info["status_ed25519"]), b64d(info["status_mldsa65"])
    if None in (ed, ml, pub_ed, pub_ml) or len(ed) != ED25519_SIG_LEN or len(pub_ed) != 32:
        raise _Reject(R.STALE_STATUS)
    try:
        msg = canon_bytes({"bit_len": link.get("status_len"), "issued_at": link.get("status_issued_at"),
                           "status_list": link.get("status_list"), "uri": uri})
    except CanonError:
        raise _Reject(R.STALE_STATUS) from None
    if not ed25519_verify(pub_ed, ed, msg) or not mldsa65_verify(pub_ml, ml, msg):
        raise _Reject(R.STALE_STATUS)
    return False


def _unpack_status(link: dict) -> tuple[bytes, int]:
    """Decompress an AUTHENTICATED list, bounded by what it declares. Unreadable is unavailable: ``stale_status``."""
    n, z = link.get("status_len"), b64d(link.get("status_list"))
    if not _u64(n) or n > MAX_STATUS_BITS or z is None:
        raise _Reject(R.STALE_STATUS)
    need = (n + 7) // 8
    try:
        d = zlib.decompressobj()
        bits = d.decompress(z, need + 8)
        if d.unconsumed_tail or not d.eof:
            raise _Reject(R.STALE_STATUS)
    except _Reject:
        raise
    except Exception:
        raise _Reject(R.STALE_STATUS) from None
    if len(bits) < need:
        raise _Reject(R.STALE_STATUS)
    return bits, n


def _bit(bits: bytes, n: int, idx: int) -> bool:
    """Fail closed: an index at or past the list's end reads revoked, as ``StatusList::status_of`` does."""
    return idx >= n or bool((bits[idx // 8] >> (idx % 8)) & 1)


def _verify(anchors: dict, revoked_delegates: list, link: dict, presented_key: bytes, now: int,
            freshness: str, capability: str | None, issuer: str | None = None) -> dict:
    if not isinstance(link, dict):
        raise _Reject(R.SCHEMA_VIOLATION)
    raw = b64d(link.get("claims"))
    if raw is None:
        raise _Reject(R.SCHEMA_VIOLATION)
    c = _parse_checked(raw)
    info = anchors.get(c["registrar"])
    if info is None:
        raise _Reject(R.UNKNOWN_REGISTRAR)
    by_root = _authenticate_publication(info, c["status"]["uri"], link)
    bits, n = _unpack_status(link)
    # Every remaining field decodes, or the link is malformed.
    rsig = link.get("registrar_sig")
    if not isinstance(rsig, dict):
        raise _Reject(R.SCHEMA_VIOLATION)
    sig_ed, sig_ml = b64d(rsig.get("ed25519")), b64d(rsig.get("mldsa65"))
    cp = link.get("checkpoint")
    if sig_ed is None or sig_ml is None or not isinstance(cp, dict):
        raise _Reject(R.SCHEMA_VIOLATION)
    cp_root = b64d(cp.get("root"))
    proof = _decode_proof(link.get("inclusion_proof"))
    cs = link.get("checkpoint_sig")
    if (cp_root is None or len(cp_root) != 32 or proof is None or not isinstance(cs, dict)
            or cs.get("mode") not in ("root", "delegate")
            or not all(_u64(link.get(k)) for k in ("leaf_index", "status_issued_at"))
            or not _u64(cp.get("size")) or not isinstance(cp.get("origin"), str)):
        raise _Reject(R.SCHEMA_VIOLATION)

    # window, exact
    if now < c["nbf"]:
        raise _Reject(R.NOT_YET_VALID)
    if now >= c["exp"]:
        raise _Reject(R.EXPIRED)
    # the registrar signed exactly these bytes, with both halves of its key
    if len(sig_ed) != ED25519_SIG_LEN or len(sig_ml) != MLDSA65_SIG_LEN:
        raise _Reject(R.ALG_DOWNGRADE)
    key = info.get("issuer_key") or {}
    if not ed25519_verify(b64d(key.get("ed25519")) or b"", sig_ed, raw) or not mldsa65_verify(
            b64d(key.get("mldsa65")) or b"", sig_ml, raw):
        raise _Reject(R.SIG_INVALID)
    # the key the gate verified is the linked key, and that key consented to this link
    # — same algorithm and thumbprint (by length: 32 bytes Ed25519, 33 a compressed secp256k1 point, D-082; 65 an
    # uncompressed P-256 point, D-108)
    tp, alg = c["subject"]["thumbprint"], presented_key_alg(presented_key)
    fits = alg == c["subject"]["alg"] or (alg == "RSA" and c["subject"]["alg"] in ("RS256", "PS256"))
    if alg is None or not fits or presented_key_thumbprint(presented_key) != tp:
        raise _Reject(R.SIG_INVALID)
    # …and it was used as the link says (D-110): a request's key for a `jwk` link; a token's issuer key, under
    # this issuer name, for an `issuer` link. The consent is over exactly that.
    named = c["subject"].get("iss")
    if named is None and issuer is None:
        consent = pop_signing_bytes(c["registrar"], c["passport"], tp, c["nbf"])
    elif named is not None and issuer is not None and named == issuer:
        consent = issuer_pop_signing_bytes(c["registrar"], c["passport"], tp, named, c["nbf"])
    else:
        raise _Reject(R.SIG_INVALID)
    if alg == "RSA":
        ok = rsa_verify(rsa_spki_modulus(presented_key) or b"", c["subject"]["alg"] == "PS256", consent, c["_pop"])
    else:
        ok = {"Ed25519": ed25519_verify, "ES256K": es256k_verify, "ES256": es256_verify}[alg](
            presented_key, c["_pop"], consent)
    if not ok:
        raise _Reject(R.SIG_INVALID)
    # scope
    if capability is not None and c["scope"] and capability not in c["scope"]:
        raise _Reject(R.CEILING_EXCEEDED)
    # status: fresh, then the link's own bit, then the operator's lineage
    age = 0 if by_root else now - link["status_issued_at"]
    if freshness not in FRESHNESS or age < 0 or age > FRESHNESS[freshness]:
        raise _Reject(R.STALE_STATUS)
    if _bit(bits, n, c["status"]["idx"]) or _bit(bits, n, c["passport_status"]["idx"]):
        raise _Reject(R.REVOKED)
    # logged before valid (D-111: a distrusted registrar with a pinned head is proven against that head and no other)
    pinned = pinned_head_holds(info, cp)
    if isinstance(pinned, str):
        raise _Reject(pinned)
    if not pinned:
        cp_msg = canon_bytes({"origin": cp["origin"], "root": cp["root"], "size": cp["size"]})
        log_root = b64d(info.get("log_root_key")) or b""
        if cs["mode"] == "root":
            from ._crypto import SLH_DSA_SHA2_128S_SIG_LEN, slh_dsa_sha2_128s_verify
            slh = b64d(cs.get("slh"))
            if slh is None or len(slh) != SLH_DSA_SHA2_128S_SIG_LEN or not slh_dsa_sha2_128s_verify(log_root, slh, cp_msg):
                raise _Reject(R.CHECKPOINT_INVALID)
        elif not _verify_delegate_checkpoint(cs, log_root, cp_msg, now, {"revoked_delegates": revoked_delegates}):
            raise _Reject(R.CHECKPOINT_INVALID)
    body = json.loads(raw.decode("utf-8"))
    del body["log"]
    if leaf_hash(canon_bytes(body)) != c["_leaf"]:
        raise _Reject(R.NOT_LOGGED)
    if root_from_inclusion(c["_leaf"], link["leaf_index"], cp["size"], proof) != cp_root:
        raise _Reject(R.NOT_LOGGED)
    cutoff = info.get("distrust_from_leaf")
    if cutoff is not None and link["leaf_index"] >= int(cutoff):
        raise _Reject(R.REGISTRAR_DISTRUSTED)
    who = {"registrar": c["registrar"], "operator": c["_operator"], "passport": c["passport"],
           "scope": list(c["scope"])}
    if named is not None:
        who["issuer"] = named
    return who


def link_from_index(index: dict, publication: dict, thumbprint: str) -> dict | None:
    """Assemble the link for one key from a registrar's link index (``GET /links``) and its signed status
    publication (``GET /status-list``). ``None`` means the key is not linked there. Assembling trusts nothing:
    :meth:`ainra.Verifier.verify_link` checks every part, so a mirror's copy is as good as the registrar's."""
    for e in index.get("links") or []:
        if isinstance(e, dict) and e.get("thumbprint") == thumbprint:
            return {
                "claims": e.get("claims"), "registrar_sig": e.get("registrar_sig"), "leaf_index": e.get("leaf_index"),
                "inclusion_proof": e.get("inclusion_proof"), "checkpoint": index.get("checkpoint"),
                "checkpoint_sig": index.get("checkpoint_sig"), "status_list": publication.get("status_list_b64"),
                "status_len": publication.get("bit_len"), "status_issued_at": publication.get("issued_at"),
                "status_uri": publication.get("uri"), "status_sig_ed25519": publication.get("sig_ed25519"),
                "status_sig_mldsa65": publication.get("sig_mldsa65"),
            }
    return None


def verify_link(anchors: dict, revoked_delegates: list, link: dict, presented_key: bytes, now: int,
                freshness: str = "F2", capability: str | None = None, issuer: str | None = None) -> dict:
    """``{"verdict": "valid", registrar, operator, passport, scope}`` (and ``issuer`` for an issuer link) or
    ``{"verdict": "invalid", "reason": …}``.

    ``issuer`` says how the gate used the key (D-110): ``None`` when the key signed the request; the issuer name
    when it signed a token instead (the token's ``iss``, already matched to the key from the issuer's own published
    keys). An empty string is a name, and no link carries it.

    ``anchors`` and ``revoked_delegates`` must come from an authenticated directory; use
    :meth:`ainra.Verifier.verify_link`, which supplies them. Never raises.
    """
    try:
        if issuer is not None and not isinstance(issuer, str):
            raise _Reject(R.SCHEMA_VIOLATION)
        return {"verdict": "valid", **_verify(anchors, revoked_delegates, link, presented_key, now, freshness,
                                              capability, issuer)}
    except _Reject as e:
        return {"verdict": "invalid", "reason": e.reason}
    except Exception:
        return {"verdict": "invalid", "reason": R.SCHEMA_VIOLATION}

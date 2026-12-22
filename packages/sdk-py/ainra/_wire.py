# SPDX-License-Identifier: Apache-2.0 OR MIT
"""What the wire is made of (D-133).

One table for every object somebody else wrote, typed as the core's serde structs type it. A gate asks it before
anything else, so code past it may read any member it names. The five members of a presentation that are the verifier's
own to choose (``now``, ``audience``, ``freshness``, ``revoked_delegates``, ``mandate_revocations``) are not in it: a gate
never looks at them, whatever they hold.

Two questions, asked at two moments, as in the core: is every member there and of its type (``bundle_ok``), and, once
the status is authenticated, does every encoded member decode (``bundle_decodes``).
"""

from __future__ import annotations

from ._b64 import decode as b64d
from ._b64 import decode_fixed as b64f


def text(x) -> bool:
    """Text JSON can carry: the core's parser refuses a lone surrogate."""
    if not isinstance(x, str):
        return False
    try:
        x.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def u64(x) -> bool:
    """``True`` is not a number, whatever Python says."""
    return isinstance(x, int) and not isinstance(x, bool) and 0 <= x < 2 ** 64


def texts(x) -> bool:
    return isinstance(x, list) and all(text(v) for v in x)


def many(kind):
    return lambda x: isinstance(x, list) and all(kind(v) for v in x)


def option(kind):
    """serde's ``Option``: missing (see ``obj``), null, or of its type."""
    return lambda x: x is None or kind(x)


def obj(need: dict, may: dict | None = None, closed: bool = False):
    """An object with every member of ``need``, and those of ``may`` missing or of their type. A member nobody named is
    ignored, or refused when ``closed`` (``deny_unknown_fields``)."""
    may = may or {}

    def fits(x) -> bool:
        return (isinstance(x, dict) and all(k in x and t(x[k]) for k, t in need.items())
                and all(k not in x or t(x[k]) for k, t in may.items())
                and (not closed or all(k in need or k in may for k in x)))
    return fits


_PAIR = obj({"ed25519": text, "mldsa65": text})
_CHECKPOINT = obj({"origin": text, "size": u64, "root": text})
_CERT = obj({"delegate_ed25519": text, "scopes": texts, "nbf": u64, "exp": u64, "sig_slh": text})
_CHECKPOINT_SIG = obj({"mode": text}, {"slh": option(text), "cert": option(_CERT), "sig_ed25519": option(text)})
_LOGGED = {"leaf_index": u64, "inclusion_proof": texts}
_PROVEN = {**_LOGGED, "checkpoint": _CHECKPOINT, "checkpoint_sig": _CHECKPOINT_SIG}
_STATUS = {"status_list": text, "status_len": u64, "status_issued_at": u64}
_STATUS_MAY = {"status_uri": option(text), "status_sig_ed25519": option(text), "status_sig_mldsa65": option(text)}
_POP = obj({"aud": text, "nonce": text, "ts": u64, "sig": _PAIR})
_INSTANCE = obj({"sub": text, "iid": text, "ikey": _PAIR, "nbf": u64, "exp": u64, "capabilities": texts, "aud": text,
                 "passport_leaf": text, "sig": _PAIR, "pop": _POP})
_PARTY = obj({"claims": text, "issuer_sig": _PAIR, **_LOGGED})
_HOP_PROOF = obj({"leaf_index": u64, "proof": texts})

bundle_ok = obj({"claims": text, "issuer_sig": _PAIR, "chain_keys": many(_PAIR), "hop_proofs": many(_HOP_PROOF),
                 **_PROVEN, **_STATUS},
                {"chain_parties": many(_PARTY), "instance": option(_INSTANCE), **_STATUS_MAY})
link_ok = obj({"claims": text, "registrar_sig": _PAIR, **_PROVEN, **_STATUS}, _STATUS_MAY)
receipt_ok = obj({"registrar": text, "statement": text, **_PROVEN})
directory_ok = obj({"epoch": u64, "issued_at": u64, "sig_root_ed25519": text, "sig_root_slh": text, "entries": many(obj(
    {k: text for k in ("registrar", "issuer_ed25519", "issuer_mldsa65", "log_root_slh", "status_uri")},
    {"status_ed25519": text, "status_mldsa65": text, "distrust_from_leaf": option(u64), "distrust_root": option(text),
     "distrust_status": option(text), "chains_bound_from_leaf": option(u64)}, closed=True))},
    {"revoked_delegates": texts}, closed=True)


def _key(k) -> bool:
    return b64f(k["ed25519"], 32) is not None and b64d(k["mldsa65"]) is not None


def _sig(s) -> bool:
    return b64d(s["ed25519"]) is not None and b64d(s["mldsa65"]) is not None


def _hashes(xs) -> bool:
    return all(b64f(x, 32) is not None for x in xs)


def proven_decodes(p: dict) -> bool:
    """The log evidence of anything logged: its proof, its checkpoint, and a signature in one of the two modes."""
    cs = p["checkpoint_sig"]
    if cs["mode"] == "root":
        signed = b64d(cs.get("slh") or "") is not None
    elif cs["mode"] == "delegate" and cs.get("cert") is not None:
        cert = cs["cert"]
        signed = (b64f(cert["delegate_ed25519"], 32) is not None and b64d(cert["sig_slh"]) is not None
                  and b64d(cs.get("sig_ed25519") or "") is not None)
    else:
        signed = False  # a mode this verifier does not know is refused, never read as one it does
    return signed and _hashes(p["inclusion_proof"]) and b64f(p["checkpoint"]["root"], 32) is not None


def bundle_decodes(p: dict) -> bool:
    """Every encoded member of a presentation that is ``bundle_ok``, except the claims and the status list, which have
    their own reasons and their own moment."""
    i = p.get("instance")
    return (_sig(p["issuer_sig"]) and all(_key(k) for k in p["chain_keys"]) and proven_decodes(p)
            and all(_hashes(h["proof"]) for h in p["hop_proofs"])
            and all(b64d(q["claims"]) is not None and _sig(q["issuer_sig"]) and _hashes(q["inclusion_proof"])
                    for q in p.get("chain_parties", []))
            and (i is None or (_key(i["ikey"]) and b64f(i["passport_leaf"], 32) is not None and _sig(i["sig"])
                               and _sig(i["pop"]["sig"]))))


def link_decodes(p: dict) -> bool:
    return _sig(p["registrar_sig"]) and proven_decodes(p)


def checkpoint_body(cp: dict) -> dict:
    """What a log signs of a checkpoint: three members, whatever else travels beside them."""
    return {"origin": cp["origin"], "root": cp["root"], "size": cp["size"]}

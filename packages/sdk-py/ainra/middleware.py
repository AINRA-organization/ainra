# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Framework-agnostic ASGI gate (mirrors the TypeScript ``ainraGate``).

Wrap any ASGI app (Starlette, FastAPI, Quart, …). Every gated request must carry
a valid AINRA passport or it is denied **403, fail closed** — the absence of a
passport is a deny, and any structural break is a deny, never a pass. On allow,
the request flows through and the response carries the M16 verdict event in
``x-ainra-verdict``; on deny, the 403 carries ``x-ainra-reason`` (the frozen
reason) and ``x-ainra-verdict``.

The bundle is read from the ``x-ainra-passport`` header (base64url of canonical
JSON, or raw JSON for local testing); if absent, from the JSON request body field
``ainra_passport``. Verification never needs the body, so the header form is
streaming-safe. No telemetry.
"""

from __future__ import annotations

import inspect
import json
import time

from . import _settings as S
from ._b64 import decode as b64d
from ._canon import CanonError
from .presentation import (
    POP_HEADER, PRIME_PATH, is_presentation_ref, join_presentation, presentation_ref, read_presented,
    split_presentation, verify_presentation,
)
from .stream import Streams, Watch, hold, share_source, watch_passport
from .verdict import Verdict
from .verifier import Verifier

HEADER = "x-ainra-passport"
BODY_FIELD = "ainra_passport"


def parse_bundle(value) -> dict | None:
    """A presentation as :func:`ainra.presentation.read_presented` reads it, or None when it is not an object."""
    if not isinstance(value, dict):
        try:
            value = read_presented(value)
        except Exception:
            return None
    return value if isinstance(value, dict) else None


def _fields(scope) -> dict[str, str]:
    """A request's headers by name. A field sent on several lines is ONE field, its lines joined by ", " (RFC 9110 §5.3):
    the rule the Node and edge gates get from their HTTP layers, without which a request with ``x-ainra-passport`` twice
    was allowed here and refused there (D-072). The spaces and tabs around a value are not part of it, and not every
    server takes them off: uvicorn on httptools leaves those after it."""
    fields: dict[str, str] = {}
    for k, v in scope.get("headers", []):
        name, value = k.decode("latin1").lower(), v.decode("latin1").strip(" \t")
        fields[name] = f"{fields[name]}, {value}" if name in fields else value
    return fields


class PresentationStore:
    """Bundles sent once to ``PRIME_PATH`` (D-065) — bounded, idlest-first eviction, nothing outlives its expiry.
    Only bundles that verified when they arrived are stored, and every request re-verifies what it names."""

    def __init__(self, max_entries: int = 1024) -> None:
        self._max = S.whole_number("PresentationStore", "max_entries", max_entries, 1, "bundles") or 1024
        self._m: dict[str, tuple[dict, int]] = {}

    def get(self, ref: str, now: int):
        e = self._m.pop(ref, None)
        if e is None:
            return None
        if now >= e[1]:
            return None
        self._m[ref] = e          # most recently used last
        return e[0]

    def put(self, ref: str, stable: dict, expires: int) -> None:
        self._m.pop(ref, None)
        self._m[ref] = (stable, int(expires))
        while len(self._m) > self._max:
            self._m.pop(next(iter(self._m)))


def check_binding(scope, body: bytes, bundle: dict, now: int, seen=None) -> str | None:
    """D-062: is THIS request bound to the presentation? ``None`` if so, else the presentation reason.

    The signed-over view of an ASGI request: the method, the Host the client addressed, the path WITH its query as
    sent (``raw_path`` when the server provides it), every header, and the raw body. The instance credential's id and
    key come from the (already verified) bundle.
    """
    inst = bundle.get("instance")
    if not isinstance(inst, dict):
        return "presentation_unsigned"
    headers = [(k.decode("latin1").lower(), v.decode("latin1")) for k, v in scope.get("headers", [])]
    host = next((v for k, v in headers if k == "host"), "")
    raw = scope.get("raw_path")
    path = raw.decode("latin1") if isinstance(raw, (bytes, bytearray)) and raw else scope.get("path", "/")
    qs = scope.get("query_string", b"")
    if qs:
        path += "?" + (qs.decode("latin1") if isinstance(qs, (bytes, bytearray)) else str(qs))
    ik = inst.get("ikey") if isinstance(inst.get("ikey"), dict) else {}
    ed, ml = b64d(ik.get("ed25519")), b64d(ik.get("mldsa65"))
    if ed is None or ml is None or not isinstance(inst.get("iid"), str):
        return "presentation_sig_invalid"
    r = verify_presentation(method=scope.get("method", "GET"), authority=host, path=path, headers=headers,
                            body=body or None, iid=inst["iid"], ikey_ed25519=ed, ikey_mldsa65=ml, now=now, seen=seen)
    return None if r["ok"] else r["reason"]


class AinraGate:
    """ASGI3 middleware that denies any request without a VALID passport. A WebSocket handshake is a request: it is
    checked the same way, and refused before the app sees it (D-129).

    Options. The two limits at the end are on by default; everything else is off, and changes nothing until you ask for it:
      * ``require_signature`` — the REQUEST must be signed by the running copy's instance key (RFC 9421, D-062).
      * ``seen_nonce`` — ``callable(nonce) -> bool``; closes the replay window completely. Asked only after the
        signature verified.
      * ``store`` — a :class:`PresentationStore`; enables send-once (D-065): ``POST PRIME_PATH`` stores a verified
        bundle and answers ``201 {"ref"}``; a request naming an unknown ref is ``428 presentation_unknown``.
      * ``decisions`` — a :class:`ainra.decision.DecisionLog`; every decision about a named passport is recorded,
        signed and chained (D-079). The operator is recorded only on a valid decision; recording never changes the
        decision.
      * ``streams`` — a :class:`ainra.stream.Streams` with a ``source``: an answer still being sent is cut when its
        agent is switched off (D-128). Without it the gate decides once, when the request arrives. A cut is recorded
        in ``decisions`` like a refusal. ``scope["ainra"]["watch"]`` is the watch, for work the app does elsewhere.
      * ``max_body`` — the longest body the gate reads, in bytes (1 MiB). It reads one to find a passport that is not in
        the header, and with ``require_signature``. A longer one is refused with 413. ``max_prime`` (256 KiB) is the same
        for a bundle sent once.
    """

    def __init__(self, app, verifier: Verifier, now=None, *, require_signature: bool = False, seen_nonce=None,
                 store: PresentationStore | None = None, prime_path: str = PRIME_PATH, decisions=None,
                 streams: Streams | None = None, max_body: int = 1 << 20, max_prime: int = 1 << 18) -> None:
        where = "AinraGate"
        S.a_verifier(where, verifier, ("verify",))
        limit = S.whole_number(where, "max_body", max_body, 0, "bytes")
        self.max_body = (1 << 20) if limit is None else limit
        limit = S.whole_number(where, "max_prime", max_prime, 0, "bytes")
        self.max_prime = (1 << 18) if limit is None else limit
        if streams is not None and not isinstance(streams, Streams):
            raise ValueError(f"{where}: streams must be an ainra.stream.Streams. {S.given_as(streams)} was given.")
        if streams is not None and not callable(streams.source):
            raise ValueError("AinraGate: streams needs a source, to hear of a switch-off")
        self.streams = streams
        self._news = share_source(streams.source) if streams is not None else None
        self.app = app
        self.verifier = verifier
        self.require_signature = S.yes_no(where, "require_signature", require_signature)  # read once: every line below reads this
        self.seen_nonce = S.a_callable(where, "seen_nonce", seen_nonce)
        if self.seen_nonce is not None and not self.require_signature:
            raise ValueError(f"{where}: seen_nonce is given and require_signature is not True. A nonce is read only from a signed "
                             "request, so nothing would ever ask seen_nonce. Set require_signature=True, or take seen_nonce out.")
        self.store = S.with_calls(where, "store", store, ("get", "put"))
        if not (isinstance(prime_path, str) and prime_path.startswith("/")):
            raise ValueError(f'{where}: prime_path must be a path that begins with "/". {S.given_as(prime_path)} was given.')
        self.prime_path = prime_path
        self.decisions = S.with_calls(where, "decisions", decisions, ("record",))
        S.a_clock(where, now)
        # `now` may be an int (fixed clock, e.g. for tests) or a zero-arg callable.
        if now is None:
            self._now = lambda: int(time.time())
        elif callable(now):
            self._now = now
        else:
            self._now = lambda: int(now)
        S.clock_at_start(where, self._now)

    def _record(self, scope, headers, bundle, verdict, reason, now) -> None:
        _record_decision(self.decisions, scope, headers, bundle, verdict, reason, now)

    async def __call__(self, scope, receive, send):
        try:
            await self._gate(scope, receive, send)
        except _TooLarge:  # raised only while the gate itself reads, before the app is called
            await _respond(_refusal(scope, send), 413, {"error": "the body is too large", "reason": "schema_violation"},
                           [(b"x-ainra-reason", b"schema_violation")])

    async def _gate(self, scope, receive, send):
        if scope.get("type") == "lifespan":  # the server starting and stopping: no request, nobody to check
            await self.app(scope, receive, send)
            return
        refuse = _refusal(scope, send)

        headers = _fields(scope)
        now = self._now()
        if not S.is_clock(now):  # whatever the clock gave at the start: nothing can be checked against this, and nothing is
            if inspect.iscoroutine(now):
                now.close()
            await _deny(refuse, "schema_violation", b"{}")
            return
        body = b""

        # ── send once (D-065): verify in full, keep the stable part, answer with its digest ─────────────────────
        if self.store is not None and scope.get("method") == "POST" and scope.get("path") == self.prime_path:
            body, receive = await _buffer_body(scope, receive, self.max_prime)
            bundle = parse_bundle(body)
            if bundle is None:
                await _deny(refuse, "schema_violation", b"{}")
                return
            verdict = self.verifier.verify(bundle, now)
            ref = None
            if verdict.valid:
                try:
                    ref = presentation_ref(bundle)
                except CanonError:
                    # A member nobody reads may hold what has no canonical form (a fraction, half a surrogate pair). The
                    # passport is good, and there is no digest to name it by.
                    pass
            if ref is None:
                await _deny(refuse, verdict.reason or "schema_violation",
                            json.dumps(verdict.event(), separators=(",", ":")).encode("latin1"))
                return
            stable, _ = split_presentation(bundle)
            inst = bundle.get("instance")
            expires = inst["exp"] if isinstance(inst, dict) and isinstance(inst.get("exp"), int) else now + 300
            self.store.put(ref, stable, expires)
            await _respond(send, 201, {"ref": ref, "expires": expires}, [])
            return

        raw = headers.get(HEADER)
        if raw is None and scope["type"] == "http":
            # No header: the JSON body field, buffering and replaying the body. A header that is there is the presentation,
            # whatever it says, as at the Node gate.
            body, receive = await _buffer_body(scope, receive, self.max_body)
            sent = parse_bundle(body) if body else None
            raw = sent.get(BODY_FIELD) if sent is not None else None

        bundle = None
        if isinstance(raw, str) and is_presentation_ref(raw):
            stable = self.store.get(raw, now) if self.store is not None else None
            if stable is None:
                await _respond(refuse, 428, {"error": "send the presentation first", "reason": "presentation_unknown",
                                           "prime": self.prime_path},
                               [(b"x-ainra-reason", b"presentation_unknown"),
                                (b"link", f'<{self.prime_path}>; rel="ainra-prime"'.encode("latin1"))])
                return
            try:
                bundle = join_presentation(stable, read_presented(headers[POP_HEADER]) if POP_HEADER in headers else None)
            except Exception:
                pass  # a proof of possession nobody can read is no proof, whether the passport needs one or not
        elif raw is not None:
            bundle = parse_bundle(raw)

        if bundle is None:
            verdict = Verdict(False, "schema_violation")
        else:
            verdict = self.verifier.verify(bundle, now)

        event_header = json.dumps(verdict.event(), separators=(",", ":")).encode("latin1")

        if not verdict.valid:
            self._record(scope, headers, bundle, verdict, verdict.reason or "schema_violation", now)
            await _deny(refuse, verdict.reason or "schema_violation", event_header)
            return

        # The credential is good; bind it to THIS request before anything else sees it (D-062).
        if self.require_signature:
            if not body and scope["type"] == "http":
                body, receive = await _buffer_body(scope, receive, self.max_body)
            reason = check_binding(scope, body, bundle, now, self.seen_nonce)
            if reason is not None:
                self._record(scope, headers, bundle, verdict, reason, now)
                await _deny(refuse, reason, event_header)
                return

        self._record(scope, headers, bundle, verdict, None, now)

        scope = dict(scope)
        scope["ainra"] = {"event": verdict.event()}

        async def send_wrapper(message):
            if message["type"] in ("http.response.start", "websocket.accept", "websocket.http.response.start"):
                message = dict(message)
                message["headers"] = list(message.get("headers", [])) + [
                    (b"x-ainra-verdict", event_header)
                ]
            await send(message)

        if self.streams is None:
            await self.app(scope, receive, send_wrapper)
            return

        def on_cut(reason):
            self._record(scope, headers, bundle, verdict, reason, self._now())
            if self.streams.on_cut is not None:
                self.streams.on_cut(reason)

        watch = watch_passport(lambda: self.verifier, bundle, self._news, self._now, every=self.streams.every, on_cut=on_cut)
        scope["ainra"]["watch"] = watch
        await hold(self.app, scope, receive, send_wrapper, watch, lambda reason: _deny(
            refuse, reason, json.dumps({**verdict.event(), "status": "invalid", "reason": reason}, separators=(",", ":")).encode("latin1")))


def _record_decision(log, scope, headers, bundle, verdict, reason, now) -> None:
    """D-079: write one decision when the request named a passport. Never raises, never changes the decision."""
    if log is None:
        return
    try:
        from .decision import request_digest
        from ._crypto import sha256
        from ._b64 import encode as b64e

        sub = verdict.event().get("name")
        if not isinstance(sub, str) or not sub:
            return
        valid = reason is None and verdict.valid
        path = scope.get("path", "/")
        qs = scope.get("query_string") or b""
        if qs:
            path += "?" + qs.decode("latin1")
        rec = {
            "at": now, "kind": "passport", "subject": sub, "verdict": "valid" if valid else "invalid",
            "request": request_digest(scope.get("method", "GET"), headers.get("host", ""), path,
                                      headers.get("content-digest", "")),
        }
        if valid:
            rec["operator"] = sub.split(":")[2]
        else:
            rec["reason"] = reason or verdict.reason or "schema_violation"
        b = bundle if isinstance(bundle, dict) else {}
        if isinstance(b.get("status_uri"), str) and isinstance(b.get("status_issued_at"), int) \
                and isinstance(b.get("status_list"), str):
            rec["status"] = {"uri": b["status_uri"], "issued_at": b["status_issued_at"],
                             "list": b64e(sha256(b["status_list"].encode("utf-8")))}
        cp = b.get("checkpoint")
        if isinstance(cp, dict) and isinstance(cp.get("origin"), str) and isinstance(cp.get("size"), int) \
                and isinstance(cp.get("root"), str):
            rec["checkpoint"] = {"origin": cp["origin"], "size": cp["size"], "root": cp["root"]}
        log.record(rec)
    except Exception as e:  # a log that cannot be written is the operator's alarm, not the agent's refusal
        import sys
        print(f"ainra: decision not recorded: {e}", file=sys.stderr)


def _refusal(scope, send):
    """How this scope is refused: over HTTP as it is; over a WebSocket handshake with the same answer when the server
    can carry one, else closed before it is accepted, which a server turns into a bare 403."""
    if scope.get("type") == "http":
        return send
    if scope.get("type") != "websocket":
        raise NotImplementedError(f"ainra: a gate does not know the scope type {scope.get('type')!r}")
    answers = "websocket.http.response" in (scope.get("extensions") or {})

    async def refuse(message):
        if answers:
            await send({**message, "type": "websocket." + message["type"]})
        elif message["type"] == "http.response.start":
            reason = dict(message["headers"]).get(b"x-ainra-reason", b"").decode("latin1")
            await send({"type": "websocket.close", "code": 1008, "reason": reason})

    return refuse


class _TooLarge(Exception):
    """A body longer than this gate reads."""


async def _buffer_body(scope, receive, most: int):
    """Consume the request body, returning (bytes, a replaying receive). After the replay the app hears the server itself:
    an app that streams its answer listens for the client going away, and must not be told so while the client is there.
    Nobody has been checked yet, so a body longer than ``most`` is refused, and not kept while it comes (D-139)."""
    said = next((v for k, v in scope.get("headers") or [] if bytes(k).lower() == b"content-length"), b"")
    if said.isdigit() and int(said) > most:
        raise _TooLarge
    chunks, size, gone = [], 0, False
    more = True
    while more:
        message = await receive()
        gone = message["type"] != "http.request"  # the client left before its request was whole
        if not gone:
            chunks.append(message.get("body", b"") or b"")
            size += len(chunks[-1])
            if size > most:
                raise _TooLarge
        more = not gone and message.get("more_body", False)
    body = b"".join(chunks)
    delivered = False

    async def replay():
        nonlocal delivered
        if not delivered:
            delivered = True
            return {"type": "http.request", "body": body, "more_body": gone}
        return {"type": "http.disconnect"} if gone else await receive()

    return body, replay


async def _respond(send, status: int, payload: dict, extra_headers) -> None:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), *extra_headers]})
    await send({"type": "http.response.body", "body": body})


async def _deny(send, reason: str, event_header: bytes) -> None:
    body = json.dumps({"error": "forbidden", "reason": reason}, separators=(",", ":")).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": 403,
            "headers": [
                (b"content-type", b"application/json"),
                (b"x-ainra-reason", reason.encode("latin1")),
                (b"x-ainra-verdict", event_header),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class AinraLinkGate:
    """ASGI3 middleware in link mode (D-078): your own signature check verifies the request; AINRA says who stands
    behind the key. Requests whose key is linked to an accountable operator, and not revoked, pass with
    ``scope["ainra_link"]`` set; everything else gets 403 and a named reason, ``not_linked`` included.

    * ``verified_key(scope, headers) -> bytes | None`` — the key that verified THIS request, or None.
    * ``verified_token(scope, headers) -> (key, issuer) | None`` — in place of ``verified_key`` (pass it ``None``),
      for a request that carries a TOKEN (D-110): you verify the token the way you already do, against the keys its
      issuer publishes, and return the issuer key that verified it and the issuer name written in it (``iss``). A
      pass then means the ISSUER has an accountable operator and is not revoked (``scope["ainra_link"]["issuer"]``);
      it says nothing about the agent the token names. Take the key from the issuer, never from a link.
    * ``source() -> (index, status)`` — the registrar's link index and signed status publication (GET /links,
      GET /status-list); cache them as you like, inside the verifier's freshness class.
    * ``capability(scope) -> str | None`` — the capability the request exercises, if links may be narrowed.
    * ``decisions`` — a :class:`ainra.decision.DecisionLog`; link decisions are recorded, signed and chained.
    * ``streams`` — a :class:`ainra.stream.Streams`: an answer still being sent is cut when the agent behind the key is
      switched off (D-128). This gate's own ``source`` is asked again, in a thread.
    """

    def __init__(self, app, verifier: Verifier, verified_key, source, now=None, *, capability=None,
                 decisions=None, verified_token=None, streams: Streams | None = None) -> None:
        self.streams = streams
        self._news = share_source(lambda _: self.source()) if streams is not None else None
        if (verified_key is None) == (verified_token is None):
            raise ValueError("AinraLinkGate: give verified_key or verified_token, one of them")
        where = "AinraLinkGate"
        S.a_verifier(where, verifier, ("verify_link",))
        for name, value in (("verified_key", verified_key), ("verified_token", verified_token), ("source", source), ("capability", capability)):
            S.a_callable(where, name, value)
        if source is None:
            raise ValueError(f"{where}: source must be a function that returns the registrar's link index and its status publication. nothing was given.")
        S.with_calls(where, "decisions", decisions, ("record",))
        S.a_clock(where, now)
        if streams is not None and not isinstance(streams, Streams):
            raise ValueError(f"{where}: streams must be an ainra.stream.Streams. {S.given_as(streams)} was given.")
        if streams is not None and streams.source is not None:
            raise ValueError(f"{where}: streams must have no source of its own. This gate asks its own source again while an answer is "
                             "open, and the one in streams would never be asked. Take it out: Streams(every=...).")
        self.verified_token = verified_token
        self.app, self.verifier, self.verified_key, self.source = app, verifier, verified_key, source
        self.capability, self.decisions = capability, decisions
        self._now = (lambda: int(time.time())) if now is None else (now if callable(now) else (lambda: int(now)))
        S.clock_at_start("AinraLinkGate", self._now)

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "lifespan":  # the server starting and stopping: no request, nobody to check
            await self.app(scope, receive, send)
            return
        refuse = _refusal(scope, send)
        from .link import link_from_index, presented_key_thumbprint

        headers = _fields(scope)
        now = self._now()
        if not S.is_clock(now):  # as in the passport gate: no clock, no check
            if inspect.iscoroutine(now):
                now.close()
            await _deny_link(refuse, "schema_violation")
            return
        # issuer None: the key signed the request. A string: it signed a token naming this issuer (D-110).
        key, issuer = None, None
        try:
            if self.verified_token is not None:
                tok = self.verified_token(scope, headers)
                if (isinstance(tok, (tuple, list)) and len(tok) == 2 and isinstance(tok[0], (bytes, bytearray))
                        and isinstance(tok[1], str)):
                    key, issuer = tok[0], tok[1]
            else:
                key = self.verified_key(scope, headers)
        except Exception:
            key, issuer = None, None
        # A key of any Link algorithm: 32 bytes Ed25519, 33 a compressed secp256k1 point (D-082), 65 an
        # uncompressed P-256 point (D-108).
        tp = presented_key_thumbprint(bytes(key)) if isinstance(key, (bytes, bytearray)) else None
        link = cap = None
        if tp is None:
            result = {"verdict": "invalid", "reason": "sig_invalid"}
        else:
            try:
                index, status = self.source()
                link = link_from_index(index, status, tp)
            except Exception:
                link = None
            cap = self.capability(scope) if self.capability else None
            result = self.verifier.verify_link(link, bytes(key), now, cap, issuer) if link else \
                {"verdict": "invalid", "reason": "not_linked"}
        self._record(scope, headers, tp, result, now)
        if result["verdict"] == "valid":
            scope = dict(scope)
            scope["ainra_link"] = result
            if self.streams is None:
                await self.app(scope, receive, send)
                return
            watch = self._watch(scope, headers, tp, link, bytes(key), cap, issuer)
            scope["ainra_watch"] = watch
            await hold(self.app, scope, receive, send, watch, lambda reason: _deny_link(refuse, reason))
            return
        await _deny_link(refuse, result["reason"])

    def _watch(self, scope, headers, tp, link, key, cap, issuer) -> Watch:
        from .link import link_from_index

        held = link

        def judge(lk):
            v = self.verifier.verify_link(lk, key, self._now(), cap, issuer)
            return None if v["verdict"] == "valid" else v["reason"]

        async def news():
            nonlocal held
            index, status = await self._news("")
            lk = link_from_index(index, status, tp)
            why = judge(lk) if lk else None
            if why == "revoked":
                return why
            if not lk or why is not None or not lk["status_issued_at"] >= held["status_issued_at"]:
                return False  # no news: the last genuine link and list go on ageing
            held = lk
            return None

        def on_cut(reason):
            self._record(scope, headers, tp, {"verdict": "invalid", "reason": reason}, self._now())
            if self.streams.on_cut is not None:
                self.streams.on_cut(reason)

        return Watch(lambda: judge(held), news, self.streams.every, on_cut)

    def _record(self, scope, headers, tp, result, now) -> None:
        if self.decisions is None or tp is None:
            return
        try:
            from .decision import request_digest

            path = scope.get("path", "/")
            if scope.get("query_string"):
                path += "?" + scope["query_string"].decode("latin1")
            rec = {"at": now, "kind": "link", "subject": tp, "verdict": result["verdict"],
                   "request": request_digest(scope.get("method", "GET"), headers.get("host", ""), path,
                                             headers.get("content-digest", ""))}
            if result["verdict"] == "valid":
                rec.update(passport=result["passport"], operator=result["operator"])
            else:
                rec["reason"] = result["reason"]
            self.decisions.record(rec)
        except Exception as e:
            import sys
            print(f"ainra: decision not recorded: {e}", file=sys.stderr)


async def _deny_link(send, reason: str) -> None:
    body = json.dumps({"error": "forbidden", "reason": reason}, separators=(",", ":")).encode()
    await send({"type": "http.response.start", "status": 403,
                "headers": [(b"content-type", b"application/json"), (b"x-ainra-reason", reason.encode("latin1"))]})
    await send({"type": "http.response.body", "body": body})


async def _no_app(scope, receive, send):  # stands in while the settings are read
    return None


# Convenience alias mirroring the TS export name.
def ainra_gate(verifier: Verifier, now=None, **options):
    """Return an ASGI middleware factory: ``app -> AinraGate(app, verifier, **options)``."""
    AinraGate(_no_app, verifier, now=now, **options)  # made once here and thrown away: a wrong setting stops now

    def factory(app):
        return AinraGate(app, verifier, now=now, **options)

    return factory

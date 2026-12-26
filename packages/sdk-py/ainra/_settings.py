# SPDX-License-Identifier: Apache-2.0 OR MIT
"""A gate's and a verifier's settings, read once when they are made. Every later line reads the copy made here.

Each setting is read one time. A setting written the wrong way stops the start with a sentence that names the
setting, what was given and what is taken. Such a setting used to be taken without a word: ``unauthenticated_status="false"`` switched the check of the
status list off, ``require_signature="false"`` switched signatures on, a deny entry in capitals denied nobody, and
``max_body="1mb"`` failed at the first request with a body.

Left out, a setting has its default, and so does one given as ``None``, except a yes or a no: ``None`` is neither.
A clock is a number, at the start and at each request: one that gave ``nan`` left every check of time unanswered.
Nothing here reads a request.
"""

from __future__ import annotations

import inspect
import math

from ._name import _label_ok, _version_ok


def given_as(v) -> str:
    """What was given, for the sentence that refuses it."""
    if v is None:
        return "nothing"
    if isinstance(v, bool):
        return str(v)
    if isinstance(v, str):
        return f'"{v[:60]}{"…" if len(v) > 60 else ""}" (text)'
    if isinstance(v, (int, float)):
        return f"{v} (a number)"
    if callable(v):
        return "a function"
    return "a list" if isinstance(v, (list, tuple)) else f"a {type(v).__name__}"


def _stop(where: str, name: str, taken: str, v):
    raise ValueError(f"{where}: {name} must be {taken}. {given_as(v)} was given.")


def is_clock(now) -> bool:
    """A time a check can be held to: a finite number of seconds, 0 or more. A fraction is fine (``time.time()``)."""
    if isinstance(now, float):
        return math.isfinite(now) and now >= 0
    return isinstance(now, int) and not isinstance(now, bool) and now >= 0  # of any size: math.isfinite raises on a huge one


def clock_at_start(where: str, clock) -> None:
    """The gate's clock, asked once when the gate is made: it has to give a number then."""
    t = clock()
    if inspect.iscoroutine(t):
        t.close()  # an `async def` clock gives a coroutine: closed here, so that nobody is warned about it later
        t = "a coroutine"
        raise ValueError(f"{where}: now() must give the time in seconds, a number, as time.time() does. a coroutine was given back.")
    if not is_clock(t):
        raise ValueError(f"{where}: now() must give the time in seconds, a number, as time.time() does. {given_as(t)} was given back.")


def yes_no(where: str, name: str, v, otherwise: bool = False) -> bool:
    """A yes or a no: exactly ``True`` or ``False``. ``"true"``, ``1``, ``0``, ``""`` and ``None`` are none of them."""
    if v is not True and v is not False:
        _stop(where, name, "True or False", v)
    return v


def whole_number(where: str, name: str, v, minimum: int, what: str):
    """A limit: a whole number, ``minimum`` or more. Text, a fraction and ``True`` are none. ``None`` for none given."""
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, int) or v < minimum:
        _stop(where, name, f"a whole number of {what}, {minimum} or more", v)
    return v


def a_callable(where: str, name: str, v):
    if v is not None and not callable(v):
        _stop(where, name, "a function", v)
    return v


def with_calls(where: str, name: str, v, calls: tuple):
    """An object that has every method the gate will call on it."""
    if v is not None and (isinstance(v, type) or not all(callable(getattr(v, c, None)) for c in calls)):
        _stop(where, name, "an object with " + " and ".join(f"{c}()" for c in calls), v)
    return v


def a_verifier(where: str, v, calls: tuple) -> None:
    """The verifier a gate is given: an object with the methods the gate calls on it. ``Verifier.from_directory``
    answers ``None`` for a directory that does not verify against the roots; that, the class itself and an object of
    another kind failed at the first request, and now stop the start."""
    if v is None or isinstance(v, type) or not all(callable(getattr(v, c, None)) for c in calls):
        raise ValueError(f"{where}: the verifier must be a Verifier. {given_as(v)} was given. "
                         "Verifier.from_directory answers None when the directory does not verify against the roots.")


def freshness_class(where: str, v) -> str:
    f = "F2" if v is None else v
    if f not in ("F1", "F2", "F3") or not isinstance(f, str):
        _stop(where, "freshness", '"F1", "F2" or "F3"', f)
    return f


def _deny_entry_names_something(e: str) -> bool:
    """Can a deny entry name any passport at all, as ``deny_matches`` compares it: a registrar id, a lineage, an exact name?"""
    if ":" not in e:
        return _label_ok(e)
    name, at, version = e.partition("@")
    if at and not _version_ok(version):
        return False
    parts = name.split(":")
    return len(parts) == 4 and parts[0] == "ainra" and all(_label_ok(p) for p in parts[1:])


def policy_settings(where: str, policy) -> dict:
    """A gate's own policy as it is used: its two members, each of the right kind."""
    if policy is None:
        return {}
    if not isinstance(policy, dict):
        _stop(where, "policy", "a dict, {'deny': [...], 'max_directory_age_s': n}", policy)
    for name in policy:
        if name not in ("deny", "max_directory_age_s"):
            own = f' "{name}" is an argument of the verifier itself.' if name in ("freshness", "currency", "audience") else ""
            raise ValueError(f'{where}: "{name}" is no policy option. A policy knows: deny, max_directory_age_s.{own}')
    out = dict(policy)
    deny = policy.get("deny")
    if deny is not None:
        if not isinstance(deny, (list, tuple)):
            _stop(where, "policy['deny']", "a list of registrar ids, lineages or exact names", deny)
        for i, e in enumerate(deny):
            if not isinstance(e, str) or not _deny_entry_names_something(e):
                raise ValueError(
                    f"{where}: policy['deny'][{i}] is {given_as(e)}, and that can match no passport. An entry is a registrar "
                    "id (registrar-07), a lineage (ainra:registrar-07:acme:billing) or an exact name "
                    "(ainra:registrar-07:acme:billing@1.0.0), in lower case.")
        out["deny"] = list(deny)
    else:
        out.pop("deny", None)
    age = whole_number(where, "policy['max_directory_age_s']", policy.get("max_directory_age_s"), 0, "seconds")
    if age is None:
        out.pop("max_directory_age_s", None)
    return out


def verifier_settings(where: str, audience, freshness, currency, unauthenticated_status, policy):
    """The settings a verifier is made with: (audience, freshness, currency, unauthenticated_status, policy)."""
    if audience is not None and not isinstance(audience, str):
        _stop(where, "audience", "text, the address this service is known by", audience)
    if audience is not None and audience != "" and audience.strip() == "":
        _stop(where, "audience", "text, the address this service is known by, and not blank", audience)
    return (audience or "", freshness_class(where, freshness), yes_no(where, "currency", currency),
            yes_no(where, "unauthenticated_status", unauthenticated_status), policy_settings(where, policy))


def a_clock(where: str, now):
    """``now``: left out, a function, or a number of seconds for a fixed clock."""
    if now is not None and not callable(now) and not is_clock(now):
        _stop(where, "now", "a function, or a number of seconds", now)
    return now

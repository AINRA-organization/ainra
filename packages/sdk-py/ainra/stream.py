# SPDX-License-Identifier: Apache-2.0 OR MIT
"""An answer that is still open when its agent is switched off (D-128; mirrors ``stream.ts``).

A gate decides when a request arrives. A streamed answer can stay open for hours after that, and a passport revoked in
the meantime was not looked at again. A watch looks again for as long as the answer is open, and cuts it.

What a watch trusts is what the gate trusts. A fresh status list is authenticated by the same ``Verifier`` as the one
the request carried, so a source can be a mirror, or lie: it can withhold news, and then the answer is cut when the
last genuine list ages out of the verifier's freshness class. It can never keep an answer open longer than that.
"""

from __future__ import annotations

import asyncio
import contextvars
import inspect
import random
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

STREAM_EVERY_S = 10.0
_THREADS_MAX = 64  # threads that wait for sources that block, for all lists of one gate
_WAITING_MAX = 3  # a source that never answers is asked again, but only this many questions stay open


class StreamCut(Exception):
    """Raised out of the ASGI app when an open answer is cut. The server then drops the connection without ending the
    answer, which is the point: a client must not take half an answer for a whole one."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"ainra: stream cut: {reason}")
        self.reason = reason


@dataclass(frozen=True)
class Streams:
    """Ask a gate to cut open answers.

    * ``source(uri)`` fetches the newest status publication for that list (``GET /status-list``; a verifier in currency
      mode also needs ``fresh_head`` and ``status_delegate_cert``). A plain function runs in a thread, so it may block;
      a coroutine function is awaited. In link mode leave it out: the gate's own ``source`` is asked again.
    * ``every`` is how often to look, in seconds.
    * ``on_cut(reason)`` is called once when an answer is cut.
    """

    source: Callable[[str], Any] | None = None
    every: float = STREAM_EVERY_S
    on_cut: Callable[[str], Any] | None = None

    def __post_init__(self) -> None:
        if isinstance(self.every, bool) or not (isinstance(self.every, (int, float)) and 0 < self.every < float("inf")):
            raise ValueError("ainra: every must be a positive number of seconds")
        for name in ("source", "on_cut"):
            if getattr(self, name) is not None and not callable(getattr(self, name)):
                raise ValueError(f"Streams: {name} must be a function. {type(getattr(self, name)).__name__} was given.")


class Watch:
    """One open answer. ``held()`` judges what is known now, ``await news()`` asks for more. Both answer with a reason
    to cut, or ``None`` for "good, judged just now"; ``news`` may also answer ``False``, for nothing learnt. An error in
    ``news`` is nothing learnt; an error in ``held`` cuts."""

    def __init__(self, held, news, every: float = STREAM_EVERY_S, on_cut=None) -> None:
        self.reason: str | None = None
        self._held, self._news, self._every, self._on_cut = held, news, every, on_cut
        self._stopped = False
        self._over = asyncio.Event()
        self._looked = time.monotonic()  # a clock set back must not postpone the next look
        self._asking: list[asyncio.Task] = []

    def _cut(self, reason: str) -> None:
        if self.reason is not None or self._stopped:
            return
        self.reason = reason
        self._over.set()
        if self._on_cut is not None:
            try:
                self._on_cut(reason)
            except Exception as e:
                print(f"ainra: on_cut failed: {e}", file=sys.stderr)

    def _look_at_held(self) -> None:
        try:
            reason = self._held()
        except Exception:
            reason = "schema_violation"  # a judge that breaks does not keep an answer open
        self._looked = time.monotonic()
        if reason is not None:
            self._cut(reason)

    def check(self) -> bool:
        """May the next piece go out? Looks first if the last look is older than ``every``: a process that was asleep,
        or too busy to run its timers, does not send on an old decision."""
        if self.reason is None and not self._stopped and time.monotonic() - self._looked > self._every:
            self._look_at_held()
        return self.reason is None

    def stop(self) -> None:
        """The answer ended by itself: stop looking."""
        self._stopped = True
        self._over.set()

    async def _ask(self):
        try:
            r = await self._news()
        except Exception:
            return False
        if isinstance(r, str):
            self._cut(r)
        elif r is None:
            self._looked = time.monotonic()
        return r

    async def run(self) -> None:
        """Look again and again. Returns when the answer was cut or has ended."""
        try:
            while not self._over.is_set():
                try:  # answers opened together do not all look together
                    await asyncio.wait_for(self._over.wait(), self._every * (0.8 + 0.2 * random.random()))
                    return
                except asyncio.TimeoutError:
                    pass
                # The news may be slow, or never come. It is given one period; what is held is judged either way, and
                # news that comes late still counts when it comes.
                self._asking = [t for t in self._asking if not t.done()]
                while len(self._asking) >= _WAITING_MAX:
                    self._asking.pop(0).cancel()
                news = asyncio.ensure_future(self._ask())
                self._asking.append(news)
                over = asyncio.ensure_future(self._over.wait())
                try:
                    await asyncio.wait({news, over}, timeout=self._every, return_when=asyncio.FIRST_COMPLETED)
                finally:
                    over.cancel()
                if not self._over.is_set() and (not news.done() or news.result() is False):
                    self._look_at_held()
        finally:
            for t in self._asking:
                t.cancel()


def share_source(source, for_s: float = 1.0):
    """Ask one source at most once a second for each list, however many answers are open."""
    asked: dict = {}

    out: dict = {}  # uri -> the threads that ask for it; nobody can stop one

    async def fetch(uri):
        if inspect.iscoroutinefunction(source):
            return await source(uri)
        for k in [k for k, ts in out.items() if not any(t.is_alive() for t in ts)]:
            del out[k]
        mine = [t for t in out.get(uri, []) if t.is_alive()]
        if len(mine) >= _WAITING_MAX or sum(map(len, out.values())) >= _THREADS_MAX:
            raise TimeoutError("ainra: the source has not answered the last questions")
        loop, said, ctx = asyncio.get_running_loop(), asyncio.get_running_loop().create_future(), contextvars.copy_context()

        def tell(answer, error):
            if not said.done():
                said.set_result(answer) if error is None else said.set_exception(error)

        def ask_it():
            answer = error = None
            try:
                answer = ctx.run(source, uri)
            except Exception as e:
                error = RuntimeError(f"ainra: the source failed: {e!r}")
            try:
                loop.call_soon_threadsafe(tell, answer, error)
            except RuntimeError:
                pass  # the loop is gone, and nobody waits

        # A thread of its own: the pool behind `asyncio.to_thread` belongs to the whole process, name lookups included.
        t = threading.Thread(target=ask_it, name="ainra-source", daemon=True)
        out[uri] = [*mine, t]
        t.start()
        r = await said
        return await r if inspect.isawaitable(r) else r

    async def ask(uri):
        t, loop = time.monotonic(), asyncio.get_running_loop()
        for k in [k for k, (at, on, _) in asked.items() if t - at > for_s or on is not loop]:
            del asked[k]
        if uri not in asked:
            task = asyncio.ensure_future(fetch(uri))
            task.add_done_callback(lambda f: f.cancelled() or f.exception())  # each answer handles it
            asked[uri] = (t, loop, task)
        return await asyncio.shield(asked[uri][2])  # one answer that stops waiting does not cancel it for the others

    return ask


def watch_passport(verifier, bundle: dict, source, now, *, every: float = STREAM_EVERY_S, on_cut=None) -> Watch:
    """Watch a passport while something it was accepted for is open. ``verifier`` is a :class:`Verifier`, or a function
    returning the current one when it is replaced on a directory refresh. ``await watch.run()`` does the looking."""
    current = verifier if callable(verifier) else (lambda: verifier)
    # The running copy's proof was made for one request and is stale in seconds: the passport is judged by itself, and
    # the copy's credential still ends when it says it ends (ADR-019).
    instance = bundle.get("instance")
    exp = instance.get("exp") if isinstance(instance, dict) else None
    ends = float("inf") if instance is None else exp if isinstance(exp, int) and not isinstance(exp, bool) else 0
    held = {k: v for k, v in bundle.items() if k != "instance"}

    def judge(b: dict) -> str | None:
        t = now()
        if t >= ends:
            return "instance_expired"
        v = current().verify(b, t)
        return None if v.valid else v.reason or "schema_violation"

    async def news():
        nonlocal held
        p = await source(str(bundle.get("status_uri")))
        nxt = {**held, "status_uri": p["uri"], "status_list": p["status_list_b64"], "status_len": p["bit_len"],
               "status_issued_at": p["issued_at"], "status_sig_ed25519": p["sig_ed25519"],
               "status_sig_mldsa65": p["sig_mldsa65"],
               **{k: p[k] for k in ("fresh_head", "status_delegate_cert") if p.get(k) is not None}}
        r = judge(nxt)
        # `revoked` is only ever said of a list the registrar signed. Any other fault makes it no news, and the last
        # genuine list goes on ageing.
        if r == "revoked":
            return r
        if r is not None or not nxt["status_issued_at"] >= held["status_issued_at"]:
            return False
        held = nxt
        return None

    return Watch(lambda: judge(held), news, every, on_cut)


async def hold(app, scope, receive, send, watch: Watch, refuse) -> None:
    """Run an ASGI app with its answer tied to a watch. Cut before the answer began: ``await refuse(reason)``, a clean
    refusal. Cut after: the app is cancelled and :class:`StreamCut` leaves this gate, so the server drops the
    connection. An open WebSocket is closed with 1008 (policy violation) instead: its messages are whole, and a close
    with that code cannot be taken for a normal end."""
    began = finished = False

    async def held_send(message):
        nonlocal began, finished
        if not finished and not watch.check():
            raise StreamCut(watch.reason)
        kind = message["type"]
        if kind in ("http.response.start", "websocket.accept", "websocket.http.response.start"):
            began = True
        last = kind in ("http.response.pathsend", "websocket.close") or (
            kind in ("http.response.body", "websocket.http.response.body") and not message.get("more_body", False))
        await send(message)
        if last:  # whole: what the app does after it is its own business
            finished = True
            watch.stop()

    work = asyncio.ensure_future(app(scope, receive, held_send))
    looking = asyncio.ensure_future(watch.run())
    try:
        await asyncio.wait({work, looking}, return_when=asyncio.FIRST_COMPLETED)
        if watch.reason is None:
            await work
        if watch.reason is not None and not finished:
            work.cancel()
            await asyncio.wait({work}, timeout=1.0)  # let it put its tools away, but do not wait for it to agree
            if began and scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008, "reason": watch.reason})
                return
            if began:
                raise StreamCut(watch.reason)
            await refuse(watch.reason)
    finally:
        watch.stop()
        looking.cancel()
        if not work.done():
            work.cancel()
        work.add_done_callback(lambda f: f.cancelled() or f.exception())

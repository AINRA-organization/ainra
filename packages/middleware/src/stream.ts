// SPDX-License-Identifier: Apache-2.0 OR MIT
//! An answer that is still open when its agent is switched off (D-128).
//!
//! A gate decides when a request arrives. A streamed answer, a long poll or a socket can stay open for hours after
//! that, and a passport revoked in the meantime was not looked at again. A watch looks again, for as long as the
//! stream is open, and cuts it.
//!
//! What a watch trusts is what the gate trusts. A fresh status list is authenticated by the same `Verifier` as the one
//! the request carried, so a source can be a mirror, or lie: it can withhold news, and then the stream is cut when the
//! last genuine list ages out of the verifier's freshness class. It can never keep a stream open longer than that.

import type { HeldPassport, PresentedBundle, StatusFields, StatusPublication, Verifier } from "@ainra/sdk";

/** A registrar's status publication, as `GET /status-list` serves it. A `Verifier` in currency mode also needs the
 *  fresh head and its certificate (`GET /fresh-head`), bound to the same list. */
export type FreshStatus = StatusPublication & { fresh_head?: unknown; status_delegate_cert?: unknown };

export interface StreamOptions {
  /** Fetch the newest status publication for this status list. Called again and again while a stream is open. */
  source: (uri: string) => FreshStatus | Promise<FreshStatus>;
  /** How often to look again. Default 10 seconds. */
  everyMs?: number;
  /** Called once when a stream is cut, with the reason. */
  onCut?: (reason: string) => void;
}

export const STREAM_EVERY_MS = 10_000;

/** One open stream under watch. */
export interface Watch {
  /** Aborts when the stream must stop. Pass it on: to a model call, a database cursor, a socket. */
  readonly signal: AbortSignal;
  /** Why it was cut; undefined while it may go on. */
  readonly reason: string | undefined;
  /** May the next piece go out? Looks again first if the last look is older than `everyMs`, so a process that was
   *  asleep, or too busy to run its timers, does not send on an old decision. */
  check(): boolean;
  /** Look at what is held now, whatever the clock says; true while it may go on. */
  look(): boolean;
  /** The stream ended by itself: stop looking. */
  stop(): void;
}

/** The engine, for anything that can be judged again. `held()` judges what is known now, `news()` asks for more. Both
 *  answer with a reason to cut, or null for "good, judged just now"; `news` may also answer undefined, for nothing
 *  learnt. An error in `news` is nothing learnt. */
export function createWatch(o: {
  held: () => string | null;
  news: () => Promise<string | null | undefined>;
  everyMs?: number;
  onCut?: (reason: string) => void;
}): Watch {
  const every = o.everyMs ?? STREAM_EVERY_MS;
  if (!(Number.isFinite(every) && every > 0)) throw new Error("ainra: everyMs must be a positive number");
  const ctl = new AbortController();
  let reason: string | undefined;
  let stopped = false;
  let looked = performance.now(); // monotonic: a clock set back must not postpone the next look
  let timer: ReturnType<typeof setTimeout> | undefined;

  const cut = (r: string) => {
    if (reason !== undefined || stopped) return;
    reason = r;
    clearTimeout(timer);
    ctl.abort(new Error(`ainra: stream cut: ${r}`));
    try { o.onCut?.(r); } catch (e) { console.error(`ainra: onCut failed: ${(e as Error)?.message ?? e}`); }
  };
  const lookAtHeld = () => {
    let r: string | null;
    try { r = o.held(); } catch { r = "schema_violation"; } // a judge that breaks does not keep a stream open
    looked = performance.now();
    if (r !== null) cut(r);
  };
  const arm = () => {
    if (reason !== undefined || stopped) return;
    timer = setTimeout(look, every * (0.8 + 0.2 * Math.random())); // streams opened together do not all look together
    (timer as { unref?: () => void }).unref?.();
  };
  const look = () => {
    // The news may be slow, or never come. It is given one period; what is held is judged either way, and news that
    // comes late still counts when it comes.
    let waited: ReturnType<typeof setTimeout> | undefined;
    const late = new Promise<void>((res) => { waited = setTimeout(res, every); (waited as { unref?: () => void }).unref?.(); });
    const news = (async () => o.news())().then((r) => {
      if (typeof r === "string") cut(r);
      if (r === null) looked = performance.now();
      return r;
    }, () => undefined);
    void Promise.race([news, late]).then((r) => {
      clearTimeout(waited);
      if (r === undefined && reason === undefined && !stopped) lookAtHeld();
      arm();
    });
  };
  arm();
  return {
    signal: ctl.signal,
    get reason() { return reason; },
    check() {
      if (reason === undefined && !stopped && performance.now() - looked > every) lookAtHeld();
      return reason === undefined;
    },
    look() {
      if (reason === undefined && !stopped) lookAtHeld();
      return reason === undefined;
    },
    stop() { stopped = true; clearTimeout(timer); },
  };
}

/** One at a time, with a breath between: a full check is some 15 ms of arithmetic, and a thousand open streams meeting a
 *  new directory in the same instant must not stop the server for 15 seconds. */
let line: Promise<unknown> = Promise.resolve();
export function turn(): Promise<void> {
  const mine = line.then(() => undefined);
  line = mine.then(() => new Promise((r) => setImmediate(r)));
  return mine;
}

/** What a watch needs of a verifier. Pass a function when the gate replaces its verifier on a directory refresh, so
 *  that a registrar distrusted meanwhile cuts its open streams too. */
export type PassportJudge = Pick<Verifier, "hold">;

/** Watch a passport while something it was accepted for is open. `bundle` is the presentation the request came with. It
 *  is verified here once more, unless `held` hands over what `Verifier.hold` returned for it at the door; one that does
 *  not verify gives a watch that is already cut. */
export function watchPassport(
  verifier: PassportJudge | (() => PassportJudge),
  bundle: Record<string, unknown>,
  opts: StreamOptions & { now?: () => number; held?: HeldPassport; by?: PassportJudge },
): Watch {
  const clock = opts.now ?? (() => Math.floor(Date.now() / 1000));
  const current = () => (typeof verifier === "function" ? verifier() : verifier);
  // The running copy's proof is made per request and is stale seconds later, so the passport is judged by itself. The
  // copy's credential still ends when it says it ends (ADR-019, an hour at most): nothing outlives it.
  const instance = bundle.instance as { exp?: unknown } | undefined | null;
  const ends = instance == null ? Infinity : typeof instance.exp === "number" ? instance.exp : 0;
  const { status_uri, status_list, status_len, status_issued_at, status_sig_ed25519, status_sig_mldsa65, fresh_head, status_delegate_cert } = bundle as unknown as PresentedBundle;
  let held: StatusFields = { status_uri, status_list, status_len, status_issued_at, status_sig_ed25519, status_sig_mldsa65, fresh_head, status_delegate_cert };
  let by = opts.held && opts.by ? opts.by : current(); // the verifier that made `held`, when it is handed over
  let kept = opts.held;
  let refused: string | undefined;
  const take = (v: PassportJudge, status: StatusFields = held): string | null => {
    const h = v.hold({ ...bundle, ...status, instance: undefined } as unknown as PresentedBundle, clock());
    if (h.verdict !== "valid") return h.reason;
    by = v; kept = h.held; held = status;
    return null;
  };
  const fromSource = (p: FreshStatus): StatusFields => ({
    status_uri: p.uri, status_list: p.status_list_b64, status_len: p.bit_len, status_issued_at: p.issued_at,
    status_sig_ed25519: p.sig_ed25519, status_sig_mldsa65: p.sig_mldsa65,
    fresh_head: p.fresh_head ?? held.fresh_head, status_delegate_cert: p.status_delegate_cert ?? held.status_delegate_cert,
  } as StatusFields);
  if (!kept) { try { refused = take(by) ?? undefined; } catch { refused = "schema_violation"; } }
  const judge = (status: StatusFields): string | null => {
    const t = clock();
    if (refused !== undefined || !kept) return refused ?? "schema_violation";
    if (t >= ends) return "instance_expired";
    const r = kept.recheck(status, t);
    return r.verdict === "valid" ? null : r.reason;
  };
  let renewing: Promise<string | null> | undefined; // one full check at a time for this stream, however long the queue
  const watch = createWatch({
    everyMs: opts.everyMs,
    onCut: opts.onCut,
    held: () => judge(held),
    news: async () => {
      if (current() !== by) { // the directory was refreshed: the whole passport again, by the new one
        // On the newest list first: in currency mode the head held since the door may be too old for a full check.
        let fresh: StatusFields | undefined;
        // It gets one period: a registrar the new directory distrusts must not stay by never answering.
        let late: ReturnType<typeof setTimeout> | undefined;
        const enough = new Promise<never>((_, no) => { late = setTimeout(() => no(new Error("no answer")), opts.everyMs ?? STREAM_EVERY_MS); });
        try { fresh = fromSource(await Promise.race([(async () => opts.source(String(status_uri)))(), enough])); } catch { fresh = undefined; } finally { clearTimeout(late); }
        renewing ??= turn().then(() => {
          const v = current();
          if (fresh && fresh.status_issued_at >= held.status_issued_at) {
            const r = take(v, fresh);
            if (r === null || r === "revoked") return r;
          }
          return take(v);
        }).catch(() => "schema_violation").finally(() => { renewing = undefined; });
        const r = await renewing;
        if (r !== null) return r;
      }
      const next = fromSource(await opts.source(String(status_uri)));
      const r = judge(next);
      // `revoked` is only ever said of a list the registrar signed. Anything else wrong with the news makes it no news:
      // it is dropped, and the last genuine list goes on ageing.
      if (r === "revoked") return r;
      if (r !== null || !(next.status_issued_at >= held.status_issued_at)) return undefined;
      held = next;
      return null;
    },
  });
  if (refused !== undefined) watch.look();
  return watch;
}

/** Ask one source at most once a second for each list, however many streams are open. */
export function shareSource<T>(source: (uri: string) => T | Promise<T>, forMs = 1000): (uri: string) => Promise<T> {
  const asked = new Map<string, { at: number; answer: Promise<T> }>();
  return (uri) => {
    const t = performance.now();
    for (const [k, v] of asked) if (t - v.at > forMs) asked.delete(k);
    const known = asked.get(uri);
    if (known) return known.answer;
    const answer = (async () => source(uri))();
    answer.catch(() => undefined); // each stream handles it; nobody is left with an unhandled rejection
    asked.set(uri, { at: t, answer });
    return answer;
  };
}

interface NodeResponse {
  write: (...a: unknown[]) => boolean;
  end: (...a: unknown[]) => unknown;
  destroy: () => unknown;
  once: (event: string, f: () => void) => unknown;
}

/** Can this response be cut? Node's own and everything built on it (Express, Connect, HTTP/2) can. */
export function canHold(res: unknown): res is NodeResponse {
  const r = res as Partial<NodeResponse> | undefined;
  return !!r && [r.write, r.end, r.destroy, r.once].every((f) => typeof f === "function");
}

/** Tie a Node response to a watch. When it is cut the connection is dropped, never ended politely: a client must not
 *  take half an answer for a whole one. */
export function holdResponse(res: NodeResponse, watch: Watch): void {
  const write = res.write.bind(res), end = res.end.bind(res);
  watch.signal.addEventListener("abort", () => { res.destroy(); }, { once: true });
  res.write = (...a) => (watch.check() ? write(...a) : false);
  res.end = (...a) => (watch.check() ? end(...a) : res);
  res.once("close", () => watch.stop());
}

/** Tie a web stream to a watch: the same, for a `Response` body. The reader gets an error, never a quiet end. */
export function holdStream(body: ReadableStream<Uint8Array>, watch: Watch): ReadableStream<Uint8Array> {
  const reader = body.getReader();
  const why = () => watch.signal.reason ?? new Error("ainra: stream cut");
  return new ReadableStream<Uint8Array>({
    start(out) {
      watch.signal.addEventListener("abort", () => {
        try { out.error(why()); } catch { /* already closed */ }
        reader.cancel(why()).catch(() => undefined);
      }, { once: true });
    },
    async pull(out) {
      try {
        const { done, value } = await reader.read();
        if (!watch.check()) return; // cut: the listener above has told the reader
        if (done) { watch.stop(); out.close(); return; }
        out.enqueue(value);
      } catch (e) {
        watch.stop();
        if (watch.reason === undefined) out.error(e);
      }
    },
    cancel(r) { watch.stop(); return reader.cancel(r); },
  });
}

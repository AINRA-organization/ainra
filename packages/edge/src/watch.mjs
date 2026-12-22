// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// An answer that is still open when its agent is switched off (D-128): the same watch as @ainra/middleware's, on
// web-standard APIs only, because this package depends on nothing.

export const STREAM_EVERY_MS = 10_000;

/** Look again for as long as something is open. `held()` judges what is known now; `news()` asks for more. Both answer
 *  with a reason to cut, or null for "good, judged just now"; `news` may answer undefined, for nothing learnt. An error
 *  in `news` is nothing learnt; an error in `held` cuts. */
export function createWatch({ held, news, everyMs = STREAM_EVERY_MS, onCut }) {
  if (!(Number.isFinite(everyMs) && everyMs > 0)) throw new Error("@ainra/edge: everyMs must be a positive number");
  const ctl = new AbortController();
  let reason, stopped = false, timer, looked = performance.now();
  const after = (f, ms) => { const t = setTimeout(f, ms); t?.unref?.(); return t; };
  const cut = (r) => {
    if (reason !== undefined || stopped) return;
    reason = r;
    clearTimeout(timer);
    ctl.abort(new Error(`ainra: stream cut: ${r}`));
    try { onCut?.(r); } catch (e) { console.error(`@ainra/edge: onCut failed: ${e?.message ?? e}`); }
  };
  const lookAtHeld = () => {
    let r;
    try { r = held(); } catch { r = "schema_violation"; }
    looked = performance.now();
    if (r !== null) cut(r);
  };
  const arm = () => { if (reason === undefined && !stopped) timer = after(look, everyMs * (0.8 + 0.2 * Math.random())); };
  const look = () => {
    let waited;
    const late = new Promise((res) => { waited = after(res, everyMs); });
    const asked = (async () => news())().then((r) => {
      if (typeof r === "string") cut(r);
      if (r === null) looked = performance.now();
      return r;
    }, () => undefined);
    void Promise.race([asked, late]).then((r) => {
      clearTimeout(waited);
      if (r === undefined && reason === undefined && !stopped) lookAtHeld();
      arm();
    });
  };
  arm();
  return {
    signal: ctl.signal,
    get reason() { return reason; },
    /** May the next piece go out? Looks first if the last look is older than `everyMs`. */
    check() {
      if (reason === undefined && !stopped && performance.now() - looked > everyMs) lookAtHeld();
      return reason === undefined;
    },
    stop() { stopped = true; clearTimeout(timer); },
  };
}

/** Watch one accepted bundle. `judge(bundleJson, t)` is the gate's own full check of a passport by itself. */
export function watchBundle({ judge, bundle, source, everyMs, now, onCut }) {
  // The running copy's proof was made for one request and is stale in seconds: the passport is judged by itself, and
  // the copy's credential still ends when it says it ends (ADR-019).
  const { instance, ...passport } = bundle;
  const ends = instance == null ? Infinity : typeof instance.exp === "number" ? instance.exp : 0;
  let held = passport;
  const why = (b) => {
    const t = now();
    if (t >= ends) return "instance_expired";
    const e = judge(JSON.stringify(b), t);
    return e.status === "valid" ? null : e.reason ?? "schema_violation";
  };
  return createWatch({
    everyMs,
    held: () => why(held),
    news: async () => {
      const p = await source(String(passport.status_uri));
      const next = { ...held, status_uri: p.uri, status_list: p.status_list_b64, status_len: p.bit_len, status_issued_at: p.issued_at,
        status_sig_ed25519: p.sig_ed25519, status_sig_mldsa65: p.sig_mldsa65,
        ...(p.fresh_head !== undefined ? { fresh_head: p.fresh_head } : {}),
        ...(p.status_delegate_cert !== undefined ? { status_delegate_cert: p.status_delegate_cert } : {}) };
      const r = why(next);
      // `revoked` is only ever said of a list the registrar signed. Any other fault makes it no news, and the last
      // genuine list goes on ageing.
      if (r === "revoked") return r;
      if (r !== null || !(next.status_issued_at >= held.status_issued_at)) return undefined;
      held = next;
      return null;
    },
    onCut: (reason) => onCut?.(reason, held),
  });
}

/** Ask one source at most once a second for each list, however many streams are open. */
export function shareSource(source, forMs = 1000) {
  const asked = new Map();
  return (uri) => {
    const t = performance.now();
    for (const [k, v] of asked) if (t - v.at > forMs) asked.delete(k);
    const known = asked.get(uri);
    if (known) return known.answer;
    const answer = (async () => source(uri))();
    answer.catch(() => undefined);
    asked.set(uri, { at: t, answer });
    return answer;
  };
}

/** The response, tied to a watch. When it is cut the reader gets an error (workerd tells its client of a normal end all the
 *  same: see the README): a client must not take
 *  half an answer for a whole one. */
export function holdResponse(response, watch) {
  if (response.status === 101) return response; // a WebSocket: the caller closes it when `signal` aborts
  if (!response.body) { watch.stop(); return response; }
  const reader = response.body.getReader();
  const why = () => watch.signal.reason ?? new Error("ainra: stream cut");
  const body = new ReadableStream({
    start(out) {
      const stop = () => {
        try { out.error(why()); } catch { /* already closed */ }
        reader.cancel(why()).catch(() => undefined);
      };
      if (watch.signal.aborted) stop(); else watch.signal.addEventListener("abort", stop, { once: true });
    },
    async pull(out) {
      try {
        const { done, value } = await reader.read();
        if (!watch.check()) return; // cut: `stop` above has told the reader
        if (done) { watch.stop(); out.close(); return; }
        out.enqueue(value);
      } catch (e) {
        watch.stop();
        if (watch.reason === undefined) out.error(e);
      }
    },
    cancel(r) { watch.stop(); return reader.cancel(r); },
  });
  return new Response(body, response);
}

// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `@ainra/middleware` — the verifier wedge: a fail-closed gate that checks an AINRA passport presented on a
//! request and allows or denies it, in ~5 lines of integration. Pure over `@ainra/sdk`'s `Verifier`: no network,
//! no state, no telemetry — a request either carries a presentation bundle that verifies against the trusted
//! directory, or it is denied with a machine-readable reason.
//!
//! Two surfaces:
//!   * `ainraGate(verifier, opts)` → Connect/Express `(req, res, next)` middleware.
//!   * `checkRequest(verifier, bundle, opts)` → framework-agnostic `{ allow, reason?, verdict }` (edge/fetch).

import {
  Verifier, verdictEvent, serializeVerdictEvent, decodeInstance, verifyPresentation,
  isPresentationRef, readPresented, splitPresentation, joinPresentation, presentationRef, POP_HEADER, PRIME_PATH,
  bodyNotAtHand, decisionRequestDigest, linkFromIndex, presentedKeyThumbprint,
  type LinkIndex, type StatusPublication, type LinkVerdict,
  type PresentationBundle, type RequestBody, type HeldPassport, type Verdict, type VerdictEvent, type PresentationReason, type DecisionLog,
} from "@ainra/sdk";
import { createHash } from "node:crypto";
import { settingsOf, yesNo, wholeNumber, aPeriod, aFunction, someText, withFunctions, aVerifier, isClock, clockAtStart, knownNames } from "./settings.js";
import { watchPassport, createWatch, shareSource, holdResponse, canHold, turn, type StreamOptions, type Watch } from "./stream.js";

export {
  watchPassport, createWatch, shareSource, holdResponse, holdStream, STREAM_EVERY_MS,
  type StreamOptions, type FreshStatus, type Watch, type PassportJudge,
} from "./stream.js";

/** The verdict event as an HTTP header value (2026-11-12). The event's `name` comes from the presenter's own claims,
 *  also when the bundle is refused, and `serializeVerdictEvent` keeps non-ASCII as it is (it must byte-match the Rust
 *  emitter). A header cannot hold most of those characters: Node's `setHeader` throws on them, which turned a refusal
 *  into a 500 in a framework that catches, and stopped a server whose handler did not. So every character outside
 *  printable ASCII is written as its JSON `\uXXXX` escape: still valid JSON, and it parses to exactly the same event. */
export function verdictHeaderValue(e: VerdictEvent): string {
  return serializeVerdictEvent(e).replace(/[^\x20-\x7e]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}

// ── M36 (D-065): bundles sent once, named by digest after that ───────────────────────────────────────────────────

/** Where the gate keeps bundles a running copy has sent once. Only bundles that verified VALID when they arrived
 *  are ever stored, the key is the SHA-256 of the content, and every request re-verifies what it names — so the
 *  store can lose entries (the client just sends again) but cannot make anything pass that would not. */
export interface PresentationStore {
  get(ref: string, now: number): Record<string, unknown> | undefined;
  put(ref: string, stable: Record<string, unknown>, expiresAt: number): void;
}

/** An options object is read against the names its function knows, once, when the gate is made. A name it does not know
 *  stops the start with a sentence that names it: a misspelt option used to leave the gate at its default, and nobody
 *  was told. A name that comes from a prototype counts too. */
function knownOptions(where: string, given: unknown, names: readonly string[]): void {
  knownNames(where, given, names);
}
const GATE_OPTIONS = ["now", "header", "onDeny", "requireSignature", "seenNonce", "store", "popHeader", "decisions", "streams"];
const PRIME_OPTIONS = GATE_OPTIONS; // one object may be given to the gate and to prime
const LINK_GATE_OPTIONS = ["verifiedKey", "verifiedToken", "source", "capability", "now", "decisions", "onDeny", "streams"];

/** The default store: in memory, bounded, oldest-first eviction, and nothing outlives the credential it holds.
 *  Bounded because whoever can mint valid bundles can otherwise fill it; eviction costs them nothing but costs an
 *  honest client one re-send, which is the right way round. One process only — behind several, share a store. */
export function createPresentationStore(opts: { max?: number } = {}): PresentationStore {
  knownOptions("createPresentationStore", opts, ["max"]);
  const given1 = settingsOf("createPresentationStore", opts).max;
  const max = given1 === null ? 1024 : wholeNumber("createPresentationStore", "max", given1, 1, "bundles") ?? 1024;
  const m = new Map<string, { stable: Record<string, unknown>; exp: number }>();
  return {
    get(ref, now) {
      const e = m.get(ref);
      if (!e) return undefined;
      if (now >= e.exp) { m.delete(ref); return undefined; }
      m.delete(ref); m.set(ref, e);            // most recently used last, so eviction takes the idlest
      return e.stable;
    },
    put(ref, stable, exp) {
      m.delete(ref);
      m.set(ref, { stable, exp });
      while (m.size > max) m.delete(m.keys().next().value as string);
    },
  };
}

/** How long a stored bundle may be named. A running copy's credential expires on its own (ADR-019, ≤ 1 h); a
 *  passport presented directly carries a status list whose freshness is what matters, so it is kept briefly and
 *  re-sent. Every use re-verifies at the current time regardless — this bounds memory, not trust. */
const DIRECT_PASSPORT_TTL_SECS = 300;

export interface GateOptions {
  /** Verifier's clock, unix seconds. Default: `Date.now()/1000`. Pass a fixed value for a demo/test window. */
  now?: () => number;
  /** Header the presentation bundle (JSON, or base64url-of-JSON) arrives in. Default `x-ainra-passport`. */
  header?: string;
  /** Called on deny (before the 403 is sent) — for logging. Never receives secrets. */
  onDeny?: (reason: string) => void;
  /** Require the REQUEST itself to be signed by the running copy's instance key (RFC 9421, D-062).
   *
   *  Off by default, and that default is a compatibility choice rather than a security opinion: turning it on
   *  silently would reject every integrator who upgraded this package without changing a line of their agent.
   *  Leave it off and a captured presentation replays against any route on this host until the credential
   *  expires — which is what `docs/PLAN-M34.md` probed and found. Turn it on and the presentation is bound to one
   *  method, one authority, one path and, when there is a body, that body.
   *
   *  Requires the bundle to carry an instance credential: there is no key to check a signature against without
   *  one, so a passport-only presentation is refused rather than waved through. */
  requireSignature?: boolean;
  /** Close the replay window completely. Return true if this nonce has been seen before.
   *
   *  Without it, a captured signature stays usable against that exact target for five minutes. The cache cannot
   *  live in the SDK (`ainra-core` is N7 — no state), so it lives with the caller who has somewhere to put it. */
  seenNonce?: (nonce: string) => boolean;
  /** M36 (D-065): where bundles sent to PRIME_PATH are kept, so requests can name them by digest. Pass the SAME
   *  store to `ainraPrime`. Without one, a request that names a bundle by digest is refused `presentation_unknown`. */
  store?: PresentationStore;
  /** Header the per-request proof of possession arrives in when the bundle is named by digest. Default `x-ainra-pop`. */
  popHeader?: string;
  /** D-079: record every decision this gate can attribute to a named passport in a signed, chained log
   *  (`createDecisionLog` from `@ainra/sdk`). A request that names no parseable passport has no subject and is not
   *  recorded. The operator is recorded only on a valid decision: on an invalid one, the name in the claims is
   *  the presenter's word. Never receives the request body. */
  decisions?: DecisionLog;
  /** D-128: go on checking while an answer is still being sent, and cut it when the agent is switched off. Without
   *  this the gate decides once, when the request arrives. `req.ainraWatch.signal` aborts at the same moment, for the
   *  work behind the answer. A cut is recorded in `decisions` like a refusal. */
  streams?: StreamOptions;
}

/** What `requireSignature` needs from the request, beyond the bundle. A framework-agnostic shape so an edge
 *  worker, a Node server and a test can all produce it. */
export interface RequestBinding {
  method: string;
  /** host or host:port — no scheme, no path. */
  authority: string;
  /** path, including any query string, exactly as sent */
  path: string;
  headers: Record<string, string | string[] | undefined>;
  /** The raw body, as it arrived: bytes, an `ArrayBuffer` or text. Leave it out only when there is none: a request that says
   *  it has one is refused without it. Over HTTP/2 a request need not say so, and is then checked as having none, so hold
   *  the request to it as `ainraGate` does, or read the body before you ask. */
  body?: RequestBody;
}

export interface GateResult {
  allow: boolean;
  reason?: string;
  verdict: Verdict;
  /** The canonical verdict event (docs/PRESENTATION.md) — identical shape across CLI, MCP, and this middleware. */
  event: VerdictEvent;
}

const DENY_SCHEMA: Verdict = { verdict: "invalid", reason: "schema_violation" };

/** Returns null when the request is bound to this presentation, or the reason it is not.
 *
 *  Presentation reasons are a SEPARATE vocabulary from the frozen credential reasons, on purpose: `sig_invalid`
 *  means the registrar's signature is broken and sends an integrator to the wrong half of the system, when what
 *  actually happened is that a perfectly good credential arrived on a request it was not signed for. */
function checkBinding(
  parsed: PresentationBundle,
  opts: GateOptions & { binding?: RequestBinding },
  now: number,
): PresentationReason | "schema_violation" | null {
  const req = opts.binding;
  if (!req) return "schema_violation";          // asked to require a signature with nothing to check it over
  if (!parsed.instance) return "presentation_unsigned";  // no instance key to verify against
  if (!req.authority) return "presentation_sig_invalid"; // nobody signs for no host, or for one of two that differ
  let ic;
  try { ({ ic } = decodeInstance(parsed.instance)); } catch { return "schema_violation"; }
  const r = verifyPresentation({
    req: { method: req.method, authority: req.authority, path: req.path, headers: req.headers, body: req.body },
    instance: { iid: ic.iid, ikey: ic.ikey },
    now,
    seenNonce: opts.seenNonce,
  });
  return r.ok ? null : r.reason;
}

/** A gate's settings as they are used: each read one time from the caller's object, each of its kind (./settings.ts).
 *  `checkRequest` reads them at each call, for it has no start of its own. */
function gateSettings(where: string, given: unknown): GateOptions & { binding?: RequestBinding; pop?: string; requireSignature: boolean } {
  // `checkRequest` has no start, so its names are read here, at each call; `ainraGate` read its own before this.
  if (where === "checkRequest") knownOptions(where, given, [...GATE_OPTIONS, "binding", "pop"]);
  const g = settingsOf(where, given);
  const requireSignature = yesNo(where, "requireSignature", g.requireSignature, false);
  const seenNonce = aFunction<(nonce: string) => boolean>(where, "seenNonce", g.seenNonce);
  if (seenNonce && !requireSignature)
    throw new Error(`${where}: seenNonce is given and requireSignature is not true. A nonce is read only from a signed request, so nothing would ever ask seenNonce. Set requireSignature to true, or take seenNonce out.`);
  return {
    now: aFunction<() => number>(where, "now", g.now),
    header: someText(where, "header", g.header),
    popHeader: someText(where, "popHeader", g.popHeader),
    onDeny: aFunction<(reason: string) => void>(where, "onDeny", g.onDeny),
    requireSignature,
    seenNonce,
    store: withFunctions<PresentationStore>(where, "store", g.store, ["get", "put"]),
    decisions: withFunctions<DecisionLog>(where, "decisions", g.decisions, ["record"]),
    streams: streamSettings(where, g.streams, true),
    ...(where === "checkRequest" ? { binding: g.binding as RequestBinding | undefined, pop: g.pop as string | undefined } : {}),
  };
}
/** `streams`, for a gate that cuts open answers. The passport gate asks `source` itself; the link gate has its own. */
function streamSettings(where: string, given: unknown, ownSource: boolean): StreamOptions | undefined {
  if (given === undefined || given === null) return undefined;
  knownOptions(`${where}: streams`, given, ownSource ? ["source", "everyMs", "onCut"] : ["everyMs", "onCut"]);
  const s = settingsOf(`${where}: streams`, given);
  const source = ownSource ? aFunction<StreamOptions["source"]>(where, "streams.source", s.source) : undefined;
  if (ownSource && !source) throw new Error(`${where}: streams.source must be a function that fetches the newest status publication. nothing was given.`);
  return { source, everyMs: aPeriod(where, "streams.everyMs", s.everyMs), onCut: aFunction<(reason: string) => void>(where, "streams.onCut", s.onCut) } as StreamOptions;
}

/** Verify one presentation bundle. FAIL CLOSED: anything that isn't a bundle that verifies VALID → `allow:false`.
 * No bundle makes it throw. A setting that is wrong does, at each call: it is the caller's, and no request can cause it. `bundle` may be a decoded object or a base64url-of-JSON string (what a header carries). */
export function checkRequest(
  verifier: Verifier,
  bundle: unknown,
  opts: GateOptions & { binding?: RequestBinding; pop?: string } = {},
): GateResult {
  return judgeRequest(verifier, bundle, gateSettings("checkRequest", opts));
}

/** `checkRequest`, handing back the presentation it read as well (`seen`), which a stream is watched by. */
function judgeRequest(
  verifier: Verifier,
  bundle: unknown,
  opts: GateOptions & { binding?: RequestBinding; pop?: string },
  seen?: (parsed: PresentationBundle, held: HeldPassport) => void,
): GateResult {
  const now = (opts.now ?? (() => Math.floor(Date.now() / 1000)))();
  // A clock that gives no number now, whatever it gave at the start: nothing can be checked against it, and nothing is.
  if (!isClock(now)) return { allow: false, reason: "schema_violation", verdict: DENY_SCHEMA, event: verdictEvent({}, DENY_SCHEMA, 0) };
  let parsed: PresentationBundle;
  // M36 (D-065): the request names a bundle it sent earlier. Look it up and put the per-request proof of possession
  // back where the verifier expects it — from here on it is the same bundle, checked the same way.
  if (typeof bundle === "string" && isPresentationRef(bundle)) {
    const stable = opts.store?.get(bundle, now);
    if (!stable)
      return { allow: false, reason: "presentation_unknown", verdict: DENY_SCHEMA, event: verdictEvent({}, DENY_SCHEMA, now) };
    let pop: unknown = null;
    if (opts.pop !== undefined) {
      try { pop = readPresented(opts.pop); }
      catch { return { allow: false, reason: "schema_violation", verdict: DENY_SCHEMA, event: verdictEvent({}, DENY_SCHEMA, now) }; }
    }
    bundle = joinPresentation(stable, pop);
  }
  try {
    if (typeof bundle === "string") {
      parsed = readPresented(bundle) as PresentationBundle;
    } else if (bundle && typeof bundle === "object") {
      parsed = bundle as PresentationBundle;
    } else {
      return { allow: false, reason: "schema_violation", verdict: DENY_SCHEMA, event: verdictEvent({}, DENY_SCHEMA, now) };
    }
  } catch {
    return { allow: false, reason: "schema_violation", verdict: DENY_SCHEMA, event: verdictEvent({}, DENY_SCHEMA, now) };
  }
  let verdict: Verdict;
  if (seen) { // the same check, keeping what it found
    const h = verifier.hold(parsed, now);
    verdict = h.verdict === "valid" ? { verdict: "valid" } : h;
    if (h.verdict === "valid") seen(parsed, h.held);
  } else verdict = verifier.verify(parsed, now); // never throws; invalid on any failure
  let allow = verdict.verdict === "valid";
  let reason: string | undefined = verdict.verdict === "valid" ? undefined : verdict.reason;

  // The credential is good. That says an agent exists and is entitled — it says nothing about THIS request, which
  // is the gap PLAN-M34 probed: the same bundle verified three times over with nothing naming a method, a host or
  // a path. When the caller asks for it, bind the two together before allowing anything.
  if (allow && opts.requireSignature) {
    const bound = checkBinding(parsed, opts, now);
    if (bound !== null) { allow = false; reason = bound; }
  }
  return { allow, reason, verdict, event: verdictEvent(parsed, verdict, now) };
}

// Minimal structural types so we don't depend on Express at build time.
interface ReqLike {
  headers: Record<string, string | string[] | undefined>;
  body?: unknown;
  /** Present on any Node/Express request; needed only when `requireSignature` is on. */
  method?: string;
  url?: string;
  originalUrl?: string;
  /** The RAW request body. A parsed body cannot be re-serialised back to the bytes that were signed, so when a
   *  signer covered `content-digest` and this is absent, the gate refuses rather than guessing — capture it with
   *  body-parser's `verify` hook (`(req, _res, buf) => { req.rawBody = buf; }`). */
  rawBody?: RequestBody;
  /** Node sets these. Over HTTP/2 a request need not say that it has a body, and only the stream knows. */
  httpVersionMajor?: number;
  stream?: unknown;
  readableLength?: number;
  readableBuffer?: Iterable<Uint8Array | string | null>;
  readableDidRead?: boolean;
  ainra?: GateResult;
  /** The watch over this request's answer, when the gate has `streams` (D-128). */
  ainraWatch?: Watch;
}
interface ResLike {
  status(code: number): ResLike;
  json(body: unknown): unknown;
  setHeader(name: string, value: string): void;
}
type Next = () => void;

/** A field sent on several lines is one field, its lines joined by ", " (RFC 9110 5.3): Node joins them itself, and a
 *  framework that hands over a list means the same. Two passports are no passport, whichever comes first. */
const oneField = (v: string | string[] | undefined): string | undefined => (Array.isArray(v) ? v.join(", ") : v);

/** The bytes of a body or a part of one, text as its UTF-8. Anything else is no bytes: the signature check refuses it. */
const bytesOf = (raw: unknown): Buffer =>
  typeof raw === "string" ? Buffer.from(raw) : ArrayBuffer.isView(raw) ? Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength)
    : raw instanceof ArrayBuffer ? Buffer.from(raw) : Buffer.alloc(0);
/** The bytes that wait in the request for the service; null when they cannot be looked at. Node leaves holes in its list where
 *  somebody has read already. */
const waitingBytes = (req: ReqLike): Buffer | null =>
  !req.readableLength ? Buffer.alloc(0) : req.readableBuffer ? Buffer.concat(Array.from(req.readableBuffer, bytesOf)) : null;
/** Is this what `shown` says from `at` on? */
const isNext = (shown: Buffer, at: number, chunk: Uint8Array): boolean => shown.subarray(at, at + chunk.length).equals(chunk);

/** Does the request carry a body the gate was not given the raw bytes of? HTTP/1.1 says so in its headers. HTTP/2 need not:
 *  there a request has no body when its stream ended with the headers, or when it says `content-length: 0`, which Node holds
 *  it to. Anything else may still bring one, and a body parser that looks for a length passes it by (INC-2026-020). Some of
 *  it may have come already, or been read by somebody who did not hand it on. What waits for the service has to be what the
 *  gate was shown, put back by whoever read it. */
function bodyUnseen(req: ReqLike): boolean {
  const waiting = waitingBytes(req);
  if (!waiting || (req.readableLength && !waiting.length) || !isNext(bytesOf(req.rawBody), 0, waiting)) return true;
  if (req.rawBody !== undefined && req.rawBody !== null) return false;
  if (bodyNotAtHand(req.headers) || req.headers["content-digest"] !== undefined) return true;
  if (req.readableDidRead === true) return true;
  const ended = (req.stream as { endAfterHeaders?: unknown } | undefined)?.endAfterHeaders === true;
  if ((req.httpVersionMajor ?? 1) >= 2 && !ended && req.headers["content-length"] === undefined) return true;
  const b = req.body;
  if (typeof b === "string") return b.length > 0;
  if (b && typeof b === "object") {
    const keys = Object.keys(b).filter((k) => k !== "ainra_passport");
    return keys.length > 0;
  }
  return false;
}

/** Hold a request that is let through to the body it was judged by: the bytes in `rawBody`, or none. What it said can be short
 *  of the truth, and so can an empty `rawBody` from a reader that trusted it: a Node from before CVE-2026-58044 drops every
 *  header field past the thousandth without a word, the one that announces a body included, and the `spdy` package serves
 *  HTTP/2 and calls it 1.1. So the first bytes that are not the next ones of that body end the request, before the service
 *  can read them (INC-2026-020). An adapter for a serverless platform hands over the body when somebody reads it, after the
 *  gate, and what was signed passes. A request that is no stream, made by hand, has nothing to hold. */
function holdToTheBody(req: ReqLike): true {
  const stream = req as unknown as { push?: (this: unknown, chunk: unknown, ...rest: unknown[]) => boolean; destroy?: () => unknown };
  const { push, destroy } = stream, shown = bytesOf(req.rawBody);
  if (typeof push !== "function" || typeof destroy !== "function") return true;
  let at = waitingBytes(req)?.length ?? 0; // what waits already was compared
  stream.push = function (chunk, ...rest) {
    if (!(chunk as { length?: number } | null)?.length) return push.call(this, chunk, ...rest);
    const bytes = typeof chunk === "string" && Buffer.isEncoding(String(rest[0])) ? Buffer.from(chunk, rest[0] as BufferEncoding) : bytesOf(chunk);
    if (bytes.length && isNext(shown, at, bytes)) { at += bytes.length; return push.call(this, chunk, ...rest); }
    stream.push = () => false;
    // Without an error: an HTTP/2 request raises one that nobody listens for, and that would stop the server (INC-2026-019).
    destroy.call(this);
    // Over HTTP/2 that ends the request object and leaves the client waiting; its `socket` is the way to the stream itself.
    (this as { socket?: { destroy?: () => unknown } }).socket?.destroy?.();
    return false;
  };
  return true;
}
/** What somebody in front of the gate left on the request can have any shape. A question about it that raises is answered no:
 *  the gate refuses and goes on, for an error here would stop a server that does not catch it. */
const surely = (ask: () => boolean): boolean => { try { return ask(); } catch { return false; } };

/** The host the client addressed and therefore signed. HTTP/1.1 has it in `host`; HTTP/2 in `:authority`, and an ordinary client
 *  sends no `host` beside it. Two that differ are nobody's: the service might believe the other one. */
function authorityOf(headers: ReqLike["headers"]): string {
  const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v), host = one(headers.host), authority = one(headers[":authority"]);
  if (authority !== undefined && host !== undefined && host.toLowerCase() !== authority.toLowerCase()) return "";
  return authority ?? host ?? "";
}

/** Build the signed-over view of an Express/Node request. */
function bindingFromReq(req: ReqLike): RequestBinding {
  return {
    method: req.method ?? "GET",
    authority: authorityOf(req.headers),
    path: req.originalUrl ?? req.url ?? "/",
    headers: req.headers,
    body: req.rawBody ?? undefined,
  };
}

/** D-079: write one decision to the gate's log, when the request named a passport. Nothing here can fail the
 *  request: a decision log that cannot be written is the operator's alarm, not the agent's refusal. */
function recordDecision(log: DecisionLog, raw: unknown, result: GateResult, req: ReqLike, opts: GateOptions): void {
  try {
    const sub = result.event.name;
    if (typeof sub !== "string" || sub === "") return; // nothing parseable named: no subject to record
    let b: Partial<PresentationBundle> = {};
    if (typeof raw === "string" && !isPresentationRef(raw)) {
      try { b = readPresented(raw) as PresentationBundle; } catch { /* digests only */ }
    } else if (raw && typeof raw === "object") b = raw as PresentationBundle;
    const binding = bindingFromReq(req);
    const cd = binding.headers["content-digest"];
    const valid = result.allow;
    const digest = (text: string) => createHash("sha256").update(text).digest("base64url");
    log.record({
      at: (opts.now ?? (() => Math.floor(Date.now() / 1000)))(),
      kind: "passport",
      subject: sub,
      ...(valid ? { operator: sub.split(":")[2] } : {}),
      verdict: valid ? "valid" : "invalid",
      ...(valid ? {} : { reason: result.reason ?? "schema_violation" }),
      request: decisionRequestDigest({ method: binding.method, authority: binding.authority, path: binding.path, contentDigest: Array.isArray(cd) ? cd[0] : cd }),
      ...(typeof b.status_uri === "string" && Number.isSafeInteger(b.status_issued_at) && typeof b.status_list === "string"
        ? { status: { uri: b.status_uri, issued_at: b.status_issued_at as number, list: digest(b.status_list) } } : {}),
      ...(b.checkpoint && typeof b.checkpoint.origin === "string" && Number.isSafeInteger(b.checkpoint.size) && typeof b.checkpoint.root === "string"
        ? { checkpoint: { origin: b.checkpoint.origin, size: b.checkpoint.size, root: b.checkpoint.root } } : {}),
    });
  } catch (e) {
    // A presentation reason (e.g. presentation_unsigned) is not a credential reason and has no place in the closed
    // record; and any other failure to record must surface without changing the decision.
    console.error(`ainra: decision not recorded: ${(e as Error).message}`);
  }
}
/** The verifier a gate uses, or a function that returns the current one (D-128). Give the function when the directory is
 *  refreshed while the gate runs: it is asked at every request and at every look at an open answer, so a registrar the
 *  root has distrusted meanwhile is refused, and cut, from then on. Return the same object until there is a new one. */
export type CurrentVerifier = Verifier | (() => Verifier);
/** What stands in when that function gives no verifier: a refresh that failed must refuse, and never crash the server. */
const NO_VERIFIER = {
  verify: () => DENY_SCHEMA, hold: () => DENY_SCHEMA, verifyLink: () => ({ verdict: "invalid", reason: "schema_violation" }),
} as unknown as Verifier;
function currentOf(v: CurrentVerifier): Verifier {
  if (typeof v !== "function") return v;
  try {
    const now = v() as unknown;
    if (typeof (now as Verifier)?.verify === "function" && typeof (now as Verifier)?.hold === "function"
      && typeof (now as Verifier)?.verifyLink === "function") return now as Verifier;
    console.error("ainra: the function given to the gate returned no verifier (it must return one, not a promise); refusing");
  } catch (e) {
    console.error(`ainra: no verifier from the function given to the gate; refusing: ${(e as Error)?.message ?? e}`);
  }
  return NO_VERIFIER;
}

/**
 * Connect/Express middleware. Reads the presentation from the configured header (or `req.body.ainra_passport`),
 * verifies it, and either calls `next()` (attaching `req.ainra`) or responds **403 fail-closed** with the reason.
 *
 * ```ts
 * const verifier = Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh)!;
 * app.use("/agent", ainraGate(verifier));   // every /agent request must carry a valid passport
 * ```
 */
export function ainraGate(verifier: CurrentVerifier, given: GateOptions = {}) {
  knownOptions("ainraGate", given, GATE_OPTIONS);
  aVerifier("ainraGate", verifier, ["verify", "hold"], true);
  const opts = gateSettings("ainraGate", given); // read once: every line below reads this copy
  clockAtStart("ainraGate", opts.now);
  const header = (opts.header ?? "x-ainra-passport").toLowerCase();
  const popHeader = (opts.popHeader ?? POP_HEADER).toLowerCase();
  const source = opts.streams && shareSource(opts.streams.source);
  return (req: ReqLike, res: ResLike, next: Next): void => {
    const raw = oneField(req.headers[header]) ?? (req.body as { ainra_passport?: unknown } | undefined)?.ainra_passport;
    const popRaw = oneField(req.headers[popHeader]);
    // A signed request whose body the gate cannot see is refused, not checked as if it had none: a signature captured
    // on a bodyless request would otherwise pass with any body attached (2026-11-07 review).
    const blind = opts.requireSignature && !surely(() => !bodyUnseen(req));
    let bundle: PresentationBundle | undefined, held: HeldPassport | undefined;
    const by = currentOf(verifier); // asked once: the open answer below is held by the verifier that judged it
    const unreadable = (): GateResult =>
      ({ allow: false, reason: "schema_violation", verdict: DENY_SCHEMA, event: verdictEvent({}, DENY_SCHEMA, ((at) => (isClock(at) ? at : 0))((opts.now ?? (() => Math.floor(Date.now() / 1000)))())) });
    let result: GateResult =
      raw === undefined || blind
        ? unreadable()
        : judgeRequest(by, raw, {
            ...opts,
            binding: opts.requireSignature ? bindingFromReq(req) : undefined,
            pop: popRaw,
          }, opts.streams ? (p, h) => { bundle = p; held = h; } : undefined);
    if (result.allow && opts.requireSignature && !surely(() => holdToTheBody(req))) result = unreadable();
    req.ainra = result;
    if (opts.decisions) recordDecision(opts.decisions, raw, result, req, opts);
    // Emit the canonical verdict event on every request (allow or deny) — one event shape everywhere (PRESENTATION.md).
    res.setHeader("x-ainra-verdict", verdictHeaderValue(result.event));
    if (result.allow) {
      if (opts.streams && source && bundle) {
        // Asked to cut answers on a response that cannot be cut: say so now, not on the day somebody is switched off.
        if (!canHold(res)) throw new TypeError("ainraGate: `streams` needs a Node response (write, end, destroy, once)");
        const s = opts.streams;
        const watch = watchPassport(() => currentOf(verifier), bundle as unknown as Record<string, unknown>, {
          source, everyMs: s.everyMs, now: opts.now, held, by,
          onCut: (reason) => {
            if (opts.decisions) recordDecision(opts.decisions, raw, { ...result, allow: false, reason }, req, opts);
            s.onCut?.(reason);
          },
        });
        holdResponse(res, watch);
        req.ainraWatch = watch;
      }
      next();
      return;
    }
    if (opts.onDeny) opts.onDeny(result.reason ?? "schema_violation");
    res.setHeader("x-ainra-reason", result.reason ?? "schema_violation");
    if (result.reason === "presentation_unknown") {
      // Not a refusal of the agent: this gate simply does not hold the bundle the request names. 428 tells a client
      // to send it (again) and retry, rather than to give up.
      res.setHeader("link", `<${PRIME_PATH}>; rel="ainra-prime"`);
      res.status(428).json({ error: "ainra: send the presentation first", reason: result.reason, prime: PRIME_PATH });
      return;
    }
    res.status(403).json({ error: "ainra: passport not valid", reason: result.reason });
  };
}

/**
 * M36 (D-065): the handler a running copy sends its bundle to, once. Mount it at `PRIME_PATH` with the same store
 * as the gate. It verifies the bundle IN FULL — proof of possession included — and keeps only bundles that verify
 * VALID, keyed by the digest of their stable part; it answers 201 with that digest. Sending a bundle grants nothing
 * by itself: every request that names it must still verify, and, with `requireSignature`, be signed.
 *
 * ```ts
 * const store = createPresentationStore();
 * app.post(PRIME_PATH, express.json({ limit: "256kb" }), ainraPrime(verifier, { store }));
 * app.use("/agent", ainraGate(verifier, { store, requireSignature: true, seenNonce }));
 * ```
 */
export function ainraPrime(verifier: CurrentVerifier, given: { store: PresentationStore; now?: () => number; onDeny?: (reason: string) => void }) {
  knownOptions("ainraPrime", given, PRIME_OPTIONS);
  aVerifier("ainraPrime", verifier, ["verify"], true);
  const g = settingsOf("ainraPrime", given), store = withFunctions<PresentationStore>("ainraPrime", "store", g.store, ["get", "put"]);
  if (!store) throw new Error("ainraPrime: store must be an object with get() and put(), the one the gate is given too. nothing was given.");
  const opts = {
    store, now: aFunction<() => number>("ainraPrime", "now", g.now), onDeny: aFunction<(reason: string) => void>("ainraPrime", "onDeny", g.onDeny),
  };
  clockAtStart("ainraPrime", opts.now);
  return (req: ReqLike, res: ResLike): void => {
    const now = (opts.now ?? (() => Math.floor(Date.now() / 1000)))();
    if (!isClock(now)) {
      res.setHeader("x-ainra-reason", "schema_violation");
      res.status(403).json({ error: "ainra: presentation not stored", reason: "schema_violation" });
      return;
    }
    // The bytes as they were sent, where there are any: a body parser in front may take for JSON what no gate does.
    let body: unknown = req.body;
    const raw = req.rawBody;
    if (raw) { try { body = readPresented(typeof raw === "string" ? Buffer.from(raw) : raw instanceof ArrayBuffer ? new Uint8Array(raw) : raw); } catch { body = undefined; } }
    const deny = (reason: string) => {
      if (opts.onDeny) opts.onDeny(reason);
      res.setHeader("x-ainra-reason", reason);
      res.status(403).json({ error: "ainra: presentation not stored", reason });
    };
    if (!body || typeof body !== "object" || Array.isArray(body)) return deny("schema_violation");
    if ((req.method ?? "POST").toUpperCase() !== "POST") return deny("schema_violation");
    const result = checkRequest(currentOf(verifier), body, { now: () => now });
    res.setHeader("x-ainra-verdict", verdictHeaderValue(result.event));
    if (!result.allow) return deny(result.reason ?? "schema_violation");
    const bundle = body as Record<string, unknown> & { instance?: { exp?: unknown } };
    const { stable } = splitPresentation(bundle);
    const iexp = typeof bundle.instance?.exp === "number" ? bundle.instance.exp : undefined;
    const expiresAt = iexp ?? now + DIRECT_PASSPORT_TTL_SECS;
    // A member nobody reads may hold what has no canonical form (a fraction, half a surrogate pair). The passport is good,
    // and there is no digest to name it by.
    let ref: string;
    try { ref = presentationRef(bundle); } catch { return deny("schema_violation"); }
    opts.store.put(ref, stable, expiresAt);
    res.status(201).json({ ref, expires: expiresAt });
  };
}

// ── Link mode (D-078): the request's signature is verified by whatever you already use; AINRA says who stands
// behind the key ─────────────────────────────────────────────────────────────────────────────────────────────────

export interface LinkGateOptions {
  /** The key that verified THIS request's signature (your signature-agent, WIMSE or other verifier), or null if it
   *  did not verify. AINRA never treats a key as verified on its own say-so. Give this or `verifiedToken`, not both. */
  verifiedKey?: (req: ReqLike) => Uint8Array | null | Promise<Uint8Array | null>;
  /** In place of `verifiedKey`, for a request that carries a TOKEN (D-110): a JWT from an identity system, say. You
   *  verify the token the way you already do, against the keys its issuer publishes, and return the issuer key that
   *  verified it and the issuer name written in it (`iss`); or null if it did not verify. The gate then asks who
   *  answers for that issuer. Take the key from the issuer, never from a link: the gate finds the link by the key. */
  verifiedToken?: (req: ReqLike) => VerifiedToken | null | Promise<VerifiedToken | null>;
  /** The registrar's link index and signed status publication, as `GET /links` and `GET /status-list` serve them.
   *  Cache them as you like; the status must stay inside the gate's freshness class or links read `stale_status`. */
  source: () => Promise<{ index: LinkIndex; status: StatusPublication }> | { index: LinkIndex; status: StatusPublication };
  /** The capability this request exercises, if links may be narrowed. */
  capability?: (req: ReqLike) => string | undefined;
  now?: () => number;
  decisions?: DecisionLog;
  onDeny?: (reason: string) => void;
  /** D-128: go on checking while an answer is still being sent, by asking `source` again, and cut it when the key's
   *  passport is revoked. See {@link GateOptions.streams}. */
  streams?: Omit<StreamOptions, "source">;
}

/** What `verifiedToken` returns: the issuer key that verified the request's token, and the issuer name in the token. */
export interface VerifiedToken { key: Uint8Array; issuer: string }

/**
 * Connect/Express middleware in link mode: requests whose signing key is linked to an accountable operator, and not
 * revoked, pass (with `req.ainraLink` attached); everything else gets 403 and a named reason, `not_linked` included.
 * The Verifier carries the trust (directory, roots, freshness class), exactly as for passports.
 *
 * With `verifiedToken` (D-110) the key is an issuer's, and a pass means the ISSUER has an accountable operator and is
 * not revoked (`req.ainraLink.issuer` names it). It says nothing about the agent the token names.
 */
export function ainraLinkGate(verifier: CurrentVerifier, given: LinkGateOptions) {
  knownOptions("ainraLinkGate", given, LINK_GATE_OPTIONS);
  aVerifier("ainraLinkGate", verifier, ["verifyLink"], true);
  const g = settingsOf("ainraLinkGate", given), fn = <T,>(name: string) => aFunction<T>("ainraLinkGate", name, g[name]);
  const opts: LinkGateOptions = {
    verifiedKey: fn("verifiedKey"), verifiedToken: fn("verifiedToken"), source: fn<LinkGateOptions["source"]>("source") as LinkGateOptions["source"],
    capability: fn("capability"), now: fn("now"), onDeny: fn("onDeny"),
    decisions: withFunctions<DecisionLog>("ainraLinkGate", "decisions", g.decisions, ["record"]),
    streams: streamSettings("ainraLinkGate", g.streams, false),
  };
  if (!opts.source) throw new Error("ainraLinkGate: source must be a function that returns the registrar's link index and its status publication. nothing was given.");
  clockAtStart("ainraLinkGate", opts.now);
  if (!opts.verifiedKey === !opts.verifiedToken) throw new Error("ainraLinkGate: give verifiedKey or verifiedToken, one of them");
  const clock = opts.now ?? (() => Math.floor(Date.now() / 1000));
  const again = opts.streams && shareSource(() => opts.source());
  return async (req: ReqLike & { ainraLink?: LinkVerdict }, res: ResLike, next: Next): Promise<void> => {
    const t = clock();
    if (!isClock(t)) {
      opts.onDeny?.("schema_violation");
      res.setHeader("x-ainra-reason", "schema_violation");
      res.status(403).json({ error: "ainra: key not attributable", reason: "schema_violation" });
      return;
    }
    let key: Uint8Array | null = null;
    // `undefined`: the key signed the request. A string: it signed a token naming this issuer (D-110).
    let issuer: string | undefined;
    try {
      if (opts.verifiedToken) {
        const tok = await opts.verifiedToken(req);
        if (tok && tok.key instanceof Uint8Array && typeof tok.issuer === "string") { key = tok.key; issuer = tok.issuer; }
      } else {
        key = await opts.verifiedKey!(req);
      }
    } catch { key = null; }
    let r: LinkVerdict | { verdict: "invalid"; reason: string };
    let tp: string | null = null;
    let held: NonNullable<ReturnType<typeof linkFromIndex>> | null = null;
    // A key of any Link algorithm: 32 bytes Ed25519, 33 a compressed secp256k1 point (D-082), 65 an uncompressed
    // P-256 point (D-108). Anything else, or bytes that are no point on the curve, is not a key this gate verified.
    tp = key ? presentedKeyThumbprint(key) : null;
    if (!key || tp === null) {
      r = { verdict: "invalid", reason: "sig_invalid" };
    } else {
      let link = null;
      try {
        const { index, status } = await opts.source();
        link = linkFromIndex(index, status, tp);
      } catch { link = null; }
      held = link;
      r = link ? currentOf(verifier).verifyLink(link, key, t, opts.capability?.(req), issuer) : { verdict: "invalid", reason: "not_linked" };
    }
    const recordLink = (at: number, r: LinkVerdict | { verdict: "invalid"; reason: string }) => {
      if (!opts.decisions || !tp) return;
      try {
        const binding = bindingFromReq(req);
        const cd = binding.headers["content-digest"];
        opts.decisions.record({
          at, kind: "link", subject: tp,
          ...(r.verdict === "valid" ? { passport: r.passport, operator: r.operator } : {}),
          verdict: r.verdict,
          ...(r.verdict === "valid" ? {} : { reason: r.reason }),
          request: decisionRequestDigest({ method: binding.method, authority: binding.authority, path: binding.path, contentDigest: Array.isArray(cd) ? cd[0] : cd }),
        });
      } catch (e) {
        console.error(`ainra: decision not recorded: ${(e as Error).message}`);
      }
    };
    recordLink(t, r);
    if (r.verdict === "valid") {
      req.ainraLink = r;
      if (opts.streams && again && key && held && tp) {
        if (!canHold(res)) throw new TypeError("ainraLinkGate: `streams` needs a Node response (write, end, destroy, once)");
        const s = opts.streams, k = key, print = tp;
        const judge = (l: NonNullable<typeof held>) => {
          const v = currentOf(verifier).verifyLink(l, k, clock(), opts.capability?.(req), issuer);
          return v.verdict === "valid" ? null : v.reason;
        };
        let last = held;
        const watch = createWatch({
          everyMs: s.everyMs,
          held: () => judge(last),
          news: async () => {
            const { index, status } = await again("");
            await turn();
            const l = linkFromIndex(index, status, print);
            const why = l ? judge(l) : null;
            if (why === "revoked") return why;
            if (!l || why !== null || !(l.status_issued_at >= last.status_issued_at)) return undefined;
            last = l;
            return null;
          },
          onCut: (reason) => { recordLink(clock(), { verdict: "invalid", reason }); s.onCut?.(reason); },
        });
        holdResponse(res, watch);
        req.ainraWatch = watch;
      }
      next();
      return;
    }
    opts.onDeny?.(r.reason);
    res.setHeader("x-ainra-reason", r.reason);
    res.status(403).json({ error: "ainra: key not attributable", reason: r.reason });
  };
}

export { Verifier, verdictEvent, serializeVerdictEvent, type VerdictEvent } from "@ainra/sdk";
export { PRIME_PATH, POP_HEADER, presentationRef, isPresentationRef } from "@ainra/sdk";

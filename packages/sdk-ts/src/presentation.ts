// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// RFC 9421 HTTP Message Signatures for an AINRA presentation (D-062, PLAN-M34).
//
// WHY THIS EXISTS. Until now a presentation was a bundle in a header, and a header is a bearer token: the same
// captured bundle verified three times out of three against the shipped middleware, with nothing in the verdict
// naming a method, an authority, a path, a nonce or a time. The threat model has named that gap since it was
// written — T-P3, replay of presentation, mitigation "RFC 9421 nonce+created, 5-min window, nonce cache" — and
// nothing implemented it.
//
// WHO SIGNS (D-062). The RUNNING COPY's instance key signs, and `keyid` names the instance credential, which names
// the passport. The passport's control key never enters a container (ADR-019), so it cannot be the key that signs
// production traffic; the Standard said otherwise and was amended (docs/AMENDMENTS.md, 2026-09-23).
//
// WHAT IT BUYS, AND WHAT IT DOES NOT. Binding covers one method, one authority, one path and — when there is a
// body — its digest, inside a five-minute window. It does NOT eliminate replay: inside that window, against that
// exact target, a captured signature is still usable by whoever captured it. `seenNonce` lets a caller close the
// window completely; `ainra-core` is N7 and holds no state, so the cache cannot live here. This is the same honest
// limit ADR-019 records for the instance PoP nonce, and it is said out loud rather than left to be inferred.
//
// STRICTNESS. This parses exactly the profile AINRA emits and refuses everything else, rather than implementing
// all of RFC 8941. A permissive parser at the front door of a trust root is a liability, and a narrow one that
// fails closed is honest about what it accepts. Widening it to other producers is a later decision with its own
// vectors, not a quiet relaxation here.

import { b64uEncode, b64uDecode, verifyHybrid, sha256, ED25519_SIG, MLDSA65_SIG } from "./crypto.js";
import type { HybridPublic, HybridSig } from "./crypto.js";
import { canonicalize } from "./canon.js";

/** The failure names this layer can return. Distinct from the frozen credential reasons on purpose: telling an
 *  integrator `sig_invalid` when the registrar's signature is fine and the REQUEST signature was merely moved to
 *  another path sends them to the wrong half of the system (the D-047 rule — a reason string is a contract). */
export type PresentationReason =
  | "presentation_unsigned"
  | "presentation_sig_invalid"
  | "presentation_stale"
  | "presentation_replayed"
  /** M36 (D-065): the request named a bundle by digest that this gate does not hold — never sent, evicted, or
   *  expired. Not a judgement of the agent: the answer is to send the bundle again, not to distrust anyone. */
  | "presentation_unknown";

export type PresentationCheck = { ok: true; nonce: string; created: number } | { ok: false; reason: PresentationReason };

/** The label AINRA signs under. RFC 9421 allows several signatures on one message; this one is ours. */
export const SIG_LABEL = "ainra";
/** Private-use algorithm name: both signatures, concatenated at fixed lengths. No registered identifier covers a
 *  hybrid, and naming it `ed25519` would describe half of what was verified. */
export const SIG_ALG = "ainra-hybrid-v1";
/** The header a presentation bundle travels in — covered by the signature, so the bundle cannot be swapped. */
export const PRESENTATION_HEADER = "x-ainra-passport";
// ── M36 (D-065): the bundle is sent once, and named by digest after that ─────────────────────────────────────────
//
// A full bundle is ~60 KiB — post-quantum signatures, delegate certificates, a log proof, a status list — and it
// rode in one request header. `make identity-e2e` measured 66.7 KiB of headers per request; common front ends
// refuse a single header line over 8 KiB (Apache's LimitRequestFieldSize, nginx's large_client_header_buffers) and
// Node refuses 16 KiB in total. The protocol worked only on a server told to accept 256 KiB.
//
// So the part of the bundle that stays the same for the credential's lifetime is sent ONCE, to PRIME_PATH, where
// the gate verifies it in full and keeps it; each request then carries its digest in PRESENTATION_HEADER, the
// per-request proof of possession in POP_HEADER, and the RFC 9421 signature. The signature still covers
// PRESENTATION_HEADER, and a SHA-256 digest names exactly one bundle, so binding the digest binds the bundle.
// The gate reassembles the full bundle and runs every check it always ran: nothing is verified less.

/** Where a running copy sends its bundle once. */
export const PRIME_PATH = "/.well-known/ainra-presentation";
/** The per-request proof of possession. Its freshness window is 30 s (POP_MAX_SKEW_SECS), so it cannot be sent once
 *  with the rest; it is small (one hybrid signature) and travels on its own. */
export const POP_HEADER = "x-ainra-pop";

const REF_RE = /^sha-256=:[A-Za-z0-9+/]{43}=:$/;

/** Is this header value a digest reference (`sha-256=:<base64>:`, RFC 9530 syntax) rather than a bundle? */
export function isPresentationRef(v: string): boolean {
  return REF_RE.test(v);
}

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** What a presenter wrote, a bundle or a proof of possession, read as every AINRA gate reads it: the JSON text itself, or
 *  its UTF-8 bytes in base64url, canonical and unpadded (D-029). Anything else is no presentation, and throws. */
export function readPresented(written: string | Uint8Array): unknown {
  if (typeof written !== "string") return JSON.parse(utf8.decode(written));
  if (/^[ \t\r\n]*\{/.test(written)) return JSON.parse(written);
  const bytes = b64uDecode(written);
  if (b64uEncode(bytes) !== written) throw new Error("not canonical base64url");
  return JSON.parse(utf8.decode(bytes));
}

type Bundle = Record<string, unknown> & { instance?: Record<string, unknown> };

/** Split a bundle into the part that holds for the credential's lifetime and the per-request proof of possession.
 *  Neither input is modified. `pop` is null for a passport presented directly (no running-copy credential). */
export function splitPresentation(bundle: Bundle): { stable: Bundle; pop: unknown | null } {
  if (!bundle.instance || typeof bundle.instance !== "object") return { stable: { ...bundle }, pop: null };
  const { pop, ...instance } = bundle.instance as Record<string, unknown>;
  return { stable: { ...bundle, instance }, pop: pop ?? null };
}

/** The inverse of `splitPresentation`: the full bundle the verifier checks. */
export function joinPresentation(stable: Bundle, pop: unknown | null): Bundle {
  if (pop === null || pop === undefined || !stable.instance) return { ...stable };
  return { ...stable, instance: { ...stable.instance, pop } };
}

/** The digest that names a bundle's stable part — over its canonical JSON, so key order and whitespace do not
 *  matter, and with the proof of possession excluded, so it stays the same from one request to the next. */
export function presentationRef(bundle: Bundle): string {
  const { stable } = splitPresentation(bundle);
  return `sha-256=:${b64std(sha256(enc.encode(canonicalize(stable))))}:`;
}

/** Acceptance window (MTS T-P3). A signature older than this is stale however valid it is. */
export const MAX_AGE_SECS = 300;
/** Tolerance for a signer whose clock runs ahead — the freshness tolerance of ADR-016, never a validity window. */
export const MAX_FUTURE_SECS = 30;

/** The request, reduced to what gets signed. Deliberately not a framework type: the middleware, an edge worker and
 *  a test all have different request objects, and all of them can produce these five fields. */
export interface SignableRequest {
  method: string;
  /** host, or host:port — never a scheme, never a path. */
  authority: string;
  /** Path with its query, exactly as sent. */
  path: string;
  headers: Record<string, string | string[] | undefined>;
  /** The raw body, as it arrived: bytes, an `ArrayBuffer`, or text for its UTF-8. Leave it out only when there is none: a
   *  request that says it has one is refused without it, and one that does not say so (HTTP/2) is checked as having none.
   *  A parsed body is not what was sent, and is refused. */
  body?: RequestBody;
}
/** A body as whoever checks or signs it may hold it. */
export type RequestBody = Uint8Array | ArrayBuffer | string;

const enc = new TextEncoder();

/** @internal shared with wimse.ts */
export function headerValue(h: SignableRequest["headers"], name: string): string | null {
  // RFC 9421 §2.1 / RFC 9110 §5.3: a field sent on several lines is one value — each line trimmed, joined by ", ".
  const lines: string[] = [];
  for (const k of Object.keys(h)) {
    if (k.toLowerCase() !== name) continue;
    const v = h[k];
    if (v === undefined) continue;
    for (const line of Array.isArray(v) ? v : [v]) lines.push(String(line).trim());
  }
  return lines.length ? lines.join(", ") : null;
}

/** Split a `signature-input` or `signature` value into its dictionary members (RFC 9651 §3.2, D-070): at commas
 *  outside quoted strings and inner lists, each member trimmed of SP/HTAB. `null` when the field cannot be split
 *  without guessing — an open quote, an unbalanced or nested parenthesis, an empty member, or a member that does not
 *  begin with a key. Only the structure is checked; members that are not AINRA's are not interpreted. */
/** @internal shared with wimse.ts */
export function members(field: string): string[] | null {
  const out: string[] = [];
  let start = 0, depth = 0, quoted = false, escaped = false;
  for (let i = 0; i < field.length; i++) {
    const c = field[i];
    if (quoted) {
      if (escaped) escaped = false;
      else if (c === "\\") escaped = true;
      else if (c === '"') quoted = false;
      continue;
    }
    if (c === '"') quoted = true;
    else if (c === "(") { if (depth) return null; depth = 1; }
    else if (c === ")") { if (!depth) return null; depth = 0; }
    else if (c === "," && !depth) { out.push(trimOws(field.slice(start, i))); start = i + 1; }
  }
  if (quoted || depth) return null;
  out.push(trimOws(field.slice(start)));
  return out.every((m) => /^[a-z*][a-z0-9_.*-]*$/.test(memberKey(m))) ? out : null;
}
/** By index and not by a pattern: `[ \t]+$` tries again from every blank it meets, so 180,000 of them took 22 s (D-139). */
const trimOws = (s: string): string => {
  const blank = (i: number) => s[i] === " " || s[i] === "\t";
  let a = 0, b = s.length;
  while (a < b && blank(a)) a++;
  while (b > a && blank(b - 1)) b--;
  return s.slice(a, b);
};
/** @internal shared with wimse.ts */
export const memberKey = (m: string) => m.slice(0, m.search(/[=;]/) < 0 ? m.length : m.search(/[=;]/));

/** AINRA's own member of a split field: `null` when it has none, `undefined` when it has more than one. */
function ownMember(ms: string[]): string | null | undefined {
  const own = ms.filter((m) => memberKey(m) === SIG_LABEL);
  return own.length > 1 ? undefined : (own[0] ?? null);
}

/** Standard base64, which is what an RFC 8941 byte sequence carries — not the base64url used everywhere else in
 *  this SDK. Derived from the url-safe encoder so there is one encoder, not two. */
function b64std(bytes: Uint8Array): string {
  const u = b64uEncode(bytes).replace(/-/g, "+").replace(/_/g, "/");
  return u + "=".repeat((4 - (u.length % 4)) % 4);
}
function b64stdDecode(s: string): Uint8Array | null {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s)) return null;
  const u = s.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  try {
    const raw = b64uDecode(u);
    // Canonical only (D-029): Buffer.from drops non-zero trailing bits, so the same signature bytes could arrive in
    // several spellings. ainra-core (base64ct) and the Python verifier refuse those; vector
    // p33-signature-noncanonical-base64 found this decoder accepting them.
    return b64uEncode(raw) === u ? raw : null;
  } catch { return null; }
}

/** `sha-256=:<base64>:` — RFC 9530, the digest a signature covers so a body cannot be swapped under it.
 *  Synchronous, like every other hash in this SDK: a verifier that must be awaited is awkward at an edge gate,
 *  and `sha256` here is the same implementation the log proofs use. */
export function contentDigest(body: Uint8Array): string {
  return `sha-256=:${b64std(sha256(body))}:`;
}

/** The bytes of a body somebody handed over, text as its UTF-8. `null` is none: nothing, or the empty object Express 4 puts
 *  there when a request had no body. `false` is anything else, a parsed body for one: not what was sent.
 *  @internal shared with wimse.ts */
export function bodyBytes(body: unknown): Uint8Array | null | false {
  if (body === undefined || body === null) return null;
  if (typeof body === "string") return enc.encode(body);
  if (ArrayBuffer.isView(body)) return new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
  if (Object.prototype.toString.call(body) === "[object ArrayBuffer]") return new Uint8Array(body as ArrayBuffer);
  if (typeof body !== "object") return false;
  const up = Object.getPrototypeOf(body);
  return (up === null || Object.getPrototypeOf(up) === null) && !Object.keys(body).length ? null : false;
}

/** Does the request have a body whose bytes are not at hand? It says so, and nothing was passed on; or what was passed on
 *  is not the bytes. Then nobody knows what the service will read, and a signature that covers no body must not pass for
 *  one that says there is none (INC-2026-020). HTTP/1.1 says it in `Content-Length` or `Transfer-Encoding`. HTTP/2 need
 *  not, so whoever leaves the body out must hold the request to it, as `ainraGate` in `@ainra/middleware` does. */
export function bodyNotAtHand(headers: SignableRequest["headers"], body?: RequestBody | null): boolean {
  const bytes = bodyBytes(body);
  if (bytes === false) return true;
  if (bytes?.length) return false;
  const length = headerValue(headers, "content-length");
  return (length !== null && length !== "0") || (!bytes && headerValue(headers, "transfer-encoding") !== null);
}

/** The components AINRA covers, in order. `content-digest` is included only when there is a body — a signature
 *  that claims to cover a digest of nothing is worse than one that says it covered nothing. */
export function coveredComponents(hasBody: boolean): string[] {
  return hasBody
    ? ["@method", "@authority", "@path", "content-digest", PRESENTATION_HEADER]
    : ["@method", "@authority", "@path", PRESENTATION_HEADER];
}

export interface SigParams { created: number; keyid: string; nonce: string }

/** RFC 9421 §2.5. Every covered component on its own line, `@signature-params` last and with no trailing newline.
 *  Returns null when a covered component is absent from the request — an unsignable request, not a signable one. */
export function signatureBase(req: SignableRequest, components: string[], p: SigParams): string | null {
  const lines: string[] = [];
  for (const c of components) {
    let v: string | null;
    if (c === "@method") v = req.method.toUpperCase();
    else if (c === "@authority") v = req.authority.toLowerCase();
    else if (c === "@path") v = req.path;
    else if (c.startsWith("@")) return null;            // no other derived component is in the profile
    else v = headerValue(req.headers, c);
    if (v === null) return null;
    lines.push(`"${c}": ${v}`);
  }
  const list = components.map((c) => `"${c}"`).join(" ");
  lines.push(`"@signature-params": (${list});created=${p.created};keyid="${p.keyid}";alg="${SIG_ALG}";nonce="${p.nonce}"`);
  return lines.join("\n");
}

/** Sign a request with the running copy's instance key.
 *
 *  `keyid` is the instance credential's `iid`: the signature names the credential, the credential names the
 *  passport, and the verifier walks the chain it already walks. `nonce` must be fresh per request — this binds it
 *  so single use CAN be enforced, and enforces nothing itself. */
export async function signPresentation(args: {
  req: SignableRequest;
  keyid: string;
  nonce: string;
  created: number;
  instanceSign: (msg: Uint8Array) => Promise<HybridSig> | HybridSig;
}): Promise<Record<string, string>> {
  // D-070: another signer may have signed first. Keep its members and append AINRA's; never overwrite, and never
  // add a second `ainra` member — a verifier would have to guess which one is AINRA's.
  const priorInput = headerValue(args.req.headers, "signature-input");
  const priorSig = headerValue(args.req.headers, "signature");
  if ((priorInput === null) !== (priorSig === null))
    throw new Error("cannot sign: the request carries half of another signature");
  if (priorInput !== null && priorSig !== null) {
    const im = members(priorInput), sm = members(priorSig);
    if (!im || !sm) throw new Error("cannot sign: the request's signature fields do not split into members");
    if (ownMember(im) !== null || ownMember(sm) !== null)
      throw new Error("cannot sign: the request already carries an ainra signature");
  }
  const out: Record<string, string> = {};
  const headers = { ...args.req.headers };
  const body = bodyBytes(args.req.body);
  if (body === false) throw new Error("cannot sign: the body must be the bytes that are sent, or their text");
  if (body?.length) {
    out["content-digest"] = contentDigest(body);
    headers["content-digest"] = out["content-digest"];
  }
  const components = coveredComponents(Boolean(body?.length));
  const p: SigParams = { created: args.created, keyid: args.keyid, nonce: args.nonce };
  const base = signatureBase({ ...args.req, headers }, components, p);
  if (base === null) throw new Error(`cannot sign: a covered component is missing (${components.join(", ")})`);
  const sig = await args.instanceSign(enc.encode(base));
  if (sig.ed25519.length !== ED25519_SIG || sig.mldsa65.length !== MLDSA65_SIG)
    throw new Error("instanceSign returned a non-hybrid signature — both halves are mandatory (D-047)");
  const joined = new Uint8Array(ED25519_SIG + MLDSA65_SIG);
  joined.set(sig.ed25519, 0);
  joined.set(sig.mldsa65, ED25519_SIG);
  const input = `${SIG_LABEL}=(${components.map((c) => `"${c}"`).join(" ")});created=${p.created};keyid="${p.keyid}";alg="${SIG_ALG}";nonce="${p.nonce}"`;
  const signature = `${SIG_LABEL}=:${b64std(joined)}:`;
  // Returned fields REPLACE any of the same name on the request: with a prior signer they carry its members too.
  out["signature-input"] = priorInput === null ? input : `${priorInput}, ${input}`;
  out["signature"] = priorSig === null ? signature : `${priorSig}, ${signature}`;
  return out;
}

/** The exact shape this profile emits, and nothing else. A looser parser here would accept signatures this
 *  implementation cannot reason about. */
const INPUT_RE = new RegExp(
  `^${SIG_LABEL}=\\(([^)]*)\\);created=(\\d{1,15});keyid="([^"]{1,64})";alg="([^"]{1,32})";nonce="([A-Za-z0-9._~-]{1,128})"$`,
);

/** Verify the signature over a request.
 *
 *  Returns the nonce and `created` on success so a caller can keep the replay cache this layer deliberately does
 *  not keep. Pass `seenNonce` and single use is enforced; omit it and a captured signature remains replayable
 *  against the same target inside the window. */
export function verifyPresentation(args: {
  req: SignableRequest;
  /** The instance credential the presentation carries — its `iid` must be what `keyid` names, and its public key
   *  is what verifies the signature. */
  instance: { iid: string; ikey: HybridPublic };
  now: number;
  maxAgeSecs?: number;
  seenNonce?: (nonce: string) => boolean;
}): PresentationCheck {
  const inputField = headerValue(args.req.headers, "signature-input");
  const signatureField = headerValue(args.req.headers, "signature");
  if (inputField === null || signatureField === null) return { ok: false, reason: "presentation_unsigned" };
  // D-070: the fields may carry other signers' members. Read AINRA's — exactly one in each — and leave the rest.
  const inputs = members(inputField), signatures = members(signatureField);
  if (!inputs || !signatures) return { ok: false, reason: "presentation_sig_invalid" };
  const input = ownMember(inputs), signature = ownMember(signatures);
  if (input === undefined || signature === undefined) return { ok: false, reason: "presentation_sig_invalid" };
  if (input === null || signature === null) return { ok: false, reason: "presentation_unsigned" };

  const m = INPUT_RE.exec(input);
  if (!m) return { ok: false, reason: "presentation_sig_invalid" };
  const [, listRaw, createdRaw, keyid, alg, nonce] = m;
  if (alg !== SIG_ALG) return { ok: false, reason: "presentation_sig_invalid" };
  if (keyid !== args.instance.iid) return { ok: false, reason: "presentation_sig_invalid" };

  const components = listRaw.length ? listRaw.split(" ").map((s) => s.replace(/^"|"$/g, "")) : [];
  const body = bodyBytes(args.req.body), hasBody = body !== false && Boolean(body?.length);
  const required = coveredComponents(hasBody);
  // Exact set AND order: a signature that covers a different set is not a weaker signature over this request, it
  // is a signature over a different message.
  if (components.length !== required.length || components.some((c, i) => c !== required[i]))
    return { ok: false, reason: "presentation_sig_invalid" };
  if (bodyNotAtHand(args.req.headers, args.req.body)) return { ok: false, reason: "presentation_sig_invalid" };

  const created = Number(createdRaw);
  // The clock and the greatest age are numbers, or nothing here is fresh: `NaN`, text or a clock left out made both
  // comparisons below answer "no", and a signature of any age passed.
  const maxAge = args.maxAgeSecs ?? MAX_AGE_SECS;
  const number = (x: unknown): x is number => typeof x === "number" && Number.isFinite(x) && x >= 0;
  if (!number(args.now) || !number(maxAge) || !Number.isFinite(created)) return { ok: false, reason: "presentation_stale" };
  const age = args.now - created;
  if (age > maxAge || -age > MAX_FUTURE_SECS) return { ok: false, reason: "presentation_stale" };

  if (hasBody) {
    const expected = contentDigest(body as Uint8Array);
    if (headerValue(args.req.headers, "content-digest") !== expected)
      return { ok: false, reason: "presentation_sig_invalid" };
  }

  const sigField = new RegExp(`^${SIG_LABEL}=:([A-Za-z0-9+/]+={0,2}):$`).exec(signature);
  if (!sigField) return { ok: false, reason: "presentation_sig_invalid" };
  const raw = b64stdDecode(sigField[1]);
  if (!raw || raw.length !== ED25519_SIG + MLDSA65_SIG) return { ok: false, reason: "presentation_sig_invalid" };

  const base = signatureBase(args.req, components, { created, keyid, nonce });
  if (base === null) return { ok: false, reason: "presentation_sig_invalid" };
  const sig: HybridSig = { ed25519: raw.slice(0, ED25519_SIG), mldsa65: raw.slice(ED25519_SIG) };
  if (verifyHybrid(args.instance.ikey, enc.encode(base), sig) !== null)
    return { ok: false, reason: "presentation_sig_invalid" };

  // Last, and only after the signature is known good: a nonce check before verification would let an unauthenticated
  // caller fill someone else's cache.
  if (args.seenNonce && args.seenNonce(nonce)) return { ok: false, reason: "presentation_replayed" };
  return { ok: true, nonce, created };
}

/** Run one `vectors/v1-presentation` vector (PLAN-M34 Task 3–4): the request exactly as a gate sees it, the
 *  instance key that should have signed it, the verifier's clock and the nonces its cache has seen. Returns the
 *  shape `ainra-core` records — `{ok:true,nonce,created}` or `{ok:false,reason}` — so `make diff` can hold this
 *  implementation to the core's answer on every case. */
export function runPresentationVector(v: {
  request: { method: string; authority: string; path: string; headers: [string, string][]; body_b64u: string | null };
  instance: { iid: string; ikey: { ed25519: string; mldsa65: string } };
  now: number;
  max_age_secs: number;
  seen_nonces: string[];
}): { ok: true; nonce: string; created: number } | { ok: false; reason: PresentationReason } {
  // Every line kept, as a server sees them: a field sent on several lines is one field (D-070).
  const headers: Record<string, string[]> = {};
  for (const [k, val] of v.request.headers) (headers[k.toLowerCase()] ??= []).push(val);
  const r = verifyPresentation({
    req: {
      method: v.request.method,
      authority: v.request.authority,
      path: v.request.path,
      headers,
      body: v.request.body_b64u === null ? undefined : b64uDecode(v.request.body_b64u),
    },
    instance: { iid: v.instance.iid, ikey: { ed25519: b64uDecode(v.instance.ikey.ed25519), mldsa65: b64uDecode(v.instance.ikey.mldsa65) } },
    now: v.now,
    maxAgeSecs: v.max_age_secs,
    seenNonce: (n) => v.seen_nonces.includes(n),
  });
  return r.ok ? { ok: true, nonce: r.nonce, created: r.created } : { ok: false, reason: r.reason };
}

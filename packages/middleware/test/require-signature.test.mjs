// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// M34 / D-062 — the gate's side of the request binding.
//
// The signature logic itself is proven in `@ainra/sdk`'s presentation tests, with real hybrid keys and a positive
// case that makes the refusals mean something. What is proven HERE is the gate's policy: that turning the
// requirement on changes the answer, that leaving it off changes nothing for existing integrators, and that each
// way of failing is named rather than collapsed into one.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import http from "node:http";
import http2 from "node:http2";
import { connect } from "node:net";
import { Readable } from "node:stream";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import { Verifier, ainraGate, checkRequest, createPresentationStore, PRIME_PATH } from "../dist/index.js";

const F = new URL("./fixtures/", import.meta.url);
const load = (f) => JSON.parse(readFileSync(new URL(f, F), "utf8"));
const roots = load("roots.json");
const verifier = Verifier.fromDirectoryB64(load("directory.json"), roots.root_ed25519, roots.root_slh);
const bundle = load("bundle-valid.json");
const now = () => load("meta.json").now;

const req = (over = {}) => ({
  method: "POST",
  authority: "shop.example",
  path: "/orders",
  headers: { "x-ainra-passport": "…" },
  ...over,
});

test("off by default: an existing integrator's behaviour does not change", () => {
  const r = checkRequest(verifier, bundle, { now });
  assert.equal(r.allow, true, "a valid credential with no signature still passes when nothing was required");
});

test("THE POINT: the same valid credential is refused once the request must be signed", () => {
  const r = checkRequest(verifier, bundle, { now, requireSignature: true, binding: req() });
  assert.equal(r.allow, false, "a credential that says nothing about this request must not open it");
  assert.equal(r.reason, "presentation_unsigned");
});

test("the credential's own verdict is still reported as valid — the refusal is about the request", () => {
  const r = checkRequest(verifier, bundle, { now, requireSignature: true, binding: req() });
  assert.equal(r.verdict.verdict, "valid", "the passport is fine; what failed is the binding, and the two must not be confused");
  assert.notEqual(r.reason, "sig_invalid", "sig_invalid would send an integrator to the registrar, which is not where the fault is");
});

test("requiring a signature with nothing to check it over is refused, not waved through", () => {
  const r = checkRequest(verifier, bundle, { now, requireSignature: true });
  assert.equal(r.allow, false);
  assert.equal(r.reason, "schema_violation");
});

test("a signed-request header alone proves nothing without an instance credential", () => {
  const r = checkRequest(verifier, bundle, {
    now,
    requireSignature: true,
    binding: req({ headers: { "x-ainra-passport": "…", "signature-input": 'ainra=("@method");created=1;keyid="x";alg="ainra-hybrid-v1";nonce="n"', signature: "ainra=:AAAA:" } }),
  });
  assert.equal(r.allow, false);
  assert.ok(["presentation_unsigned", "presentation_sig_invalid"].includes(r.reason), `named refusal, got ${r.reason}`);
});

test("the verdict event still has the one shape, whichever way the request failed", () => {
  const r = checkRequest(verifier, bundle, { now, requireSignature: true, binding: req() });
  for (const k of ["status", "reason", "name", "number", "tier"]) assert.ok(k in r.event, `event must keep ${k}`);
});

// 2026-11-07 review (D-104): a signed request whose body the gate cannot see is refused. Before, a request with a
// body but no captured `rawBody` was checked as if it had none, so a signature captured on a bodyless request passed
// with any body attached.
test("a body the gate cannot see is refused, not checked as if there were none", async () => {
  const gate = ainraGate(verifier, { now, requireSignature: true });
  let status = 0;
  const res = { status(c) { status = c; return this; }, json(b) { return b; }, setHeader() {} };
  let passed = false;
  gate(
    {
      method: "POST", url: "/orders", originalUrl: "/orders",
      headers: { host: "shop.example", "content-length": "17", "x-ainra-passport": JSON.stringify(bundle) },
      body: { amount: "999999" },
    },
    res,
    () => { passed = true; },
  );
  assert.equal(passed, false, "a request with an unseen body must not pass");
  assert.equal(status, 403);
});

// INC-2026-020 (D-134). A request can bring a body its headers do not announce: over HTTP/2 it need not, an older Node drops
// the field when a thousand others stand before it, and a server can speak HTTP/2 and call it 1.1. The gate took such a
// request for one without a body, and the service read what somebody had added on the way. So this asks Node's own two
// servers, with a request that is really signed: what they say of a body is the whole question.
const sdk = new URL("../../sdk-ts/", import.meta.url), from = createRequire(new URL("package.json", sdk));
const { ed25519 } = await import(pathToFileURL(from.resolve("@noble/curves/ed25519")).href);
const { ml_dsa65 } = await import(pathToFileURL(from.resolve("@noble/post-quantum/ml-dsa")).href);
const { signPresentation, splitPresentation, presentationRef, POP_HEADER } = await import(new URL("dist/index.js", sdk).href);
const u = (b) => Buffer.from(b).toString("base64url"), T = 1_800_000_000, SUB = "ainra:registrar-01:acme:invoicing@1.0.0";
const ed = ed25519.utils.randomPrivateKey(), ml = ml_dsa65.keygen(new Uint8Array(32).fill(3));
const none = { ed25519: u(new Uint8Array(64)), mldsa65: u(new Uint8Array(3309)) }; // nobody checks these here: the verifier is a stand-in
const signedBy = { claims: u(JSON.stringify({ sub: SUB })), instance: { sub: SUB, iid: "i-1", ikey: { ed25519: u(ed25519.getPublicKey(ed)), mldsa65: u(ml.publicKey) },
  nbf: 0, exp: T + 60, capabilities: [], aud: "x", passport_leaf: u(new Uint8Array(32)), sig: none, pop: { aud: "x", nonce: "n", ts: T, sig: none } } };
const believes = { verify: () => ({ verdict: "valid" }), hold: () => ({ verdict: "valid" }) };
const { stable, pop } = splitPresentation(signedBy), REF = presentationRef(signedBy); // named by its digest, so that the headers stay small
const sign = async (authority, body) => {
  const headers = { "x-ainra-passport": REF, [POP_HEADER]: u(JSON.stringify(pop)) };
  return { ...headers, ...await signPresentation({ req: { method: "POST", authority, path: "/orders", headers, body }, keyid: "i-1", nonce: "n-1", created: T,
    instanceSign: (m) => ({ ed25519: ed25519.sign(m, ed), mldsa65: ml_dsa65.sign(ml.secretKey, m) }) }) };
};
const read = (req, each = () => {}) => new Promise((done) => { const parts = []; req.on("data", (part) => { each(String(part)); parts.push(part); }); req.on("end", () => done(Buffer.concat(parts))); });
/** What the README tells people to put in front of the gate, taken out of the README itself. */
const [, sample] = /```js\n(const LIMIT = 256 \* 1024;\n[^`]*)```/.exec(readFileSync(new URL("../README.md", import.meta.url), "utf8")), LIMIT = 256 * 1024;
let reader;
new Function("app", "PRIME_PATH", sample)({ use: (_paths, handler) => { reader = handler; } }, PRIME_PATH);
const shown = (req, res) => new Promise((next) => { reader(req, res, next); });
/** The gate behind one of Node's servers, and a service that reads whatever body reaches it. `before` stands in front of the gate. */
async function served({ http2: two, before = () => {} }) {
  const store = createPresentationStore(), reached = [];
  store.put(REF, stable, T + 60);
  const gate = ainraGate(believes, { now: () => T, requireSignature: true, store });
  const app = (req, res) => {
    const shim = { status: (c) => { res.statusCode = c; return shim; }, json: (b) => res.end(JSON.stringify(b)), setHeader: (k, v) => res.setHeader(k, v) };
    const go = () => gate(req, shim, async () => res.end(`read: ${req.rawBody?.length ? req.rawBody : (req.readableEnded ? "" : await read(req, (part) => reached.push(part)))}`));
    const first = before(req, res); // nothing in front of the gate, nothing between it and the headers
    if (first) first.then(go); else go();
  };
  const server = two ? http2.createServer({ settings: { maxHeaderListSize: 1 << 18 } }, app) : http.createServer({ maxHeaderSize: 1 << 18 }, app);
  await new Promise((up) => server.listen(0, "127.0.0.1", up));
  const { port } = server.address(), host = `127.0.0.1:${port}`;
  const client = two && http2.connect(`http://${host}`, { settings: { maxHeaderListSize: 1 << 18 } });
  if (client) client.on("error", () => {});
  /** Send what was signed over `body`, with `sent` instead: null ends the request with its headers. */
  const ask = async (body, sent, more = {}) => {
    // An ordinary HTTP/2 client says where it goes in `:authority`, and sends no `host`.
    const headers = { ...(!two && { host }), ...await sign(host, body && Buffer.from(body)), ...more };
    return new Promise((done) => {
      let code, why, text = "";
      const take = (r) => r.on("data", (d) => { text += d; }).on("end", () => done(code === 200 ? text : [code, why].filter(Boolean).join(" ") || "cut"));
      const r = two ? client.request({ ":method": "POST", ":path": "/orders", ...headers }, { endStream: sent === null })
        : http.request({ port, method: "POST", path: "/orders", headers, agent: false }, (a) => { code = a.statusCode; why = a.headers["x-ainra-reason"]; take(a); });
      if (two) take(r.on("response", (h) => { code = h[":status"]; why = h["x-ainra-reason"]; }).on("close", () => done("cut")));
      r.on("error", () => done("cut")); // the server ended it: nothing was read
      if (!two || sent !== null) r.end(sent ?? undefined);
    });
  };
  /** The same as bytes on a socket, for what no client library sends. */
  const raw = async (fields, body) => {
    const lines = Object.entries({ host, connection: "close", ...await sign(host) }).map(([k, v]) => `${k}: ${v}\r\n`).join("");
    return new Promise((done) => {
      let text = "";
      const s = connect(port, "127.0.0.1", () => s.write(`POST /orders HTTP/1.1\r\n${lines}${fields}\r\n${body}`));
      s.on("data", (d) => { text += d; }).on("error", () => {}).on("close", () => done(text ? text.slice(9, 12) : "cut"));
    });
  };
  /** A client that leaves in the middle of its body. */
  const leave = () => new Promise((gone) => {
    const s = connect(port, "127.0.0.1", () => s.write(`POST /orders HTTP/1.1\r\nhost: ${host}\r\ncontent-length: 10\r\n\r\nabc`, () => s.destroy()));
    s.on("close", () => setTimeout(gone, 50));
  });
  return { ask, raw, leave, reached, port, close: () => { client?.close(); server.close(); } };
}
const UNSEEN = "403 schema_violation"; // the reason docs/PRESENTATION.md names

test("INC-2026-020: a body added on the way reaches no service, over HTTP/1.1 and over HTTP/2", async () => {
  const one = await served({}), two = await served({ http2: true });
  try {
    assert.equal(await one.ask(null, null, { "content-length": "0" }), "read: ", "HTTP/1.1, the control: signed without a body, and none came");
    assert.equal(await one.ask(null, "EVIL", { "content-length": "4" }), UNSEEN, "HTTP/1.1, added");
    assert.equal(await one.ask(null, "EVIL", { "transfer-encoding": "chunked" }), UNSEEN, "HTTP/1.1, added in chunks");
    assert.equal(await two.ask(null, null), "read: ", "HTTP/2, the control: the stream ended with its headers");
    assert.equal(await two.ask(null, "EVIL"), UNSEEN, "HTTP/2, added, and nothing in the headers says so: THE POINT");
    assert.equal(await two.ask(null, "EVIL", { "content-length": "4" }), UNSEEN, "HTTP/2, added, with its length");
    assert.equal(await two.ask(null, "EVIL", { "content-length": "0" }), "cut", "HTTP/2, added, and said to be nothing: Node ends the connection");
    assert.deepEqual([one.reached, two.reached], [[], []], "and not one byte of it was read by the service");
  } finally { one.close(); two.close(); }
});

test("over HTTP/2 the host that was signed is the one in :authority, and another one beside it is refused", async () => {
  const two = await served({ http2: true });
  try {
    const own = `127.0.0.1:${two.port}`;
    assert.equal(await two.ask(null, null), "read: ", "an ordinary client");
    assert.equal(await two.ask(null, null, { host: own.toUpperCase() }), "read: ", "the same said twice");
    assert.equal(await two.ask(null, null, { host: "evil.example" }), "403 presentation_sig_invalid", "two hosts: the service might believe the other one");
    assert.equal(await two.ask(null, null, { ":authority": "evil.example", host: own }), "403 presentation_sig_invalid", "the other way round");
    const forNobody = await sign("");
    assert.equal(checkRequest(believes, signedBy, { now: () => T, requireSignature: true, binding: { method: "POST", authority: "", path: "/orders", headers: { ...forNobody } } }).reason, "presentation_sig_invalid", "signed for no host at all");
  } finally { two.close(); }
});

test("INC-2026-020: over HTTP/2 an empty body is one the gate must be shown, or told of", async () => {
  const two = await served({ http2: true }), first = await served({ http2: true, before: shown });
  try {
    assert.equal(await two.ask(null, ""), UNSEEN, "the stream is still open when the gate decides: nobody knows yet what comes");
    assert.equal(await two.ask(null, "", { "content-length": "0" }), "read: ", "it says there is none, and Node holds it to that");
    assert.equal(await two.ask("PAID", "PAID"), UNSEEN, "a signed body the gate was not given is refused, as over HTTP/1.1");
    assert.equal(await first.ask(null, ""), "read: ", "read first, and empty");
    assert.equal(await first.ask("PAID", "PAID"), "read: PAID", "read first, and it is what was signed");
    assert.equal(await first.ask("PAID", "EVIL"), "403 presentation_sig_invalid", "read first, and changed");
    assert.equal(await first.ask(null, "EVIL"), "403 presentation_sig_invalid", "read first, and added");
  } finally { two.close(); first.close(); }
});

test("the README's own lines hand the gate the body, over both versions, and no client can stop the server with them", async () => {
  const one = await served({ before: shown }), two = await served({ http2: true, before: shown });
  try {
    for (const [version, door] of [["HTTP/1.1", one], ["HTTP/2", two]]) {
      assert.equal(await door.ask("PAID", "PAID", version === "HTTP/1.1" ? { "content-length": "4" } : {}), "read: PAID", version);
      assert.equal(await door.ask(null, "EVIL", version === "HTTP/1.1" ? { "transfer-encoding": "chunked" } : {}), "403 presentation_sig_invalid", `${version}, added on the way`);
      assert.equal(await door.ask(null, "x".repeat(LIMIT + 1)), "413", `${version}, longer than the limit`);
    }
    await one.leave();
    assert.equal(await one.ask(null, null, { "content-length": "0" }), "read: ", "a client left in the middle, and the server still answers");
  } finally { one.close(); two.close(); }
});

test("INC-2026-020: a request let through without a body is held to it, whatever the server says of it", async () => {
  // What an older Node hands over when a thousand fields stand before the one that announces the body (CVE-2026-58044).
  const dropped = (req) => { delete req.headers["content-length"]; delete req.headers["transfer-encoding"]; };
  // What the `spdy` package hands over: HTTP/2 that calls itself 1.1 and shows no stream.
  const disguised = (req) => { for (const [k, value] of [["httpVersionMajor", 1], ["httpVersion", "1.1"], ["stream", undefined]]) Object.defineProperty(req, k, { value }); };
  const doors = { "an announcement dropped": [await served({ before: dropped }), [{ "content-length": "4" }, { "transfer-encoding": "chunked" }]], "HTTP/2 that says 1.1": [await served({ http2: true, before: disguised }), [{}]] };
  try {
    for (const [what, [door, ways]] of Object.entries(doors)) {
      assert.equal(await door.ask(null, null, ways.length > 1 ? { "content-length": "0" } : {}), "read: ", `${what}, the control`);
      for (const more of ways) assert.equal(await door.ask(null, "EVIL", more), "cut", `${what}: the first byte ends the request`);
      assert.deepEqual(door.reached, [], `${what}: and the service has read nothing`);
    }
  } finally { for (const [door] of Object.values(doors)) door.close(); }
  // The same with real fields. A Node with the cure answers 431, one without it drops the length: either way nothing is read.
  const real = await served({});
  try {
    assert.equal(await real.raw("", ""), "200", "the control");
    for (const [fields, body] of [["Content-Length: 4\r\n", "EVIL"], ["Transfer-Encoding: chunked\r\n", "4\r\nEVIL\r\n0\r\n\r\n"]]) {
      assert.match(await real.raw("a:\r\n".repeat(1100) + fields, body), /^(431|cut)$/, fields.trim());
      assert.match(await real.raw("a:\r\n".repeat(2100) + fields, body), /^(431|cut)$/, fields.trim());
    }
    assert.deepEqual(real.reached, []);
  } finally { real.close(); }
});

test("INC-2026-020: an empty rawBody from a reader that trusted the headers opens no door", async () => {
  const hide = (req) => { delete req.headers["content-length"]; delete req.headers["transfer-encoding"]; }, trusting = (req) => { hide(req); req.rawBody = Buffer.alloc(0); };
  const one = await served({ before: trusting }), two = await served({ http2: true, before: trusting });
  /** Somebody put bytes back for the service: they wait in the request. */
  const put = (req, bytes) => { for (const [k, value] of [["readableLength", bytes.length], ["readableBuffer", [bytes]]]) Object.defineProperty(req, k, { value }); };
  const late = await served({ before: async (req) => { trusting(req); await new Promise((r) => req.once("readable", r)); } });
  const back = await served({ before: async (req) => { req.rawBody = await read(req); put(req, req.rawBody); } });
  const other = await served({ before: async (req) => { req.rawBody = await read(req); put(req, Buffer.from("EVIL")); } });
  try {
    assert.equal(await one.ask(null, null, { "content-length": "0" }), "read: ", "the control");
    assert.equal(await one.ask(null, "EVIL", { "content-length": "4" }), "cut", "HTTP/1.1, hidden and added");
    assert.equal(await two.ask(null, null), "read: ", "the control");
    assert.equal(await two.ask(null, "EVIL"), "cut", "HTTP/2, added");
    assert.equal(await late.ask(null, "EVIL", { "content-length": "4" }), UNSEEN, "it waits already, beside the empty one");
    assert.equal(await back.ask("PAID", "PAID", { "content-length": "4" }), "read: PAID", "read, and put back for the service");
    assert.equal(await other.ask("PAID", "PAID", { "content-length": "4" }), UNSEEN, "as many bytes, and not the ones that were signed");
    assert.deepEqual([one.reached, two.reached, late.reached], [[], [], []], "and nothing was read");
  } finally { for (const d of [one, two, late, back, other]) d.close(); }
});

test("a signed body that arrives only when the service reads it passes, and nothing else does", async () => {
  // As adapters for serverless platforms do it: `rawBody` from the event, and a stream that gives the same bytes when asked.
  const gate = ainraGate(believes, { now: () => T, requireSignature: true, store: (() => { const s = createPresentationStore(); s.put(REF, stable, T + 60); return s; })() });
  const headers = { host: "shop.example", ...await sign("shop.example", Buffer.from("PAID")) };
  const read = (parts) => new Promise((done) => {
    const left = [...parts], got = [], seen = [];
    const req = Object.assign(new Readable({ read() { this.push(left.length ? left.shift() : null); } }), { method: "POST", url: "/orders", headers, rawBody: "PAID" });
    req.on("error", (e) => seen.push(e.message)).on("close", () => done([Buffer.concat(got).toString(), req.readableEnded ? "whole" : "ended by the gate", ...seen].join(" ")));
    gate(req, { status() { return this; }, json: (b) => done(b.reason), setHeader() {} }, () => req.on("data", (d) => got.push(d)));
  });
  const b = (t) => Buffer.from(t);
  assert.equal(await read([b("PAID")]), "PAID whole");
  assert.equal(await read([b("PA"), b("ID")]), "PAID whole", "in parts");
  assert.equal(await read(["PAID"]), "PAID whole", "as text");
  assert.equal(await read([b("EVIL")]), " ended by the gate", "another body");
  assert.equal(await read([b("PAID"), b("EVIL")]), "PAID ended by the gate", "and one behind it");
  assert.equal(await read([b("PAIDEVIL")]), " ended by the gate", "in one piece");
});

test("whatever somebody in front left on the request, the gate answers and never raises", async () => {
  // A reader has taken the first bytes and more wait: Node leaves a hole in its list. A stranger needs only two packets for it.
  const peeked = await served({ before: (req) => new Promise((go) => req.once("data", () => { req.pause(); setTimeout(go, 60); })) });
  const twice = () => new Promise((done) => {
    let text = "";
    const s = connect(peeked.port, "127.0.0.1", () => { s.setNoDelay(true); s.write("POST /orders HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-length: 12\r\n\r\nabcd"); setTimeout(() => s.write("efgh"), 20); setTimeout(() => s.write("ijkl"), 40); });
    s.on("data", (d) => { text += d; }).on("error", () => {}).on("close", () => done(text.slice(9, 12)));
  });
  try { assert.deepEqual([await twice(), await twice()], ["403", "403"], "refused, and the server answers the next one too"); } finally { peeked.close(); }

  const store = createPresentationStore(); store.put(REF, stable, T + 60);
  const gate = ainraGate(believes, { now: () => T, requireSignature: true, store });
  const signed = { host: "shop.example", ...await sign("shop.example") }, bad = () => { throw new Error("a getter that raises"); };
  const ask = (more, headers = signed) => {
    let said = "nothing";
    const req = Object.defineProperties(new Readable({ read() {} }), Object.getOwnPropertyDescriptors({ method: "POST", url: "/orders", headers }));
    for (const [k, d] of Object.entries(Object.getOwnPropertyDescriptors(more))) Object.defineProperty(req, k, { ...d, configurable: true });
    gate(req, { status() { return this; }, json: (b) => { said = b.reason; }, setHeader() {} }, () => { said = "allowed"; });
    return said;
  };
  assert.equal(ask({}), "allowed", "the control");
  const odd = [{ pay: 10 }, [1, 2], 7, 0n, true, Symbol("x"), () => {}, new Map(), new Date(0), NaN, new Proxy({}, { get: bad, getPrototypeOf: bad })];
  for (const rawBody of odd) { assert.notEqual(ask({ rawBody }), "allowed"); assert.notEqual(ask({ rawBody }, { host: "x" }), "allowed", "without a passport"); }
  for (const readableBuffer of [undefined, null, [], [null], [null, Buffer.from("x")], [{}], [7], 7, {}, { [Symbol.iterator]: bad }])
    assert.equal(ask({ readableLength: 1, readableBuffer }), "schema_violation", "something waits, and it is not what was signed");
  for (const k of ["rawBody", "readableLength", "readableBuffer", "readableDidRead", "push"]) {
    const more = Object.defineProperty(k === "readableBuffer" ? { readableLength: 1 } : {}, k, { get: bad, enumerable: true });
    assert.equal(ask(more), "schema_violation", `${k} raises`);
  }
});

test("INC-2026-020: a body that came before the gate looked, or that somebody read and kept, is not taken for none", async () => {
  const hide = (req) => { delete req.headers["content-length"]; };
  const late = await served({ before: async (req) => { hide(req); await new Promise((r) => req.once("readable", r)); } });
  const eaten = await served({ before: async (req) => { hide(req); await read(req); } });
  try {
    assert.equal(await late.ask(null, "EVIL", { "content-length": "4" }), UNSEEN, "it waits in the request");
    assert.equal(await eaten.ask(null, "EVIL", { "content-length": "4" }), UNSEEN, "somebody read it and did not hand it on");
    assert.equal(await eaten.ask(null, null, { "content-length": "0" }), "read: ", "read to its end, and there was none");
  } finally { late.close(); eaten.close(); }
});

test("INC-2026-020: checkRequest wants the body the request has, in any form that is still its bytes", async () => {
  const PAID = new TextEncoder().encode('{"pay":10}'), bare = await sign("shop.example"), paid = await sign("shop.example", PAID);
  const ask = (headers, more, body) => {
    const r = checkRequest(believes, signedBy, { now: () => T, requireSignature: true, binding: { method: "POST", authority: "shop.example", path: "/orders", headers: { ...headers, ...more }, ...(body !== undefined && { body }) } });
    return r.allow ? "allowed" : r.reason;
  };
  const no = "presentation_sig_invalid";
  assert.equal(ask(bare, {}), "allowed", "the control");
  assert.equal(ask(bare, { "content-length": "0" }), "allowed");
  assert.equal(ask(bare, { "content-length": "14" }), no, "it says fourteen bytes, and none were passed on");
  assert.equal(ask(bare, { "content-length": "14" }, new Uint8Array(0)), no, "or an empty body was");
  assert.equal(ask(bare, { "transfer-encoding": "chunked" }), no);
  for (const [form, b] of [["bytes", PAID], ["a Buffer", Buffer.from(PAID)], ["an ArrayBuffer, as fetch gives it", PAID.buffer.slice(0)], ["a DataView", new DataView(PAID.buffer.slice(0))], ["text", '{"pay":10}']]) {
    assert.equal(ask(paid, {}, b), "allowed", `signed, and passed on as ${form}`);
    assert.equal(ask(bare, {}, b), no, `added on the way, and passed on as ${form}`);
  }
  for (const b of [{ pay: 10 }, [10], 10, new Map(), new Blob(["x"])]) assert.equal(ask(bare, {}, b), no, `something was passed on, and it is not the bytes: ${Object.prototype.toString.call(b)}`);
  assert.equal(ask(bare, {}, {}), "allowed", "what Express 4 puts there when a request has none");
});

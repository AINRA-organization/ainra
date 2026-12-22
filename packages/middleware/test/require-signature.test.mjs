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
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import { Verifier, ainraGate, checkRequest } from "../dist/index.js";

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

// INC-2026-020 (D-134). Over HTTP/1.1 a request says when it has a body. Over HTTP/2 it need not, and the gate that only
// looked for a length took a body that was added on the way for none, and let it through to the service. So this asks
// Node's own two servers, with a request that is really signed: what they say of a body is the whole question.
const sdk = new URL("../../sdk-ts/", import.meta.url), from = createRequire(new URL("package.json", sdk));
const { ed25519 } = await import(pathToFileURL(from.resolve("@noble/curves/ed25519")).href);
const { ml_dsa65 } = await import(pathToFileURL(from.resolve("@noble/post-quantum/ml-dsa")).href);
const { signPresentation } = await import(new URL("dist/index.js", sdk).href);
const u = (b) => Buffer.from(b).toString("base64url"), T = 1_800_000_000, SUB = "ainra:registrar-01:acme:invoicing@1.0.0";
const ed = ed25519.utils.randomPrivateKey(), ml = ml_dsa65.keygen(new Uint8Array(32).fill(3));
const none = { ed25519: u(new Uint8Array(64)), mldsa65: u(new Uint8Array(3309)) }; // nobody checks these here: the verifier is a stand-in
const signedBy = { claims: u(JSON.stringify({ sub: SUB })), instance: { sub: SUB, iid: "i-1", ikey: { ed25519: u(ed25519.getPublicKey(ed)), mldsa65: u(ml.publicKey) },
  nbf: 0, exp: T + 60, capabilities: [], aud: "x", passport_leaf: u(new Uint8Array(32)), sig: none, pop: { aud: "x", nonce: "n", ts: T, sig: none } } };
const believes = { verify: () => ({ verdict: "valid" }), hold: () => ({ verdict: "valid" }) };
const sign = async (authority, body) => {
  const headers = { "x-ainra-passport": u(JSON.stringify(signedBy)) };
  return { ...headers, ...await signPresentation({ req: { method: "POST", authority, path: "/orders", headers, body }, keyid: "i-1", nonce: "n-1", created: T,
    instanceSign: (m) => ({ ed25519: ed25519.sign(m, ed), mldsa65: ml_dsa65.sign(ml.secretKey, m) }) }) };
};
/** Read a body as the README says to. */
const read = (req, each = () => {}) => new Promise((done) => { const parts = []; req.on("data", (part) => { each(String(part)); parts.push(part); }); req.on("end", () => done(Buffer.concat(parts))); });
/** The gate behind one of Node's servers, and a service that reads whatever body reaches it. `first`: the raw bytes are captured before the gate. */
async function served({ http2: two, first = false }) {
  const gate = ainraGate(believes, { now: () => T, requireSignature: true }), reached = [];
  const app = async (req, res) => {
    if (first) req.rawBody = await read(req);
    const shim = { status: (c) => { res.statusCode = c; return shim; }, json: (b) => res.end(JSON.stringify(b)), setHeader: (k, v) => res.setHeader(k, v) };
    gate(req, shim, async () => res.end(`read: ${first ? req.rawBody : await read(req, (part) => reached.push(part))}`));
  };
  const server = two ? http2.createServer({ settings: { maxHeaderListSize: 1 << 18 } }, app) : http.createServer({ maxHeaderSize: 1 << 18 }, app);
  await new Promise((up) => server.listen(0, "127.0.0.1", up));
  const { port } = server.address(), host = `127.0.0.1:${port}`;
  const client = two && http2.connect(`http://${host}`, { settings: { maxHeaderListSize: 1 << 18 } });
  if (client) client.on("error", () => {});
  /** Send what was signed over `body`, with `sent` instead: null ends the request with its headers. */
  const ask = async (body, sent, more = {}) => {
    const headers = { host, ...await sign(host, body && Buffer.from(body)), ...more };
    return new Promise((done) => {
      let code, text = "";
      const take = (r) => r.on("data", (d) => { text += d; }).on("end", () => done(code === 200 ? text : code));
      const r = two ? client.request({ ":method": "POST", ":path": "/orders", ...headers }, { endStream: sent === null })
        : http.request({ port, method: "POST", path: "/orders", headers, agent: false }, (a) => { code = a.statusCode; take(a); });
      if (two) take(r.on("response", (h) => { code = h[":status"]; }));
      r.on("error", () => done("cut")); // the server ended it: nothing was read
      if (!two || sent !== null) r.end(sent ?? undefined);
    });
  };
  return { ask, reached, close: () => { client?.close(); server.close(); } };
}

test("INC-2026-020: a body added on the way reaches no service, over HTTP/1.1 and over HTTP/2", async () => {
  const one = await served({}), two = await served({ http2: true });
  try {
    assert.equal(await one.ask(null, null, { "content-length": "0" }), "read: ", "HTTP/1.1, the control: signed without a body, and none came");
    assert.equal(await one.ask(null, "EVIL", { "content-length": "4" }), 403, "HTTP/1.1, added");
    assert.equal(await one.ask(null, "EVIL", { "transfer-encoding": "chunked" }), 403, "HTTP/1.1, added in chunks");
    assert.equal(await two.ask(null, null), "read: ", "HTTP/2, the control: the stream ended with its headers");
    assert.equal(await two.ask(null, "EVIL"), 403, "HTTP/2, added, and nothing in the headers says so: THE POINT");
    assert.equal(await two.ask(null, "EVIL", { "content-length": "4" }), 403, "HTTP/2, added, with its length");
    assert.equal(await two.ask(null, "EVIL", { "content-length": "0" }), "cut", "HTTP/2, added, and said to be nothing: Node ends the connection");
    assert.deepEqual([one.reached, two.reached], [[], []], "and not one byte of it was read by the service");
  } finally { one.close(); two.close(); }
});

test("INC-2026-020: over HTTP/2 an empty body is one the gate must be shown, or told of", async () => {
  const two = await served({ http2: true }), shown = await served({ http2: true, first: true });
  try {
    assert.equal(await two.ask(null, ""), 403, "the stream is still open when the gate decides: nobody knows yet what comes");
    assert.equal(await two.ask(null, "", { "content-length": "0" }), "read: ", "it says there is none, and Node holds it to that");
    assert.equal(await two.ask("PAID", "PAID"), 403, "a signed body the gate was not given is refused, as over HTTP/1.1");
    assert.equal(await shown.ask(null, ""), "read: ", "read first, and empty");
    assert.equal(await shown.ask("PAID", "PAID"), "read: PAID", "read first, and it is what was signed");
    assert.equal(await shown.ask("PAID", "EVIL"), 403, "read first, and changed");
    assert.equal(await shown.ask(null, "EVIL"), 403, "read first, and added");
  } finally { two.close(); shown.close(); }
});

test("INC-2026-020: checkRequest refuses a request that says it has a body when it was handed none", async () => {
  const headers = await sign("shop.example");
  const ask = (more, body) => {
    const r = checkRequest(believes, signedBy, { now: () => T, requireSignature: true, binding: { method: "POST", authority: "shop.example", path: "/orders", headers: { ...headers, ...more }, ...(body && { body }) } });
    return r.allow ? "allowed" : r.reason;
  };
  assert.equal(ask({}), "allowed", "the control");
  assert.equal(ask({ "content-length": "0" }), "allowed");
  assert.equal(ask({ "content-length": "14" }), "presentation_sig_invalid", "it says fourteen bytes, and none were passed on");
  assert.equal(ask({ "content-length": "14" }, new Uint8Array(0)), "presentation_sig_invalid", "or an empty body was");
  assert.equal(ask({ "transfer-encoding": "chunked" }), "presentation_sig_invalid");
});

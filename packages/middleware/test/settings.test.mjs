// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// A gate's settings, asked over real HTTP/1.1 and HTTP/2.
//
// A setting written the wrong way used to be taken without a word. `requireSignature: "true"`, which is what a text
// file or an environment variable gives, asked for a signature and skipped the look at the body: a request that an
// agent had signed without a body was let in with somebody else's body behind it. A deny entry in capitals denied
// nobody. Each setting is now read once, when the gate is made, and a wrong one stops the start with a sentence that
// names it. Every line here asks a real server the same question, "is this request let in?", and for a wrong setting
// the answer has to be that no gate was made.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import http2 from "node:http2";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import { Verifier, ainraGate, ainraPrime, ainraLinkGate, checkRequest, createPresentationStore } from "../dist/index.js";
import { signPresentation, splitPresentation, presentationRef, POP_HEADER, createDirectoryHolder } from "@ainra/sdk";

const sdk = createRequire(import.meta.resolve("@ainra/sdk"));
const { ed25519 } = await import(pathToFileURL(sdk.resolve("@noble/curves/ed25519")).href);
const { ml_dsa65 } = await import(pathToFileURL(sdk.resolve("@noble/post-quantum/ml-dsa")).href);
const load = (f) => JSON.parse(readFileSync(new URL(`./fixtures/${f}`, import.meta.url), "utf8"));
const roots = load("roots.json"), directory = load("directory.json"), passport = load("bundle-valid.json"), NOW = load("meta.json").now;
const u = (b) => Buffer.from(b).toString("base64url"), BIG = 1 << 18;

/** One request over a real connection to a server that stands in front of the gate `make()` gives. `kind` is `h1` (a
 *  length), `h1-chunked` or `h2`; with `parser` a body parser stands in front and keeps no original, as many do. */
async function ask(make, kind, { headers, body, parser = false, method = "POST" }) {
  let gate;
  try { gate = make(); } catch (e) { return `no start: ${e.message}`; }
  const app = (req, res) => {
    res.status = (c) => { res.statusCode = c; return res; };
    res.json = (b) => res.end(JSON.stringify(b));
    const go = () => gate(req, res, () => {
      if (req.body !== undefined) return res.end(`LET IN, the service acts on ${JSON.stringify(req.body)}`);
      const c = []; req.on("data", (d) => c.push(d)); req.on("end", () => res.end(`LET IN, the service read ${Buffer.concat(c).length} bytes`));
      req.on("error", () => { try { res.statusCode = 400; res.end("cut"); } catch { /* gone */ } });
    });
    if (!parser) return go();
    const c = []; req.on("data", (d) => c.push(d));
    req.on("end", () => { const t = Buffer.concat(c).toString(); if (t) req.body = JSON.parse(t); go(); });
  };
  const srv = kind === "h2" ? http2.createServer({ settings: { maxHeaderListSize: BIG } }, app) : http.createServer({ maxHeaderSize: BIG }, app);
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;
  const out = await Promise.race([new Promise((r) => setTimeout(() => r("no answer in 5 s"), 5000)), new Promise((r) => {
    if (kind === "h2") {
      const s = http2.connect(`http://127.0.0.1:${port}`, { maxSendHeaderBlockLength: BIG, settings: { maxHeaderListSize: BIG } });
      const q = s.request({ ":method": method, ":path": "/orders", ":authority": "shop.example", ...headers });
      let b = ""; q.on("data", (d) => { b += d; }); q.on("end", () => { s.close(); r(b); }); q.on("error", (e) => r(`error ${e.message}`));
      q.end(body);
    } else {
      const length = body === undefined ? {} : kind === "h1" ? { "content-length": Buffer.byteLength(body) } : { "transfer-encoding": "chunked" };
      const q = http.request({ port, host: "127.0.0.1", method, path: "/orders", headers: { ...headers, host: "shop.example", ...length } }, (x) => {
        let b = ""; x.on("data", (d) => { b += d; }); x.on("end", () => r(b));
      });
      q.on("error", (e) => r(`error ${e.message}`)); q.end(body);
    }
  })]);
  srv.close(); srv.closeAllConnections?.();
  return out.startsWith("LET IN") || out.startsWith("no ") || out.startsWith("error") ? out : out.replace(/^.*"reason":"([^"]*)".*$/s, "refused: $1");
}

// A request that a running copy signed WITHOUT a body. Whoever holds it sends it on with a body of their own.
const T = 1_800_000_000, SUB = "ainra:registrar-01:acme:invoicing@1.0.0";
const ed = ed25519.utils.randomPrivateKey(), ml = ml_dsa65.keygen(new Uint8Array(32).fill(3));
const none = { ed25519: u(new Uint8Array(64)), mldsa65: u(new Uint8Array(3309)) };
const copy = { claims: u(JSON.stringify({ sub: SUB })), instance: { sub: SUB, iid: "i-1", ikey: { ed25519: u(ed25519.getPublicKey(ed)), mldsa65: u(ml.publicKey) },
  nbf: 0, exp: T + 60, capabilities: [], aud: "x", passport_leaf: u(new Uint8Array(32)), sig: none, pop: { aud: "x", nonce: "n", ts: T, sig: none } } };
const believes = { verify: () => ({ verdict: "valid" }), hold: () => ({ verdict: "valid" }), verifyLink() {} };
const { stable, pop } = splitPresentation(copy), REF = presentationRef(copy);
const h0 = { "x-ainra-passport": REF, [POP_HEADER]: u(JSON.stringify(pop)) };
const signedWithoutBody = { ...h0, ...await signPresentation({ req: { method: "POST", authority: "shop.example", path: "/orders", headers: h0 }, keyid: "i-1", nonce: "n-1", created: T,
  instanceSign: (m) => ({ ed25519: ed25519.sign(m, ed), mldsa65: ml_dsa65.sign(ml.secretKey, m) }) }) };
const signing = (requireSignature) => () => {
  const store = createPresentationStore(); store.put(REF, stable, T + 60);
  return ainraGate(believes, { requireSignature, store, now: () => T });
};
const KINDS = ["h1", "h1-chunked", "h2"];

test("a request signed without a body and sent with one is never let in, however requireSignature is written", async () => {
  for (const kind of KINDS) for (const parser of [true, false]) {
    const where = `${kind}${parser ? ", a body parser in front" : ""}`;
    assert.match(await ask(signing(true), kind, { headers: signedWithoutBody, body: '{"pay":1000}', parser }), /^refused: /, `true, ${where}`);
    for (const wrong of ["true", 1, "yes", "false", 0, "", {}, [], null]) {
      const got = await ask(signing(wrong), kind, { headers: signedWithoutBody, body: '{"pay":1000}', parser });
      assert.match(got, /^no start: ainraGate: requireSignature must be true or false\. .* was given\.$/, `${JSON.stringify(wrong)}, ${where}: ${got}`);
    }
  }
  // The control: this harness can let a request in. A gate that was told not to ask for a signature does.
  assert.match(await ask(signing(false), "h2", { headers: signedWithoutBody, body: '{"pay":1000}', parser: true }), /^LET IN/);
  assert.match(await ask(signing(undefined), "h1", { headers: signedWithoutBody, body: '{"pay":1000}' }), /^LET IN/);
});

test("checkRequest reads requireSignature the same way, at each call", () => {
  for (const wrong of ["true", 1, 0, ""]) assert.throws(() => checkRequest(believes, copy, { requireSignature: wrong }), /checkRequest: requireSignature must be true or false/);
  assert.equal(checkRequest(believes, copy, { requireSignature: true }).allow, false, "asked for a signature, with nothing to check it over");
  assert.equal(checkRequest(believes, copy, {}).allow, true);
});

test("a deny entry that can match no passport stops the start: over HTTP/1.1 and HTTP/2 the passport it meant is never let in", async () => {
  const header = { "x-ainra-passport": u(JSON.stringify(passport)) };
  const gateWith = (policy) => () => ainraGate(Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh, "F2", false, "", policy), { now: () => NOW });
  for (const kind of ["h1", "h2"]) {
    assert.match(await ask(gateWith(undefined), kind, { headers: header, method: "GET" }), /^LET IN/, `${kind}: the passport itself is good`);
    for (const right of ["registrar-07", "ainra:registrar-07:acme:invoicing", "ainra:registrar-07:acme:invoicing@1.0.0"])
      assert.equal(await ask(gateWith({ deny: [right] }), kind, { headers: header, method: "GET" }), "refused: denied_by_policy", `${kind}: ${right}`);
    for (const wrong of ["REGISTRAR-07", "registrar-07 ", "acme:invoicing", "ainra:registrar-07:acme", "ainra:registrar-07", "did:ainra:registrar-07:acme:invoicing",
      "ainra:registrar-07:acme:INVOICING", "ainra:registrar-07:acme:*", "ainra:registrar-07:acme:invoicing@*", "", 7]) {
      const got = await ask(gateWith({ deny: [wrong] }), kind, { headers: header, method: "GET" });
      assert.match(got, /^no start: Verifier\.fromDirectoryB64: policy\.deny\[0\] is .*, and that can match no passport\./, `${kind}: ${JSON.stringify(wrong)}: ${got}`);
    }
  }
});

test("a yes or a no is true or false, a limit is a whole number in its range, and each wrong one is named", () => {
  const V = (...a) => Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh, ...a), v = V(), store = createPresentationStore();
  const source = () => ({ index: { links: [] }, status: {} });
  for (const [what, make, says] of [
    ["a nonce cache that nothing would ask", () => ainraGate(v, { seenNonce: () => false }), /ainraGate: seenNonce is given and requireSignature is not true/],
    ["a store that is none", () => ainraGate(v, { store: {} }), /ainraGate: store must be an object with get\(\) and put\(\)\. an object was given\./],
    ["a clock that is no function", () => ainraGate(v, { now: 5 }), /ainraGate: now must be a function\. 5 \(a number\) was given\./],
    ["no verifier", () => ainraGate(null), /ainraGate: the verifier must be a Verifier.*nothing was given/],
    ["a verifier that is none", () => ainraGate({}), /ainraGate: the verifier must be a Verifier.*an object was given/],
    ["a promise of a verifier", () => ainraGate(Promise.resolve(v)), /ainraGate: the verifier must be a Verifier.*a promise was given/],
    ["a verifier that cannot read a link", () => ainraLinkGate({ verify() {}, hold() {} }, { verifiedKey: () => null, source }), /ainraLinkGate: the verifier must be a Verifier/],
    ["prime without a store", () => ainraPrime(v, {}), /ainraPrime: store must be an object with get\(\) and put\(\)/],
    ["a link gate without a source", () => ainraLinkGate(v, { verifiedKey: () => null }), /ainraLinkGate: source must be a function/],
    ["a store of text", () => createPresentationStore({ max: "2" }), /createPresentationStore: max must be a whole number of bundles, 1 or more\. "2" \(text\) was given\./],
    ["a store of NaN", () => createPresentationStore({ max: NaN }), /max must be a whole number of bundles, 1 or more\. NaN/],
    ["a store of -1", () => createPresentationStore({ max: -1 }), /max must be a whole number of bundles, 1 or more\. -1/],
    ["a store without end", () => createPresentationStore({ max: Infinity }), /max must be a whole number of bundles/],
    ["a class in small letters", () => V("f1"), /freshness must be "F1", "F2" or "F3"\. "f1" \(text\) was given\./],
    ["a class that is none", () => V("F9"), /freshness must be "F1", "F2" or "F3"/],
    ["currency as text", () => V("F2", "false"), /currency must be true or false\. "false" \(text\) was given\./],
    ["the policy where the audience stands", () => V("F2", false, { deny: ["registrar-07"] }), /audience must be text/],
    ["a directory's age as text", () => V("F2", false, "", { maxDirectoryAgeS: "3600" }), /policy\.maxDirectoryAgeS must be a whole number of seconds, 0 or more\. "3600" \(text\) was given\./],
    ["a deny that is no list", () => V("F2", false, "", { deny: "registrar-07" }), /policy\.deny must be a list/],
    ["a policy that is no object", () => V("F2", false, "", "strict"), /policy must be a plain object/],
    ["a policy that is a Map", () => V("F2", false, "", new Map([["deny", ["registrar-07"]]])), /policy must be a plain object/],
    ["no policy where one was meant", () => V("F2", false, "", null), /policy must be a plain object/],
    ["a deny list with a hole", () => V("F2", false, "", { deny: [, "registrar-07"] }), /policy\.deny\[0\] is nothing, and that can match no passport/],
    ["a blank audience", () => V("F2", false, " "), /audience must be text.*not blank/],
    ["a class of nothing", () => V(null), /freshness must be "F1", "F2" or "F3"/],
    ["currency of nothing", () => V("F2", null), /currency must be true or false/],
    ["a floor that is no number", () => createDirectoryHolder({ rootEd25519: new Uint8Array(32), rootSlh: new Uint8Array(32), minEpoch: NaN }), /createDirectoryHolder: minEpoch must be a whole number, 0 or more/],
    ["streams without a source", () => ainraGate(v, { streams: {} }), /ainraGate: streams\.source must be a function/],
    ["a period as text", () => ainraGate(v, { streams: { source, everyMs: "10s" } }), /ainraGate: streams\.everyMs must be a number of milliseconds, more than 0\. "10s" \(text\) was given\./],
    ["a period of nothing", () => ainraLinkGate(v, { verifiedKey: () => null, source, streams: { everyMs: 0 } }), /ainraLinkGate: streams\.everyMs must be a number of milliseconds, more than 0/],
  ]) assert.throws(make, says, what);
});

test("every setting that was right is taken as before", () => {
  const V = (...a) => Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh, ...a), v = V(), store = createPresentationStore({ max: 2 });
  const source = () => ({ index: { links: [] }, status: {} }), now = () => NOW, quiet = () => {};
  for (const a of [[], ["F1"], ["F3", true, "https://shop.example", { deny: ["registrar-08"], maxDirectoryAgeS: 0 }], [undefined, undefined, undefined, undefined], ["F2", false, null]]) assert.ok(V(...a));
  for (const o of [undefined, {}, { requireSignature: false }, { requireSignature: true, seenNonce: () => false, store, now, header: "x-passport", popHeader: "x-pop", onDeny: quiet },
    { requireSignature: undefined, store: undefined, now: null, seenNonce: null, onDeny: null }]) assert.equal(typeof ainraGate(v, o), "function");
  assert.equal(typeof ainraGate(v, { streams: { source: () => ({}), everyMs: 1000.5, onCut: quiet } }), "function");
  assert.equal(typeof ainraLinkGate(v, { verifiedToken: () => null, source, streams: { everyMs: 20 } }), "function");
  assert.equal(typeof ainraGate(v, { streams: { source: () => ({}), everyMs: null, onCut: null } }), "function"); // null: the usual period
  assert.equal(typeof ainraGate(() => v), "function"); // a function that returns the current verifier, since 0.11
  assert.equal(typeof ainraPrime(v, { store, now, onDeny: quiet }), "function");
  assert.equal(typeof ainraLinkGate(v, { verifiedKey: () => null, source, capability: () => undefined, now, onDeny: quiet }), "function");
  assert.ok(createPresentationStore() && createPresentationStore({ max: 1 }) && createPresentationStore({ max: null }));
  assert.equal(createDirectoryHolder({ rootEd25519: new Uint8Array(32), rootSlh: new Uint8Array(32), minEpoch: 3 }).floor(), 3);
});

test("a clock that gives no number: no gate is made with it, and one that goes wrong later refuses every request", async () => {
  const V = (...a) => Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh, ...a), v = V();
  const header = { "x-ainra-passport": u(JSON.stringify(passport)) }, tenYears = NOW + 10 * 366 * 86400, source = () => ({ index: { links: [] }, status: {} });
  // The control: at its own time the passport is let in, and ten years on it is refused by name.
  assert.match(await ask(() => ainraGate(v, { now: () => NOW }), "h2", { headers: header, method: "GET" }), /^LET IN/);
  assert.equal(await ask(() => ainraGate(v, { now: () => tenYears }), "h1", { headers: header, method: "GET" }), "refused: expired");
  // Each of these made every comparison of time answer "no": the passport was let in ten years after its end.
  for (const [what, clock] of [["an async clock", async () => tenYears], ["a clock that gives nothing", () => undefined], ["NaN", () => NaN], ["text", () => "soon"],
    ["a Date", () => new Date(tenYears * 1000)], ["the time as text", () => String(tenYears)], ["a time before the beginning", () => -1], ["no end", () => Infinity]]) {
    for (const kind of ["h1", "h2"]) {
      const got = await ask(() => ainraGate(v, { now: clock }), kind, { headers: header, method: "GET" });
      assert.match(got, /^no start: ainraGate: now\(\) must give the time in seconds, a number, as Date\.now\(\) \/ 1000 is\. .* was given back\.$/, `${what}, ${kind}: ${got}`);
    }
    assert.throws(() => ainraPrime(v, { store: createPresentationStore(), now: clock }), /ainraPrime: now\(\) must give the time in seconds/, what);
    assert.throws(() => ainraLinkGate(v, { verifiedKey: () => null, source, now: clock }), /ainraLinkGate: now\(\) must give the time in seconds/, what);
    assert.equal(checkRequest(v, passport, { now: clock }).reason, "schema_violation", `checkRequest, ${what}`);
  }
  // A clock that was right at the start and gives no number afterwards.
  for (const kind of ["h1", "h2"]) {
    let asked = 0;
    assert.equal(await ask(() => ainraGate(v, { now: () => (asked++ === 0 ? NOW : NaN) }), kind, { headers: header, method: "GET" }), "refused: schema_violation", kind);
  }
  // A fraction is a time: Date.now() / 1000 is one.
  assert.match(await ask(() => ainraGate(v, { now: () => NOW + 0.5 }), "h1", { headers: header, method: "GET" }), /^LET IN/);
});

test("each setting is read one time, from the settings and from what they were made of, and nothing else stops a start", () => {
  const V = (...a) => Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh, ...a), v = V(), store = createPresentationStore();
  let reads = 0;
  const twice = { get requireSignature() { return reads++ === 0; }, store, now: () => NOW };
  const gate = ainraGate(believes, twice);
  assert.equal(reads, 1, "asked once: a setting that answers differently the second time is not asked a second time");
  const res = { setHeader() {}, status(c) { this.code = c; return this; }, json() {} };
  gate({ headers: { "x-ainra-passport": u(JSON.stringify(copy)) }, method: "GET", url: "/" }, res, () => { res.code = 200; });
  assert.equal(res.code, 403, "and the first answer is the one that counts: the signature is asked for");
  // one object for the gate and for prime, as an application keeps its settings
  const shared = { store, requireSignature: true, now: () => NOW };
  assert.equal(typeof ainraGate(v, shared), "function");
  assert.equal(typeof ainraPrime(v, shared), "function");
  // what somebody added to Object.prototype is not this gate's setting
  Object.prototype.extend = () => {};
  try { assert.equal(typeof ainraGate(v, { now: () => NOW }), "function"); } finally { delete Object.prototype.extend; }
  assert.ok(createPresentationStore({ max: null }), "null says none for what a gate holds, as it did");
  assert.throws(() => ainraGate(v, null), /ainraGate: its settings must be an object/);
});

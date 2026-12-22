// SPDX-License-Identifier: Apache-2.0 OR MIT
// How a presentation is written down, before anybody asks whether it is good (D-133). `make shapes` sends the same texts to
// the three gates; this holds the Node gate alone. What a presenter writes is refused by name, and never an exception: until
// 0.11.0 a header that decoded to `null` was one, and it stopped a server that did not catch it (INC-2026-019).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Verifier, ainraGate, ainraPrime, checkRequest, createPresentationStore, presentationRef, verdictEvent } from "../dist/index.js";

const fx = (f) => JSON.parse(readFileSync(new URL("fixtures/" + f, import.meta.url), "utf8"));
const roots = fx("roots.json"), bundle = fx("bundle-valid.json"), now = () => fx("meta.json").now;
const verifier = Verifier.fromDirectoryB64(fx("directory.json"), roots.root_ed25519, roots.root_slh);
const b64 = (t) => Buffer.from(t).toString("base64url");

function answer(handler, req) {
  const h = {};
  let code = 200, body;
  const res = { setHeader: (k, v) => { h[k] = v; }, status: (c) => { code = c; return res; }, json: (b) => { body = b; return res; } };
  handler(req, res, () => {});
  return { code, reason: h["x-ainra-reason"], event: h["x-ainra-verdict"] && JSON.parse(h["x-ainra-verdict"]), body };
}
const ask = (value, opts = {}) => answer(ainraGate(verifier, { now, ...opts }), { headers: { "x-ainra-passport": value } });
const prime = (rawBody, store = createPresentationStore()) => answer(ainraPrime(verifier, { store, now }), { method: "POST", headers: {}, rawBody: Buffer.from(rawBody) });

test("JSON that is no presentation is refused by name at every door, never an exception", () => {
  for (const t of ["null", "true", "false", "0", "7", '"x"', '""', "[]", "[null]", "{}", '{"instance":null}', '{"claims":null}']) {
    const r = ask(b64(t));
    assert.equal(`${r.code} ${r.reason}`, "403 schema_violation", t);
    assert.equal(r.event.status, "invalid", t);
    assert.equal(`${ask(t).code}`, "403", `${t}, as it is`);
    assert.equal(answer(ainraGate(verifier, { now }), { headers: {}, body: { ainra_passport: b64(t) } }).code, 403, `${t}, in the body`);
    assert.equal(answer(ainraGate(verifier, { now }), { headers: {}, body: { ainra_passport: JSON.parse(t) } }).code, 403, `${t}, parsed in the body`);
    assert.equal(prime(t).code, 403, `${t}, sent once`);
    assert.equal(checkRequest(verifier, b64(t), { now }).allow, false, t);
  }
  for (const nothing of [null, undefined]) assert.equal(verdictEvent(nothing, { verdict: "invalid", reason: "schema_violation" }, 0).name, null);
});

test("two passports are no passport, on two lines of a header or in a list in the body", () => {
  const good = b64(JSON.stringify(bundle)), gate = ainraGate(verifier, { now }), code = (req) => answer(gate, req).code;
  assert.equal(code({ headers: { "x-ainra-passport": [good] } }), 200, "one line, handed over as a list of one");
  assert.equal(code({ headers: { "x-ainra-passport": [good, good] } }), 403);
  assert.equal(code({ headers: {}, body: { ainra_passport: bundle } }), 200);
  assert.equal(code({ headers: {}, body: { ainra_passport: [bundle] } }), 403);
  assert.equal(code({ headers: { "x-ainra-passport": "" }, body: { ainra_passport: bundle } }), 403, "the header is the presentation when there is one");
});

test("the bytes that were sent decide, not what a body parser made of them", () => {
  const text = JSON.stringify(bundle), sent = (rawBody) => answer(ainraPrime(verifier, { store: createPresentationStore(), now }), { method: "POST", headers: {}, body: bundle, rawBody }).code;
  assert.equal(sent(undefined), 201, "no bytes at hand: what the parser says");
  assert.equal(sent(Buffer.from(text)), 201);
  assert.equal(sent(Buffer.from(`\ufeff${text}`)), 403, "a byte order mark, which express.json() takes");
  assert.equal(sent(Buffer.from(`\ufeff${text}`, "utf16le")), 403, "and UTF-16 that names itself");
});

test("a proof of possession that is no proof is refused by name", () => {
  const store = createPresentationStore(), ref = prime(JSON.stringify(bundle), store).body.ref;
  const code = (pop) => answer(ainraGate(verifier, { now, store }), { headers: { "x-ainra-passport": ref, "x-ainra-pop": pop } }).code;
  // The passport is presented directly and needs no proof: one that can be read is left aside, one that cannot is refused.
  for (const t of ["null", "7", '"x"', "[]", "{}"]) assert.equal(code(b64(t)), 200, `${t}: read, and not needed`);
  assert.equal(code("{}"), 200, "the JSON itself is one of the two ways to write it");
  for (const pop of [b64("not json"), "null", "7", '"x"', "[]", "not json", ""]) assert.equal(code(pop), 403, `${pop}: no proof anybody can read`);
});

test("a good passport beside something no digest can hold passes the gate, and cannot be named by digest", () => {
  const nest = (n) => { let v = []; while (--n) v = [v]; return v; };
  for (const [what, odd] of [["a fraction", { zzz: 1.5 }], ["half a surrogate pair", { zzz: "\ud83d" }], ["128 lists in lists", { zzz: nest(128) }], ["a member named é", { "é": 1 }], ["2^53", { zzz: 2 ** 53 }]]) {
    const text = JSON.stringify({ ...bundle, ...odd }), store = createPresentationStore();
    assert.equal(ask(b64(text)).code, 200, `${what}: nobody named it, so nobody reads it`);
    const r = prime(text, store);
    assert.equal(`${r.code} ${r.reason}`, "403 schema_violation", what);
    assert.equal(r.event.status, "valid", `${what}: the passport is good, and has no digest`);
  }
  assert.equal(ask(b64(JSON.stringify({ ...bundle, "\ud83d": 1 }))).reason, "schema_violation", "a name is read before anybody knows whose it is");
});

test("one way to write it: the JSON itself, or its UTF-8 bytes in canonical base64url", () => {
  let t = JSON.stringify(bundle);
  while (Buffer.byteLength(t) % 3 !== 1) t += " "; // so that base64 pads, and its last letter has bits to spare
  const good = b64(t);
  assert.equal(ask(good).code, 200);
  assert.equal(ask(`  ${t}`).code, 200);
  for (const [what, value] of [["padded", `${good}==`], ["more said in the last letter", good.slice(0, -1) + String.fromCharCode(good.charCodeAt(good.length - 1) + 1)], ["a space inside", `${good.slice(0, 9)} ${good.slice(9)}`],
    ["the other alphabet", Buffer.from(`${t} ???>>>`).toString("base64").replace(/=+$/, "")], ["a byte order mark", b64(`\ufeff${t}`)], ["UTF-16", Buffer.from(t, "utf16le").toString("base64url")],
    ["a byte that is no UTF-8", Buffer.concat([Buffer.from(`${t.trimEnd().slice(0, -1)},"zzz":"`), Buffer.from([0xff]), Buffer.from('"}')]).toString("base64url")]])
    assert.equal(`${ask(value).code} ${ask(value).reason}`, "403 schema_violation", what);
  for (const [what, body] of [["a byte order mark", `\ufeff${t}`], ["UTF-16", Buffer.from(t, "utf16le")]]) assert.equal(prime(body).code, 403, `${what}, sent once`);
  assert.equal(prime(t).body.ref, presentationRef(bundle));
});

// SPDX-License-Identifier: Apache-2.0 OR MIT
// A gate reads its options once, when it is made. A name it does not know stops the start with a sentence that names
// it. Until 26 December 2026 such a name was passed over, and the gate ran at its default: `requireSignatur: true`
// left every request unsigned and nobody was told.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Verifier } from "@ainra/sdk";
import { ainraGate, ainraPrime, ainraLinkGate, checkRequest, createPresentationStore } from "../dist/index.js";

const fx = (n) => JSON.parse(readFileSync(new URL(`./fixtures/${n}`, import.meta.url), "utf8"));
const roots = fx("roots.json"), directory = fx("directory.json");
const verifier = Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh);
const source = () => ({ index: { links: [] }, status: {} }), store = createPresentationStore();

test("an option name a gate does not know stops the start, and the sentence names it", () => {
  for (const [what, make, says] of [
    ["the gate", () => ainraGate(verifier, { requireSignatur: true }), /ainraGate: "requireSignatur" is no option it knows\. It knows: .*requireSignature/],
    ["the gate, a policy's name", () => ainraGate(verifier, { freshness: "F1" }), /ainraGate: "freshness" is no option it knows/],
    ["the gate, beside good ones", () => ainraGate(verifier, { store, requireSignature: true, seen_nonce: () => false }), /"seen_nonce"/],
    ["the gate's streams", () => ainraGate(verifier, { streams: { source: () => ({}), every: 5 } }), /ainraGate: streams: "every" is no option it knows\. It knows: source, everyMs, onCut\./],
    ["the gate, options that are no object", () => ainraGate(verifier, "strict"), /ainraGate: its settings must be an object/],
    ["the gate, a name from a prototype", () => ainraGate(verifier, Object.create({ requireSignatur: true })), /ainraGate: "requireSignatur" is no option it knows/],
    ["prime", () => ainraPrime(verifier, { store, hedaer: "x" }), /ainraPrime: "hedaer" is no option it knows\. It knows: now, header, /],
    ["a class with a misspelt getter", () => ainraGate(verifier, new (class { get requireSignatur() { return true; } })()), /ainraGate: "requireSignatur" is no option it knows/],
    ["a misspelt name that does not show itself", () => ainraGate(verifier, Object.defineProperty({}, "requireSignatur", { value: true, enumerable: false })), /"requireSignatur" is no option it knows/],
    ["the link gate", () => ainraLinkGate(verifier, { verifiedKey: () => null, source, capabilty: () => "read" }), /ainraLinkGate: "capabilty" is no option it knows/],
    ["the link gate's streams, which have no source of their own", () => ainraLinkGate(verifier, { verifiedKey: () => null, source, streams: { source } }), /ainraLinkGate: streams: "source" is no option it knows\. It knows: everyMs, onCut\./],
    ["the store", () => createPresentationStore({ maximum: 2 }), /createPresentationStore: "maximum" is no option it knows\. It knows: max\./],
  ]) assert.throws(make, says, what);
});

test("the verifier's own policy is read where the verifier is made, with its names", () => {
  assert.throws(() => Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh, "F2", false, "", { freshness: "F1" }), /"freshness" is no policy option/);
});

test("every name a gate knows is taken", () => {
  const now = () => 1776729600, onDeny = () => {}, decisions = undefined;
  assert.equal(typeof ainraGate(verifier), "function");
  assert.equal(typeof ainraGate(verifier, { now, header: "x-passport", onDeny, requireSignature: true, seenNonce: () => false, store, popHeader: "x-pop", decisions,
    streams: { source: () => ({}), everyMs: 1000, onCut: () => {} } }), "function");
  assert.equal(typeof ainraPrime(verifier, { store, now, onDeny }), "function");
  assert.equal(typeof ainraLinkGate(verifier, { verifiedKey: () => null, source, capability: () => undefined, now, decisions, onDeny, streams: { everyMs: 1000, onCut: () => {} } }), "function");
  assert.equal(typeof ainraLinkGate(verifier, { verifiedToken: () => null, source }), "function");
  assert.ok(createPresentationStore({ max: 2 }));
});

// `checkRequest` has no start of its own, so it reads its names at each call. A misspelt `requireSignature` there let an
// unsigned request in, and a `policy` given to it (a verifier's setting) denied nobody.
test("checkRequest stops at a name it does not know", () => {
  const bundle = fx("bundle-valid.json"), now = () => fx("meta.json").now;
  assert.throws(() => checkRequest(verifier, bundle, { now, requireSignatur: true }), /checkRequest: "requireSignatur" is no option it knows\. It knows: .*requireSignature.*binding, pop\./);
  assert.throws(() => checkRequest(verifier, bundle, { now, policy: { deny: ["registrar-07"] } }), /checkRequest: "policy" is no option it knows/);
  assert.equal(checkRequest(verifier, bundle, { now }).allow, true);
  assert.equal(checkRequest(verifier, bundle, { now, requireSignature: true, binding: { method: "GET", authority: "shop.example", path: "/", headers: {} } }).reason, "presentation_unsigned");
});

test("one settings object may be given to the gate and to prime, and what stands on Object.prototype is nobody's setting", () => {
  const shared = { store, requireSignature: true, now: () => 1776729600 };
  assert.equal(typeof ainraGate(verifier, shared), "function");
  assert.equal(typeof ainraPrime(verifier, shared), "function");
  Object.prototype.extend = () => {};
  try { assert.equal(typeof ainraGate(verifier, {}), "function"); } finally { delete Object.prototype.extend; }
});

// SPDX-License-Identifier: Apache-2.0 OR MIT
// The edge gate reads its options once, when it is made. A name it does not know stops the start with a sentence that
// names it. Until 26 December 2026 such a name was passed over: `policy: { freshness: "F1" }` left the gate at five
// minutes, and `policy: { max_directory_age_s: 3600 }` left it with no limit at all, and nobody was told.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { initAinra, createAinraEdgeGate, createAinraLinkCheck, createStore, createNonceCache } from "../src/index.mjs";

await initAinra(readFileSync(new URL("../wasm/ainra_wasm_bg.wasm", import.meta.url)));
const load = (f) => JSON.parse(readFileSync(new URL(`../../middleware/test/fixtures/${f}`, import.meta.url), "utf8"));
const directory = load("directory.json"), roots = load("roots.json"), T = load("meta.json").now, AUD = "https://api.example";
const make = (o = {}) => createAinraEdgeGate({ directory, roots, audience: AUD, now: () => T, ...o });
const source = () => ({});

test("an option name the edge gate does not know stops the start, and the sentence names it", async () => {
  for (const [what, o, says] of [
    ["a misspelt option", { freshnes: "F1" }, /createAinraEdgeGate: "freshnes" is no option it knows\. It knows: directory, roots, audience, freshness, /],
    ["the Python spelling", { max_body_bytes: 10 }, /"max_body_bytes" is no option it knows/],
    ["the freshness class written into the policy", { policy: { freshness: "F1" } }, /createAinraEdgeGate: policy: "freshness" is no option it knows\. It knows: deny, maxDirectoryAgeS\. "freshness" is an option of the gate itself, beside the policy\./],
    ["the other packages' name for the directory's age", { policy: { max_directory_age_s: 3600 } }, /policy: "max_directory_age_s" is no option it knows\. It knows: deny, maxDirectoryAgeS\./],
    ["a misspelt deny", { policy: { denny: ["registrar-08"] } }, /policy: "denny"/],
    ["streams", { streams: { source, every: 5 } }, /createAinraEdgeGate: streams: "every" is no option it knows\. It knows: source, everyMs, onCut\./],
    ["options that are no object", "strict", /its settings must be an object/],
  ]) await assert.rejects(typeof o === "string" ? createAinraEdgeGate(o) : make(o), says, what);
  await assert.rejects(createAinraLinkCheck({ directory, roots, freshnes: "F1" }), /createAinraLinkCheck: "freshnes" is no option it knows\. It knows: directory, roots, freshness, now, minEpoch\./);
  assert.throws(() => createStore({ maximum: 2 }), /createStore: "maximum" is no option it knows\. It knows: max\./);
  assert.throws(() => createNonceCache({ maximum: 2 }), /createNonceCache: "maximum" is no option it knows\. It knows: max\./);
});

test("every name the edge gate knows is taken", async () => {
  const gate = await make({ freshness: "F1", store: createStore({ max: 4 }), nonces: createNonceCache({ max: 4 }), primePath: "/prime", maxPrimeBytes: 1024,
    maxBodyBytes: 1024, decisions: null, minEpoch: 0, currency: false, policy: { deny: ["registrar-08"], maxDirectoryAgeS: 10 ** 9 },
    streams: { source, everyMs: 1000, onCut: () => {} } });
  assert.equal(typeof gate, "function");
  assert.equal(typeof await make(), "function");
  assert.equal(typeof await createAinraLinkCheck({ directory, roots, freshness: "F2", now: () => T, minEpoch: 0 }), "function");
});

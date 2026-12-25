// SPDX-License-Identifier: Apache-2.0 OR MIT
// D-133 — a presentation is read as what it is or refused. `make shapes` asks the three gates about signed records too;
// this holds the SDK alone, with no other tool, to the parts anybody can write, and to the vectors that carry the cases
// another implementation is most likely to get wrong. Those are gate vectors g54 to g79, decision vectors d33 to d35 and
// link vectors l95 to l97 of the main line (the last of each for D-145); on the 0.10 line they stand beside the Python
// tests, and the published corpus is unchanged.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { Verifier, canonicalize } from "../dist/index.js";
import { runDecisionVector, runGateVector, runLinkVector } from "../dist/conformance.js";
import { hashLeaf, sha256, verifyInclusion } from "../dist/crypto.js";

const fx = (n) => JSON.parse(readFileSync(new URL(`../../middleware/test/fixtures/${n}`, import.meta.url), "utf8"));
const NOW = 1776729600, roots = fx("roots.json"), valid = fx("bundle-valid.json");
const gate = Verifier.fromDirectoryB64(fx("directory.json"), roots.root_ed25519, roots.root_slh);
const say = (b) => { const v = gate.verify(b, NOW); return v.reason ?? v.verdict; };
const OWN = ["now", "audience", "freshness", "revoked_delegates", "mandate_revocations"];
const ODD = [null, true, -1, 1.5, "x", [1], {}];

const DATA = new URL("../../sdk-py/tests/data/", import.meta.url);
const mainLine = (names) => readdirSync(DATA).filter((f) => names.test(f)).sort().map((f) => JSON.parse(readFileSync(new URL(f, DATA), "utf8")));

test("every question gets the answer of the main line", () => {
  for (const [run, vectors, many] of [[runGateVector, mainLine(/^g(5[4-9]|6\d|7\d)-/), 26], [runDecisionVector, mainLine(/^d/), 3], [runLinkVector, mainLine(/^l/), 3]]) {
    assert.equal(vectors.length, many);
    assert.deepEqual(vectors.map((v) => [v.name, run(v)]), vectors.map((v) => [v.name, v.expect]));
  }
});

// g47 of the main line: the root has distrusted a registrar and pinned its last honest status list (D-130), and a thief
// shows a clean one. This line does not know that member. Up to 0.10.2 this SDK skipped it and took the thief's list; the
// table is closed, so now such a directory accredits nobody, as the core always answered.
test("a directory that pins a status list is refused whole", () => {
  const [v] = mainLine(/^g47-/);
  assert.ok("distrust_status" in v.directory.entries[0]);
  assert.deepEqual(runGateVector(v), { verdict: "no_gate" });
});

test("what is the verifier's own to choose is never read from a presenter", () => {
  assert.equal(say(valid), "valid");
  for (const k of OWN) {
    for (const odd of ODD) assert.equal(say({ ...valid, [k]: odd }), "valid", `${k}: ${JSON.stringify(odd)}`);
    const { [k]: _, ...without } = valid;
    assert.equal(say(without), "valid", `${k} left out`);
  }
});

test("no member of the wrong type is accepted, and none is an exception", () => {
  for (const k of ["claims", "issuer_sig", "chain_keys", "hop_proofs", "status_list", "status_len", "status_issued_at", "checkpoint", "checkpoint_sig", "leaf_index", "inclusion_proof"])
    for (const odd of [undefined, null, true, -1, 1.5, [1], { a: 1 }]) assert.equal(say({ ...valid, [k]: odd }), "schema_violation", `${k}: ${JSON.stringify(odd)}`);
  for (const whole of [undefined, null, true, 0, "x", [], [valid], {}]) assert.equal(say(whole), "schema_violation", JSON.stringify(whole)?.slice(0, 30));
  for (const [k, order] of [["checkpoint", ["origin", "size", "root"]], ["issuer_sig", ["ed25519", "mldsa65"]], ["checkpoint_sig", ["mode", "slh", "cert", "sig_ed25519"]]])
    assert.equal(say({ ...valid, [k]: order.map((m) => valid[k][m] ?? null) }), "schema_violation", `${k}, written as a list of its values`);
});

test("a checkpoint signature of an unknown mode is refused, not read as one of the two", () => {
  for (const mode of ["", "other", "ROOT", "Delegate", "root "]) assert.equal(say({ ...valid, checkpoint_sig: { ...valid.checkpoint_sig, mode } }), "schema_violation", mode);
});

// The two things `JSON.parse` takes and the core's parser does not. A member nobody named is not read, so it may hold
// either; a named one and anything signed may not.
const nest = (n) => { let v = []; while (--n) v = [v]; return v; };
test("half a surrogate pair and a nesting past 127 levels are refused wherever they are read", () => {
  for (const half of ["\ud83d", "\ude00", "a\ude00\ud83d"]) {
    assert.throws(() => canonicalize({ a: [half] }));
    assert.equal(say({ ...valid, status_uri: half }), "schema_violation");
    assert.equal(say({ ...valid, zzz: half }), "valid");
  }
  assert.equal(canonicalize({ a: "\ud83d\ude00" }), '{"a":"\ud83d\ude00"}');
  assert.throws(() => canonicalize(nest(128)));
  canonicalize(nest(127));
  assert.equal(say({ ...valid, zzz: nest(500) }), "valid");
});

// A log can hold more leaves than 32 bits count. The path is made upward from the leaf, by the same rule read backwards.
test("an inclusion proof holds at a position past 2^32", () => {
  const node = (l, r) => sha256(Uint8Array.of(1, ...l, ...r));
  for (const [index, size] of [[2 ** 31 + 5, 2 ** 31 + 9], [2 ** 32 + 5, 2 ** 32 + 9], [2 ** 40, 2 ** 40 + 1], [2 ** 45 + 3, 2 ** 46]]) {
    const leaf = hashLeaf(Uint8Array.of(7)), proof = [];
    let root = leaf, i = BigInt(index), last = BigInt(size - 1);
    for (; last > 0n; i >>= 1n, last >>= 1n) {
      if (i === last && !(i & 1n)) continue; // the last of an odd row moves up alone
      const other = hashLeaf(Uint8Array.of(9, proof.length));
      proof.push(other);
      root = i & 1n ? node(other, root) : node(root, other);
    }
    assert.ok(verifyInclusion(leaf, index, size, proof, root), `${index} of ${size}`);
    assert.ok(!verifyInclusion(leaf, index - 1, size, proof, root), `${index - 1} of ${size}`);
  }
});

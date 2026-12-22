// SPDX-License-Identifier: Apache-2.0 OR MIT
// D-133 — a presentation is read as what it is or refused. `make shapes` asks the three gates about signed records too;
// this holds the SDK alone, with no other tool, to the parts anybody can write.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Verifier } from "../dist/index.js";

const fx = (n) => JSON.parse(readFileSync(new URL(`../../middleware/test/fixtures/${n}`, import.meta.url), "utf8"));
const NOW = 1776729600, roots = fx("roots.json"), valid = fx("bundle-valid.json");
const gate = Verifier.fromDirectoryB64(fx("directory.json"), roots.root_ed25519, roots.root_slh);
const say = (b) => { const v = gate.verify(b, NOW); return v.reason ?? v.verdict; };
const OWN = ["now", "audience", "freshness", "revoked_delegates", "mandate_revocations"];
const ODD = [null, true, -1, 1.5, "x", [1], {}];

test("the bundle these start from is valid", () => assert.equal(say(valid), "valid"));

test("what is the verifier's own to choose is never read from a presenter", () => {
  for (const k of OWN) {
    for (const odd of ODD) assert.equal(say({ ...valid, [k]: odd }), "valid", `${k}: ${JSON.stringify(odd)}`);
    const { [k]: _, ...without } = valid;
    assert.equal(say(without), "valid", `${k} left out`);
  }
});

test("an object written as a list of its values is not the object", () => {
  const list = (o, order) => order.map((k) => o[k] ?? null);
  assert.equal(say({ ...valid, checkpoint: list(valid.checkpoint, ["origin", "size", "root"]) }), "schema_violation");
  assert.equal(say({ ...valid, issuer_sig: list(valid.issuer_sig, ["ed25519", "mldsa65"]) }), "schema_violation");
  assert.equal(say({ ...valid, checkpoint_sig: list(valid.checkpoint_sig, ["mode", "slh", "cert", "sig_ed25519"]) }), "schema_violation");
});

test("no member of the wrong type is accepted, and none is an exception", () => {
  for (const k of ["claims", "issuer_sig", "chain_keys", "hop_proofs", "status_list", "status_len", "status_issued_at", "checkpoint", "checkpoint_sig", "leaf_index", "inclusion_proof"])
    for (const odd of [undefined, null, true, -1, 1.5, [1], { a: 1 }]) assert.equal(say({ ...valid, [k]: odd }), "schema_violation", `${k}: ${JSON.stringify(odd)}`);
  for (const whole of [undefined, null, true, 0, "x", [], [valid], {}]) assert.equal(say(whole), "schema_violation", JSON.stringify(whole)?.slice(0, 30));
});

test("a checkpoint signature of an unknown mode is refused, not read as one of the two", () => {
  for (const mode of ["", "other", "ROOT", "Delegate", "root "]) assert.equal(say({ ...valid, checkpoint_sig: { ...valid.checkpoint_sig, mode } }), "schema_violation", mode);
});

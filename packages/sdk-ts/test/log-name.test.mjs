// SPDX-License-Identifier: Apache-2.0 OR MIT
// D-145: a passport, a link and a receipt are proven to the log of the registrar that made them, `ainra-log/<registrar>`,
// and to no other, whoever signed the checkpoint.
//
// WITNESS: up to 0.10.3 this package answered `valid` to every refusal below. Take `ofRegistrar` out of one of the three
// checks in engine.ts and the test for that one goes red.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { Verifier } from "../dist/index.js";

// On the 0.10 line the main line's vectors stand beside the Python tests, and the published corpus is unchanged.
const file = (p) => new URL(p, import.meta.url);
const vec = (dir, n) => {
  const beside = file(`../../sdk-py/tests/data/${n}.json`);
  return JSON.parse(readFileSync(existsSync(beside) ? beside : file(`../../../vectors/${dir}/${n}.json`), "utf8"));
};
const gateOf = (v) => Verifier.fromDirectoryB64(v.directory, v.roots.root_ed25519, v.roots.root_slh, v.freshness ?? "F2", false, v.audience ?? "");
const refused = { verdict: "invalid", reason: "checkpoint_invalid" };

test("a gate lets nobody in from a log that is not the registrar's own", () => {
  for (const n of ["g75-log-of-another-accredited-registrar", "g76-log-nobody-watches", "g77-two-logs-under-one-key", "g78-pinned-head-under-another-log-name"]) {
    const v = vec("v1-gate", n);
    assert.deepEqual(gateOf(v).verify(v.bundle, v.now), refused, n);
  }
  const own = vec("v1-gate", "g79-own-log-beside-another-registrar");
  assert.equal(gateOf(own).verify(own.bundle, own.now).verdict, "valid");
});

test("the same for a link, and for a registrar's receipt for a decision log's head", () => {
  for (const n of ["l95-log-of-another-accredited-registrar", "l96-log-nobody-watches", "l97-pinned-head-under-another-log-name"]) {
    const v = vec("v1-link", n);
    assert.deepEqual(gateOf(v).verifyLink(v.link, Buffer.from(v.presented_key, "base64url"), v.now), refused, n);
  }
  for (const n of ["d34-receipt-from-another-registrars-log", "d35-receipt-from-a-log-nobody-watches"]) {
    const v = vec("v1-decision", n);
    assert.deepEqual(gateOf(v).verifyHeadReceipt(v.receipt, Buffer.from(v.gate_key, "base64url"), v.now), refused, n);
  }
  const own = vec("v1-decision", "d28-receipt");
  assert.equal(gateOf(own).verifyHeadReceipt(own.receipt, Buffer.from(own.gate_key, "base64url"), own.now).verdict, "valid");
});

test("the name is one string: no character more, less or other", () => {
  // Under a pinned head nobody asks for the log key's signature (D-111), so any name can be tried without the key.
  const v = vec("v1-gate", "g78-pinned-head-under-another-log-name"), gate = gateOf(v);
  const answer = (origin) => gate.verify({ ...v.bundle, checkpoint: { ...v.bundle.checkpoint, origin } }, v.now);
  const own = "ainra-log/registrar-01";
  assert.equal(answer(own).verdict, "valid");
  const names = new Set(["", "x", "registrar-01", "ainra-log/registrar-02", own.toUpperCase(), `${own}\u0000`, `${own}\u200b`, "ainra-log/registrar%2D01", "ainra-log%2Fregistrar-01", own.replace("0", "\uff10")]);
  for (let i = 0; i <= own.length; i++) {
    names.add(own.slice(0, i) + own.slice(i + 1));
    for (const c of [" ", "/", "1"]) names.add(own.slice(0, i) + c + own.slice(i)).add(own.slice(0, i) + c + own.slice(i + 1));
  }
  names.delete(own);
  assert.ok(names.size > 100);
  for (const n of names) assert.deepEqual(answer(n), refused, JSON.stringify(n));
});

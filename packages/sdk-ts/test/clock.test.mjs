// SPDX-License-Identifier: Apache-2.0 OR MIT
// Every check of time is held to a clock that is a number. A clock that was left out, `NaN`, text that is no number
// or a `Promise` made every comparison with it answer "no": a passport that ended ten years ago read `valid`, an old status
// list passed, and a signed request of any age was fresh. Such a clock is refused now, and a caller that reads only
// `verdict` reads "invalid". A fraction of a second is a time like any other.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { ed25519 } from "@noble/curves/ed25519";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import { Verifier, applyGatePolicy, renewalDue, verifyDirectoryAtLeast, verifyPresentation, signPresentation } from "../dist/index.js";

const fx = (n) => JSON.parse(readFileSync(new URL(`../../middleware/test/fixtures/${n}`, import.meta.url), "utf8"));
const NOW = fx("meta.json").now, roots = fx("roots.json"), directory = fx("directory.json"), valid = fx("bundle-valid.json");
const v = Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh), END = JSON.parse(Buffer.from(valid.claims, "base64url")).exp;
const NO_CLOCK = [["left out", undefined], ["NaN", NaN], ["text", "soon"], ["a promise", Promise.resolve(NOW)], ["an object", {}], ["a Date", new Date(NOW * 1000)],
  ["the time as text", String(NOW)], ["null", null], ["a list", []], ["before the beginning", -1], ["no end", Infinity], ["a yes", true]];
const REFUSED = { verdict: "invalid", reason: "schema_violation" };

test("verify and hold refuse a clock that is no number, and a passport that ended is never valid", () => {
  assert.equal(v.verify(valid, NOW).verdict, "valid");
  assert.equal(v.verify(valid, NOW + 0.5).verdict, "valid", "a fraction is a time");
  assert.deepEqual(v.verify(valid, END + 10 * 366 * 86400), { verdict: "invalid", reason: "expired" });
  for (const [what, clock] of NO_CLOCK) {
    assert.deepEqual(v.verify(valid, clock), REFUSED, `verify, ${what}`);
    if (typeof v.hold === "function") assert.deepEqual(v.hold(valid, clock), REFUSED, `hold, ${what}`);
  }
  assert.deepEqual(v.verify(valid), REFUSED, "verify(bundle), with no clock at all");
  if (typeof v.hold === "function") {
    const h = v.hold(valid, NOW);
    assert.equal(h.verdict, "valid");
    const status = Object.fromEntries(["status_uri", "status_list", "status_len", "status_issued_at", "status_sig_ed25519", "status_sig_mldsa65"].map((k) => [k, valid[k]]));
    assert.equal(h.held.recheck(status, NOW).verdict, "valid");
    for (const [what, clock] of NO_CLOCK) assert.deepEqual(h.held.recheck(status, clock), REFUSED, `recheck, ${what}`);
  }
});

test("a link, a policy and a floor are held to numbers too", () => {
  const l = JSON.parse(readFileSync(new URL("../../../vectors/v1-link/l01-valid.json", import.meta.url), "utf8"));
  const lv = Verifier.fromDirectoryB64(l.directory, l.roots.root_ed25519, l.roots.root_slh, l.freshness), key = Buffer.from(l.presented_key, "base64url");
  assert.equal(lv.verifyLink(l.link, key, l.now).verdict, "valid");
  for (const [what, clock] of NO_CLOCK) assert.deepEqual(lv.verifyLink(l.link, key, clock), REFUSED, `verifyLink, ${what}`);
  const good = { verdict: "valid" };
  assert.equal(applyGatePolicy(good, "ainra:registrar-07:acme:x@1.0.0", 1000, 2000, { maxDirectoryAgeS: 10 }).reason, "denied_by_policy");
  for (const [what, clock] of NO_CLOCK) assert.deepEqual(applyGatePolicy(good, "ainra:registrar-07:acme:x@1.0.0", 1000, clock, { maxDirectoryAgeS: 10 }), REFUSED, `policy, ${what}`);
  for (const issued of [NaN, undefined, "soon"]) assert.equal(applyGatePolicy(good, "ainra:registrar-07:acme:x@1.0.0", issued, 2000, { maxDirectoryAgeS: 10 }).reason, "denied_by_policy", `a directory of ${String(issued)}`);
  const ed = Buffer.from(roots.root_ed25519, "base64url"), slh = Buffer.from(roots.root_slh, "base64url");
  assert.equal(verifyDirectoryAtLeast(directory, ed, slh, 0).ok, true);
  for (const floor of [NaN, "3", null, undefined, -1, 1.5]) assert.throws(() => verifyDirectoryAtLeast(directory, ed, slh, floor), /verifyDirectoryAtLeast: minEpoch must be a whole number, 0 or more/, String(floor));
});

test("a signed request is fresh only against a clock and a greatest age that are numbers", async () => {
  const T = 1_800_000_000;
  const ed = ed25519.utils.randomPrivateKey(), ml = ml_dsa65.keygen(new Uint8Array(32).fill(3));
  const ikey = { ed25519: ed25519.getPublicKey(ed), mldsa65: ml.publicKey }, req = { method: "GET", authority: "shop.example", path: "/orders", headers: { "x-ainra-passport": "x" } };
  const signed = await signPresentation({ req, keyid: "i-1", nonce: "n-1", created: T, instanceSign: (m) => ({ ed25519: ed25519.sign(m, ed), mldsa65: ml_dsa65.sign(ml.secretKey, m) }) });
  const ask = (more) => verifyPresentation({ req: { ...req, headers: { ...req.headers, ...signed } }, instance: { iid: "i-1", ikey }, now: T, ...more });
  assert.equal(ask({}).ok, true);
  assert.deepEqual(ask({ now: T + 366 * 86400 }), { ok: false, reason: "presentation_stale" });
  for (const [what, clock] of NO_CLOCK) assert.deepEqual(ask({ now: clock }), { ok: false, reason: "presentation_stale" }, `the clock, ${what}`);
  for (const age of ["5m", NaN, -1, Infinity, null, {}]) assert.deepEqual(ask({ now: T + 366 * 86400, maxAgeSecs: age }), { ok: false, reason: "presentation_stale" }, `a greatest age of ${String(age)}`);
});

test("a clock that is no number says that a passport is due for renewal, never that there is time", () => {
  const T = 1_800_000_000, LEAD = 30 * 86400;
  assert.equal(renewalDue(T, T - LEAD - 1), false);
  assert.equal(renewalDue(T, T - LEAD), true);
  for (const [what, clock] of [...NO_CLOCK, ["the time as text, long before", "12"], ["empty text", ""], ["a bigint", 1n]]) assert.equal(renewalDue(T, clock), true, what);
});

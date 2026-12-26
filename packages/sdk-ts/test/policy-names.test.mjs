// SPDX-License-Identifier: Apache-2.0 OR MIT
// A gate's own policy (D-100) is read once, when its verifier is made. A name the policy does not know, or a value of
// the wrong kind, stops there with a sentence that names it. Until 26 December 2026 such a name was passed over: a
// `freshness` written into the policy left the verifier at its default class, and a misspelt `deny` denied nobody.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Verifier } from "../dist/index.js";

const fx = (n) => JSON.parse(readFileSync(new URL(`../../middleware/test/fixtures/${n}`, import.meta.url), "utf8"));
const NOW = 1776729600, roots = fx("roots.json"), directory = fx("directory.json"), valid = fx("bundle-valid.json");
const make = (policy, d = directory) => Verifier.fromDirectoryB64(d, roots.root_ed25519, roots.root_slh, "F2", false, "", policy);
const forged = { ...directory, epoch: Number(directory.epoch) + 1 };

test("a policy name the verifier does not know stops the start, and the sentence names it", () => {
  for (const [policy, says] of [
    [{ freshness: "F1" }, /"freshness" is no policy option\. A policy knows: deny, maxDirectoryAgeS\. "freshness" is an argument of the verifier itself\./],
    [{ denny: ["registrar-08"] }, /"denny" is no policy option/],
    [{ deny: ["registrar-08"], max_directory_age_s: 60 }, /"max_directory_age_s" is no policy option\. A policy knows: deny, maxDirectoryAgeS\./],
    [{ deny: "registrar-08" }, /policy\.deny must be a list/],
    [{ deny: [7] }, /policy\.deny\[0\] is 7 \(a number\), and that can match no passport/],
    [{ maxDirectoryAgeS: "60" }, /policy\.maxDirectoryAgeS must be a whole number of seconds/],
    [{ maxDirectoryAgeS: -1 }, /policy\.maxDirectoryAgeS must be a whole number of seconds/],
    [["deny"], /policy must be a plain object/],
    ["deny", /policy must be a plain object/],
  ]) {
    assert.throws(() => make(policy), says, JSON.stringify(policy));
    // under a directory that does not verify too: the policy is wrong whatever the directory is
    assert.throws(() => make(policy, forged), says, `${JSON.stringify(policy)}, a directory nobody signed`);
    assert.throws(() => Verifier.fromDirectory(directory, Buffer.from(roots.root_ed25519, "base64url"), Buffer.from(roots.root_slh, "base64url"), "F2", false, "", policy), says);
  }
});

test("every name a policy knows is taken, and does what it did", () => {
  for (const policy of [undefined, {}, { deny: [] }, { deny: undefined, maxDirectoryAgeS: undefined }, { maxDirectoryAgeS: 0 }, { deny: ["registrar-08"], maxDirectoryAgeS: 10 ** 9 }])
    assert.ok(make(policy), JSON.stringify(policy));
  assert.equal(make({}).verify(valid, NOW).verdict, "valid");
  assert.deepEqual(make({ deny: [JSON.parse(Buffer.from(valid.claims, "base64url")).sub.split(":")[1]] }).verify(valid, NOW), { verdict: "invalid", reason: "denied_by_policy" });
  assert.equal(make({}, forged), null, "a good policy does not make a forged directory a verifier");
});

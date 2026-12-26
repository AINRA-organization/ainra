// SPDX-License-Identifier: Apache-2.0 OR MIT
// Check the result a person sent back for a challenge. This is the maintainer's side.
//
// The person ran verify-kit.mjs on the published sample files and on a challenge minted for them (mint-challenge.mjs),
// and sent `verifier-attestation.json`. This script accepts it only when:
//   0. it carries the nonce of the challenge we issued, and the answer key carries the same;
//   1. its Ed25519 signature covers the whole body under the key it names;
//   2. it hashes the complete sample corpus, byte for byte;
//   3. it lets the genuine sample in and refuses the other two;
//   4. it hashes exactly the files we minted, and for every case it lets in what the answer key lets in and refuses
//      what the answer key refuses.
//
//   node check-attestation.mjs --attestation <file> --challenge <nonce> --secret <answer-key.json>
//                              [--canonical <dir>] [--party <id>] [--evidence-out <file>]
//
// WHAT A PASS SHOWS (docs/DECISIONS.md D-147). Whoever holds the key that signed the result gave the right answer for
// every case of this challenge. A forged case breaks one rule, so that takes every rule the challenge asks: a
// verifier that leaves a check or one of its rules out answers `valid` for the cases that ask it and is refused here.
// WHAT IT DOES NOT SHOW. Which program gave the answers: ours and any other that keeps these rules pass alike. That
// two results come from two people: a key costs nothing, and we give one challenge to each person we have looked at.
// Who did the work: the folder can be passed on to somebody who runs our verifier. The checks a challenge does not
// ask. SECURITY.md has the list.
//
// Reasons are compared, and every difference is printed. A refusal under another reason than ours does not fail a
// result: one rule is broken in a case, so whoever refuses it has found that.
//
// A practice challenge (fewer valid cases than a full one, or minted from a seed somebody chose) is checked like any
// other. Its evidence is marked, its nonce begins with `practice-`, and no reader counts it.

import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { createHash } from "node:crypto";
import { ATTESTATION_KIND, EVIDENCE_KIND, SECRET_KIND, PRACTICE_NONCE, grade, letsIn, signedByItsKey } from "./grade.mjs";

function arg(name, def) {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : def;
}
const attPath = arg("attestation");
const canonDir = arg("canonical", new URL("./sample-artifacts", import.meta.url).pathname);
const expectChallenge = arg("challenge"); // the nonce WE issued to this person; required, no default
const secretPath = arg("secret"); // the private answer key from mint-challenge.mjs; required
// --party <id> (operator flow): a pass writes a durable evidence file that `make genesis-status` reads. No secret in it.
const party = arg("party", "");
const evidenceOut = arg("evidence-out", party ? `evidence/verifier/${party}.json` : "");
if (!attPath || !expectChallenge || !secretPath) {
  console.error("usage: check-attestation.mjs --attestation <file> --challenge <the-nonce-you-issued> --secret <answer-key.json> [--canonical <dir>] [--party <id>]");
  console.error("  --secret is required: without the answer key no answer can be judged, and nothing is counted.");
  process.exit(2);
}
// The COMPLETE sample corpus. A result has to cover all of it: a part of it, or an empty map, does not pass.
const REQUIRED = ["directory.json", "roots.json", "bundle-valid.json", "bundle-revoked.json"];
const sha256 = (s) => createHash("sha256").update(s).digest("hex");
const eqArr = (a, b) => Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((x, i) => x === b[i]);

const att = JSON.parse(readFileSync(attPath, "utf8"));
const body = att.body || {};
const secret = JSON.parse(readFileSync(secretPath, "utf8"));
let ok = true;
const fail = (m) => { console.error("  ✗ " + m); ok = false; };
const pass = (m) => console.log("  ✓ " + m);
console.log(`checking ${attPath} against the samples in ${canonDir} and the answer key ${secretPath}\n`);

// The kinds. A challenge of the first kind held only valid and revoked passports, and its results are not counted.
if (secret.kind !== SECRET_KIND) fail(`the answer key is of kind ${JSON.stringify(secret.kind)}. Only ${SECRET_KIND} is counted: mint a new challenge (D-147)`);
if (body.kind !== ATTESTATION_KIND) fail(`the result is of kind ${JSON.stringify(body.kind)}. Only ${ATTESTATION_KIND} is counted: the first kind answered a challenge without forged passports (D-147)`);

// (0) the nonce WE issued is in the result AND in the answer key.
body.challenge && body.challenge === expectChallenge && secret.nonce === expectChallenge
  ? pass("carries the challenge we issued, and so does the answer key")
  : fail(`challenge mismatch: the result has ${JSON.stringify(body.challenge)}, the answer key ${JSON.stringify(secret.nonce)}, and you expect ${JSON.stringify(expectChallenge)}`);

// (1) the signature covers the WHOLE body under the key the result names (grade.mjs: full canonical JSON).
signedByItsKey(att) ? pass("the signature covers the whole body: the challenge, the hashes and every answer") : fail("the signature does NOT verify");

// (2) the sample corpus: every required file present and byte-matching, and no file we do not know.
const attested = body.artifacts_sha256 || {};
for (const name of REQUIRED) {
  if (!(name in attested)) { fail(`the sample file ${name} is not in the result (incomplete corpus)`); continue; }
  let got;
  try { got = sha256(readFileSync(`${canonDir}/${name}`, "utf8")); } catch { fail(`the sample file ${name} is missing here`); continue; }
  got === attested[name] ? pass(`${name} is the published sample`) : fail(`${name} hash MISMATCH: another file was checked`);
}
for (const name of Object.keys(attested)) {
  if (!REQUIRED.includes(name)) fail(`the result hashes a sample file we do not know: "${name}"`);
}

// (3) the three sample checks: the genuine one let in, the other two refused.
const expect = { valid: "valid", revoked: "invalid:revoked", forged: "invalid:stale_status" };
for (const [k, want] of Object.entries(expect)) {
  const got = body.verdicts?.[k];
  typeof got === "string" && letsIn(got) === letsIn(want)
    ? pass(`sample ${k}: ${got}${got === want ? "" : ` (we say ${want})`}`)
    : fail(`sample ${k}: ${got} (we say ${want})`);
}

// (4) THE CHALLENGE. The result has to cover exactly the files we minted, and every answer is judged by one question:
//     does it let the passport in? (grade.mjs)
let judged = null;
if (!Array.isArray(body.challenge_verdicts)) {
  fail("the result answers no challenge (it holds the three sample checks only). It is not counted");
} else {
  const corpus = body.challenge_corpus_sha256 || {};
  const want = secret.corpus_sha256 || {};
  const wantNames = Object.keys(want).sort();
  const gotNames = Object.keys(corpus).sort();
  if (!eqArr(wantNames, gotNames)) {
    fail(`challenge corpus set differs from the answer key (the result has ${gotNames.length} files, we minted ${wantNames.length})`);
  } else {
    const other = wantNames.filter((name) => corpus[name] !== want[name]);
    other.length ? fail(`${other.length} challenge files are not the ones we minted (${other.slice(0, 3).join(", ")}${other.length > 3 ? ", …" : ""})`)
      : pass(`answered exactly the ${wantNames.length} files we minted`);
  }
  const expected = Array.isArray(secret.expected) ? secret.expected : [];
  judged = grade(expected, body.challenge_verdicts);
  const names = Object.keys(want).filter((n) => n !== "challenge.json");
  const label = (i) => `${names[i] ?? `case ${i + 1}`}${secret.rules?.[i] ? ` [${secret.rules[i]}${secret.forms?.[i] ? `: ${secret.forms[i]}` : ""}]` : ""}`;
  if (!expected.length) {
    fail("the answer key holds no answers");
  } else if (judged.answered !== judged.count) {
    fail(`the result answers ${judged.answered} cases and we minted ${judged.count}`);
  } else if (!judged.ok) {
    fail(`${judged.wrong.length} of ${judged.count} cases answered WRONG. The list below is for you. Do not send it back.`);
    console.error("      This challenge is used up. A second try needs a new one: another result checked against this answer key is a second guess.");
    for (const i of judged.wrong) console.error(`      ${label(i)}: they say ${JSON.stringify(body.challenge_verdicts[i])}, the answer key says ${expected[i]}`);
    const checks = new Set(judged.wrong.map((i) => secret.checks?.[i]));
    if (checks.size === 1 && checks.has("log-name"))
      console.error("      Every wrong case asks the log's name. A verifier older than @ainra/sdk 0.11.1, or 0.10.4 on the 0.10 line, answers so.");
  } else {
    pass(`all ${judged.count} cases answered right: ${expected.filter(letsIn).length} let in, ${expected.length - expected.filter(letsIn).length} refused`);
    if (judged.otherReason.length) {
      console.log(`  · ${judged.otherReason.length} cases are refused under another reason than ours. That does not fail the result:`);
      for (const i of judged.otherReason) console.log(`      ${label(i)}: they say ${body.challenge_verdicts[i]}, we say ${expected[i]}`);
    } else {
      pass("every reason is the one our implementations give");
    }
  }
}

console.log("");
if (ok && judged?.ok) {
  const left = secret.chance_left || {};
  // A practice challenge has fewer cases than a full one, or comes from a seed somebody chose. Its result can be
  // right. It is counted nowhere: the mark goes into the evidence, and the nonce carries it under the signature.
  const practice = secret.practice || (PRACTICE_NONCE.test(expectChallenge) ? "its nonce says so" : "");
  const guess = (k) => left[k]?.best_guess || "not worked out";
  console.log(`ATTESTATION VALID: whoever holds key ${(body.verifier_pubkey_spki_b64 || "").slice(0, 16)}… answered all ${judged.count} cases of challenge ${expectChallenge} right.`);
  console.log(`  The verifier the result names is "${body.verifier}". That is the sender's word.`);
  console.log("  A verifier that leaves out a whole check, or one rule of a check, answers some of these cases wrong. The best guess");
  console.log(`  at which ones, in this challenge: ${guess("a_whole_check_left_out")} for a whole check, ${guess("one_rule_of_a_check_left_out")} for one rule.`);
  if (practice) {
    console.log(`  PRACTICE CHALLENGE (${practice}). It is counted nowhere: not as an external verifier, not on the board.`);
  } else {
    console.log("  Count it as ONE external verifier. It does not show which program answered, who ran it, or that this is");
    console.log("  another person than the last one. That stays with you: one challenge for each person you looked at.");
  }
  // Durable evidence for the genesis board. It embeds the FULL result, so the board checks the signature itself, and
  // the HASH of the answer key, so the key can be audited later. Never the key.
  if (evidenceOut) {
    const evidence = {
      kind: EVIDENCE_KIND,
      party: party || null,
      valid: true,
      verifier_pubkey_spki_b64: body.verifier_pubkey_spki_b64,
      challenge_nonce: expectChallenge,
      challenge_cases: judged.count,
      ...(practice ? { practice } : {}),
      verifier_named: body.verifier ?? null,
      reasons_differ: judged.otherReason.length,
      // What a guess was worth against this challenge (kits/verifier/odds.mjs), as its answer key states it.
      chance_left: { note: left.note ?? null, a_whole_check_left_out: left.a_whole_check_left_out ?? null, one_rule_of_a_check_left_out: left.one_rule_of_a_check_left_out ?? null, status_bit_only: left.status_bit_only ?? null },
      answer_key_sha256: sha256(JSON.stringify(secret)),
      attestation: att,
      note: "Every answer let in what the private answer key lets in and refused what it refuses (D-147). This does not show which program answered or who ran it, and that two results come from two people is settled by hand: one challenge for each person looked at.",
    };
    try { mkdirSync(dirname(evidenceOut), { recursive: true }); } catch { /* exists */ }
    writeFileSync(evidenceOut, JSON.stringify(evidence, null, 2) + "\n");
    console.log(practice ? `  wrote evidence ${evidenceOut} (no secret inside), marked as practice. 'make genesis-status' does not count it.`
      : `  wrote evidence ${evidenceOut} (no secret inside). 'make genesis-status' now counts ${party ? `"${party}"` : "this verifier"}.`);
  }
  process.exit(0);
}
console.error("ATTESTATION REJECTED: it is not counted as an external verifier's result.");
process.exit(1);

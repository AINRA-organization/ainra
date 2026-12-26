// SPDX-License-Identifier: Apache-2.0 OR MIT
// How the answers to a verifier's challenge are judged (D-147). One definition, read by the collector
// (check-attestation.mjs), the genesis board and the challenge's own controls, so that they cannot come to disagree.
//
// The first kind of challenge held only valid and revoked passports, and the status bit alone answered it. Its files
// are counted nowhere any more: every reader asks for the kinds below.
export const CHALLENGE_KIND = "ainra/verifier-challenge/v2";
export const SECRET_KIND = "ainra/verifier-challenge-secret/v2";
export const ATTESTATION_KIND = "ainra/verifier-attestation/v2";
export const EVIDENCE_KIND = "ainra/verifier-evidence/v2";

import { createPublicKey, verify as edVerify } from "node:crypto";

// A challenge's nonce: 16 or more lowercase hex characters. A practice challenge (fewer cases than a full one, or
// minted from a seed somebody chose) carries `practice-` before them, and is counted nowhere.
export const NONCE = /^[0-9a-f]{16,}$/;
export const PRACTICE_NONCE = /^practice-[0-9a-f]{16,}$/;

// An answer to one case: `valid`, `no_gate` (the directory is not the roots'), or `invalid` and a reason.
const ANSWER = /^(valid|no_gate|invalid(:.+)?)$/s;

/** The one question an answer is judged on: does the verifier let the passport in? */
export const letsIn = (answer) => answer === "valid";

/** What a gate's result object says, as an answer: `{verdict, reason?}` → `valid` | `no_gate` | `invalid:<reason>`. */
export function answerOf(result) {
  if (!result || typeof result !== "object") return "unreadable";
  if (result.verdict === "valid" || result.verdict === "no_gate") return result.verdict;
  if (result.verdict === "invalid") return typeof result.reason === "string" && result.reason ? `invalid:${result.reason}` : "invalid";
  return "unreadable";
}

/**
 * Judge `answers` against the private `expected`, case by case.
 *
 * A case is wrong when the answer lets in what we refuse or refuses what we let in, or when it is no answer at all.
 * A refusal under another reason than ours is not wrong: one thing is wrong in a forged case, so whoever refuses it
 * has found that thing, whatever they call it. Those cases are listed in `otherReason` and never fail a result.
 */
export function grade(expected, answers) {
  if (!Array.isArray(expected) || !Array.isArray(answers) || answers.length !== expected.length)
    return { ok: false, count: Array.isArray(expected) ? expected.length : 0, answered: Array.isArray(answers) ? answers.length : 0, wrong: [], otherReason: [] };
  const wrong = [], otherReason = [];
  expected.forEach((want, i) => {
    const got = answers[i];
    if (typeof got !== "string" || !ANSWER.test(got) || letsIn(got) !== letsIn(want)) wrong.push(i);
    else if (got !== want) otherReason.push(i);
  });
  return { ok: wrong.length === 0, count: expected.length, answered: answers.length, wrong, otherReason };
}

/** FULL recursive canonical JSON: keys sorted at every level, none left out. What a result's signature covers. */
export function canonicalJSON(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonicalJSON).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonicalJSON(v[k])).join(",") + "}";
}

/** Whether `att` ({body, sig_ed25519_b64}) is signed, over its whole body, by the key the body names. */
export function signedByItsKey(att) {
  try {
    const body = att?.body;
    const pub = createPublicKey({ key: Buffer.from(body.verifier_pubkey_spki_b64, "base64"), format: "der", type: "spki" });
    return edVerify(null, Buffer.from(canonicalJSON(body)), pub, Buffer.from(att.sig_ed25519_b64, "base64"));
  } catch {
    return false;
  }
}

/**
 * Whether one evidence file (evidence/verifier/<party>.json, written by check-attestation.mjs) counts, and for which
 * key and which challenge. ONE rule for every reader: the genesis board and the founding declaration both call this.
 *
 * It counts when it is of the second kind, around a result of the second kind; the collector marked it valid; it is not
 * of a practice challenge; the result inside is signed by the key it names, and that key, the nonce and the number of
 * answers are the ones the evidence states. Returns `{counts: true, key, nonce}` or `{counts: false, why}`.
 */
export function evidenceCounts(ev) {
  const no = (why) => ({ counts: false, why });
  if (!ev || typeof ev !== "object") return no("not an evidence file");
  const body = ev.attestation?.body;
  if (ev.kind !== EVIDENCE_KIND) return no(`evidence of kind ${JSON.stringify(ev.kind)}: only ${EVIDENCE_KIND} counts`);
  if (!body || body.kind !== ATTESTATION_KIND) return no(`a result of kind ${JSON.stringify(body?.kind)}: only ${ATTESTATION_KIND} counts`);
  if (ev.valid !== true) return no("the collector did not mark it valid");
  if (ev.practice) return no("a practice challenge");
  if (typeof body.challenge !== "string" || !NONCE.test(body.challenge)) return no("the nonce is not one a full challenge carries");
  if (body.challenge !== ev.challenge_nonce) return no("the nonce of the result is not the nonce of the evidence");
  if (typeof body.verifier_pubkey_spki_b64 !== "string" || body.verifier_pubkey_spki_b64 !== ev.verifier_pubkey_spki_b64) return no("the key of the result is not the key of the evidence");
  if (!Array.isArray(body.challenge_verdicts) || body.challenge_verdicts.length !== ev.challenge_cases) return no("the result does not hold the answers the evidence states");
  if (!signedByItsKey(ev.attestation)) return no("the signature of the result does not verify");
  return { counts: true, key: body.verifier_pubkey_spki_b64, nonce: body.challenge };
}

/**
 * How many verifiers a set of counted results stands for: the most pairs of one key with one challenge such that no key
 * and no challenge is in two pairs.
 *
 * One challenge is for one person, and the kit makes a new key at every run. So two keys on one challenge are one
 * person twice, and one key on two challenges is one person twice. The smaller of the two counts is not enough: when
 * one key answered a, b and c and two more keys answered a again, there are three keys and three challenges, and two
 * verifiers.
 */
export function distinctVerifiers(results) {
  const byKey = new Map();
  for (const r of results) {
    if (!byKey.has(r.key)) byKey.set(r.key, new Set());
    byKey.get(r.key).add(r.nonce);
  }
  const holder = new Map(); // challenge → the key it is paired with
  const place = (key, seen) => {
    for (const nonce of byKey.get(key)) {
      if (seen.has(nonce)) continue;
      seen.add(nonce);
      if (!holder.has(nonce) || place(holder.get(nonce), seen)) { holder.set(nonce, key); return true; }
    }
    return false;
  };
  let pairs = 0;
  for (const key of byKey.keys()) if (place(key, new Set())) pairs++;
  return pairs;
}

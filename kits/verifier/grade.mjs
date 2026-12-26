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

// SPDX-License-Identifier: Apache-2.0 OR MIT
// Mint a verifier's challenge. This is the maintainer's side, run once for each person who is asked to answer one.
//
// What a challenge is (docs/DECISIONS.md D-147). A set of cases, each a small network of its own: two root keys, a
// directory, one passport as a presenter sends it, and the gate's clock and freshness class. Some cases are valid.
// Every other case has one thing wrong, and only the check for that thing refuses it: a signature over other bytes, a
// proof of another entry, a list that is too old, a log under another name. A verifier that leaves a check out answers
// `valid` for the cases of that check and fails. The challenge before this one held only valid and revoked passports,
// so reading one bit of the status list answered all of it, as a reviewer showed.
//
//   node mint-challenge.mjs {--party <id> | --out <dir> --secret <file>} [--nonce <hex>] [--per-check <n>] [--valid <n>]
//
// The cases are made by `ainra-vector-gen --challenge-out` (tools/vector-gen/src/challenge.rs), which signs with keys
// made for this challenge from the randomness drawn here and keeps none of them. No registrar is asked. Every case is
// then decided by @ainra/sdk too, and nothing is written unless it gives the answer the case was made for, with the
// same reason. <dir> goes to the person. <file> is the answer key and stays here.

import { writeFileSync, readFileSync, mkdirSync, mkdtempSync, rmSync, existsSync, readdirSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Verifier } from "@ainra/sdk";
import { CHALLENGE_KIND, SECRET_KIND, answerOf } from "./grade.mjs";

const A = (n, d) => { const i = process.argv.indexOf(`--${n}`); return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : d; };
const ROOT = fileURLToPath(new URL("../../", import.meta.url));
// --party <id> (operator flow): the public folder and the PRIVATE answer key go under a folder that .gitignore
// already excludes, so the maintainer picks no paths and the key cannot be committed by accident.
const party = A("party", "");
const opsDir = A("ops-dir", "ops-verifier");
const outDir = A("out", party ? `${opsDir}/${party}/challenge` : undefined);
const secretPath = A("secret", party ? `${opsDir}/${party}/answer-key.json` : undefined);
const nonce = A("nonce", randomBytes(16).toString("hex"));
const perCheck = Number(A("per-check", "2"));
const valid = Number(A("valid", "24"));
const bin = A("bin", process.env.AINRA_VECTOR_GEN || `${ROOT}target/release/ainra-vector-gen`);
// Tests only. A challenge from a seed somebody knows is worth nothing: they can mint it again and read the answers.
const seedHex = A("seed-hex", "");
const die = (code, ...lines) => { for (const l of lines) console.error(l); process.exit(code); };

if (!outDir || !secretPath)
  die(2, "usage: mint-challenge.mjs {--party <id> | --out <dir> --secret <file>} [--nonce <hex>] [--per-check <n>] [--valid <n>]",
    "  --party <id> puts the public folder and the PRIVATE answer key under ops-verifier/<id>/ (gitignored). See kits/verifier/OPERATOR.md.");
if (process.argv.includes("--count"))
  die(2, "--count is gone (D-147). A challenge now has --per-check cases for each of its 29 checks (default 2) and --valid valid ones (default 24).");
if (process.argv.includes("--registrar") || process.argv.includes("--now"))
  console.error("  note: --registrar and --now are not used any more. A challenge's passports are of networks made for it (D-147).");
if (!(Number.isInteger(perCheck) && perCheck >= 1 && perCheck <= 8) || !(Number.isInteger(valid) && valid >= 12 && valid <= 96))
  die(2, "--per-check is 1 to 8 and --valid is 12 to 96.");
if (!/^[0-9a-f]{16,}$/.test(nonce)) die(2, "--nonce is 16 or more lowercase hex characters.");
if (seedHex && !/^[0-9a-f]{64}$/.test(seedHex)) die(2, "--seed-hex is 64 lowercase hex characters, and for tests only.");
if (existsSync(outDir) && readdirSync(outDir).length)
  die(2, `${outDir} is not empty. A challenge goes into a folder of its own, so that nothing else is handed out with it.`);
if (!existsSync(bin))
  die(2, `the case minter is not built: ${bin}`, "  build it once:  cargo build --release -p ainra-vector-gen");

const sha256 = (s) => createHash("sha256").update(s).digest("hex");
const mintedAt = Math.floor(Date.now() / 1000);
const work = mkdtempSync(join(tmpdir(), "ainra-challenge-")); // holds the answers until they are in the answer key
let answers, cases;
try {
  const made = spawnSync(bin, ["--challenge-out", join(work, "cases"), "--challenge-answers", join(work, "answers.json"),
    "--challenge-time", String(mintedAt), "--per-check", String(perCheck), "--valid", String(valid)],
  { input: `${seedHex || randomBytes(32).toString("hex")}\n`, encoding: "utf8", maxBuffer: 1 << 26 });
  if (made.status !== 0) die(1, "FAIL: the case minter wrote no challenge.", (made.stderr || made.error?.message || "").trim());
  answers = JSON.parse(readFileSync(join(work, "answers.json"), "utf8"));
  cases = answers.cases.map((a) => ({ ...a, file: `${a.name}.json`, text: readFileSync(join(work, "cases", `${a.name}.json`), "utf8") }));
} finally {
  rmSync(work, { recursive: true, force: true });
}

// The core answered every case as it was made, or the minter would have written nothing. Now the package a stranger
// runs. A case on which the two differ, in verdict or in reason, is a fault of ours and is not handed to anybody.
const decide = (c) => {
  const gate = Verifier.fromDirectoryB64(c.directory, c.roots.root_ed25519, c.roots.root_slh, c.freshness, false, c.audience);
  return gate ? answerOf(gate.verify(c.bundle, c.now)) : "no_gate";
};
const differs = cases.map((c) => ({ c, got: decide(JSON.parse(c.text)) })).filter(({ c, got }) => got !== c.answer);
if (differs.length) {
  for (const { c, got } of differs) console.error(`FAIL: ${c.name} (${c.check}${c.form ? `, ${c.form}` : ""}) was made for "${c.answer}" and @ainra/sdk answers "${got}".`);
  die(1, "No challenge written. The core and the package disagree, or this @ainra/sdk is older than 0.11.1 and passes over the log's name.");
}

mkdirSync(outDir, { recursive: true });
const challenge = {
  kind: CHALLENGE_KIND,
  nonce,
  ...(party ? { party } : {}),
  cases: cases.map((c) => c.file),
  note: "Each case file is one line: two root keys, a directory, one bundle as a presenter sends it, and the gate's own clock (now), freshness class and audience. Decide each case as a gate does and report `valid`, `invalid` with the reason, or `no_gate` when the directory is not the roots'. Some cases are forged, each in one place, and each needs a different check.",
};
writeFileSync(`${outDir}/challenge.json`, JSON.stringify(challenge, null, 2) + "\n");
for (const c of cases) writeFileSync(`${outDir}/${c.file}`, c.text);
const corpusFiles = ["challenge.json", ...challenge.cases];
const corpus_sha256 = Object.fromEntries(corpusFiles.map((f) => [f, sha256(readFileSync(`${outDir}/${f}`, "utf8"))]));

// The chance each kind of cheat keeps, from the numbers of this challenge (D-147).
const C = (n, k) => { let r = 1n; for (let i = 1n; i <= BigInt(k); i++) r = (r * (BigInt(n) - BigInt(k) + i)) / i; return r; };
const oneIn = (x) => { const s = x.toString(); return s.length <= 7 ? `1 in ${Number(x).toLocaleString("en-US")}` : `1 in ${s[0]}.${s[1]} × 10^${s.length - 1}`; };
const validCases = cases.filter((c) => c.check === "valid");
const count = (f) => validCases.filter(f).length;
const forged = cases.length - validCases.length - perCheck; // the revoked ones are not forged
// A cheat that leaves one check out sees its cases among the valid ones of the same shape, and has to name them.
const narrowest = Math.min(count((c) => c.hops > 0), count((c) => c.hops === 0), count((c) => c.revoked_delegates), count((c) => c.cutoff));
const chance_left = {
  note: "for one try; a second try is a new challenge",
  one_check_left_out: `none: ${perCheck} wrong answers`,
  one_check_left_out_and_guessed: oneIn(C(validCases.length + perCheck, perCheck)),
  the_same_for_a_check_that_shape_or_member_narrows: oneIn(C(narrowest + perCheck, perCheck)),
  status_bit_only: `none: ${forged} wrong answers; by guessing, ${oneIn(C(cases.length - perCheck, forged))}`,
  a_guess_for_each_case: `1 in 2^${cases.length}`,
};

// PRIVATE: the answer key. It never goes to the person, into git, or into the evidence.
const secret = {
  kind: SECRET_KIND,
  nonce,
  ...(party ? { party } : {}),
  minted_at: mintedAt,
  cases: cases.length,
  per_check: perCheck,
  valid: validCases.length,
  expected: cases.map((c) => c.answer),
  checks: cases.map((c) => c.check),
  forms: cases.map((c) => c.form),
  corpus_sha256,
  chance_left,
};
writeFileSync(secretPath, JSON.stringify(secret, null, 2) + "\n", { mode: 0o600 });

console.log(`minted challenge ${nonce}${party ? ` for party "${party}"` : ""}: ${cases.length} cases, ${validCases.length} valid and ${perCheck} for each of ${new Set(secret.checks).size - 1} checks.`);
console.log(`  The core and @ainra/sdk give every case the same answer and reason.`);
console.log(`  A verifier that leaves one check out gets ${perCheck} cases wrong. Guessing them: ${chance_left.one_check_left_out_and_guessed}, or ${chance_left.the_same_for_a_check_that_shape_or_member_narrows} where a shape or a member narrows the search.`);
console.log(`  public  → ${outDir}/ (challenge.json and ${cases.length} case files). This goes to the person.`);
console.log(`  private → ${secretPath}. This is the answer key. Keep it, and publish it nowhere.`);
if (seedHex) console.log("  This challenge comes from a seed given on the command line. It is for tests and proves nothing.");
if (party) {
  console.log(`\noperator: onboard "${party}"`);
  console.log(`  1. Send them ${outDir}/ (a zip is fine) and the one-pager outreach/EXTERNAL-VERIFIER-CALL.md.`);
  console.log(`  2. They run:   make verify-as-external CHALLENGE=<the folder you sent>   and send back verifier-attestation.json`);
  console.log(`  3. You check:  node kits/verifier/check-attestation.mjs --attestation <their-file> --challenge ${nonce} --secret ${secretPath} --party ${party}`);
  console.log(`     A pass writes evidence/verifier/${party}.json, which 'make genesis-status' counts.`);
}

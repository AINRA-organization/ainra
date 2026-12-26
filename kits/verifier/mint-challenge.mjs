// SPDX-License-Identifier: Apache-2.0 OR MIT
// Mint a verifier's challenge. This is the maintainer's side, run once for each person who is asked to answer one.
//
// What a challenge is (docs/DECISIONS.md D-147). A set of cases, each a small network of its own: two root keys, a
// directory, one passport as a presenter sends it, and the gate's clock and freshness class. Some cases are valid.
// Every other case breaks one rule, and only the check that keeps that rule refuses it: a signature over other bytes,
// a proof of another entry, a list one second too old, a log under another name. A verifier that leaves a rule out
// answers `valid` for the cases of that rule and fails. The challenge before this one held only valid and revoked
// passports, so reading one bit of the status list answered all of it, as a reviewer showed.
//
//   node mint-challenge.mjs {--party <id> | --out <dir> --secret <file>} [--nonce <hex>] [--valid <n>] [--copies <n>]
//
// The cases are made by `ainra-vector-gen --challenge-out` (tools/vector-gen/src/challenge.rs), which signs with keys
// made for this challenge from the randomness drawn here and keeps none of them. No registrar is asked. Every case is
// then decided by @ainra/sdk too, and nothing is written unless it gives the answer the case was made for, with the
// same reason. <dir> goes to the person. <file> is the answer key and stays here.
//
// A full challenge has 40 valid cases or more. One with fewer (--valid), or one minted from a seed that somebody chose
// (--seed-hex, for tests), is a practice challenge: its nonce begins with `practice-`, its answer key and its evidence
// say so, and no reader counts it.

import { writeFileSync, readFileSync, mkdirSync, mkdtempSync, rmSync, existsSync, readdirSync, realpathSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { Verifier } from "@ainra/sdk";
import { CHALLENGE_KIND, NONCE, SECRET_KIND, answerOf } from "./grade.mjs";
import { cellOf, chanceLeft } from "./odds.mjs";

const A = (n, d) => { const i = process.argv.indexOf(`--${n}`); return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : d; };
const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const FULL = 40; // the valid cases of a full challenge (tools/vector-gen/src/challenge.rs VALID_DEFAULT)
// --party <id> (operator flow): the public folder and the PRIVATE answer key go under a folder that .gitignore
// already excludes, so the maintainer picks no paths and the key cannot be committed by accident.
const party = A("party", "");
const opsDir = A("ops-dir", "ops-verifier");
const outDir = A("out", party ? `${opsDir}/${party}/challenge` : undefined);
const secretPath = A("secret", party ? `${opsDir}/${party}/answer-key.json` : undefined);
const hex = A("nonce", randomBytes(16).toString("hex"));
const valid = Number(A("valid", String(FULL)));
const copies = Number(A("copies", "1"));
const bin = A("bin", process.env.AINRA_VECTOR_GEN || `${ROOT}target/release/ainra-vector-gen`);
// Tests only. A challenge from a seed somebody knows is worth nothing: they can mint it again and read the answers.
const seedHex = A("seed-hex", "");
const die = (code, ...lines) => { for (const l of lines) console.error(l); process.exit(code); };

if (!outDir || !secretPath)
  die(2, "usage: mint-challenge.mjs {--party <id> | --out <dir> --secret <file>} [--nonce <hex>] [--valid <n>] [--copies <n>]",
    "  --party <id> puts the public folder and the PRIVATE answer key under ops-verifier/<id>/ (gitignored). See kits/verifier/OPERATOR.md.");
if (process.argv.includes("--count") || process.argv.includes("--per-check"))
  die(2, "--count and --per-check are gone (D-147). A challenge has a fixed table of forged cases, one or more for each rule of each check.",
    `  What is left to choose: --valid, the number of valid cases (${FULL} in a full challenge), and --copies, how many times the table is used.`);
if (process.argv.includes("--registrar") || process.argv.includes("--now"))
  console.error("  note: --registrar and --now are not used any more. A challenge's passports are of networks made for it (D-147).");
if (!(Number.isInteger(copies) && copies >= 1 && copies <= 8) || !(Number.isInteger(valid) && valid >= 4 && valid <= 128))
  die(2, "--copies is 1 to 8 and --valid is 4 to 128.");
if (!NONCE.test(hex)) die(2, "--nonce is 16 or more lowercase hex characters.");
if (seedHex && !/^[0-9a-f]{64}$/.test(seedHex)) die(2, "--seed-hex is 64 lowercase hex characters, and for tests only.");
// The folder goes to the person, so the answer key must not be in it, by any spelling of the two paths.
const real = (p) => { try { return realpathSync(p); } catch { return resolve(p); } };
const keyAt = join(real(dirname(resolve(secretPath))), basename(secretPath)), folderAt = real(resolve(outDir));
if (keyAt === folderAt || keyAt.startsWith(folderAt + sep))
  die(2, `--secret ${secretPath} lies inside --out ${outDir}. That folder goes to the person, and the answer key would go with it.`,
    "  Keep the answer key somewhere else. --party <id> picks both places for you.");
if (existsSync(outDir) && readdirSync(outDir).length)
  die(2, `${outDir} is not empty. A challenge goes into a folder of its own, so that nothing else is handed out with it.`);
if (!existsSync(bin))
  die(2, `the case minter is not built: ${bin}`, "  build it once:  cargo build --release -p ainra-vector-gen");

const practice = seedHex ? "minted from a seed given on the command line; whoever knows the seed can mint it again and read the answers"
  : valid < FULL ? `${valid} valid cases, and a full challenge has ${FULL} or more` : "";
const nonce = practice ? `practice-${hex}` : hex;
const sha256 = (s) => createHash("sha256").update(s).digest("hex");
const mintedAt = Math.floor(Date.now() / 1000);
const work = mkdtempSync(join(tmpdir(), "ainra-challenge-")); // holds the answers until they are in the answer key
let answers, cases;
try {
  const made = spawnSync(bin, ["--challenge-out", join(work, "cases"), "--challenge-answers", join(work, "answers.json"),
    "--challenge-time", String(mintedAt), "--valid", String(valid), "--copies", String(copies)],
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
  for (const { c, got } of differs) console.error(`FAIL: ${c.name} (${c.rule}${c.form ? `, ${c.form}` : ""}) was made for "${c.answer}" and @ainra/sdk answers "${got}".`);
  die(1, "No challenge written. The core and the package disagree, or this @ainra/sdk is older than 0.11.1 and passes over the log's name.");
}

mkdirSync(outDir, { recursive: true });
const challenge = {
  kind: CHALLENGE_KIND,
  nonce,
  ...(party ? { party } : {}),
  ...(practice ? { practice: true } : {}),
  cases: cases.map((c) => c.file),
  note: "Each case file is one line: two root keys, a directory, one bundle as a presenter sends it, and the gate's own clock (now), freshness class and audience. Decide each case as a gate does and report `valid`, `invalid` with the reason, or `no_gate` when the directory is not the roots'. Some cases break a rule, each one rule, and each rule needs a different check.",
};
writeFileSync(`${outDir}/challenge.json`, JSON.stringify(challenge, null, 2) + "\n");
for (const c of cases) writeFileSync(`${outDir}/${c.file}`, c.text);
const corpusFiles = ["challenge.json", ...challenge.cases];
const corpus_sha256 = Object.fromEntries(corpusFiles.map((f) => [f, sha256(readFileSync(`${outDir}/${f}`, "utf8"))]));

// What a guess is worth against THIS challenge: worked out from the shapes its plan drew (odds.mjs).
const chance_left = chanceLeft(answers.plan, cases.map((c) => ({ rule: c.rule, cell: cellOf(c) })));
const of = (f) => cases.filter(f).length;
const validCases = of((c) => c.check === "valid"), revoked = of((c) => c.check === "revoked"), plain = of((c) => c.check === "plain");
const forged = cases.length - validCases - revoked;
const counted = answers.plan.rules.filter((r) => r.counted && r.check !== "revoked");

// PRIVATE: the answer key. It never goes to the person, into git, or into the evidence.
const secret = {
  kind: SECRET_KIND,
  nonce,
  ...(party ? { party } : {}),
  ...(practice ? { practice } : {}),
  minted_at: mintedAt,
  cases: cases.length,
  valid: validCases,
  expected: cases.map((c) => c.answer),
  checks: cases.map((c) => c.check),
  rules: cases.map((c) => c.rule),
  variants: cases.map((c) => c.variant),
  forms: cases.map((c) => c.form),
  shapes: cases.map((c) => ({ hops: c.hops, class: c.class, far_clock: c.far_clock })),
  // What a gate would do that took the presenter's word for the time, or for the class: let the passport in or not.
  by_presenter_clock: cases.map((c) => c.by_presenter_clock),
  by_presenter_class: cases.map((c) => c.by_presenter_class),
  plan: answers.plan,
  corpus_sha256,
  chance_left,
};
writeFileSync(secretPath, JSON.stringify(secret, null, 2) + "\n", { mode: 0o600 });

console.log(`minted challenge ${nonce}${party ? ` for party "${party}"` : ""}: ${cases.length} cases. ${validCases} are valid, ${revoked} revoked and ${forged} forged:`);
console.log(`  ${forged - plain} break one of ${counted.length} rules of ${new Set(counted.map((r) => r.check)).size} checks, and ${plain} are plain forgeries that those checks refuse as well.`);
console.log("  The core and @ainra/sdk give every case the same answer and reason.");
const wrongs = (k) => chance_left[k].without_a_guess.replace(/^fails: | wrong answers$/g, "");
console.log(`  A verifier that leaves a whole check out gets ${wrongs("a_whole_check_left_out")} cases wrong, and one that leaves one rule of a check out gets ${wrongs("one_rule_of_a_check_left_out")}.`);
console.log(`  The best guess at which cases those are, in this challenge: ${chance_left.a_whole_check_left_out.best_guess} for a whole check (${chance_left.a_whole_check_left_out.for_the_check}),`);
console.log(`  ${chance_left.one_rule_of_a_check_left_out.best_guess} for one rule (${chance_left.one_rule_of_a_check_left_out.for_the_rule}), ${chance_left.status_bit_only.best_guess} for a reader of the status bit.`);
console.log(`  public  → ${outDir}/ (challenge.json and ${cases.length} case files). This goes to the person.`);
console.log(`  private → ${secretPath}. This is the answer key. Keep it, and publish it nowhere.`);
if (practice) console.log(`  PRACTICE: ${practice}. Its result can be checked and is counted nowhere.`);
if (party) {
  console.log(`\noperator: onboard "${party}"`);
  console.log(`  1. Send them ${outDir}/ (a zip is fine) and the one-pager outreach/EXTERNAL-VERIFIER-CALL.md.`);
  console.log(`  2. They run:   make verify-as-external CHALLENGE=<the folder you sent>   and send back verifier-attestation.json`);
  console.log(`  3. You check:  node kits/verifier/check-attestation.mjs --attestation <their-file> --challenge ${nonce} --secret ${secretPath} --party ${party}`);
  console.log(`     A pass writes evidence/verifier/${party}.json, which 'make genesis-status' counts.`);
}

// SPDX-License-Identifier: Apache-2.0 OR MIT
// AINRA verifier kit: check AINRA on your own machine, answer a challenge, and sign what you found.
//
// It does two things.
//   1. Three sample checks on published files (a directory, two root keys, two bundles). A genuine passport is valid
//      while the root is offline. A revoked one is refused. A revoked one whose status list was edited to say that
//      nobody is revoked is refused too. The right answers to these three are public, so they show nothing about you.
//   2. A challenge that the maintainer minted for you (--challenge-dir): a folder of cases whose answers only the
//      maintainer knows. Some cases are valid. Every other case has one thing wrong, and only the check for that thing
//      refuses it (docs/DECISIONS.md D-147). A verifier that leaves a check out lets those cases in and fails.
//
//   node verify-kit.mjs [--artifacts <dir>] [--now <unix>] [--out verifier-attestation.json]
//                       [--challenge-dir <dir>] [--challenge <nonce>] [--impl "<command>" --impl-name "<name>"]
//
// With --impl every case goes to a verifier of your own in place of @ainra/sdk: any command that follows
// tools/conformance/CONTRACT.md for the kind `gate` (one case a line on stdin, `<name>\t<result>` a line on stdout).
// --impl-name is what you call that verifier. The signed result carries the name. The command stays on your machine.
//
// The result is signed with a key made for this run. It shows that whoever holds that key gave the right answer for
// every case. It cannot show which program gave the answers, or who ran it. README.md and SECURITY.md say more.
//
// Without --impl the kit uses @ainra/sdk (its public Verifier) and what comes with Node, and starts no other program.

import { readFileSync, writeFileSync } from "node:fs";
import { createHash, generateKeyPairSync, sign as edSign } from "node:crypto";
import { deflateSync } from "node:zlib";
import { spawnSync } from "node:child_process";
import { ATTESTATION_KIND, CHALLENGE_KIND, answerOf, letsIn } from "./grade.mjs";

function arg(name, def) {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : def;
}
const dir = arg("artifacts", new URL("./sample-artifacts", import.meta.url).pathname);
const outPath = arg("out", "verifier-attestation.json");
const challenge = arg("challenge", ""); // the nonce the maintainer gave you; it must be the one in the folder
const challengeDir = arg("challenge-dir", "");
const impl = arg("impl", "");
const implName = arg("impl-name", "");
const read = (f) => readFileSync(`${dir}/${f}`, "utf8");
const readJson = (f) => JSON.parse(read(f));
const sha256 = (s) => createHash("sha256").update(s).digest("hex");
const stop = (code, ...lines) => { for (const l of lines) console.error(l); process.exit(code); };
// FULL recursive canonical JSON: keys sorted at every level, none left out. (An array given to JSON.stringify as its
// second argument is an allowlist for every level and drops nested keys, so a signature made that way would not cover
// the hashes or the answers. It is spelled out here for that reason.)
function canonicalJSON(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonicalJSON).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonicalJSON(v[k])).join(",") + "}";
}

// ── who decides: @ainra/sdk, or the verifier you named ─────────────────────────────────────────────────────────────
// A case is what a gate is handed: {name, roots, directory, bundle, now, freshness, audience}. The answer is `valid`,
// `invalid:<reason>`, or `no_gate` when the directory is not signed by the two roots.
let decideAll, verifierName;
if (impl || implName) {
  // The result is sent to us, so it carries a name you chose and never the command, which can hold a path, a user
  // name or a host of yours.
  if (!impl) stop(2, "--impl-name names the verifier that --impl runs. Give both, or neither to use @ainra/sdk.");
  if (!implName) stop(2, "--impl needs --impl-name \"<name>\": what you call your verifier, in a few words.",
    "  The signed result carries that name. The command stays on your machine and is written into no file.");
  if (!/^[A-Za-z0-9 ._+()@:,-]{1,80}$/.test(implName)) stop(2, "--impl-name is 1 to 80 letters, digits, spaces and . _ + ( ) @ : , - and holds no path.",
    "  It goes into the signed result as you write it.");
  verifierName = `own: ${implName}`;
  decideAll = (cases) => {
    const run = spawnSync(`${impl} gate`, { shell: true, input: cases.map((c) => c.line).join("\n") + "\n", encoding: "utf8", maxBuffer: 1 << 28 });
    if (run.status !== 0) stop(2, `FAIL: "${impl} gate" ended with ${run.status ?? run.signal ?? run.error?.message}.`, (run.stderr || "").trim().split("\n").slice(-5).join("\n"));
    const said = new Map(run.stdout.split("\n").filter((l) => l.includes("\t")).map((l) => [l.slice(0, l.indexOf("\t")), l.slice(l.indexOf("\t") + 1)]));
    return cases.map((c) => { try { return answerOf(JSON.parse(said.get(c.name))); } catch { return "unreadable"; } });
  };
} else {
  const { Verifier } = await import("@ainra/sdk");
  let version = "unknown";
  try { version = JSON.parse(readFileSync(new URL("./node_modules/@ainra/sdk/package.json", import.meta.url), "utf8")).version; } catch { /* stays unknown */ }
  verifierName = `@ainra/sdk ${version}`;
  decideAll = (cases) => cases.map((c) => {
    const v = JSON.parse(c.line);
    // The gate holds only the directory and the two root public keys. The clock and the freshness class are its own.
    const gate = Verifier.fromDirectoryB64(v.directory, v.roots.root_ed25519, v.roots.root_slh, v.freshness, false, v.audience);
    return gate ? answerOf(gate.verify(v.bundle, v.now)) : "no_gate";
  });
}

// ── 1. the three sample checks ──────────────────────────────────────────────────────────────────────────────────────
// `now`: the sample bundles carry the time they were made for in meta.json; pass --now for files of your own.
let now = Number(arg("now", "0"));
if (!now) {
  try { now = readJson("meta.json").now; } catch { now = Math.floor(Date.now() / 1000); }
}
const directory = readJson("directory.json");
const roots = readJson("roots.json");
const bundleValid = readJson("bundle-valid.json");
const bundleRevoked = readJson("bundle-revoked.json");
// The attack every verifier has to refuse: the revoked bundle with its status bitmap rewritten to all zero and given
// today's date, under the signature it had before.
function forgeAllClear(bundle) {
  const forged = structuredClone(bundle);
  forged.status_list = deflateSync(Buffer.alloc(Math.ceil(Number(bundle.status_len) / 8))).toString("base64url");
  forged.status_issued_at = now;
  forged.freshness = "F1";
  return forged;
}
const sampleCase = (name, bundle) => ({ name, line: JSON.stringify({ name, roots, directory, bundle, now, freshness: "F2", audience: "" }) });
const samples = [
  { label: "genuine passport, root offline", expect: "valid", ...sampleCase("sample-valid", bundleValid) },
  { label: "revoked passport", expect: "invalid:revoked", ...sampleCase("sample-revoked", bundleRevoked) },
  { label: "revoked passport, status list edited", expect: "invalid:stale_status", ...sampleCase("sample-forged", forgeAllClear(bundleRevoked)) },
];
const sampleAnswers = decideAll(samples);
console.log(`AINRA verifier kit\n  files: ${dir}\n  clock: ${now}\n  verifier: ${verifierName}\n`);
if (sampleAnswers[0] === "no_gate") stop(2, "FAIL: the directory is not trust-anchored by the given roots (untrusted directory)");
let samplesPass = true;
samples.forEach((s, i) => {
  const got = sampleAnswers[i];
  const ok = letsIn(got) === letsIn(s.expect) && got !== "unreadable";
  samplesPass = samplesPass && ok;
  console.log(`  ${ok ? "✓" : "✗"} ${s.label} → ${got}${got === s.expect ? "" : ` (we say ${s.expect})`}`);
});
if (!samplesPass) stop(1, "\nFAIL: a verifier has to let the first one in and refuse the other two. No result written.");

// ── 2. the challenge ────────────────────────────────────────────────────────────────────────────────────────────────
let answered = null; // { nonce, corpus, answers } when --challenge-dir is given
if (challengeDir) {
  const cread = (f) => readFileSync(`${challengeDir}/${f}`, "utf8");
  const chalText = cread("challenge.json");
  const chal = JSON.parse(chalText);
  if (chal.kind !== CHALLENGE_KIND)
    stop(2, `\nFAIL: this folder holds a challenge of kind ${JSON.stringify(chal.kind)}, and this kit answers ${CHALLENGE_KIND}.`,
      "  A challenge of the first kind held no forged passport and is not counted any more. Ask the maintainer for a new one.");
  if (challenge && chal.nonce !== challenge) stop(2, `\nFAIL: --challenge ${challenge} does not match the challenge corpus nonce ${chal.nonce}`);
  if (!Array.isArray(chal.cases) || !chal.cases.length || chal.cases.some((f) => typeof f !== "string" || !/^[A-Za-z0-9._-]+\.json$/.test(f)))
    stop(2, "\nFAIL: challenge.json lists no case files. Get the whole folder again from the maintainer.");
  const cases = chal.cases.map((file) => {
    const text = cread(file);
    let line = text.trim();
    if (line.includes("\n")) line = JSON.stringify(JSON.parse(line)); // somebody reformatted it: one line again
    return { file, text, line, name: JSON.parse(line).name };
  });
  if (new Set(cases.map((c) => c.name)).size !== cases.length) stop(2, "\nFAIL: two cases carry one name. Get the whole folder again from the maintainer.");
  console.log(`\nthe challenge: ${cases.length} cases whose answers only the maintainer knows (nonce ${chal.nonce})`);
  const answers = decideAll(cases);
  cases.forEach((c, i) => console.log(`  · ${c.file} → ${answers[i]}`));
  const unreadable = answers.filter((a) => a === "unreadable").length;
  if (unreadable) stop(1, `\nFAIL: the verifier gave no readable answer for ${unreadable} of ${cases.length} cases. No result written.`);
  // The hash of every file that was answered. It ties the answers to the files the maintainer minted.
  const corpus = { "challenge.json": sha256(chalText), ...Object.fromEntries(cases.map((c) => [c.file, sha256(c.text)])) };
  answered = { nonce: chal.nonce, corpus, answers };
  const let_in = answers.filter(letsIn).length;
  console.log(`  let in ${let_in}, refused ${answers.length - let_in}. Which of these are right, only the maintainer's answer key says.`);
} else {
  console.log("\nNo --challenge-dir was given. This result holds the three sample checks only. Their answers are public,");
  console.log("so it answers no challenge and is not counted as a verifier's result.");
}

// ── the signed result ───────────────────────────────────────────────────────────────────────────────────────────────
// Signed with an Ed25519 key made for this run (node:crypto). The maintainer checks the signature, the hashes of the
// files, and the answers against an answer key that never left their machine.
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const body = {
  kind: ATTESTATION_KIND,
  challenge: answered ? answered.nonce : challenge,
  verifier_pubkey_spki_b64: publicKey.export({ type: "spki", format: "der" }).toString("base64"),
  verifier: verifierName, // what you ran, in your words. A result cannot show it.
  now,
  artifacts_sha256: {
    "directory.json": sha256(read("directory.json")),
    "roots.json": sha256(read("roots.json")),
    "bundle-valid.json": sha256(read("bundle-valid.json")),
    "bundle-revoked.json": sha256(read("bundle-revoked.json")),
  },
  verdicts: { valid: sampleAnswers[0], revoked: sampleAnswers[1], forged: sampleAnswers[2] },
  challenge_kind: answered ? CHALLENGE_KIND : null,
  challenge_corpus_sha256: answered ? answered.corpus : null,
  challenge_verdicts: answered ? answered.answers : null,
};
const sig = edSign(null, Buffer.from(canonicalJSON(body)), privateKey).toString("base64");
writeFileSync(outPath, JSON.stringify({ body, sig_ed25519_b64: sig }, null, 2) + "\n");

console.log(`\n✓ wrote a signed result ${answered ? `with your answers to ${answered.answers.length} cases` : "of the three sample checks"} → ${outPath}`);
if (answered) {
  console.log("  Send this file to the AINRA maintainers. They check it against the answer key:");
  console.log(`    node check-attestation.mjs --attestation ${outPath} --challenge ${answered.nonce} --secret <the answer key>`);
}

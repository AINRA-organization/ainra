// SPDX-License-Identifier: Apache-2.0 OR MIT
// The controls of a verifier's challenge (docs/DECISIONS.md D-147). A challenge is worth what it catches, so this takes
// one minted challenge with its answer key and shows two things.
//
//   1. The files give nothing away. The cases are numbered and nothing else is in the folder; a forged case has the
//      members a valid one has; a signature, key or hash has one length everywhere; no key, signature or hash stands
//      in two cases; every Ed25519 and ML-DSA signature has the form of a good one, the wrong ones too; what is the
//      same in every valid case is the same in every forged one; every rule of the table has its cases; and the valid
//      cases of each shape that a rule needs are at or above the floor under which the minter draws a plan again.
//   2. A verifier that leaves ONE thing out fails. For each check, and for each rule of a check that has several, a
//      copy of the built @ainra/sdk is made with those lines removed or loosened (tools/verifier-challenge-omissions.mjs).
//      It answers every case. It has to let in the cases of what it leaves out, answer every other case exactly as the
//      answer key does, and be refused by the collector's rule (kits/verifier/grade.mjs). The same for a verifier
//      without ML-DSA, without SLH-DSA, without Ed25519, one that takes either half of a hybrid signature, one that
//      takes the presenter's word for the time or for the class, a reader of the status bit, one that lets everything
//      in and one that refuses everything. A verifier that makes every check and calls its reasons by other names has
//      to pass.
//
// WITNESS (the negative control of this tool itself). `--negative` takes the same challenge and breaks seven things on
// purpose, and each has to turn this tool red: a challenge with its forged cases taken out, which is the first kind of
// challenge and is answered by the status bit; a case that carries its answer; a signature that stands in two cases;
// a signature cut short; a control whose copy of the verifier still makes its check; a challenge whose valid cases
// without a chain were taken out, so the cases that need none have nothing to hide among; and a challenge that lost
// the case of one rule. If this tool stayed green on one of them, it could not tell a challenge that catches
// something from one that catches nothing.
//
//   node tools/verifier-challenge-controls.mjs --challenge-dir <dir> --secret <answer-key.json> [--jobs <n>] [--negative]
//                                              [--only <control,control|none>]
//   (needs packages/sdk-ts built: `make sdk-build`)

import { readFileSync, writeFileSync, readdirSync, copyFileSync, mkdirSync, mkdtempSync, symlinkSync, rmSync } from "node:fs";
import { execFile, spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { inflateSync } from "node:zlib";
import { CHALLENGE_KIND, SECRET_KIND, answerOf, grade, letsIn } from "../kits/verifier/grade.mjs";
import { HELPERS, ONE_RULE, SIGNATURES, WHOLE_CHECKS } from "./verifier-challenge-omissions.mjs";

const A = (n, d) => { const i = process.argv.indexOf(`--${n}`); return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : d; };
const SELF = fileURLToPath(import.meta.url);
const SDK = fileURLToPath(new URL("../packages/sdk-ts/", import.meta.url));
const challengeDir = A("challenge-dir");
const secretPath = A("secret");
const answerAs = A("answer-as"); // set in a child: answer the cases as that control and print the answers
const onlyThese = A("only"); // run these controls only, by name; `none` runs the checks of the files alone
const keepCheck = A("keep-check"); // planted by --negative: this control's copy of the verifier is left as it is
if (!challengeDir || (!secretPath && !answerAs)) {
  console.error("usage: node tools/verifier-challenge-controls.mjs --challenge-dir <dir> --secret <answer-key.json> [--jobs <n>] [--negative]");
  process.exit(2);
}

// ── the controls ────────────────────────────────────────────────────────────────────────────────────────────────────
// A copy of the verifier with something left out: tools/verifier-challenge-omissions.mjs. And three that need no copy.
const TAKEN_OUT = [...WHOLE_CHECKS, ...ONE_RULE, ...SIGNATURES];
const PLAIN = [
  { name: "status bit only", what: "it reads the passport's bit in the status list and nothing else", lets: (rule) => rule !== "revoked" },
  { name: "lets everything in", what: "it makes no check", lets: () => true },
  { name: "refuses everything", what: "it refuses whatever it is shown", lets: () => false, refuses: true },
];
const OTHER_WORDS = { name: "other words", what: "it makes every check and calls its reasons by other names", lets: () => false };

// ── the cases ───────────────────────────────────────────────────────────────────────────────────────────────────────
const challenge = JSON.parse(readFileSync(join(challengeDir, "challenge.json"), "utf8"));
const texts = challenge.cases.map((f) => readFileSync(join(challengeDir, f), "utf8"));
const cases = texts.map((t) => JSON.parse(t));

function copyOfTheVerifier(control) {
  const dir = mkdtempSync(join(tmpdir(), "ainra-control-"));
  for (const f of readdirSync(join(SDK, "dist"))) if (f.endsWith(".js")) copyFileSync(join(SDK, "dist", f), join(dir, f));
  symlinkSync(join(SDK, "node_modules"), join(dir, "node_modules"), "dir");
  for (const [file, edits] of [["engine.js", control.engine], ["crypto.js", control.crypto]]) {
    if (!edits || keepCheck === control.name) continue;
    let text = readFileSync(join(dir, file), "utf8");
    for (const [piece, put] of edits) {
      const times = text.split(piece).length - 1;
      if (times !== 1) throw new Error(`the control "${control.name}" no longer fits: its piece of dist/${file} is there ${times} times, not once.\n  ${piece.split("\n")[0]}\n  The verifier's code changed. Bring tools/verifier-challenge-controls.mjs up to date.`);
      text = text.replace(piece, () => put);
    }
    writeFileSync(join(dir, file), (control.helpers && file === "engine.js" ? HELPERS : "") + text);
  }
  return dir;
}
// `word`: whose word the gate takes. Its own (undefined), or the presenter's for the time (`clock`) or the class (`class`).
const asGate = (Verifier, word) => (c) => {
  const gate = Verifier.fromDirectoryB64(c.directory, c.roots.root_ed25519, c.roots.root_slh, word === "class" ? c.bundle.freshness : c.freshness, false, c.audience);
  return gate ? answerOf(gate.verify(c.bundle, word === "clock" ? c.bundle.now : c.now)) : "no_gate";
};
function statusBitOnly(c) {
  const claims = JSON.parse(Buffer.from(c.bundle.claims, "base64url").toString("utf8"));
  const bits = inflateSync(Buffer.from(c.bundle.status_list, "base64url"));
  const idx = claims.status.status_list.idx;
  return (bits[idx >> 3] >> (idx & 7)) & 1 ? "invalid:revoked" : "valid";
}

// ── a child: answer every case as one control, print the answers ────────────────────────────────────────────────────
if (answerAs) {
  let answers;
  if (answerAs === "status bit only") answers = cases.map(statusBitOnly);
  else if (answerAs === "lets everything in") answers = cases.map(() => "valid");
  else if (answerAs === "refuses everything") answers = cases.map(() => "invalid:refused");
  else {
    const control = TAKEN_OUT.find((c) => c.name === answerAs);
    const copy = control && !control.gate; // a gate that takes the presenter's word is the verifier as it is built
    const dir = copy ? copyOfTheVerifier(control) : join(SDK, "dist");
    try {
      const { Verifier } = await import(pathToFileURL(join(dir, "index.js")).href);
      answers = cases.map(asGate(Verifier, keepCheck === answerAs ? undefined : control?.gate));
      // Every check made, every reason under a name of its own, and an unsigned directory called a refusal.
      if (answerAs === OTHER_WORDS.name) answers = answers.map((a) => (a === "valid" ? a : `invalid:E${a.length}-${a.replace(/^invalid:/, "").toUpperCase()}`));
    } finally {
      if (copy) rmSync(dir, { recursive: true, force: true });
    }
  }
  process.stdout.write(JSON.stringify(answers));
  process.exit(0);
}

// ── --negative: seven things broken on purpose, and this tool has to go red on each ────────────────────────────────
// What the answer key holds for every case, in the order of the cases.
const PER_CASE = ["expected", "checks", "rules", "variants", "forms", "shapes", "by_presenter_clock", "by_presenter_class"];
if (process.argv.includes("--negative")) {
  const key = JSON.parse(readFileSync(secretPath, "utf8"));
  const work = mkdtempSync(join(tmpdir(), "ainra-controls-negative-"));
  // A copy of the challenge with the cases `keep` keeps, numbered anew, each changed by `change`, and its answer key.
  const planted = (name, keep, change) => {
    const dir = join(work, name);
    mkdirSync(dir);
    const kept = cases.map((_, i) => i).filter((i) => keep(key.rules[i], key.shapes[i]));
    const files = kept.map((_, k) => `case-${String(k + 1).padStart(Math.max(2, String(kept.length).length), "0")}.json`);
    kept.forEach((i, k) => {
      const c = structuredClone(cases[i]);
      c.name = files[k].replace(/\.json$/, "");
      change(c, k);
      writeFileSync(join(dir, files[k]), JSON.stringify(c) + "\n");
    });
    writeFileSync(join(dir, "challenge.json"), JSON.stringify({ ...challenge, cases: files }, null, 2) + "\n");
    const keyFile = join(work, `${name}.key.json`);
    writeFileSync(keyFile, JSON.stringify({ ...key, cases: kept.length, ...Object.fromEntries(PER_CASE.map((m) => [m, kept.map((i) => key[m][i])])) }));
    return ["--challenge-dir", dir, "--secret", keyFile];
  };
  const all = () => true, same = () => {};
  const LENGTH = "the certificate: its length not asked";
  const PLANTS = [
    { what: "a challenge of valid and revoked passports only, which the status bit answers", says: "✗ status bit only",
      args: [...planted("first-kind", (rule) => rule === "valid" || rule === "revoked", same), "--only", "status bit only,issuer-ed25519"] },
    { what: "a case that carries its answer", says: "a case or challenge.json carries an answer",
      args: [...planted("answer-inside", all, (c, k) => { if (k === 0) c.expect = { verdict: "valid" }; }), "--only", "none"] },
    { what: "one signature that stands in two cases", says: "stand in more than one case",
      args: [...planted("shared", all, (c, k) => { if (k === 1) c.bundle.status_sig_ed25519 = cases[0].bundle.status_sig_ed25519; }), "--only", "none"] },
    { what: "a signature cut short", says: "a length gives a case away",
      args: [...planted("short", all, (c, k) => { if (k === 2) c.bundle.status_sig_ed25519 = c.bundle.status_sig_ed25519.slice(0, 80); }), "--only", "none"] },
    { what: "a control whose copy of the verifier still makes its check", says: "✗ issuer-ed25519",
      args: ["--challenge-dir", challengeDir, "--secret", secretPath, "--only", "issuer-ed25519", "--keep-check", "issuer-ed25519"] },
    { what: "a challenge whose valid cases without a chain were taken out", says: "too few valid cases",
      args: [...planted("no-crowd", (rule, shape) => !(rule === "valid" && shape.hops === 0), same), "--only", "none"] },
    { what: "a challenge that lost the case of one rule", says: `✗ ${LENGTH}`,
      args: [...planted("rule-gone", (rule) => rule !== "cert-window/over-92-days", same), "--only", LENGTH] },
  ];
  let missed = 0;
  console.log(`the controls of the controls: ${PLANTS.length} things broken on purpose, and each has to turn this tool red`);
  try {
    for (const p of PLANTS) {
      const r = spawnSync(process.execPath, [SELF, ...p.args], { encoding: "utf8", maxBuffer: 1 << 26 });
      const caught = r.status === 1 && `${r.stdout}${r.stderr}`.includes(p.says);
      console.log(`  ${caught ? "✓ caught" : "✗ NOT caught"}: ${p.what}`);
      if (!caught) { missed++; console.log(`${r.stdout}${r.stderr}`.trim().split("\n").slice(-6).map((l) => `      ${l}`).join("\n")); }
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
  console.log(missed ? `\nVERIFIER-CHALLENGE-CONTROLS NEGATIVE FAILED: ${missed} planted ${missed === 1 ? "fault" : "faults"} went through.` : `\nVERIFIER-CHALLENGE-CONTROLS NEGATIVE OK: ${PLANTS.length} planted faults, each caught.`);
  process.exit(missed ? 1 : 0);
}

// ── the parent ──────────────────────────────────────────────────────────────────────────────────────────────────────
const secret = JSON.parse(readFileSync(secretPath, "utf8"));
let failed = 0;
const ok = (m) => console.log(`  ✓ ${m}`);
const bad = (m) => { console.log(`  ✗ ${m}`); failed++; };
const say = (cond, good, wrong) => (cond ? ok(good) : bad(wrong));
if (challenge.kind !== CHALLENGE_KIND || secret.kind !== SECRET_KIND || secret.nonce !== challenge.nonce || PER_CASE.some((m) => secret[m]?.length !== cases.length) || !secret.plan?.rules) {
  console.error("this answer key is not the key of this challenge, or one of them is of another kind");
  process.exit(2);
}
const { expected, rules, variants, forms, shapes, plan } = secret;
const validAt = rules.map((r, i) => (r === "valid" ? i : -1)).filter((i) => i >= 0);
const forgedAt = rules.map((r, i) => (r === "valid" ? -1 : i)).filter((i) => i >= 0);
const opened = cases.map((c) => ({ ...c, bundle: { ...c.bundle, claims: JSON.parse(Buffer.from(c.bundle.claims, "base64url").toString("utf8")) } }));

console.log(`what the files of challenge ${challenge.nonce} show (${cases.length} cases)`);
{
  // 1. names and order
  const width = String(cases.length).length < 2 ? 2 : String(cases.length).length;
  const wanted = cases.map((_, i) => `case-${String(i + 1).padStart(width, "0")}.json`);
  const inFolder = readdirSync(challengeDir).sort();
  say(JSON.stringify(challenge.cases) === JSON.stringify(wanted) && JSON.stringify(inFolder) === JSON.stringify([...wanted, "challenge.json"].sort())
    && cases.every((c, i) => `${c.name}.json` === wanted[i]) && texts.every((t) => t.endsWith("\n") && t.indexOf("\n") === t.length - 1),
  "the cases are numbered 01 and on, one line each, and nothing else is in the folder", "the folder holds other files, or a case is not named by its number");
  say(cases.every((c) => !("expect" in c) && !("description" in c)) && !/answer|expect|forged/i.test(JSON.stringify({ ...challenge, note: "" })),
    "no case and no challenge.json carries an answer", "a case or challenge.json carries an answer");

  // 2. members: the keys of every object, the claims opened. Arrays count as one place.
  const members = (c) => {
    const seen = new Set();
    const walk = (v, p) => {
      if (Array.isArray(v)) v.forEach((x) => walk(x, `${p}[]`));
      else if (v && typeof v === "object") for (const k of Object.keys(v)) { seen.add(`${p}.${k}`); walk(v[k], `${p}.${k}`); }
    };
    walk(c, "");
    return seen;
  };
  const all = opened.map(members);
  const inSomeValid = new Set(validAt.flatMap((i) => [...all[i]]));
  const inEveryValid = [...inSomeValid].filter((m) => validAt.every((i) => all[i].has(m)));
  const odd = forgedAt.flatMap((i) => [...[...all[i]].filter((m) => !inSomeValid.has(m)).map((m) => `${challenge.cases[i]} has ${m}`),
    ...inEveryValid.filter((m) => !all[i].has(m)).map((m) => `${challenge.cases[i]} lacks ${m}`)]);
  say(!odd.length, "a forged case has the members a valid case has, no more and no fewer", `members give a case away: ${odd.slice(0, 4).join("; ")}`);

  // 3. lengths. Every member that holds a key, a signature or a hash has ONE length, in every case, forged or not.
  //    The members are named here and not found by looking: a first version took for fixed whatever all valid cases
  //    of one challenge happened to share, and went red once in fifty runs on a member whose length is free.
  const FIXED = {
    ".roots.root_ed25519": 43, ".roots.root_slh": 43, ".directory.sig_root_ed25519": 86, ".directory.sig_root_slh": 10475,
    ".directory.entries[].issuer_ed25519": 43, ".directory.entries[].issuer_mldsa65": 2603, ".directory.entries[].log_root_slh": 43,
    ".directory.entries[].status_ed25519": 43, ".directory.entries[].status_mldsa65": 2603, ".directory.revoked_delegates[]": 43,
    ".bundle.issuer_sig.ed25519": 86, ".bundle.issuer_sig.mldsa65": 4412, ".bundle.chain_keys[].ed25519": 43, ".bundle.chain_keys[].mldsa65": 2603,
    ".bundle.hop_proofs[].proof[]": 43, ".bundle.inclusion_proof[]": 43, ".bundle.checkpoint.root": 43,
    ".bundle.checkpoint_sig.cert.delegate_ed25519": 43, ".bundle.checkpoint_sig.cert.sig_slh": 10475, ".bundle.checkpoint_sig.sig_ed25519": 86,
    ".bundle.status_sig_ed25519": 86, ".bundle.status_sig_mldsa65": 4412,
    ".bundle.claims.keys[].ed25519": 43, ".bundle.claims.keys[].mldsa65": 2603, ".bundle.claims.cnf.jkt": 43, ".bundle.claims.log.leaf": 43, ".bundle.claims.log.root": 43,
    ".bundle.claims.act_chain[].sig_ed25519": 86, ".bundle.claims.act_chain[].sig_mldsa65": 4412, ".bundle.claims.act_chain[].sig_child_ed25519": 86,
    ".bundle.claims.act_chain[].sig_child_mldsa65": 4412, ".bundle.claims.act_chain[].log_leaf": 43,
  };
  const seen = new Set(), off = [], where = new Map();
  let shared = 0;
  opened.forEach((c, i) => {
    const walk = (v, p) => {
      if (Array.isArray(v)) v.forEach((x) => walk(x, `${p}[]`));
      else if (v && typeof v === "object") for (const k of Object.keys(v)) walk(v[k], `${p}.${k}`);
      else if (typeof v === "string" && p in FIXED) {
        seen.add(p);
        if (v.length !== FIXED[p]) off.push(`${challenge.cases[i]} ${p} has ${v.length} characters`);
        if (where.has(v) && where.get(v) !== i) shared++;
        where.set(v, i);
      }
    };
    walk(c, "");
  });
  const unseen = Object.keys(FIXED).filter((p) => !seen.has(p));
  say(!off.length && !unseen.length, `a signature, a key and a hash have one length in every case (${Object.keys(FIXED).length} members)`,
    off.length ? `a length gives a case away: ${off.slice(0, 4).join("; ")}` : `no case has ${unseen.slice(0, 4).join(", ")}: this check no longer fits the cases`);

  // 4. no key, signature or hash stands in two cases: the same members, one value each across the whole challenge.
  //    (Not every long string: two cases can hold the same status list, when the same few lineages are revoked in both.)
  say(shared === 0, "no key, signature or hash stands in two cases", `${shared} keys, signatures or hashes stand in more than one case`);

  // 5. the form of a signature. Ed25519: R is a point of the curve and s is below the group order. ML-DSA-65: the
  //    hint at the end is packed as FIPS 204 packs it. A string of random bytes fails both nearly always.
  const { ed25519 } = createRequire(join(SDK, "package.json"))("@noble/curves/ed25519");
  const L = (1n << 252n) + 27742317777372353535851937790883648493n;
  const edForm = (b) => {
    let s = 0n;
    for (let k = 63; k >= 32; k--) s = (s << 8n) | BigInt(b[k]);
    try { ed25519.ExtendedPoint.fromHex(b.subarray(0, 32)); } catch { return false; }
    return s < L;
  };
  const mlForm = (b) => {
    const h = b.subarray(48 + 3200); // 55 positions, then 6 running counts
    let from = 0;
    for (let poly = 0; poly < 6; poly++) {
      const to = h[55 + poly];
      if (to < from || to > 55) return false;
      for (let k = from + 1; k < to; k++) if (h[k - 1] >= h[k]) return false;
      from = to;
    }
    return h.subarray(from, 55).every((x) => x === 0);
  };
  let ed = 0, ml = 0, illFormed = 0;
  // Every string under a member whose name says signature: 64 bytes is an Ed25519 signature, 3309 an ML-DSA one.
  const sigs = (v, under) => {
    if (Array.isArray(v)) v.forEach((x) => sigs(x, under));
    else if (v && typeof v === "object") for (const k of Object.keys(v)) sigs(v[k], under || /sig/.test(k));
    else if (typeof v === "string" && under) {
      const b = Buffer.from(v, "base64url");
      if (b.length === 64) { ed++; if (!edForm(b)) illFormed++; }
      if (b.length === 3309) { ml++; if (!mlForm(b)) illFormed++; }
    }
  };
  opened.forEach((c) => sigs(c, false));
  say(illFormed === 0 && ed >= 4 * cases.length && ml >= 2 * cases.length, `all ${ed} Ed25519 and ${ml} ML-DSA signatures have the form of a good one, the wrong ones too`, `${illFormed} signatures are not of the form of a good one (${ed} Ed25519, ${ml} ML-DSA looked at)`);

  // 6. what is the same in every valid case is the same in every forged one: the directory distrusts every registrar
  //    it names from some entry on and revokes one or two delegates, the presenter says the laxest class, and the
  //    presenter's clock is never the gate's. None of these can tell a case apart, because no case is without them.
  const plainly = (c) => c.directory.entries.length >= 1 && c.directory.entries.length <= 3 && c.directory.entries.every((e) => Number.isInteger(e.distrust_from_leaf))
    && [1, 2].includes(c.directory.revoked_delegates.length) && c.bundle.freshness === "F3" && c.bundle.now !== c.now;
  const unlike = cases.map((c, i) => (plainly(c) ? -1 : i)).filter((i) => i >= 0);
  say(!unlike.length, "every case has a cutoff on every entry of its directory, one or two revoked delegates, the presenter's class F3 and a presenter's clock that is not the gate's",
    `a case differs in what every case should share: ${unlike.slice(0, 4).map((i) => challenge.cases[i]).join(", ")}`);

  // 7. the table. Every rule has as many cases as the table says, and the shapes the answer key states are the shapes
  //    of the files. The chances a challenge is given rest on both.
  const count = (rule) => rules.filter((r) => r === rule).length;
  const short = plan.rules.filter((r) => count(r.rule) !== r.cases).map((r) => `${r.rule} has ${count(r.rule)} of ${r.cases}`);
  const shapeOf = (c) => ({ hops: (c.bundle.claims.act_chain || []).length, class: c.freshness, far_clock: Math.abs(c.bundle.now - c.now) > 3600 });
  const misstated = opened.map((c, i) => (JSON.stringify(shapeOf(c)) === JSON.stringify({ hops: shapes[i].hops, class: shapes[i].class, far_clock: shapes[i].far_clock }) ? -1 : i)).filter((i) => i >= 0);
  say(!short.length && !misstated.length && count("valid") === plan.valid, `every one of the ${plan.rules.length} rules of the table has its cases, ${forgedAt.length} in all, beside ${validAt.length} valid ones`,
    short.length ? `the table is not kept: ${short.slice(0, 4).join("; ")}` : `the answer key states another shape than the file has, or another number of valid cases: ${misstated.slice(0, 4).map((i) => challenge.cases[i]).join(", ")}`);

  // 8. what a forged case hides among. A rule that can only be asked of a passport without a chain, or with two hops,
  //    hides among the valid cases of that shape. The minter draws every shape at random, with the same odds for valid
  //    and forged cases, and draws the whole plan again when the valid cases of a needed shape are below a floor.
  const hops = (h) => validAt.filter((i) => shapes[i].hops === h).length;
  const told = `of the ${validAt.length} valid cases ${hops(0)} have no chain, ${hops(1)} one hop and ${hops(2)} two`;
  say(hops(0) >= plan.floors.no_chain && hops(2) >= plan.floors.two_hops, `${told}: at or above the floors (${plan.floors.no_chain} without a chain, ${plan.floors.two_hops} with two hops)`,
    `too few valid cases of one shape for a forged case to hide among: ${told}, and the floors are ${plan.floors.no_chain} and ${plan.floors.two_hops}`);
}

// ── every control answers every case ────────────────────────────────────────────────────────────────────────────────
const jobs = Math.max(1, Math.min(8, Number(A("jobs", "4")) || 4));
const answersOf = (name) => new Promise((resolve, reject) => {
  execFile(process.execPath, [SELF, "--challenge-dir", challengeDir, "--answer-as", name, ...(keepCheck ? ["--keep-check", keepCheck] : [])], { maxBuffer: 1 << 26 }, (err, stdout, stderr) => {
    if (err) return reject(new Error((stderr || err.message).trim()));
    try { resolve(JSON.parse(stdout)); } catch (e) { reject(e); }
  });
});
async function inTurn(list, n, f) {
  const results = new Array(list.length);
  let next = 0;
  await Promise.all(Array.from({ length: n }, async () => { while (next < list.length) { const k = next++; results[k] = await f(list[k]).then((v) => ({ v }), (e) => ({ e })); } }));
  return results;
}
const controls = [...TAKEN_OUT, ...PLAIN, OTHER_WORDS].filter((c) => !onlyThese || onlyThese.split(",").includes(c.name));
const results = await inTurn(controls, jobs, (c) => answersOf(c.name));

// The cases a control has to let in. For a gate that takes the presenter's word, the answer key says what such a
// gate does with every case; for the others, the rule a case breaks says it.
const letsInWrongly = (control) => (typeof control.lets === "string"
  ? rules.map((_, i) => i).filter((i) => secret[control.lets][i] && !letsIn(expected[i]))
  : rules.map((r, i) => (r !== "valid" && control.lets(r, variants[i]) ? i : -1)).filter((i) => i >= 0));
const HEADINGS = new Map([
  [WHOLE_CHECKS[0], `a verifier with one check left out, named by the check (each answers all ${cases.length} cases)`],
  [ONE_RULE[0], "a verifier with one rule of a check left out, or kept a second or an entry too loosely"],
  [SIGNATURES[0], "a verifier without one kind of signature, or one that takes either half of a pair"],
  [PLAIN[0], "a verifier that makes no check, and one that makes them all under other names"],
]);
controls.forEach((control, k) => {
  if (HEADINGS.has(control)) console.log(`\n${HEADINGS.get(control)}`);
  const r = results[k];
  if (r.e) return bad(`${control.name}: ${r.e.message}`);
  const answers = r.v;
  const g = grade(expected, answers);
  if (control === OTHER_WORDS) {
    const refused = expected.filter((e) => !letsIn(e)).length;
    return say(g.ok && g.otherReason.length === refused, `${control.name} (${control.what}): no wrong answer, ${refused} reasons listed as different, accepted`,
      `${control.name}: a verifier that makes every check was refused, or its other reasons were not noticed (${g.wrong.length} wrong, ${g.otherReason.length} of ${refused} listed)`);
  }
  const byWord = typeof control.lets === "string";
  // It lets in every case of what it leaves out …
  const its = control.refuses ? validAt : letsInWrongly(control);
  const fooled = its.filter((i) => (control.refuses ? !letsIn(answers[i]) : answers[i] === "valid"));
  // … and answers every other case exactly as the answer key does, reason and all. A gate that takes the presenter's
  // word reads another time or class, so it can refuse a forged case for another reason, and it can refuse a valid
  // case: the answer key says for every case whether such a gate lets it in, and that is what it is held to.
  const strays = rules.map((_, i) => i).filter((i) => !its.includes(i) && (byWord ? letsIn(answers[i]) !== secret[control.lets][i] : answers[i] !== expected[i] && !(control.refuses && !letsIn(expected[i]))));
  const alsoRefused = byWord ? validAt.filter((i) => !secret[control.lets][i]).length : 0;
  const caught = !g.ok && g.wrong.length === its.length + alsoRefused;
  if (its.length && fooled.length === its.length && !strays.length && caught)
    ok(`${control.name} (${control.what}): ${g.wrong.length} wrong ${g.wrong.length === 1 ? "answer" : "answers"} of ${cases.length}${alsoRefused ? `, ${alsoRefused} of them valid cases it refuses` : ""}, refused`);
  else
    bad(`${control.name} (${control.what}). Its cases: ${its.length}, of which it got wrong: ${fooled.length}. Other cases answered differently: ${strays.length}${strays.length ? ` (${strays.slice(0, 3).map((i) => `${challenge.cases[i]} [${rules[i]}] ${answers[i]}`).join("; ")})` : ""}. The collector ${g.ok ? "ACCEPTED it" : `refused it with ${g.wrong.length} wrong`}`);
});

// Every check the table counts has a control of its own name, and every rule of such a check is let in by a control
// that leaves one thing out: no rule is asked without being shown to matter.
if (!onlyThese) {
  const counted = plan.rules.filter((r) => r.counted);
  const unnamed = [...new Set(counted.map((r) => r.check))].filter((c) => !WHOLE_CHECKS.some((t) => t.name === c));
  say(!unnamed.length, `each of the ${new Set(counted.map((r) => r.check)).size} checks the table counts has a control of its own`, `no control for: ${unnamed.join(", ")}`);
  const single = [...WHOLE_CHECKS, ...ONE_RULE];
  const unshown = counted.filter((r) => !rules.some((x, i) => x === r.rule && single.some((t) => letsInWrongly(t).includes(i)))).map((r) => r.rule);
  say(!unshown.length, `each of their ${counted.length} rules is let in by a verifier that leaves one thing out`, `no control lets in: ${unshown.join(", ")}`);
}

console.log("");
if (failed) {
  console.log(`VERIFIER-CHALLENGE-CONTROLS FAILED: ${failed} ${failed === 1 ? "line" : "lines"} above.`);
  process.exit(1);
}
if (onlyThese) console.log(`VERIFIER-CHALLENGE-CONTROLS OK for the files and ${controls.length} of the controls (--only ${onlyThese}).`);
else console.log(`VERIFIER-CHALLENGE-CONTROLS OK: the files give no case away, ${TAKEN_OUT.length + PLAIN.length} verifiers that do less than verify were all refused, and one that only uses other words passed.`);

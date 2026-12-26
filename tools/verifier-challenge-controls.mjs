// SPDX-License-Identifier: Apache-2.0 OR MIT
// The controls of a verifier's challenge (docs/DECISIONS.md D-147). A challenge is worth what it catches, so this takes
// one minted challenge with its answer key and shows two things.
//
//   1. The files give nothing away. The cases are numbered and nothing else is in the folder; a forged case has the
//      members a valid one has; a signature, key or hash has one length everywhere; no long string stands in two
//      cases; every Ed25519 and ML-DSA signature has the form of a good one, the wrong ones too; and half of the valid
//      cases have each shape that a check needs, so its forged cases have valid ones to hide among.
//   2. A verifier with ONE check taken out fails. For each check, a copy of the built @ainra/sdk is made with the
//      lines of that check removed. It answers every case. It has to let in the cases of its check, answer every
//      other case exactly as the answer key does, and be refused by the collector's rule (kits/verifier/grade.mjs).
//      The same for a verifier without ML-DSA, without SLH-DSA, without Ed25519, one that takes either half of a
//      hybrid signature, a reader of the status bit, one that lets everything in and one that refuses everything.
//      A verifier that makes every check and calls its reasons by other names has to pass.
//
// A control is a piece of the verifier's built code and what stands in its place. When the piece is not found exactly
// as written, the control stops with an error: a control that no longer fits proves nothing.
//
// WITNESS (the negative control of this tool itself). `--negative` takes the same challenge and breaks five things on
// purpose, and each has to turn this tool red: a challenge with its forged cases taken out, which is the first kind of
// challenge and is answered by the status bit; a case that carries its answer; a signature that stands in two cases;
// a signature cut short; and a control whose copy of the verifier still makes its check. If this tool stayed green on
// one of them, it could not tell a challenge that catches something from one that catches nothing.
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
// Two helpers put at the top of a copy's engine.js: a hybrid signature checked in one half only.
const HALVES = `import { ed25519 as __ed } from "@noble/curves/ed25519";
import { ml_dsa65 as __ml } from "@noble/post-quantum/ml-dsa";
const __edOnly = (pk, msg, sig) => { try { return sig.ed25519.length === 64 && __ed.verify(sig.ed25519, msg, pk.ed25519) ? null : "sig_invalid"; } catch { return "sig_invalid"; } };
const __mlOnly = (pk, msg, sig) => { try { return __ml.verify(pk.mldsa65, msg, sig.mldsa65) ? null : "sig_invalid"; } catch { return "sig_invalid"; } };
`;
const ISSUER = "const h = verifyHybrid(reg.issuerKey, pres.claims, pres.issuerSig);";
const STATUS = "if (verifyHybrid(info.statusKey, signing, { ed25519: ed, mldsa65: ml }))";
const out = (text) => [text, ""]; // a piece taken out
const only = (...checks) => (check) => checks.includes(check);
const hopHalf = (half) => (check, form) => (check === "hop-delegator-sig" || check === "hop-delegatee-sig") && form.includes(`the ${half} half`);

// name: the check that is taken out. wrong: the cases this verifier has to let in, by check and form.
const TAKEN_OUT = [
  { name: "dir-ed25519", what: "the root's Ed25519 signature on the directory", wrong: only("dir-ed25519"),
    engine: [["if (edSig.length !== 64 || !ed25519Verify(rootEd25519, msg, edSig))\n        return null;", "if (edSig.length !== 64)\n        return null;"]] },
  { name: "dir-slh", what: "the root's SLH-DSA signature on the directory", wrong: only("dir-slh"),
    engine: [out("if (!slhVerify(rootSlh, msg, slhSig))\n        return null;")] },
  { name: "dir-registrar", what: "that the directory names the registrar", wrong: only("dir-registrar"),
    engine: [["if (!Object.hasOwn(this.anchors, registrar))\n                throw new Reject(\"unknown_registrar\");", "if (!Object.hasOwn(this.anchors, registrar))\n                return VALID;"]] },
  { name: "dir-delegate-revoked", what: "the delegates the directory revokes", wrong: only("dir-delegate-revoked"),
    engine: [out("if (pres.checkpointSig.mode === \"delegate\" && pres.revokedDelegates.has(certFingerprintB64(pres.checkpointSig.cert)))\n            throw new Reject(\"checkpoint_invalid\");")] },
  { name: "dir-distrust", what: "the directory's cutoff for a distrusted registrar", wrong: only("dir-distrust"),
    engine: [out("if (reg.distrustFromLeaf !== undefined && pres.leafIndex >= reg.distrustFromLeaf)\n        throw new Reject(\"registrar_distrusted\");"),
      out("if (reg.distrustFromLeaf !== undefined && hp.leafIndex >= reg.distrustFromLeaf)\n            throw new Reject(\"registrar_distrusted\");")] },
  { name: "issuer-ed25519", what: "the Ed25519 half of the issuer's signature", wrong: only("issuer-ed25519"), halves: true,
    engine: [[ISSUER, "const h = __mlOnly(reg.issuerKey, pres.claims, pres.issuerSig);"]] },
  { name: "issuer-mldsa", what: "the ML-DSA half of the issuer's signature", wrong: only("issuer-mldsa"), halves: true,
    engine: [[ISSUER, "const h = __edOnly(reg.issuerKey, pres.claims, pres.issuerSig);"]] },
  { name: "claims-changed", what: "the issuer's signature, both halves", wrong: only("issuer-ed25519", "issuer-mldsa", "claims-changed"),
    engine: [[ISSUER, "const h = null;"]] },
  { name: "window-early", what: "the start of the passport's window", wrong: only("window-early"),
    engine: [out("if (pres.now < p.nbf)\n        throw new Reject(\"not_yet_valid\");")] },
  { name: "window-late", what: "the end of the passport's window", wrong: only("window-late"),
    engine: [out("if (pres.now >= p.exp)\n        throw new Reject(\"expired\");")] },
  { name: "ceiling", what: "the scope ceiling", wrong: only("ceiling"),
    engine: [out("if (!subset(p.capabilities, p.scope_ceiling))\n        throw new Reject(\"ceiling_exceeded\");")] },
  { name: "hop-delegator-sig", what: "the delegator's signature on a hop", wrong: only("hop-delegator-sig"),
    engine: [["const rp = verifyHybrid(pres.chainKeys[i], msg, parent);", "const rp = null;"]] },
  { name: "hop-delegatee-sig", what: "the delegatee's counter-signature on a hop", wrong: only("hop-delegatee-sig"),
    engine: [["const rc = verifyHybrid(pres.chainKeys[i + 1], msg, child);", "const rc = null;"]] },
  { name: "chain-widening", what: "that a chain only narrows what may be done", wrong: only("chain-widening"),
    engine: [out("if (!subset(p.act_chain[0].granted, p.scope_ceiling))\n            throw new Reject(\"chain_widening\");"),
      out("if (!subset(hop.granted, effCaps))\n                throw new Reject(\"chain_widening\");"),
      out("if (!subset(p.capabilities, effCaps))\n            throw new Reject(\"chain_widening\");")] },
  { name: "chain-expiry", what: "that a chain only shortens the time", wrong: only("chain-expiry"),
    engine: [out("if (hop.exp > effExp)\n                throw new Reject(\"chain_expired\");"),
      out("if (p.exp > effExp)\n            throw new Reject(\"chain_expired\");")] },
  { name: "hop-unlogged", what: "that every hop is in the log", wrong: only("hop-unlogged"),
    engine: [out("if (anchored.length !== 32 || !eqBytes(anchored, recomputed))\n            throw new Reject(\"not_logged\");"),
      out("if (!verifyInclusion(anchored, hp.leafIndex, pres.checkpoint.size, hp.proof, pres.checkpoint.root))\n            throw new Reject(\"not_logged\");")] },
  { name: "status-ed25519", what: "the Ed25519 half of the status list's signature", wrong: only("status-ed25519"), halves: true,
    engine: [[STATUS, "if (__mlOnly(info.statusKey, signing, { ed25519: ed, mldsa65: ml }))"]] },
  { name: "status-mldsa", what: "the ML-DSA half of the status list's signature", wrong: only("status-mldsa"), halves: true,
    engine: [[STATUS, "if (__edOnly(info.statusKey, signing, { ed25519: ed, mldsa65: ml }))"]] },
  { name: "status-changed", what: "the status list's signature, both halves", wrong: only("status-ed25519", "status-mldsa", "status-changed"),
    engine: [[STATUS, "if (false)"]] },
  { name: "status-age", what: "the age of the status list", wrong: only("status-age"),
    engine: [out("if (pres.statusIssuedAt > pres.now || pres.now - pres.statusIssuedAt > maxAge)\n        throw new Reject(\"stale_status\");")] },
  { name: "status-uri", what: "that passport, list and directory name one status address", wrong: only("status-uri"),
    engine: [out("if (uri !== info.statusUri || claimedUri !== info.statusUri)\n        throw new Reject(\"stale_status\");")] },
  { name: "revoked", what: "the passport's bit in the status list", wrong: only("revoked"),
    engine: [out("if (revoked)\n        throw new Reject(\"revoked\");")] },
  { name: "log-proof", what: "the proof that the passport is in the log", wrong: only("log-proof"),
    engine: [out("if (!verifyInclusion(claimedLeaf, pres.leafIndex, pres.checkpoint.size, pres.inclusionProof, pres.checkpoint.root)) {\n        throw new Reject(\"not_logged\");\n    }")] },
  { name: "log-leaf", what: "that the leaf the passport names is its own", wrong: only("log-leaf"),
    engine: [["if (claimedLeaf.length !== 32 || !eqBytes(claimedLeaf, expectedLeaf))", "if (claimedLeaf.length !== 32)"]] },
  { name: "checkpoint-sig", what: "the delegate's signature on the checkpoint", wrong: only("checkpoint-sig"),
    engine: [["return ed25519Verify(c.delegateEd25519, cpMsg, sig.sigEd25519);", "return true;"]] },
  { name: "cert-sig", what: "the log key's signature on the delegate's certificate", wrong: only("cert-sig"),
    engine: [out("if (!slhVerify(rootKey, certMsg, cert.sigSlh))\n        return false;")] },
  { name: "cert-window", what: "the time of the delegate's certificate", wrong: only("cert-window"),
    engine: [out("if (cert.exp <= cert.nbf || cert.exp - cert.nbf > DELEGATE_CERT_MAX_SECS)\n        return false;\n    if (now < cert.nbf || now >= cert.exp)\n        return false;")] },
  { name: "cert-scope", what: "what the delegate's certificate allows", wrong: only("cert-scope"),
    engine: [out("if (!cert.scopes.includes(scope))\n        return false;")] },
  { name: "log-name", what: "the log's name, as a verifier before 0.11.1", wrong: only("log-name"),
    engine: [out("ofRegistrar(pres.checkpoint.origin, registrar);")] },
  // A whole primitive, or the rule that both halves count.
  { name: "no ML-DSA", what: "every ML-DSA signature", wrong: (c, f) => only("issuer-mldsa", "status-mldsa")(c) || hopHalf("ML-DSA")(c, f),
    crypto: [out("if (!ml_dsa65.verify(pk.mldsa65, msg, sig.mldsa65))\n            return \"sig_invalid\";")] },
  { name: "no SLH-DSA", what: "every SLH-DSA signature", wrong: only("dir-slh", "cert-sig"),
    crypto: [["return slh_dsa_sha2_128s.verify(pk, framed, sig);", "return true;"]] },
  { name: "no Ed25519", what: "every Ed25519 signature", wrong: (c, f) => only("issuer-ed25519", "status-ed25519", "dir-ed25519", "checkpoint-sig")(c) || hopHalf("Ed25519")(c, f),
    crypto: [["ok = ed25519.verify(sig.ed25519, msg, pk.ed25519);", "ok = true;"], ["return ed25519.verify(sig, msg, pk);", "return true;"]] },
  { name: "either half", what: "the rule that both halves of a hybrid signature count", wrong: only("issuer-ed25519", "issuer-mldsa", "status-ed25519", "status-mldsa", "hop-delegator-sig", "hop-delegatee-sig"),
    crypto: [["if (!ok)\n        return \"sig_invalid\";", "if (ok)\n        return null;"]] },
];
// No copy of the verifier is needed for these.
const forged = (check) => check !== "valid" && check !== "revoked";
const PLAIN = [
  { name: "status bit only", what: "it reads the passport's bit in the status list and nothing else", wrong: forged },
  { name: "lets everything in", what: "it makes no check", wrong: (check) => check !== "valid" },
  { name: "refuses everything", what: "it refuses whatever it is shown", wrong: (check) => check === "valid", refuses: true },
];
const OTHER_WORDS = { name: "other words", what: "it makes every check and calls its reasons by other names", wrong: () => false };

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
    writeFileSync(join(dir, file), (control.halves && file === "engine.js" ? HALVES : "") + text);
  }
  return dir;
}
const asGate = (Verifier) => (c) => {
  const gate = Verifier.fromDirectoryB64(c.directory, c.roots.root_ed25519, c.roots.root_slh, c.freshness, false, c.audience);
  return gate ? answerOf(gate.verify(c.bundle, c.now)) : "no_gate";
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
    const dir = answerAs === OTHER_WORDS.name ? join(SDK, "dist") : copyOfTheVerifier(control);
    try {
      const { Verifier } = await import(pathToFileURL(join(dir, "index.js")).href);
      answers = cases.map(asGate(Verifier));
      // Every check made, every reason under a name of its own, and an unsigned directory called a refusal.
      if (answerAs === OTHER_WORDS.name) answers = answers.map((a) => (a === "valid" ? a : `invalid:E${a.length}-${a.replace(/^invalid:/, "").toUpperCase()}`));
    } finally {
      if (control) rmSync(dir, { recursive: true, force: true });
    }
  }
  process.stdout.write(JSON.stringify(answers));
  process.exit(0);
}

// ── --negative: five things broken on purpose, and this tool has to go red on each ─────────────────────────────────
if (process.argv.includes("--negative")) {
  const key = JSON.parse(readFileSync(secretPath, "utf8"));
  const work = mkdtempSync(join(tmpdir(), "ainra-controls-negative-"));
  // A copy of the challenge with the cases `keep` keeps, numbered anew, each changed by `change`, and its answer key.
  const planted = (name, keep, change) => {
    const dir = join(work, name);
    mkdirSync(dir);
    const kept = cases.map((_, i) => i).filter((i) => keep(key.checks[i]));
    const files = kept.map((_, k) => `case-${String(k + 1).padStart(Math.max(2, String(kept.length).length), "0")}.json`);
    kept.forEach((i, k) => {
      const c = structuredClone(cases[i]);
      c.name = files[k].replace(/\.json$/, "");
      change(c, k);
      writeFileSync(join(dir, files[k]), JSON.stringify(c) + "\n");
    });
    writeFileSync(join(dir, "challenge.json"), JSON.stringify({ ...challenge, cases: files }, null, 2) + "\n");
    const keyFile = join(work, `${name}.key.json`);
    writeFileSync(keyFile, JSON.stringify({ ...key, cases: kept.length, expected: kept.map((i) => key.expected[i]), checks: kept.map((i) => key.checks[i]), forms: kept.map((i) => key.forms[i]) }));
    return ["--challenge-dir", dir, "--secret", keyFile];
  };
  const all = () => true, same = () => {};
  const PLANTS = [
    { what: "a challenge of valid and revoked passports only, which the status bit answers", says: "✗ status bit only",
      args: [...planted("first-kind", (check) => check === "valid" || check === "revoked", same), "--only", "status bit only,issuer-ed25519"] },
    { what: "a case that carries its answer", says: "carries an answer",
      args: [...planted("answer-inside", all, (c, k) => { if (k === 0) c.expect = { verdict: "valid" }; }), "--only", "none"] },
    { what: "one signature that stands in two cases", says: "stand in more than one case",
      args: [...planted("shared", all, (c, k) => { if (k === 1) c.bundle.status_sig_ed25519 = cases[0].bundle.status_sig_ed25519; }), "--only", "none"] },
    { what: "a signature cut short", says: "a length gives a case away",
      args: [...planted("short", all, (c, k) => { if (k === 2) c.bundle.status_sig_ed25519 = c.bundle.status_sig_ed25519.slice(0, 80); }), "--only", "none"] },
    { what: "a control whose copy of the verifier still makes its check", says: "✗ issuer-ed25519",
      args: ["--challenge-dir", challengeDir, "--secret", secretPath, "--only", "issuer-ed25519", "--keep-check", "issuer-ed25519"] },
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
if (challenge.kind !== CHALLENGE_KIND || secret.kind !== SECRET_KIND || secret.nonce !== challenge.nonce || secret.expected?.length !== cases.length) {
  console.error("this answer key is not the key of this challenge, or one of them is of another kind");
  process.exit(2);
}
const { expected, checks, forms } = secret;
const validAt = checks.map((c, i) => (c === "valid" ? i : -1)).filter((i) => i >= 0);
const forgedAt = checks.map((c, i) => (c === "valid" ? -1 : i)).filter((i) => i >= 0);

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
    walk({ ...c, bundle: { ...c.bundle, claims: JSON.parse(Buffer.from(c.bundle.claims, "base64url").toString("utf8")) } }, "");
    return seen;
  };
  const all = cases.map(members);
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
  cases.forEach((c, i) => {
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
    walk({ ...c, bundle: { ...c.bundle, claims: JSON.parse(Buffer.from(c.bundle.claims, "base64url").toString("utf8")) } }, "");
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
  cases.forEach((c) => sigs({ ...c, bundle: { ...c.bundle, claims: JSON.parse(Buffer.from(c.bundle.claims, "base64url").toString("utf8")) } }, false));
  say(illFormed === 0 && ed >= 4 * cases.length && ml >= 2 * cases.length, `all ${ed} Ed25519 and ${ml} ML-DSA signatures have the form of a good one, the wrong ones too`, `${illFormed} signatures are not of the form of a good one (${ed} Ed25519, ${ml} ML-DSA looked at)`);

  // 6. what a forged case hides among. Four checks can only be asked of a passport with a certain shape or of a
  //    directory with a certain member, so half of the valid cases have to have each: a chain, no chain, revoked
  //    delegates (of others), a cutoff (after them). The chance D-147 gives for a guess rests on these numbers.
  const shapes = validAt.map((i) => {
    const claims = JSON.parse(Buffer.from(cases[i].bundle.claims, "base64url").toString("utf8"));
    return { chain: (claims.act_chain || []).length > 0, revoked: cases[i].directory.revoked_delegates.length > 0, cutoff: cases[i].directory.entries.some((e) => e.distrust_from_leaf !== undefined) };
  });
  const among = { "with a chain": shapes.filter((s) => s.chain).length, "without one": shapes.filter((s) => !s.chain).length, "with revoked delegates": shapes.filter((s) => s.revoked).length, "with a cutoff": shapes.filter((s) => s.cutoff).length };
  const told = Object.entries(among).map(([k, n]) => `${n} ${k}`).join(", ");
  say(Object.values(among).every((n) => n >= Math.floor(validAt.length / 2)), `of the ${validAt.length} valid cases: ${told}. Half or more for every shape a check needs`, `too few valid cases of one shape for a forged case to hide among: ${told}`);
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

console.log(`\na verifier with one check taken out, named by the check (each answers all ${cases.length} cases)`);
controls.forEach((control, k) => {
  if (control === TAKEN_OUT.find((c) => c.crypto)) console.log("\na verifier without one kind of signature, or one that takes either half of a pair");
  if (control === PLAIN[0]) console.log("\na verifier that makes no check, and one that makes them all under other names");
  const r = results[k];
  if (r.e) return bad(`${control.name}: ${r.e.message}`);
  const answers = r.v;
  const g = grade(expected, answers);
  const its = checks.map((c, i) => (control.wrong(c, forms[i]) ? i : -1)).filter((i) => i >= 0);
  if (control === OTHER_WORDS) {
    const refused = expected.filter((e) => !letsIn(e)).length;
    return say(g.ok && g.otherReason.length === refused, `${control.name} (${control.what}): no wrong answer, ${refused} reasons listed as different, accepted`,
      `${control.name}: a verifier that makes every check was refused, or its other reasons were not noticed (${g.wrong.length} wrong, ${g.otherReason.length} of ${refused} listed)`);
  }
  // It lets in every case of its check (or, for the one that refuses everything, refuses the valid ones) …
  const fooled = its.filter((i) => (control.refuses ? !letsIn(answers[i]) : answers[i] === "valid"));
  // … and answers every other case exactly as the answer key does, reason and all.
  const strays = checks.map((_, i) => i).filter((i) => !its.includes(i) && answers[i] !== expected[i] && !(control.refuses && !letsIn(expected[i])));
  const caught = !g.ok && g.wrong.length === its.length;
  if (its.length && fooled.length === its.length && !strays.length && caught)
    ok(`${control.name} (${control.what}): ${its.length} wrong ${its.length === 1 ? "answer" : "answers"} of ${cases.length}, refused`);
  else
    bad(`${control.name} (${control.what}). Its cases: ${its.length}, of which it got wrong: ${fooled.length}. Other cases answered differently: ${strays.length}${strays.length ? ` (${strays.slice(0, 3).map((i) => `${challenge.cases[i]} [${checks[i]}] ${answers[i]}`).join("; ")})` : ""}. The collector ${g.ok ? "ACCEPTED it" : `refused it with ${g.wrong.length} wrong`}`);
});

// Every check the challenge asks has a control of its own name, so none is asked without being shown to matter.
const asked = [...new Set(checks)].filter((c) => c !== "valid");
const uncovered = asked.filter((c) => !TAKEN_OUT.some((t) => t.name === c));
say(!uncovered.length, `each of the ${asked.length} checks this challenge asks has a control of its own`, `no control for: ${uncovered.join(", ")}`);

console.log("");
if (failed) {
  console.log(`VERIFIER-CHALLENGE-CONTROLS FAILED: ${failed} ${failed === 1 ? "line" : "lines"} above.`);
  process.exit(1);
}
if (onlyThese) console.log(`VERIFIER-CHALLENGE-CONTROLS OK for the files and ${controls.length} of the controls (--only ${onlyThese}).`);
else console.log(`VERIFIER-CHALLENGE-CONTROLS OK: the files give no case away, ${TAKEN_OUT.length + PLAIN.length} verifiers that do less than verify were all refused, and one that only uses other words passed.`);

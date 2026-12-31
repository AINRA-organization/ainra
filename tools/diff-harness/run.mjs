// SPDX-License-Identifier: Apache-2.0 OR MIT
// Four-way differential harness (core · sdk-ts · sdk-py · P0). Exit nonzero unless every implementation agrees.
//
//   (A) Verdict differential — ainra-core (the recorded verdict in each CC0 vector) vs sdk-ts `runVector`, over the
//       whole corpus. ainra-core produced those verdicts (its generator self-checks them), so agreement here is a
//       true core-vs-sdk cross-check on every reason.
//   (B) Canonical-encoding 3-way — the SAME JSON inputs through ainra-core's canon (shelled), sdk-ts `canonicalize`,
//       and the P0 cli-node `cjson` (extracted from source, never edited/executed). All three MUST be byte-identical
//       for conformant inputs (property P-5).
//   (C) Canon rejection agreement — divergent inputs (float / non-ASCII key / out-of-range int) that ainra-core and
//       sdk-ts both refuse (P0's cjson has no such guard, so it is excluded from C by design).

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { canonicalize } from "../../packages/sdk-ts/dist/index.js";
import { runVector, expectedVerdict, runDeltaVector, runDirectoryVector, runPresentationVector, runGateVector, runLinkVector, runDecisionVector, runDirectoryEpochVector, runCurrencyVector } from "../../packages/sdk-ts/dist/conformance.js";

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const VEC = path.join(ROOT, "vectors/v1");
const VEC_DELTA = path.join(ROOT, "vectors/v1-delta");
const VEC_DIR = path.join(ROOT, "vectors/v1-directory");
const VEC_PRES = path.join(ROOT, "vectors/v1-presentation");
const VEC_GATE = path.join(ROOT, "vectors/v1-gate");
const VEC_LINK = path.join(ROOT, "vectors/v1-link");
const VEC_DECISION = path.join(ROOT, "vectors/v1-decision");
const VEC_EPOCH = path.join(ROOT, "vectors/v1-directory-epoch");
const VEC_CURRENCY = path.join(ROOT, "vectors/v1-currency");
const P0 = path.join(ROOT, "apps/cli-node/bin/ainra.js");
let failures = 0;

function rustCanon(inputs) {
  const tmp = path.join(os.tmpdir(), `ainra-canon-${process.pid}.jsonl`);
  fs.writeFileSync(tmp, inputs.map((x) => JSON.stringify(x)).join("\n") + "\n");
  try {
    const out = execFileSync("cargo", ["run", "--release", "-q", "-p", "ainra-vector-gen", "--", "--canon", tmp], {
      cwd: ROOT,
      encoding: "utf8",
    });
    return out.replace(/\n$/, "").split("\n");
  } finally {
    fs.unlinkSync(tmp);
  }
}

// ── (A) Verdict differential ──────────────────────────────────────────────────────────────────────────────────
const files = fs.readdirSync(VEC).filter((f) => f.endsWith(".json") && f !== "manifest.json");
let vpass = 0;
for (const f of files) {
  const v = JSON.parse(fs.readFileSync(path.join(VEC, f), "utf8"));
  const got = JSON.stringify(runVector(v));
  const want = JSON.stringify(expectedVerdict(v));
  if (got === want) vpass++;
  else {
    failures++;
    console.error(`  VERDICT MISMATCH ${v.name}: core=${want} sdk=${got}`);
  }
}
console.log(`(A) verdict diff  core↔sdk : ${vpass}/${files.length} agree`);

// ── (B) Canonical-encoding 3-way ──────────────────────────────────────────────────────────────────────────────
const src = fs.readFileSync(P0, "utf8");
const m = src.match(/function cjson\(o\)[\s\S]*?\n\}/);
if (!m) {
  console.error("could not extract P0 cjson from source");
  process.exit(1);
}
const cjson = new Function(m[0] + "\nreturn cjson;")(); // P0's real canonical encoder, unmodified

const acceptInputs = [
  { b: 1, a: { z: true, y: [3, 2, 1] }, c: 'x"q' }, // the golden case
  { iss: "did:ainra:registrar-07:acme:invoicing", caps: ["read:x", "sign:y"], n: 9007199254740991 },
  { s: "x\"q\\y\nz\ttab", u: "café ünïcode 日本語 value" }, // non-ASCII in a VALUE (allowed), escapes
  [1, 2, 3, { k: null, j: false }],
  "just a string",
  42,
  true,
  null,
  { nested: { deep: { deeper: ["a", "b"] } }, arr: [] },
  { zzz: 1, aaa: 2, mmm: { qqq: 9, bbb: 8 } }, // key-sort at multiple levels
];
const rustAccept = rustCanon(acceptInputs);
let cpass = 0;
acceptInputs.forEach((inp, i) => {
  const sdkC = canonicalize(inp);
  const p0C = cjson(inp);
  const rustC = rustAccept[i];
  if (sdkC === p0C && sdkC === rustC) cpass++;
  else {
    failures++;
    console.error(`  CANON MISMATCH #${i}: rust=${JSON.stringify(rustC)} sdk=${JSON.stringify(sdkC)} p0=${JSON.stringify(p0C)}`);
  }
});
console.log(`(B) canon 3-way  core↔sdk↔P0 : ${cpass}/${acceptInputs.length} byte-identical`);

// ── (C) Canon rejection agreement (core vs sdk) ───────────────────────────────────────────────────────────────
const rejectInputs = [
  { x: 1.5 }, // float
  { "\u{1F600}": 1 }, // astral-plane key
  { café: 1 }, // BMP non-ASCII key
  { n: 9007199254740992 }, // 2^53
];
const rustReject = rustCanon(rejectInputs);
let rpass = 0;
rejectInputs.forEach((inp, i) => {
  let sdkRejected = false;
  try {
    canonicalize(inp);
  } catch {
    sdkRejected = true;
  }
  const rustRejected = rustReject[i] === "REJECT";
  if (sdkRejected && rustRejected) rpass++;
  else {
    failures++;
    console.error(`  REJECT DISAGREE #${i}: rustRejected=${rustRejected} sdkRejected=${sdkRejected}`);
  }
});
console.log(`(C) canon reject core↔sdk : ${rpass}/${rejectInputs.length} both refuse`);

// ── (D) Delta / fresh-head differential (core-baked expect vs sdk runDeltaVector) ─────────────────────────────
if (fs.existsSync(VEC_DELTA)) {
  const dfiles = fs.readdirSync(VEC_DELTA).filter((f) => f.endsWith(".json") && f !== "manifest.json");
  let dpass = 0;
  for (const f of dfiles) {
    const v = JSON.parse(fs.readFileSync(path.join(VEC_DELTA, f), "utf8"));
    const got = JSON.stringify(runDeltaVector(v));
    const want = JSON.stringify(v.expect.accept ? { accept: true } : { accept: false, reason: v.expect.reason });
    if (got === want) dpass++;
    else {
      failures++;
      console.error(`  DELTA MISMATCH ${v.name}: core=${want} sdk=${got}`);
    }
  }
  console.log(`(D) delta diff   core↔sdk : ${dpass}/${dfiles.length} agree`);
}

// ── (E) Directory differential (core-baked expect vs sdk runDirectoryVector) ──────────────────────────────────
if (fs.existsSync(VEC_DIR)) {
  const dfiles = fs.readdirSync(VEC_DIR).filter((f) => f.endsWith(".json") && f !== "manifest.json");
  let epass = 0;
  for (const f of dfiles) {
    const v = JSON.parse(fs.readFileSync(path.join(VEC_DIR, f), "utf8"));
    const got = JSON.stringify(runDirectoryVector(v));
    const want = JSON.stringify(v.expect.accept ? { accept: true, registrars: v.expect.registrars } : { accept: false });
    if (got === want) epass++;
    else {
      failures++;
      console.error(`  DIRECTORY MISMATCH ${v.name}: core=${want} sdk=${got}`);
    }
  }
  console.log(`(E) directory diff core↔sdk : ${epass}/${dfiles.length} agree`);
}

// ── (F) Python verdict differential — written separately from the others ───────
//     packages/sdk-py (a separately written Python verifier; ainra-core produced
//     each vector's recorded verdict, so agreement here is a cross-check
//     of every reason). The runner emits `<name>\t<result-json>` per vector; we assert
//     each Python result equals the vector's recorded `expect` (== core), byte-for-byte
//     on verdict AND reason, over the passport, delta, and directory corpora.
const stable = (o) =>
  o === null || typeof o !== "object"
    ? JSON.stringify(o)
    : Array.isArray(o)
      ? `[${o.map(stable).join(",")}]`
      : `{${Object.keys(o).sort().map((k) => `${JSON.stringify(k)}:${stable(o[k])}`).join(",")}}`;

function pyResults(kind, dir) {
  const out = execFileSync("python3", ["-m", "ainra._vector_runner", kind, dir], {
    cwd: ROOT,
    encoding: "utf8",
    maxBuffer: 128 * 1024 * 1024,
    env: { ...process.env, PYTHONPATH: path.join(ROOT, "packages/sdk-py") },
  });
  const map = new Map();
  for (const line of out.split("\n")) {
    if (!line) continue;
    const t = line.indexOf("\t");
    map.set(line.slice(0, t), line.slice(t + 1));
  }
  return map;
}

function pyPhase(label, kind, dir, want) {
  if (!fs.existsSync(dir)) return;
  const results = pyResults(kind, dir);
  const vfiles = fs.readdirSync(dir).filter((f) => f.endsWith(".json") && f !== "manifest.json");
  let pass = 0;
  for (const f of vfiles) {
    const v = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8"));
    const got = results.get(v.name);
    const expected = stable(want(v));
    if (got === expected) pass++;
    else {
      failures++;
      console.error(`  PY MISMATCH ${v.name}: core=${expected} py=${got}`);
    }
  }
  console.log(`(F) ${label} core↔py : ${pass}/${vfiles.length} agree`);
}

pyPhase("verdict diff ", "passport", VEC, (v) => v.expect);
pyPhase("delta diff  ", "delta", VEC_DELTA, (v) =>
  v.expect.accept ? { accept: true } : { accept: false, reason: v.expect.reason }
);
pyPhase("directory diff", "directory", VEC_DIR, (v) =>
  v.expect.accept ? { accept: true, registrars: v.expect.registrars } : { accept: false }
);

// ── (G) Presentation differential — RFC 9421 request signatures (PLAN-M34 Task 3–4) ─────────────────────────
//     ainra-core generated every vector and recorded its answer, each checked against the case the vector exists to
//     test; the TS SDK and the Python verifier must reproduce it, including WHICH reason wins when a request is wrong
//     in several ways. The first run found the TS decoder accepting a non-canonical signature encoding (p33).
if (fs.existsSync(VEC_PRES)) {
  const pfiles = fs.readdirSync(VEC_PRES).filter((f) => f.endsWith(".json") && f !== "manifest.json");
  let ppass = 0;
  for (const f of pfiles) {
    const v = JSON.parse(fs.readFileSync(path.join(VEC_PRES, f), "utf8"));
    const got = stable(runPresentationVector(v));
    const want = stable(v.expect);
    if (got === want) ppass++;
    else {
      failures++;
      console.error(`  PRESENTATION MISMATCH ${v.name}: core=${want} sdk=${got}`);
    }
  }
  console.log(`(G) presentation diff core↔sdk : ${ppass}/${pfiles.length} agree`);
  pyPhase("presentation diff", "presentation", VEC_PRES, (v) => v.expect);
}

// ── (H) Gate differential (D-073) — what a GATE decides, not what the fixture-semantics verify function decides ──
// A dual-root-signed directory, a bundle as a presenter sends it, the gate's own clock, audience and class. The
// answer recorded is ainra-adapter's `verify_gate` after `accredit`; the GA Verifier in TS and in Python must agree.
if (fs.existsSync(VEC_GATE)) {
  const gfiles = fs.readdirSync(VEC_GATE).filter((f) => f.endsWith(".json") && f !== "manifest.json");
  let gpass = 0;
  for (const f of gfiles) {
    const v = JSON.parse(fs.readFileSync(path.join(VEC_GATE, f), "utf8"));
    const got = stable(runGateVector(v));
    const want = stable(v.expect);
    if (got === want) gpass++;
    else {
      failures++;
      console.error(`  GATE MISMATCH ${v.name}: core=${want} sdk=${got}`);
    }
  }
  console.log(`(H) gate diff core↔sdk         : ${gpass}/${gfiles.length} agree`);
  pyPhase("gate diff        ", "gate", VEC_GATE, (v) => v.expect);
}

// ── (I) Link differential (D-078) — who stands behind a key the gate already verified ──────────────────────────
// Gate semantics from the start: the directory against both roots, the status publication authenticated, the gate's
// own clock, class and capability. A valid answer names the registrar, operator, passport and scope, so accepting
// for the wrong operator is a disagreement too. The answer recorded is ainra-adapter's `link_vector_result`.
if (fs.existsSync(VEC_LINK)) {
  const lfiles = fs.readdirSync(VEC_LINK).filter((f) => f.endsWith(".json") && f !== "manifest.json");
  let lpass = 0;
  for (const f of lfiles) {
    const v = JSON.parse(fs.readFileSync(path.join(VEC_LINK, f), "utf8"));
    const got = stable(runLinkVector(v));
    const want = stable(v.expect);
    if (got === want) lpass++;
    else {
      failures++;
      console.error(`  LINK MISMATCH ${v.name}: core=${want} sdk=${got}`);
    }
  }
  console.log(`(I) link diff core↔sdk         : ${lpass}/${lfiles.length} agree`);
  pyPhase("link diff        ", "link", VEC_LINK, (v) => v.expect);
}

// ── (J) Decision-log differential (D-079) — a gate's signed, chained record of what it decided ─────────────────
// One canonical record per line, the gate's public key, an optional anchor. The answer is {ok, count} or the first
// break {index, problem}; the recorded one is the core's `verify_chain`.
if (fs.existsSync(VEC_DECISION)) {
  const dfiles = fs.readdirSync(VEC_DECISION).filter((f) => f.endsWith(".json") && f !== "manifest.json");
  let dpass = 0;
  for (const f of dfiles) {
    const v = JSON.parse(fs.readFileSync(path.join(VEC_DECISION, f), "utf8"));
    const got = stable(runDecisionVector(v));
    const want = stable(v.expect);
    if (got === want) dpass++;
    else {
      failures++;
      console.error(`  DECISION MISMATCH ${v.name}: core=${want} sdk=${got}`);
    }
  }
  console.log(`(J) decision diff core↔sdk     : ${dpass}/${dfiles.length} agree`);
  pyPhase("decision diff    ", "decision", VEC_DECISION, (v) => v.expect);
}

// ── (K) Directory rollback (PLAN-M50) — a verifier never goes back to an older, genuinely signed directory ─────────
// Each vector hands directories in order to a holder that keeps the highest epoch it accepted; the answers are the
// core's `DirectoryHolder`. An implementation that drops the epoch comparison accepts e03, e04, e08 and e09.
if (fs.existsSync(VEC_EPOCH)) {
  const efiles = fs.readdirSync(VEC_EPOCH).filter((f) => f.endsWith(".json") && f !== "manifest.json");
  let kpass = 0;
  for (const f of efiles) {
    const v = JSON.parse(fs.readFileSync(path.join(VEC_EPOCH, f), "utf8"));
    const got = stable(runDirectoryEpochVector(v));
    const want = stable(v.expect);
    if (got === want) kpass++;
    else {
      failures++;
      console.error(`  DIRECTORY-EPOCH MISMATCH ${v.name}: core=${want} sdk=${got}`);
    }
  }
  console.log(`(K) directory-epoch core↔sdk   : ${kpass}/${efiles.length} agree`);
  pyPhase("directory-epoch  ", "directory-epoch", VEC_EPOCH, (v) => v.expect);
}

// ── (L) Currency mode (D-021, PLAN-M51) — one gate's life, step by step ─────────────────────────────────────────────
// A currency gate remembers the highest fresh-head seq per uri; each vector is a sequence through ONE gate. An
// implementation that drops the seq comparison accepts the replay in c02, c05 and c06.
if (fs.existsSync(VEC_CURRENCY)) {
  const cfiles = fs.readdirSync(VEC_CURRENCY).filter((f) => f.endsWith(".json") && f !== "manifest.json");
  let lpass = 0;
  for (const f of cfiles) {
    const v = JSON.parse(fs.readFileSync(path.join(VEC_CURRENCY, f), "utf8"));
    const got = stable(runCurrencyVector(v));
    const want = stable(v.expect);
    if (got === want) lpass++;
    else {
      failures++;
      console.error(`  CURRENCY MISMATCH ${v.name}: core=${want} sdk=${got}`);
    }
  }
  console.log(`(L) currency core↔sdk          : ${lpass}/${cfiles.length} agree`);
  pyPhase("currency         ", "currency", VEC_CURRENCY, (v) => v.expect);
}

if (failures) {
  console.error(`\nDIFF FAILED: ${failures} disagreement(s)`);
  process.exit(1);
}
console.log("\nDIFF OK: all implementations agree (core ↔ sdk ↔ P0 ↔ py)");
// State the SCOPE of this guarantee here, where it is read, rather than leaving a green line to be taken for
// more than it proves. Three defects have lived in the gap this sentence names — the sdk-py audience fail-open
// (M29), the presenter-chosen freshness class and the required `act_chain` (both M30). All three passed the
// differential, and always would have.
console.log("  scope: this proves every implementation reaches the same verdict, with the same named reason, on");
console.log("         the same BYTES. It does NOT prove they agree about who supplies a value, what a default");
console.log("         constructor trusts, or what happens when a caller omits an argument — that is API shape");
console.log("         and default policy, covered by `make policy-parity` (docs/POLICY-PARITY.md).");

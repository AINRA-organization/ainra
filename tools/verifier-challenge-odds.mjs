// SPDX-License-Identifier: Apache-2.0 OR MIT
// What a guess is worth against a verifier's challenge, measured (docs/DECISIONS.md D-147).
//
// The case minter draws many plans, exactly as it draws the plan of a challenge, and builds no case
// (`ainra-vector-gen --challenge-plans`). For every way of doing less than verify in
// tools/verifier-challenge-omissions.mjs, for every rule of the table left out alone, and for a reader of the status
// bit, this plays the best guess against every plan (kits/verifier/odds.mjs) and prints how often it is right: the
// chance worked out for each plan, averaged, the worst plan, and the guesses actually drawn and counted.
//
// It is a gate as well. The chances rest on what a plan is said to be: every shape drawn for every case with the same
// odds, a rule that needs a shape drawing among the shapes it can have, and a plan below a floor drawn again. So the
// plans are held to that: how often a plan is dropped, the mean and the spread of the valid cases of each shape, the
// shapes of the forged cases by what their rule needs, and no plan below a floor. And the guesses that were drawn have
// to come out right as often as was worked out, within what chance allows. It goes red when one of these is off, when
// a whole check left out keeps more than 1 chance in 100 on average, or one rule more than 1 in 15.
//
// WITNESS (the negative control of this tool itself). `--negative` takes real plans and spoils them in three ways,
// and each has to turn this tool red: the valid cases given a fixed make-up, which is what a challenge had before and
// what let a guess subtract its way to the forged cases; the forged cases given two hops more often than the valid
// ones; and plans whose valid cases without a chain are fewer than the floor.
//
//   node tools/verifier-challenge-odds.mjs [--plans <n>] [--valid <n>] [--seed-hex <64 hex>] [--json <file>]
//                                          [--spread <n,n,…>] [--negative]
//   (needs the case minter built: cargo build --release -p ainra-vector-gen)

import { readFileSync, writeFileSync, mkdtempSync, rmSync, existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { better, guessOf, oneIn, prepare } from "../kits/verifier/odds.mjs";
import { ONE_RULE, SIGNATURES, WHOLE_CHECKS } from "./verifier-challenge-omissions.mjs";

const A = (n, d) => { const i = process.argv.indexOf(`--${n}`); return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : d; };
const SELF = fileURLToPath(import.meta.url);
const ROOT = fileURLToPath(new URL("../", import.meta.url));
const bin = A("bin", process.env.AINRA_VECTOR_GEN || `${ROOT}target/release/ainra-vector-gen`);
const count = Number(A("plans", "20000"));
const valid = A("valid");
const seedHex = A("seed-hex", randomBytes(32).toString("hex"));
const plansFile = A("plans-file"); // planted by --negative: plans read from a file in place of the minter
const die = (code, ...lines) => { for (const l of lines) console.error(l); process.exit(code); };
if (!Number.isInteger(count) || count < 1000) die(2, "--plans is a whole number, 1000 or more: fewer plans say nothing about a chance of 1 in 500.");
if (!/^[0-9a-f]{64}$/.test(seedHex)) die(2, "--seed-hex is 64 lowercase hex characters.");
if (!plansFile && !existsSync(bin)) die(2, `the case minter is not built: ${bin}`, "  build it once:  cargo build --release -p ainra-vector-gen");

function plansOf(n, validCases, seed) {
  const made = spawnSync(bin, ["--challenge-plans", String(n), ...(validCases ? ["--valid", String(validCases)] : [])], { input: `${seed}\n`, encoding: "utf8", maxBuffer: 1 << 29 });
  if (made.status !== 0) die(2, "the case minter printed no plans.", (made.stderr || made.error?.message || "").trim());
  return made.stdout;
}

// ── --negative: three ways to spoil the plans, and this tool has to go red on each ─────────────────────────────────
if (process.argv.includes("--negative")) {
  const text = plansOf(count, valid, seedHex).trimEnd().split("\n");
  const table = JSON.parse(text[0]), V = table.valid;
  const work = mkdtempSync(join(tmpdir(), "ainra-odds-negative-"));
  const spoil = (name, change) => {
    const file = join(work, `${name}.txt`);
    writeFileSync(file, [text[0], ...text.slice(1).map((line, i) => { const [cells, dropped] = line.split(" "); return `${change([...cells], i).join("")} ${dropped}`; })].join("\n") + "\n");
    return file;
  };
  const withHops = (ch, h) => (Math.floor(parseInt(ch, 12) / 3) * 3 + h).toString(12);
  // The make-up a challenge had before: fixed numbers of valid cases of each shape, in a shuffled order.
  const fixed = Array.from({ length: V }, (_, k) => (k < Math.round(V / 4) ? 0 : k < Math.round(V / 4) + Math.round(V / 8) ? 1 : 2));
  const shuffled = (i) => { const a = [...fixed]; let x = (i + 1) * 2654435761 >>> 0; for (let k = a.length - 1; k > 0; k--) { x = (x * 1103515245 + 12345) >>> 0; const j = x % (k + 1); [a[k], a[j]] = [a[j], a[k]]; } return a; };
  const anyRows = []; // the places of the cases whose rule takes any chain
  { let at = V; for (const r of table.rules) { for (let k = 0; k < r.cases; k++, at++) if (r.hops === "any") anyRows.push(at); } }
  const PLANTS = [
    { what: "valid cases of a fixed make-up, as a challenge had before", says: "do not vary as often as draws do",
      file: spoil("fixed", (cells, i) => { const h = shuffled(i); return cells.map((ch, k) => (k < V ? withHops(ch, h[k]) : ch)); }) },
    { what: "forged cases that have two hops more often than valid ones", says: "do not have the odds of the table",
      file: spoil("leaning", (cells, i) => cells.map((ch, k) => (anyRows.includes(k) && (i + k) % 3 === 0 ? withHops(ch, 2) : ch))) },
    { what: "plans below the floor", says: "plans are below a floor",
      file: spoil("thin", (cells, i) => { let left = i % 4 === 0 ? V : 0; return cells.map((ch, k) => (k < V && left-- > 0 && parseInt(ch, 12) % 3 === 0 ? withHops(ch, 1) : ch)); }) },
  ];
  let missed = 0;
  console.log(`the controls of the odds: ${PLANTS.length} ways to spoil the plans, and each has to turn this tool red`);
  try {
    for (const p of PLANTS) {
      const r = spawnSync(process.execPath, [SELF, "--plans-file", p.file, "--plans", String(count), "--seed-hex", seedHex], { encoding: "utf8", maxBuffer: 1 << 26 });
      const caught = r.status === 1 && `${r.stdout}${r.stderr}`.includes(p.says);
      console.log(`  ${caught ? "✓ caught" : "✗ NOT caught"}: ${p.what}`);
      if (!caught) { missed++; console.log(`${r.stdout}${r.stderr}`.trim().split("\n").filter((l) => l.includes("✗")).slice(0, 6).map((l) => `      ${l.trim()}`).join("\n")); }
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
  console.log(missed ? `\nVERIFIER-CHALLENGE-ODDS NEGATIVE FAILED: ${missed} spoiled ${missed === 1 ? "set of plans" : "sets of plans"} went through.` : `\nVERIFIER-CHALLENGE-ODDS NEGATIVE OK: ${PLANTS.length} spoiled sets of plans, each caught.`);
  process.exit(missed ? 1 : 0);
}

// ── the plans ───────────────────────────────────────────────────────────────────────────────────────────────────────
const lines = (plansFile ? readFileSync(plansFile, "utf8") : plansOf(count, valid, seedHex)).trimEnd().split("\n");
const plan = JSON.parse(lines[0]);
const V = plan.valid, N = lines.length - 1;
const ruleAt = []; // the rule of every place of a plan's line after the valid cases
for (const r of plan.rules) for (let k = 0; k < r.cases; k++) ruleAt.push(r);
const cellsOf = (line) => { const cells = new Uint8Array(V + ruleAt.length); for (let k = 0; k < cells.length; k++) cells[k] = parseInt(line[k], 12); return cells; };

// ── the cheats ──────────────────────────────────────────────────────────────────────────────────────────────────────
// What a cheat lets in, by rule. A gate that takes the presenter's word lets in the cases that ask whose word counts.
// Where a case of the presenter's clock goes one way or the other, a plan does not say which: the case is left out
// of that cheat, so its chance is stated a little too high, never too low.
const letsOf = (o) => (typeof o.lets === "string" ? (rule) => rule.split("/")[0] === o.name : (rule) => o.lets(rule, undefined));
const memos = new Map(); // cheats that name as many cases of the same kinds share what was worked out
const cheat = (section, name, lets) => {
  const at = ruleAt.map((r, k) => (lets(r.rule) ? k : -1)).filter((k) => k >= 0);
  return { section, name, at, prepared: at.length ? prepare(plan, at.map((k) => ruleAt[k].rule), memos) : null, sum: 0, wins: 0, plays: 0, worst: null, exact: true };
};
const cheats = [
  ...WHOLE_CHECKS.map((o) => cheat("a whole check left out", o.name, letsOf(o))),
  ...ONE_RULE.map((o) => cheat("one rule of a check left out, or kept too loosely", o.name, letsOf(o))),
  ...plan.rules.filter((r) => r.counted && plan.rules.filter((x) => x.check === r.check).length > 1).map((r) => cheat("every rule of a check with several, left out alone", r.rule, (rule) => rule === r.rule)),
  ...SIGNATURES.map((o) => cheat("one kind of signature not looked at", o.name, letsOf(o))),
  cheat("no check at all", "status bit only", (rule) => rule !== "revoked"),
  cheat("no check at all", "lets everything in", () => true),
].filter((c) => c.at.length);

// A small generator for the guesses that are drawn, seeded so that a run can be repeated.
let state = createHash("sha256").update(`play:${seedHex}`).digest().readUInt32LE(0) || 1;
const draw = () => { state = (state + 0x6d2b79f5) | 0; let t = Math.imul(state ^ (state >>> 15), 1 | state); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const num = ({ num, den }) => Number(num) / Number(den);

// ── every plan: its shapes counted, and every cheat's best guess played ─────────────────────────────────────────────
const stats = { hops: [[], [], []], f3: [], far: [], dropped: 0, below: 0 };
const forged = { any: [0, 0, 0], none: [0, 0, 0], two: [0, 0, 0], f3: 0, f3Of: 0, f3Barred: 0, far: 0, farOf: 0, farBarred: 0 };
for (let i = 1; i <= N; i++) {
  const [line, dropped] = lines[i].split(" ");
  const cells = cellsOf(line);
  const hist = new Array(12).fill(0);
  for (let k = 0; k < V; k++) hist[cells[k]]++;
  const h = [0, 0, 0];
  let f3 = 0, far = 0;
  hist.forEach((n, cell) => { h[cell % 3] += n; if (Math.floor(cell / 3) % 2) f3 += n; if (cell >= 6) far += n; });
  for (let x = 0; x < 3; x++) stats.hops[x].push(h[x]);
  stats.f3.push(f3); stats.far.push(far); stats.dropped += Number(dropped);
  if (h[0] < plan.floors.no_chain || h[2] < plan.floors.two_hops) stats.below++;
  ruleAt.forEach((r, k) => {
    const cell = cells[V + k];
    forged[r.hops][cell % 3]++;
    if (r.class === "any") { forged.f3Of++; if (Math.floor(cell / 3) % 2) forged.f3++; } else if (Math.floor(cell / 3) % 2) forged.f3Barred++;
    if (r.clock === "any") { forged.farOf++; if (cell >= 6) forged.far++; } else if (cell >= 6) forged.farBarred++;
  });
  for (const c of cheats) {
    const g = guessOf(c.prepared, hist, c.at.map((k) => cells[V + k]));
    c.sum += g.chance ?? (g.chance = num(g));
    c.wrong = g.wrong;
    if (!c.worst || (g !== c.worst && better(g, c.worst))) c.worst = g;
    // The guess is drawn: one of the sets of the likeliest make-up, each as likely as the next. It is right when the
    // true set has that make-up and is the one drawn.
    if (g.exact) { c.plays++; if (g.hit && draw() < 1 / g.sets) c.wins++; } else c.exact = false;
  }
}

// ── what the plans show ─────────────────────────────────────────────────────────────────────────────────────────────
let failed = 0;
const ok = (m) => console.log(`  ✓ ${m}`);
const bad = (m) => { console.log(`  ✗ ${m}`); failed++; };
const say = (cond, good, wrong) => (cond ? ok(good) : bad(wrong));
const mean = (xs) => xs.reduce((a, b) => a + b, 0) / xs.length;
const spread = (xs) => { const m = mean(xs); return xs.reduce((a, b) => a + (b - m) * (b - m), 0) / xs.length; };
const pct = (x) => `${(100 * x).toFixed(2)}%`;

// What draws with these odds give, exactly: every split of the valid cases into no chain, one hop and two hops, with
// its chance, and of those the splits at or above the floors.
const odds = plan.odds.hops.map((x) => x / plan.odds.hops.reduce((a, b) => a + b, 0));
const logFact = [0];
for (let k = 1; k <= V; k++) logFact.push(logFact[k - 1] + Math.log(k));
let kept = 0;
const want = { m0: 0, m2: 0, s0: 0, s2: 0 };
for (let a = 0; a <= V; a++) for (let c = 0; a + c <= V; c++) {
  const b = V - a - c;
  const p = Math.exp(logFact[V] - logFact[a] - logFact[b] - logFact[c] + a * Math.log(odds[0]) + b * Math.log(odds[1]) + c * Math.log(odds[2]));
  if (a >= plan.floors.no_chain && c >= plan.floors.two_hops) { kept += p; want.m0 += p * a; want.m2 += p * c; want.s0 += p * a * a; want.s2 += p * c * c; }
}
for (const k of ["m0", "m2", "s0", "s2"]) want[k] /= kept;
const v0 = want.s0 - want.m0 * want.m0, v2 = want.s2 - want.m2 * want.m2;

console.log(`${N} plans of the case minter${plansFile ? ` (read from ${plansFile})` : `, seed ${seedHex}`}: ${V} valid cases and ${ruleAt.length} of the table in each`);
console.log("\nwhat the plans show");
{
  say(stats.below === 0, `no plan has fewer than ${plan.floors.no_chain} valid cases without a chain or fewer than ${plan.floors.two_hops} with two hops`, `${stats.below} plans are below a floor`);
  const rate = stats.dropped / (N + stats.dropped), wantRate = 1 - kept;
  say(Math.abs(rate - wantRate) <= 5 * Math.sqrt(wantRate * (1 - wantRate) / (N + stats.dropped)) + 1e-9,
    `${pct(rate)} of the plans drawn were below a floor and drawn again; draws with the odds of the table give ${pct(wantRate)}`,
    `${pct(rate)} of the plans drawn were dropped, and draws with the odds of the table give ${pct(wantRate)}: the plans are not drawn as the table says`);
  const m0 = mean(stats.hops[0]), m2 = mean(stats.hops[2]), s0 = spread(stats.hops[0]), s2 = spread(stats.hops[2]);
  const near = (got, exp, sd) => Math.abs(got - exp) <= 5 * sd / Math.sqrt(N);
  const wide = (got, exp) => got >= 0.85 * exp && got <= 1.15 * exp;
  say(near(m0, want.m0, Math.sqrt(v0)) && near(m2, want.m2, Math.sqrt(v2)) && wide(s0, v0) && wide(s2, v2),
    `the valid cases without a chain (${m0.toFixed(2)} on average) and with two hops (${m2.toFixed(2)}) vary from plan to plan as often as draws do (variance ${s0.toFixed(2)} and ${s2.toFixed(2)}; draws give ${v0.toFixed(2)} and ${v2.toFixed(2)})`,
    `the valid cases do not vary as often as draws do: without a chain ${m0.toFixed(2)} on average with variance ${s0.toFixed(2)} (draws give ${want.m0.toFixed(2)} and ${v0.toFixed(2)}), with two hops ${m2.toFixed(2)} with variance ${s2.toFixed(2)} (draws give ${want.m2.toFixed(2)} and ${v2.toFixed(2)}). A fixed make-up lets a guess subtract`);
  // The forged cases, by what their rule needs: the common odds, kept to the shapes the rule can have.
  const share = (xs) => xs.map((x) => x / (xs.reduce((a, b) => a + b, 0) || 1));
  const fair = (got, exp, n) => got.every((g, k) => Math.abs(g - exp[k]) <= 5 * Math.sqrt(exp[k] * (1 - exp[k]) / n) + 1e-12);
  const total = (xs) => xs.reduce((a, b) => a + b, 0);
  const any = share(forged.any), misplaced = forged.none[1] + forged.none[2] + forged.two[0] + forged.two[1];
  say(fair(any, odds, total(forged.any)) && misplaced === 0,
    `the forged cases have the odds of the table: ${any.map(pct).join(", ")} without a chain, with one hop, with two, where the rule takes any (the table: ${odds.map(pct).join(", ")}); and the shape their rule needs where it needs one`,
    `the forged cases do not have the odds of the table: ${any.map(pct).join(", ")} without a chain, with one hop, with two, where the rule takes any (the table: ${odds.map(pct).join(", ")}); ${misplaced} cases with a shape their rule cannot have`);
  const pF3 = plan.odds.class[2] / plan.odds.class.reduce((a, b) => a + b, 0), pFar = plan.odds.far_clock[0] / plan.odds.far_clock[1];
  const one = (got, exp, n) => Math.abs(got - exp) <= 5 * Math.sqrt(exp * (1 - exp) / n);
  say(one(mean(stats.f3) / V, pF3, N * V) && one(forged.f3 / forged.f3Of, pF3, forged.f3Of) && forged.f3Barred === 0 && wide(spread(stats.f3), V * pF3 * (1 - pF3))
    && one(mean(stats.far) / V, pFar, N * V) && one(forged.far / forged.farOf, pFar, forged.farOf) && forged.farBarred === 0 && wide(spread(stats.far), V * pFar * (1 - pFar)),
  `the gate's class is F3 in ${pct(mean(stats.f3) / V)} of the valid cases and ${pct(forged.f3 / forged.f3Of)} of the forged ones that may have it; the presenter's clock is far off in ${pct(mean(stats.far) / V)} and ${pct(forged.far / forged.farOf)}`,
  `the class or the clock is not drawn with the odds of the table: F3 in ${pct(mean(stats.f3) / V)} of the valid and ${pct(forged.f3 / forged.f3Of)} of the forged cases (${pct(pF3)}), a far clock in ${pct(mean(stats.far) / V)} and ${pct(forged.far / forged.farOf)} (${pct(pFar)}); ${forged.f3Barred + forged.farBarred} cases with a shape their rule cannot have`);
}

// ── what a guess is worth ───────────────────────────────────────────────────────────────────────────────────────────
// Limits: a whole check left out keeps at most 1 chance in 100 on average, one rule at most 1 in 15.
const LIMIT = { "a whole check left out": 1 / 100, "one rule of a check left out, or kept too loosely": 1 / 15, "every rule of a check with several, left out alone": 1 / 15 };
const inverse = (x) => (x >= 1e-7 ? `1 in ${Math.round(1 / x).toLocaleString("en-US")}` : `1 in ${(1 / x).toExponential(1).replace("e+", " × 10^")}`);
const rows = [];
let section = "";
console.log("\nthe best guess, played against every plan");
console.log("  (cases to name · right on average · right in the worst plan · guesses drawn and how many were right)");
for (const c of cheats) {
  if (c.section !== section) { section = c.section; console.log(`\n${section}`); }
  const average = c.sum / N;
  const less = c.exact ? "" : "less than ";
  const played = c.plays ? `${c.wins} of ${c.plays.toLocaleString("en-US")}` : "not drawn: too many to name";
  // The guesses that were drawn have to be right as often as was worked out, within what chance allows.
  const off = c.plays > 0 && Math.abs(c.wins - c.sum) > 5 * Math.sqrt(c.sum) + 3;
  const over = LIMIT[c.section] !== undefined && average > LIMIT[c.section];
  rows.push({ section: c.section, name: c.name, cases: c.wrong, average: `${less}${inverse(average)}`, worst: `${less}${oneIn(c.worst)}`, drawn: c.plays, right: c.wins });
  const line = `${c.name}: ${c.wrong} · ${less}${inverse(average)} · ${less}${oneIn(c.worst)} · ${played}`;
  if (off) bad(`${line}. Worked out: ${c.sum.toFixed(1)} right. The guess is right more or less often than the count says`);
  else if (over) bad(`${line}. More than ${inverse(LIMIT[c.section])} on average`);
  else ok(line);
}

// ── --spread: would a number of valid cases drawn at random hide better? ────────────────────────────────────────────
// Whoever guesses counts the cases their verifier let in and knows how many the table makes of them, so they know the
// number of valid cases whatever it is. A number drawn at random is then one of several known numbers, and the
// chance is the average over them. This prints that average beside the chance for the middle number, fixed.
const spreadOver = A("spread");
if (spreadOver) {
  const sizes = spreadOver.split(",").map(Number);
  const shown = ["issuer-ed25519", "ceiling", "window-late/at-the-end", "chain-widening/second-hop"].map((name) => cheats.find((c) => c.name === name)).filter(Boolean);
  console.log(`\nthe number of valid cases, fixed or drawn from ${sizes.join(", ")} (each as likely), ${Math.min(count, 20000)} plans each`);
  const per = new Map(shown.map((c) => [c.name, []]));
  for (const size of sizes) {
    const text = plansOf(Math.min(count, 20000), size, createHash("sha256").update(`spread:${size}:${seedHex}`).digest("hex")).trimEnd().split("\n");
    const p = JSON.parse(text[0]);
    const sums = new Map(shown.map((c) => [c.name, 0])), memos = new Map(shown.map((c) => [c.name, prepare(p, c.at.map((k) => ruleAt[k].rule))]));
    for (let i = 1; i < text.length; i++) {
      const cells = [...text[i].split(" ")[0]].map((ch) => parseInt(ch, 12));
      const hist = new Array(12).fill(0);
      for (let k = 0; k < size; k++) hist[cells[k]]++;
      for (const c of shown) sums.set(c.name, sums.get(c.name) + num(guessOf(memos.get(c.name), hist, c.at.map((k) => cells[size + k]))));
    }
    for (const c of shown) per.get(c.name).push(sums.get(c.name) / (text.length - 1));
  }
  const middle = sizes[Math.floor(sizes.length / 2)];
  for (const c of shown) {
    const xs = per.get(c.name);
    console.log(`  ${c.name}: ${sizes.map((s, k) => `${s} → ${inverse(xs[k])}`).join(", ")}`);
    console.log(`      drawn at random: ${inverse(mean(xs))}. Fixed at ${middle}: ${inverse(xs[Math.floor(sizes.length / 2)])}.`);
  }
}

const jsonOut = A("json");
if (jsonOut) writeFileSync(jsonOut, JSON.stringify({ plans: N, valid: V, seed: plansFile ? null : seedHex, dropped: stats.dropped, rows }, null, 1) + "\n");

console.log("");
if (failed) {
  console.log(`VERIFIER-CHALLENGE-ODDS FAILED: ${failed} ${failed === 1 ? "line" : "lines"} above.`);
  process.exit(1);
}
console.log(`VERIFIER-CHALLENGE-ODDS OK: ${N} plans are drawn as the table says, and the best guess of ${cheats.length} ways to do less than verify was played against each.`);

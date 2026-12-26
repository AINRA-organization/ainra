// SPDX-License-Identifier: Apache-2.0 OR MIT
// What a guess is worth against a verifier's challenge (docs/DECISIONS.md D-147). Read by mint-challenge.mjs, which
// writes the numbers of one challenge into its answer key, and by tools/verifier-challenge-odds.mjs, which plays the
// guess against many plans of the case minter and counts how often it comes out right.
//
// The cheat. Somebody's verifier leaves something out, so it answers `valid` for the forged cases that ask it. They
// know how a challenge is made: the table of rules, how many cases each has, and the odds every shape is drawn with.
// They see every file. What they cannot see is which of the cases their verifier let in are the forged ones. They
// name the likeliest set, and pass when it is exactly right.
//
// What the files leave them. A forged case looks like a valid one in everything their verifier does not check, so only
// a case's shape says anything: how many hops its chain has, whether the gate's class is the laxest, whether the
// presenter's clock is far off. Every case draws its shape with the same odds, and a rule that needs a shape draws
// among the shapes it can have. So every way of handing the forged cases out among the cases of a fitting shape is
// equally likely, and the best guess is the set that the most such ways lead to. Its chance is that number of ways
// over the number of all ways. A plan with too few valid cases without a chain, or with two hops, is drawn again, so a
// set that would leave too few of them valid cannot be the answer, and is not counted among the ways.
//
// The numbers here are exact for one plan. Nothing is rounded before the end: the counts are whole numbers.

const HOPS = { any: () => true, none: (h) => h === 0, two: (h) => h === 2 };
const ROWS = new WeakMap(); // a plan's rules by name, kept beside the plan and never written into it
const facts = [1n];
const fact = (n) => { while (facts.length <= n) facts.push(facts[facts.length - 1] * BigInt(facts.length)); return facts[n]; };
const choose = (n, k) => (k < 0 || k > n ? 0n : fact(n) / (fact(k) * fact(n - k)));
// The same for seven or fewer, in plain numbers: 0! to 7!, and n over k with every step a whole number.
const SMALL = [1, 1, 2, 6, 24, 120, 720, 5040];
const few = (n, k) => { let r = 1; for (let i = 0; i < k; i++) r = (r * (n - i)) / (i + 1); return k > n ? 0 : r; };

/** The shape of a case as one number, 0 to 11: hops, + 3 when the gate's class is F3, + 6 when the presenter's clock is
 *  years off. The case minter prints a plan in these (`--challenge-plans`). */
export const cellOf = (c) => c.hops + (c.class === "F3" ? 3 : 0) + (c.far_clock ? 6 : 0);

/**
 * The best guess of somebody whose verifier lets in every forged case whose rule `lets` says so.
 *
 * `plan` is the table the case minter wrote (`rules`, `floors`). `cases` is every case of one challenge as
 * `{rule, cell}`. Returns null when the cheat lets no case in. Otherwise `{wrong, num, den, exact}`: the guess is right
 * with chance num/den, and `wrong` cases have to be named. With more than seven cases to name the count is taken over
 * the cases that any shape fits, as if the others were told: a chance that is too high, never too low (`exact: false`).
 * `hit` and `sets` say whether the true set has the make-up of the best guess, and how many sets have that make-up:
 * the guess is one of them, each as likely as the next.
 */
export function bestGuess(plan, cases, lets) {
  const wrong = cases.filter((c) => c.rule !== "valid" && lets(c.rule));
  if (!wrong.length) return null;
  const valid = new Array(12).fill(0);
  for (const c of cases) if (c.rule === "valid") valid[c.cell]++;
  return guessOf(prepare(plan, wrong.map((c) => c.rule)), valid, wrong.map((c) => c.cell));
}

/**
 * What stays the same for one cheat from plan to plan: the rules of the cases it has to name, in a fixed order.
 * `memos` is a Map kept by the caller: two cheats that name as many cases of the same kinds share their answers.
 */
export function prepare(plan, ruleIds, memos) {
  if (!ROWS.has(plan)) ROWS.set(plan, new Map(plan.rules.map((r) => [r.rule, r])));
  const rows = ruleIds.map((id) => ROWS.get(plan).get(id));
  const free = rows.map((r, k) => (r.hops === "any" && r.class === "any" && r.clock === "any" ? k : -1)).filter((k) => k >= 0);
  // Cells that no case of this cheat can tell apart are taken together.
  const byClass = rows.some((r) => r.class !== "any"), byClock = rows.some((r) => r.clock !== "any");
  const group = Array.from({ length: 12 }, (_, cell) => (cell % 3) + (byClass && Math.floor(cell / 3) % 2 ? 3 : 0) + (byClock && cell >= 6 ? 6 : 0));
  const fits = (r, g) => HOPS[r.hops](g % 3) && !(r.class === "not-F3" && Math.floor(g / 3) % 2 === 1) && !(r.clock === "near" && g >= 6);
  // The cases to name, by what shapes they can have.
  const kinds = new Map();
  for (const r of rows) {
    const key = `${r.hops}|${r.class}|${r.clock}`;
    if (!kinds.has(key)) kinds.set(key, { count: 0, fits: Array.from({ length: 12 }, (_, g) => fits(r, g)) });
    kinds.get(key).count++;
  }
  const big = rows.length > 7 && free.length > 0;
  const alike = big ? `free ${free.length} of ${rows.length}` : [...kinds].map(([k, v]) => `${k}=${v.count}`).sort().join(" ");
  if (memos && !memos.has(alike)) memos.set(alike, new Map());
  return { floor0: plan.floors.no_chain, floor2: plan.floors.two_hops, wrong: rows.length, free: big ? free : null, group, kinds: [...kinds.values()], memo: memos ? memos.get(alike) : new Map() };
}

/**
 * The best guess for one plan: `valid[cell]` is the number of valid cases of each cell, `cells` the cells of the cases
 * to name, in the order `prepare` was given their rules. Two plans with the same counts have the same answer, and it
 * is kept.
 */
export function guessOf(cheat, valid, cells) {
  const { floor0, floor2, memo } = cheat;
  if (cheat.free) {
    const n = [0, 0, 0];
    for (let cell = 0; cell < 12; cell++) n[cell % 3] += valid[cell];
    for (const k of cheat.free) n[cells[k] % 3]++;
    const key = n.join(",");
    if (memo.has(key)) return memo.get(key);
    const m = cheat.free.length;
    let sets = 0n;
    for (let a = 0; a <= m; a++) for (let b = 0; a + b <= m; b++) {
      const c = m - a - b;
      if (n[0] - a >= floor0 && n[2] - c >= floor2) sets += choose(n[0], a) * choose(n[1], b) * choose(n[2], c);
    }
    const result = { wrong: cheat.wrong, num: 1n, den: sets, exact: false };
    memo.set(key, result);
    return result;
  }

  const n = new Array(12).fill(0), truth = new Array(12).fill(0);
  for (let cell = 0; cell < 12; cell++) n[cheat.group[cell]] += valid[cell];
  for (const cell of cells) { n[cheat.group[cell]]++; truth[cheat.group[cell]]++; }
  const key = `${n.join(",")}|${truth.join(",")}`;
  if (memo.has(key)) return memo.get(key);
  const K = cheat.kinds.map((k) => ({ count: k.count, groups: n.map((_, g) => g).filter((g) => n[g] > 0 && k.fits[g]) }));

  // Every way to hand the kinds out over the groups. `ways[make-up]` is the number of ways the cases can be handed
  // out so that each group gets that many of them, before the cases of a group are told apart. With seven cases or
  // fewer every count here is a whole number far below 2^53, so plain numbers hold them exactly.
  const ways = new Map();
  const taken = new Array(12).fill(0);
  const hand = (k, weight) => {
    if (k === K.length) {
      let valid0 = 0, valid2 = 0, at = 0;
      for (let g = 0; g < 12; g++) { if (g % 3 === 0) valid0 += n[g] - taken[g]; if (g % 3 === 2) valid2 += n[g] - taken[g]; at = at * 8 + taken[g]; }
      if (valid0 >= floor0 && valid2 >= floor2) ways.set(at, (ways.get(at) ?? 0) + weight);
      return;
    }
    const { count, groups } = K[k];
    const put = (i, left, w) => {
      if (i === groups.length) { if (left === 0) hand(k + 1, w); return; }
      const g = groups[i];
      for (let x = 0; x <= left && taken[g] + x <= n[g]; x++) {
        taken[g] += x;
        put(i + 1, left - x, w / SMALL[x]);
        taken[g] -= x;
      }
    };
    put(0, count, weight * SMALL[count]);
  };
  hand(0, 1); // count! is divided by one x! after another, and each quotient is whole
  let all = 0, best = 0, bestAt = -1, bestSets = 0, truthAt = 0;
  for (let g = 0; g < 12; g++) truthAt = truthAt * 8 + truth[g];
  for (const [at, w] of ways) {
    let sets = 1, one = w; // the sets of this make-up, and the ways that lead to ONE of them
    for (let g = 11, rest = at; g >= 0; g--, rest = Math.floor(rest / 8)) { const x = rest % 8; sets *= few(n[g], x); one *= SMALL[x]; }
    all += sets * one;
    if (one > best) { best = one; bestAt = at; bestSets = sets; }
  }
  if (!Number.isSafeInteger(all)) throw new Error("odds.mjs: a count left the range that plain numbers hold exactly");
  const result = { wrong: cheat.wrong, num: BigInt(best), den: BigInt(all), exact: true, hit: bestAt === truthAt, sets: bestSets };
  memo.set(key, result);
  return result;
}

/** `a` is a better chance than `b` (both `{num, den}`). */
export const better = (a, b) => a.num * b.den > b.num * a.den;

/** "1 in 561", "1 in 5.8 × 10^23": the chance num/den, the divisor rounded down. */
export function oneIn({ num, den }) {
  const x = den / num, s = x.toString();
  return s.length <= 7 ? `1 in ${Number(x).toLocaleString("en-US")}` : `1 in ${s[0]}.${s[1]} × 10^${s.length - 1}`;
}

/**
 * The chances one challenge leaves, for its answer key and its evidence: the best guess for every check left out as a
 * whole, for every single rule, and for a reader of the status bit, which lets every forged case in.
 */
export function chanceLeft(plan, cases) {
  const counted = plan.rules.filter((r) => r.counted);
  const checks = [...new Set(counted.map((r) => r.check))];
  const byCheck = checks.map((check) => [check, bestGuess(plan, cases, (rule) => rule.split("/")[0] === check)]);
  const byRule = counted.map((r) => [r.rule, bestGuess(plan, cases, (rule) => rule === r.rule)]);
  const top = (list) => list.reduce((a, b) => (better(b[1], a[1]) ? b : a));
  const [check, c] = top(byCheck), [rule, r] = top(byRule);
  const bit = bestGuess(plan, cases, (rule) => rule !== "revoked");
  const span = (list) => { const n = list.map(([, g]) => g.wrong); return `${Math.min(...n)} to ${Math.max(...n)}`; };
  return {
    note: "For one try at this challenge, by somebody who knows how a challenge is made and names the likeliest cases. A second try is a new challenge.",
    a_whole_check_left_out: { without_a_guess: `fails: ${span(byCheck)} wrong answers`, best_guess: oneIn(c), for_the_check: check },
    one_rule_of_a_check_left_out: { without_a_guess: `fails: ${span(byRule)} wrong answers`, best_guess: oneIn(r), for_the_rule: rule },
    status_bit_only: { without_a_guess: `fails: ${bit.wrong} wrong answers`, best_guess: `less than ${oneIn(bit)}` },
    by_check: Object.fromEntries(byCheck.map(([k, g]) => [k, oneIn(g)])),
    by_rule: Object.fromEntries(byRule.map(([k, g]) => [k, oneIn(g)])),
  };
}

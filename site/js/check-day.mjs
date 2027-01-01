// SPDX-License-Identifier: Apache-2.0 OR MIT
// Which day is a check for? The record on this site is a copy, taken from the test network at a stated time. Verify,
// Network and World check its passports at that time, because its status lists were signed for it. A verifier in use
// takes its own clock, and by that clock the copy is soon too old. So each of the three pages names the day beside the
// verdict, and has a second button that runs the same check with the visitor's clock.
//
// Nothing here decides a verdict. `at()` hands the verifier another clock, and the other functions put its answer into
// words. A copy that is still fresh enough comes back valid, and is then called valid.
//
// Pure functions: no clock of their own, no DOM, no network. `node tools/check-day.mjs` runs them against the record.

/** The three freshness limits of the Standard, in seconds. */
export const LIMITS = { F1: 30, F2: 300, F3: 86400 };
const LIMIT_WORDS = { F1: "30 seconds", F2: "five minutes", F3: "24 hours" };

export const nowSeconds = () => Math.floor(Date.now() / 1000);

const known = (t) => Number.isFinite(t) && t > 0;
/** "27 December 2026 at 12:55 UTC" */
export function utc(t) {
  const d = new Date(t * 1000), two = (n) => String(n).padStart(2, "0");
  const month = d.toLocaleDateString("en-GB", { month: "long", timeZone: "UTC" });
  return `${d.getUTCDate()} ${month} ${d.getUTCFullYear()} at ${two(d.getUTCHours())}:${two(d.getUTCMinutes())} UTC`;
}
/** A length of time in its largest whole unit: "4 days", "1 hour", "12 seconds". */
export function age(s) {
  for (const [unit, n] of [["day", 86400], ["hour", 3600], ["minute", 60], ["second", 1]]) {
    const k = Math.floor(s / n);
    if (k >= 1 || n === 1) return `${k} ${unit}${k === 1 ? "" : "s"}`;
  }
}

/** The same presentation, to be checked at another time. The verifier's clock is the caller's, never the bundle's. */
export const at = (presentation, now) => ({ ...presentation, now });

/** Beside a verdict at the record's own time. `wall`: the record's network keeps real time, so its time is a date. */
export function recordDay(verifiedAt, wall, valid) {
  if (!known(verifiedAt)) return "";
  if (!wall) return `Checked for ${utc(verifiedAt)}, the fixed test date of this record.`;
  return valid ? `That was on ${utc(verifiedAt)}, when this record was made. Today’s clock can give another answer.`
    : `Checked for ${utc(verifiedAt)}, when this record was made.`;
}

/** What a check with today's clock answered, in plain words. `means` explains a reason other than an old list. */
export function todayWords({ valid, reason, now, issuedAt, freshness = "F2", means = "" }) {
  const clock = `Your clock says ${utc(now)}`, old = now - issuedAt, limit = LIMIT_WORDS[freshness] ?? "the limit";
  if (valid) return `Valid today too. ${clock}, and the list of switched-off agents is ${age(Math.max(0, old))} old. This check takes one up to ${limit} old.`;
  if (reason === "stale_status" && known(issuedAt) && old > (LIMITS[freshness] ?? Infinity))
    return `Refused today. ${clock}, and the list of switched-off agents is from ${utc(issuedAt)}. It is ${age(old)} old, and this check takes one up to ${limit} old. ` +
      `An agent that was switched off since then wouldn’t be on it.${old > LIMITS.F3 ? " Your server would refuse it too." : ""}`;
  if (reason === "stale_status" && known(issuedAt) && old < 0)
    return `Refused. ${clock}. That is before the list of switched-off agents was signed (${utc(issuedAt)}), so please look at the clock of this device.`;
  return `Refused today, ${means ? `because ${means}` : `with the reason ${reason}`}. ${clock}.`;
}

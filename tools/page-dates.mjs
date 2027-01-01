// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// make site (and make site-check): an "Updated" date on a page is the day its text last changed.
//
// The Foundation page said "Updated 2026-11-25" over a list that named a release of 27 December, because a person had
// to remember the date. Now the build sets it. A page marks the part a date speaks for:
//
//   <!--dated:NAME--> … <span data-updated="FINGERPRINT">DATE</span> … <!--/dated:NAME-->
//
// The fingerprint is a hash of the words in that part, without the date and without the values that record-stamp.mjs
// writes there (they carry the record's own date). When the words are no longer the ones it was taken from, `make site`
// writes today's date (UTC) and the new fingerprint. A build that changes no word changes no date.
//
//   node tools/page-dates.mjs           write
//   node tools/page-dates.mjs --check   exit 1 if a part's words changed and its date did not
//
// WITNESS: --check first changes one word of each part in memory and must see it, and then a stamped value, which it
// must not take for a change.
import { readFileSync, writeFileSync, readdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const SITE = join(dirname(fileURLToPath(import.meta.url)), "..", "site");
const PART = /<!--dated:([a-z-]+)-->([\s\S]*?)<!--\/dated:\1-->/g;
const DATE = /<span data-updated="([0-9a-f]*)">(?:<span class="nw">)?([0-9-]+)(?:<\/span>)?<\/span>/;
const STAMPED = /<(\w+)([^>]*\sdata-stamp="[^"]*"[^>]*)>(?:<span class="nw">[^<]*<\/span>|[^<]*)<\/\1>/g;
const words = (part) => part.replace(DATE, "").replace(STAMPED, "").replace(/<[^>]+>/g, "").replace(/&nbsp;/g, " ").replace(/\s+/g, " ").trim();
const mark = (part) => createHash("sha256").update(words(part)).digest("hex").slice(0, 12);

const check = process.argv.includes("--check"), today = new Date().toISOString().slice(0, 10);
let parts = 0, stale = 0;
for (const f of readdirSync(SITE).filter((x) => x.endsWith(".html"))) {
  const src = readFileSync(join(SITE, f), "utf8");
  const out = src.replace(PART, (whole, name, part) => {
    parts++;
    const m = part.match(DATE);
    if (!m) { console.error(`✗ ${f}: the part "${name}" has no date to set`); process.exit(1); }
    if (check) {
      const word = part.replace(/([a-z]{4,})(?=[^<>]*<\/p>|[^<>]*<\/span>)/, "$1x"), stamp = part.replace(STAMPED, (t) => t.replace(/>([^<]+)</, ">9<"));
      if (mark(word) === mark(part)) { console.error(`✗ ${f}: a changed word in "${name}" would not be seen`); process.exit(1); }
      if (mark(stamp) !== mark(part)) { console.error(`✗ ${f}: a value stamped from the record would count as a change in "${name}"`); process.exit(1); }
    }
    if (m[1] === mark(part)) return whole;
    stale++;
    if (check) console.error(`✗ ${f}: the words of "${name}" changed after ${m[2]}, and its date did not`);
    return whole.replace(DATE, `<span data-updated="${mark(part)}"><span class="nw">${today}</span></span>`);
  });
  if (!check && out !== src) writeFileSync(join(SITE, f), out);
}
if (!parts) { console.error("✗ page-dates: no page marks a dated part"); process.exit(1); }
if (check && stale) { console.error("run `node tools/page-dates.mjs` (make site does)"); process.exit(1); }
console.log(`page-dates: ${parts} dated part(s), ${check ? "each date belongs to the words under it" : `${stale} date(s) set`}`);

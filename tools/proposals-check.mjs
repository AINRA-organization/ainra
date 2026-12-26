#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// make proposals-check — the register of AINRA Change Proposals is well formed (D-114, ACP-0001).
//
// It checks form, never merit: the people who keep the register are clerks, not judges. Each file in docs/proposals/
// named ACP-NNNN-*.md carries a header block with Number (matching its file name), Title, Kind (process, soft, hard,
// release), Status (Draft, Open, Accepted, Rejected, Withdrawn, Active), Created (YYYY-MM-DD), Author and Decision;
// numbers run from 0001 without gaps or repeats; an Accepted or Active proposal names its decision record (D-nnn), and
// that record exists in docs/DECISIONS.md; and docs/proposals/README.md lists every proposal with its status. An Open
// proposal says until when it can be commented on, and that is at least 14 days after the day it was published
// (docs/CHANGE-PROPOSALS.md).
//
//   node tools/proposals-check.mjs             check the register
//   node tools/proposals-check.mjs --negative  plant each fault in a copy and show it is refused by name
//   node tools/proposals-check.mjs --open ACP-NNNN [YYYY-MM-DD]
//       enter both dates of an Open proposal in its header, on the day it is published on main: that day (today when
//       none is given) and the day 14 days later. The news entry that covers the proposal gets that day too, and the
//       news page, the feed and the search index are drawn again. Run again with another day, it enters that one.
//
// WITNESS: --negative plants, one at a time, a number that does not match its file, an unknown status, an Active
// proposal with no decision record, a gap in the numbering, a proposal the README does not list, an Open proposal
// without its dates and one that closes after 13 days; each must be refused by name, and the real register must pass.
// If any planted fault passes, this gate goes red.
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const DIR = join(ROOT, "docs/proposals");
const KINDS = new Set(["process", "soft", "hard", "release"]);
const STATUSES = new Set(["Draft", "Open", "Accepted", "Rejected", "Withdrawn", "Active"]);
const OPEN_DAYS = 14;
const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const day = (iso) => { const t = Date.parse(`${iso}T00:00:00Z`); return Number.isNaN(t) || new Date(t).toISOString().slice(0, 10) !== iso ? NaN : t / 86400000; };
const isoOf = (d) => new Date(d * 86400000).toISOString().slice(0, 10);
const datesLine = (opened) => {
  const [y, m, d] = opened.split("-").map(Number);
  return `(none yet; comments until ${isoOf(day(opened) + OPEN_DAYS)}, ${OPEN_DAYS} days from its publication on ${d} ${MONTHS[m - 1]} ${y})`;
};

export function check({ files, readme, decisions }) {
  const errors = [];
  const seen = [];
  for (const [name, text] of Object.entries(files)) {
    const m = name.match(/^ACP-(\d{4})-[a-z0-9-]+\.md$/);
    if (!m) { errors.push(`${name}: not named ACP-NNNN-short-name.md`); continue; }
    const field = (k) => (text.match(new RegExp(`^${k}:\\s*(.+)$`, "m")) || [])[1]?.trim();
    const number = field("Number"), status = field("Status"), kind = field("Kind"), created = field("Created");
    if (number !== `ACP-${m[1]}`) errors.push(`${name}: Number is ${number ?? "missing"}, the file says ACP-${m[1]}`);
    for (const k of ["Title", "Author", "Decision"]) if (!field(k)) errors.push(`${name}: no ${k}`);
    if (!KINDS.has(kind)) errors.push(`${name}: Kind ${kind ?? "missing"} is not one of ${[...KINDS].join(", ")}`);
    if (!STATUSES.has(status)) errors.push(`${name}: Status ${status ?? "missing"} is not one of ${[...STATUSES].join(", ")}`);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(created ?? "")) errors.push(`${name}: Created is not YYYY-MM-DD`);
    if (status === "Accepted" || status === "Active") {
      const d = (field("Decision") ?? "").match(/D-\d{3}/);
      if (!d) errors.push(`${name}: ${status} without a decision record (Decision: D-nnn)`);
      else if (!decisions.includes(`## ${d[0]} `)) errors.push(`${name}: ${d[0]} is not in docs/DECISIONS.md`);
    }
    if (status === "Open") {
      const decision = field("Decision") ?? "";
      const until = (decision.match(/comments until (\d{4}-\d{2}-\d{2})/) || [])[1];
      const p = decision.match(/publication on (\d{1,2}) ([A-Z][a-z]+) (\d{4})/);
      const from = p ? `${p[3]}-${String(MONTHS.indexOf(p[2]) + 1).padStart(2, "0")}-${p[1].padStart(2, "0")}` : created;
      if (!until) errors.push(`${name}: Open, and its header does not say until when. On the day it is published: node tools/proposals-check.mjs --open ACP-${m[1]}`);
      else if (!(day(until) - day(from) >= OPEN_DAYS)) errors.push(`${name}: Open from ${from} until ${until}, which is not ${OPEN_DAYS} days`);
    }
    if (!readme.includes(`ACP-${m[1]}`) || !readme.includes(`| ${status} |`)) errors.push(`${name}: the README does not list it with its status`);
    seen.push(Number(m[1]));
  }
  seen.sort((a, b) => a - b);
  seen.forEach((n, i) => { if (n !== i + 1) errors.push(`numbers must run 0001, 0002, … without gaps or repeats (found ${String(n).padStart(4, "0")} at place ${i + 1})`); });
  return errors;
}

function real() {
  const files = {};
  for (const f of readdirSync(DIR)) if (f.startsWith("ACP-")) files[f] = readFileSync(join(DIR, f), "utf8");
  return { files, readme: readFileSync(join(DIR, "README.md"), "utf8"), decisions: readFileSync(join(ROOT, "docs/DECISIONS.md"), "utf8") };
}

const openAt = process.argv.indexOf("--open");
if (openAt > 0) {
  const [acp, given] = process.argv.slice(openAt + 1);
  const now = new Date(), today = [now.getFullYear(), now.getMonth() + 1, now.getDate()].map((n) => String(n).padStart(2, "0")).join("-");
  const opened = given ?? today;
  const die = (why) => { console.error(`  ✗ ${why}`); process.exit(2); };
  if (!/^ACP-\d{4}$/.test(acp ?? "") || Number.isNaN(day(opened))) die("usage: node tools/proposals-check.mjs --open ACP-NNNN [YYYY-MM-DD]");
  const name = readdirSync(DIR).find((f) => f.startsWith(`${acp}-`));
  if (!name) die(`${acp} is not in docs/proposals/`);
  const text = readFileSync(join(DIR, name), "utf8");
  if (!/^Status:\s*Open$/m.test(text)) die(`${name} is not Open. Set its status there and in docs/proposals/README.md first.`);
  writeFileSync(join(DIR, name), text.replace(/^Decision:.*$/m, () => `Decision: ${datesLine(opened)}`));
  console.log(`docs/proposals/${name}\n  Decision: ${datesLine(opened)}`);
  const path = join(ROOT, "site/news.json"), news = JSON.parse(readFileSync(path, "utf8"));
  const told = news.entries.filter((e) => e.covers?.proposals?.includes(acp));
  for (const e of told) e.date = opened;
  if (told.length) {
    news.entries.sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : 0)); // newest first; one day keeps its order
    writeFileSync(path, JSON.stringify(news, null, 2) + "\n");
    (await import("./news.mjs")).draw(news);
    for (const tool of ["search-index.mjs", "nobreak.mjs"]) execFileSync("node", [join(ROOT, "tools", tool)], { stdio: ["ignore", "ignore", "inherit"] });
    console.log(`site/news.json, news.html, news.xml, search-index.json\n  dated ${opened}: ${told.map((e) => e.title).join(" / ")}`);
  }
}

const r = real();
if (process.argv.includes("--negative")) {
  const plant = (what, edit) => {
    const c = structuredClone(r); edit(c);
    const e = check(c);
    console.log(`  ${e.length ? "ok  caught" : "✗   MISSED"} ${what}${e.length ? ` — ${e[0]}` : ""}`);
    return e.length > 0;
  };
  const first = Object.keys(r.files).sort()[0];
  const results = [
    plant("a number that does not match its file", (c) => { c.files[first] = c.files[first].replace(/^Number:.*$/m, "Number:   ACP-0099"); }),
    plant("an unknown status", (c) => { c.files[first] = c.files[first].replace(/^Status:.*$/m, "Status:   Passed"); }),
    plant("an Active proposal with no decision", (c) => { c.files[first] = c.files[first].replace(/^Decision:.*$/m, "Decision: none"); }),
    // Two past the last number, so that it is a gap however many proposals there are. It was ACP-0009 by name, which
    // stopped being a gap on the day ACP-0008 was written.
    plant("a gap in the numbers", (c) => {
      const gap = `ACP-${String(Object.keys(r.files).length + 2).padStart(4, "0")}`;
      c.files[`${gap}-gap.md`] = c.files[first].replace(/ACP-0001/g, gap); c.readme += `\n| ${gap} | x | process | Active |`;
    }),
    plant("a proposal the README does not list", (c) => { c.readme = c.readme.replace(/ACP-0002/g, "ACP-XXXX"); }),
    ...[["an Open proposal without its dates", "(none yet)"], ["an Open proposal that closes after 13 days", datesLine("2026-01-01").replace("2026-01-15", "2026-01-14")]].map(([what, line]) =>
      plant(what, (c) => {
        c.files[first] = c.files[first].replace(/^Status:.*$/m, "Status:   Open").replace(/^Decision:.*$/m, () => `Decision: ${line}`);
        c.readme += "\n| ACP-0001 | x | process | Open |";
      })),
  ];
  if (results.every(Boolean) && check(r).length === 0) { console.log("PROPOSALS-CHECK NEGATIVE OK — every planted fault refused, the real register left alone"); process.exit(0); }
  console.log("PROPOSALS-CHECK NEGATIVE FAILED"); process.exit(1);
}
const errors = check(r);
if (errors.length) { for (const e of errors) console.error(`  ✗ ${e}`); console.error("PROPOSALS-CHECK FAILED"); process.exit(1); }
console.log(`PROPOSALS-CHECK OK — ${Object.keys(r.files).length} proposal(s), numbered without gaps, each in the README with its status`);

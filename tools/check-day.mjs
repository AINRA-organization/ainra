// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// make site-check: the pages that check the published record say for which day, and today's clock is a real check.
//
// Until January 2027 the Verify page said that a passport of the record "is genuine and still counts". It had checked
// for the moment the record was made, four days before, and by the clock on the wall our own verifier refused the same
// files with `stale_status`. This holds what replaced that sentence. It runs the code of the pages themselves, with a
// stand-in for the document and with the clock set by this file, and presses their buttons:
//
//   Network   js/scan.mjs, whole
//   Verify    the module script of verify.html, whole, once with each of its two verifiers
//   World     js/world-data.mjs, where its button gets the answer and the words. The page itself draws with WebGL, so
//             of js/world.mjs only the lines that show them are read, as text
//
// Each page is asked at the record's own time, one hour later and four days later. The verdict has to be the record's,
// the record's, and a refusal; the words beside it have to name the day and say the same; one button leads back to the
// record's day. And both verifiers give one answer about every passport at all three times and now.
//
// WITNESS: `--drill` plants one fault at a time in a copy of the pages, each a thing that was once wrong or that a
// reader of this file found it blind to, and every one must be caught. A fault whose place is gone fails the drill too.
//
//   node tools/check-day.mjs           the check
//   node tools/check-day.mjs --drill   the witness
import { readFileSync, writeFileSync, mkdtempSync, mkdirSync, cpSync, symlinkSync, rmSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), ".."), SITE = join(ROOT, "site");
const REG = JSON.parse(readFileSync(join(SITE, "net/registry.json"), "utf8")), MADE = REG.generated_window.verified_at;
const HOUR = MADE + 3600, LATE = MADE + 4 * 86400, REAL = Date.now;
const all = REG.registrars.flatMap((R) => R.records.map(({ record }) => ({ R, r: record })));
const SUBJECTS = [all.find((x) => !x.r.revoked && !x.r.hops?.length), all.find((x) => !x.r.revoked && x.r.hops?.length), all.find((x) => x.r.revoked)].filter(Boolean);

// ---------- a document that remembers what was written into it, and nothing more ----------
class El {
  constructor() { Object.assign(this, { html: "", found: {}, on: {}, children: [], dataset: {}, style: {}, attrs: {}, textContent: "", value: "", className: "", hidden: false, disabled: false }); this.classList = { add() {}, remove() {}, toggle() {}, contains: () => false }; }
  set innerHTML(v) { this.html = String(v); this.found = {}; this.children = []; } get innerHTML() { return this.html; }
  get said() { return (this.html || this.textContent).replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim(); }
  // What the page does not hold, the stand-in does not invent: a class that is not in the markup, or an id the page lacks.
  has(s) { const c = s.match(/^\.([\w-]+)/), i = s.match(/^#([\w-]+)$/); if (c && this.html) return new RegExp(`class="[^"]*\\b${c[1]}(?![\\w-])`).test(this.html); return !(i && this.page) || new RegExp(`\\bid="${i[1]}"`).test(this.page); }
  querySelector(s) { return !this.has(s) ? null : (this.found[s] ??= Object.assign(new El(), /\[name="ainra-(contract|net)"\]/.test(s) ? { content: "net" } : {})); } querySelectorAll() { return []; }
  appendChild(c) { this.children.push(c); return c; } append(...c) { this.children.push(...c); }
  addEventListener(t, f) { (this.on[t] ??= []).push(f); } fire(t) { for (const f of this.on[t] ?? []) f({ target: this, preventDefault() {} }); return (this.on[t] ?? []).length; }
  setAttribute(k, v) { this.attrs[k] = v; } getAttribute(k) { return this.attrs[k] ?? null; }
  contains() { return false; } focus() {} scrollIntoView() {} getBoundingClientRect() { return { top: 100, bottom: 200 }; }
}
const until = async (ok, ms = 30000) => { const end = REAL() + ms; while (!ok()) { if (REAL() > end) return false; await new Promise((r) => setTimeout(r, 5)); } return true; };
const clock = (t) => { Date.now = t === null ? REAL : () => t * 1000; };
const LABEL = "Check with today’s clock", BACK = "Check for the day of the record";
// the one button with this id or class, as a visitor sees it: there once, not hidden, not switched off, with its words
function button(bad, where, html, mark, label, shownLater = false) {
  const all = [...html.matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/g)].filter((m) => mark.test(m[1]));
  if (all.length !== 1) { bad.push(`${where}: ${all.length} buttons for today's clock, and there must be one`); return false; }
  const words = all[0][2].replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim(); if (words !== label) bad.push(`${where}: the button says "${words}" and not "${label}"`);
  if (!shownLater && /\b(hidden|disabled)\b/.test(all[0][1])) bad.push(`${where}: the button for today's clock is hidden or switched off`);
  return true;
}
function stage(site, page) {
  const doc = new El(); doc.activeElement = null; doc.page = readFileSync(join(site, page), "utf8"); doc.createElement = () => new El();
  Object.assign(globalThis, { document: doc, location: { search: "", hostname: "page.test", href: pathToFileURL(join(site, page)).href }, matchMedia: () => ({ matches: true }), innerHeight: 900,
    requestAnimationFrame: (f) => setTimeout(f, 0),
    fetch: async (u) => { const f = fileURLToPath(new URL(u, location.href)); let b; try { b = readFileSync(f); } catch { return new Response("", { status: 404 }); } return new Response(b, { headers: { "content-type": f.endsWith(".wasm") ? "application/wasm" : "application/json" } }); } });
  return doc;
}

// ---------- what must stand beside a verdict ----------
const DAY = new Date(MADE * 1000).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
function judge(bad, where, x, asked, { valid, words }) {
  const want = asked === "late" ? false : !x.r.revoked, who = `${where}, ${x.r.sub.replace("ainra:", "")}`;
  const when = { made: "for the record's day", hour: "one hour after the record", late: "four days after the record" }[asked];
  if (valid !== want) bad.push(`${who}: ${valid ? "valid" : "refused"} ${when}, and it must be ${want ? "valid" : "refused"}`);
  if (asked === "made") { if (!words.includes(DAY)) bad.push(`${who}: the words beside the verdict do not name ${DAY}: "${words}"`); return; }
  if (!(want ? /^Valid today too\./ : /^Refused today[,.]/).test(words)) bad.push(`${who}: ${when} the page says "${words}"`);
  if (asked === "late" && !/ is 4 days old/.test(words)) bad.push(`${who}: ${when} the page does not say how old the list is: "${words}"`);
}

async function network(site, subjects) {
  const bad = [], doc = stage(site, "get.html"), $ = (s) => doc.querySelector(s); clock(MADE);
  await import(pathToFileURL(join(site, "js/scan.mjs")).href);
  if (!await until(() => $("#s-search").on.input && $("#s-rows").children.length)) return ["Network: the list of passports was not drawn"];
  for (const x of subjects) {
    $("#s-search").value = x.r.sub; $("#s-search").fire("input");
    const [row, detail] = $("#s-rows").children[0].children, read = async () => { await until(() => /s-verd (ok|no)/.test(detail.html)); return { valid: /s-verd ok/.test(detail.html), words: (detail.html.match(/<p class="s-day">([^<]*)</) || [])[1] ?? "" }; };
    row.querySelector(".s-verify").fire("click"); judge(bad, "Network", x, "made", await read());
    if (!button(bad, "Network", detail.html, /\bs-today\b/, LABEL)) return bad;
    for (const [asked, t] of [["hour", HOUR], ["late", LATE]]) {
      clock(t); if (!detail.querySelector(".s-today").fire("click")) bad.push("Network: the button for today's clock does nothing");
      judge(bad, "Network", x, asked, await read());
      if (!button(bad, "Network", detail.html, /\bs-today\b/, BACK)) return bad;
      detail.querySelector(".s-today").fire("click"); judge(bad, "Network, back to the record", x, "made", await read());
    }
  }
  return bad;
}

async function verify(site, subjects, engine) {
  const bad = [], html = readFileSync(join(site, "verify.html"), "utf8"), name = `Verify (${engine})`;
  const script = [...html.matchAll(/<script type="module">([\s\S]*?)<\/script>/g)].map((m) => m[1]).find((s) => s.includes("loadEngine"));
  if (!script) return ["Verify: its script was not found"];
  if (!button(bad, "Verify", html, /id="todayBtn"/, LABEL)) return bad;
  const file = join(site, `check-day-${engine}.mjs`); writeFileSync(file, engine === "js" ? script.replace("./assets/wasm/ainra_wasm.js", "./assets/none.js") : script);
  const doc = stage(site, "verify.html"), $ = (s) => doc.querySelector(s); clock(MADE);
  await import(pathToFileURL(file).href);
  const read = async () => { await until(() => /^(VALID|INVALID|ERROR)$/.test($("#big").textContent)); return { valid: $("#big").textContent === "VALID", words: $("#day").hidden ? "" : $("#day").said }; };
  if (!await until(() => $("#todayBtn").on.click || $("#resetBtn").on.click)) return [...bad, `${name}: the page did not start`];
  await read();
  if (!$("#prov").html.includes(engine === "js" ? "@ainra/sdk" : "ainra-core")) bad.push(`${name}: another verifier answered`);
  for (const x of subjects) {
    clock(MADE); $("#pick").value = x.r.sub; $("#pick").fire("change"); judge(bad, name, x, "made", await read());
    for (const [asked, t] of [["hour", HOUR], ["late", LATE]]) {
      clock(t); if (!$("#todayBtn").fire("click")) bad.push(`${name}: the button for today's clock does nothing`); judge(bad, name, x, asked, await read());
      $("#verifyBtn").fire("click"); judge(bad, `${name}, back to the record`, x, "made", await read());
    }
  }
  return bad;
}

async function world(site, subjects) {
  const bad = []; stage(site, "world.html"); clock(MADE);
  const d = await import(pathToFileURL(join(site, "js/world-data.mjs")).href), w = await import(pathToFileURL(join(site, "js/check-day.mjs")).href);
  const R = await d.loadRecord("net", () => {}), text = readFileSync(join(site, "js/world.mjs"), "utf8");
  for (const x of subjects) {
    const list = R.lists[x.R.registrar].list; judge(bad, "World", x, "made", { valid: d.runCheck(R, x.r, list).ok, words: w.recordDay(R.now, R.registry.clock === "wall", !x.r.revoked) });
    for (const [asked, t] of [["hour", HOUR], ["late", LATE]]) { clock(t); const a = d.checkToday(R, x.r, list, w.nowSeconds()); judge(bad, "World", x, asked, { valid: a.res.ok, words: a.words }); }
  }
  for (const [line, what] of [
    ["const { res, words } = checkToday(R, sel.rec, W.byId[sel.reg].list, nowSeconds());", "its button does not ask with today's clock"],
    ['$("#shToday").addEventListener("click", () => {', "its button does nothing"],
    ['$("#shToday").hidden = !pp;', "its button is not shown for a passport"],
    ['d.lastChild.textContent = words;', "its button does not show what the check said"],
    ['d.className = `verdict${res.ok ? "" : " no"}`;', "its button does not show a refusal as one"],
    ['`Valid. ${recordDay(R.now, R.registry.clock === "wall", true)}`', "the verdict does not name the day of the record"],
  ]) if (!text.includes(line)) bad.push(`World: ${what} (js/world.mjs has no line \`${line}\`)`);
  button(bad, "World", readFileSync(join(site, "world.html"), "utf8"), /id="shToday"/, LABEL, true);
  return bad;
}

// both verifiers the Verify page can load, on every passport of the record
async function engines() {
  const { conformance } = await import(pathToFileURL(join(SITE, "vendor/ainra-sdk.js")).href), wasm = await import(pathToFileURL(join(SITE, "assets/wasm/ainra_wasm.js")).href);
  await wasm.default({ module_or_path: readFileSync(join(SITE, "assets/wasm/ainra_wasm_bg.wasm")) });
  const bad = [], now = Math.floor(REAL() / 1000); let today = 0;
  for (const { R, r } of all) for (const t of [MADE, HOUR, LATE, now]) {
    const p = { claims: Buffer.from(r.claims, "utf8").toString("base64url"), issuer_sig: { ed25519: r.issuer_sig_ed25519, mldsa65: r.issuer_sig_mldsa65 }, now: t, chain_keys: r.chain_keys, hop_proofs: r.hop_proofs,
      status_list: R.status_list.status_list_b64, status_len: R.status_list.bit_len, status_issued_at: R.status_list.issued_at, freshness: "F3", checkpoint: { origin: r.log_origin, size: r.checkpoint_size, root: r.checkpoint_root },
      checkpoint_sig: r.checkpoint_sig, leaf_index: r.leaf_index, inclusion_proof: r.inclusion_proof, mandate_revocations: [], revoked_delegates: [], ...(r.chain_parties?.length ? { chain_parties: r.chain_parties } : {}) };
    const anchors = { [R.registrar]: R.accreditation }, a = conformance.runVector({ name: r.sub, expect: {}, anchors, presentation: { ...p, audience: "" } }), b = JSON.parse(wasm.verify_aud(JSON.stringify(p), JSON.stringify(anchors), t, ""));
    const js = a.verdict === "valid" ? "valid" : a.reason, core = b.status === "valid" ? "valid" : b.reason, old = t - R.status_list.issued_at > 86400;
    const want = old ? "stale_status" : r.revoked ? "revoked" : "valid";
    if (js !== core) bad.push(`${r.sub}: the two verifiers differ (${js}, ${core})`);
    if (t !== now && js !== want) bad.push(`${r.sub}: ${js}, and it must be ${want}`);
    if (t === now && js === "valid") { today++; if (old) bad.push(`${r.sub}: valid by this machine's clock on a list older than 24 hours`); }
  }
  return { bad, today };
}

// ---------- the faults of the drill: file, what stands there, what is put in its place ----------
const FAULTS = [
  ["Network gives the verifier the record's time", "js/scan.mjs", "    wire.presentation = at(wire.presentation, now);\n", ""],
  ["Network's button asks for the same day again", "js/scan.mjs", "verifyRow(rec, R, detail, !today)", "verifyRow(rec, R, detail)"],
  ["Network's words are told that it is valid", "js/scan.mjs", "todayWords({ valid: ok,", "todayWords({ valid: true,"],
  ["Network names no day", "js/scan.mjs", 'recordDay(NOW, REG.clock === "wall", ok)', '""'],
  ["World's words are told that it is valid", "js/world-data.mjs", "todayWords({ valid: res.ok,", "todayWords({ valid: true,"],
  ["World asks at the record's time", "js/world-data.mjs", "runCheck(R, rec, list, { now, verifier: R.dayVerifier() })", "runCheck(R, rec, list, { verifier: R.dayVerifier() })"],
  ["World's button asks at the record's time", "js/world.mjs", "W.byId[sel.reg].list, nowSeconds())", "W.byId[sel.reg].list, R.now)"],
  ["the clock of the device is a constant", "js/check-day.mjs", "export const nowSeconds = () => Math.floor(Date.now() / 1000);", `export const nowSeconds = () => ${MADE};`],
  ["the same, a constant four days on", "js/check-day.mjs", "export const nowSeconds = () => Math.floor(Date.now() / 1000);", `export const nowSeconds = () => ${LATE};`],
  ["the presentation keeps the record's time", "js/check-day.mjs", "({ ...presentation, now })", "({ ...presentation })"],
  ["the words say refused whatever the check said", "js/check-day.mjs", "  if (valid) return `Valid today too.", "  if (valid) return `Refused today. It is 4 days old."],
  ["Network has no button", "js/scan.mjs", /<button class="btn btn-ghost s-today"[^\n]*<\/button>/, ""],
  ["Network's button has other words", "js/scan.mjs", '"Check with today’s clock"}</button>', '"Check again"}</button>'],
  ["Network's button is hidden", "js/scan.mjs", 'class="btn btn-ghost s-today"', 'hidden class="btn btn-ghost s-today"'],
  ["Verify has no button", "verify.html", /<button[^>]*id="todayBtn"[^\n]*<\/button>/, ""],
  ["Verify's button has other words", "verify.html", ">Check with today’s clock</button>", ">Check again</button>"],
  ["Verify has no place for the words", "verify.html", /<p class="v-day" id="day" hidden><\/p>/, "", "breaks"],
  ["World has no button", "world.html", /<button[^>]*id="shToday"[^\n]*<\/button>/, ""],
  ["World's button has other words", "world.html", ">Check with today’s clock</button>", ">Check again</button>"],
  ["World's button stays hidden", "js/world.mjs", '$("#shToday").hidden = !pp; ', ""],
  ["Verify's button asks for the record's day", "verify.html", '$("#todayBtn").addEventListener("click",()=>{verify(true);', '$("#todayBtn").addEventListener("click",()=>{verify();'],
  ["Verify gives the verifier the record's time", "verify.html", "ENGINE.verify(at(wire.presentation, now), wire.anchors, now, AUD)", "ENGINE.verify(wire.presentation, wire.anchors, NOW, AUD)"],
  ["Verify's second verifier gets the record's time", "verify.html", "presentation:{...at(pres,now),audience:aud}", "presentation:{...pres,now:NOW,audience:aud}"],
  ["Verify's words are told that it is valid", "verify.html", "todayWords({valid:ok,", "todayWords({valid:true,"],
  ["Verify names no day", "verify.html", 'recordDay(NOW, REG.clock==="wall", ok)', '""'],
];
const work = mkdtempSync(join(tmpdir(), "check-day-")), TAKEN = join(work, "as-it-was"); let copies = 0;
mkdirSync(TAKEN);                                             // the pages are read once, so a tree that changes meanwhile changes nothing here
cpSync(join(SITE, "js"), join(TAKEN, "js"), { recursive: true });
for (const f of ["verify.html", "world.html", "get.html"]) cpSync(join(SITE, f), join(TAKEN, f));
function copy(fault) {                                        // a copy for each run, so that each run loads the code anew
  const site = join(work, String(++copies)); mkdirSync(site);
  cpSync(TAKEN, site, { recursive: true });
  for (const d of ["net", "vendor", "assets"]) symlinkSync(join(SITE, d), join(site, d));
  if (fault) { const [, f, was, now] = fault, t = readFileSync(join(site, f), "utf8"); if (t.split(was).length !== 2 || !t.includes(typeof was === "string" ? was : t.match(was)[0])) return null; writeFileSync(join(site, f), t.replace(was, () => now)); }
  return site;
}
const broke = []; process.on("uncaughtException", (e) => broke.push(`a page broke: ${e.message}`)); process.on("unhandledRejection", (e) => broke.push(`a page broke: ${e?.message ?? e}`));
const pages = async (site, subjects, first = false) => { const bad = []; for (const f of [() => network(site, subjects), () => verify(site, subjects, "wasm"), () => verify(site, subjects, "js"), () => world(site, subjects)]) { try { bad.push(...await f()); } catch (e) { bad.push(`a page broke: ${e.message}`); } finally { clock(null); } bad.push(...broke.splice(0)); if (first && bad.length) break; } return bad; };

let failed = 0;
try {
  if (SUBJECTS.length < 2 || !SUBJECTS.some((x) => x.r.revoked)) { console.error("  ✗ the record needs a passport in service and a revoked one, or this check could show nothing"); failed = 1; }
  else if (process.argv.includes("--drill")) {
    const few = [SUBJECTS[0], SUBJECTS.at(-1)], clean = await pages(copy(null), few);
    if (clean.length) { failed++; console.error(`  ✗ the pages fail without a fault: ${clean[0]}`); }
    for (const f of FAULTS) {
      const site = copy(f); if (!site) { failed++; console.error(`  MISSED  ${f[0]}: its place in ${f[1]} is gone, so write the fault anew`); continue; }
      const bad = await pages(site, few, true), broken = !f[4] && /^a page broke/.test(bad[0] ?? "");   // a page that only falls over shows nothing
      if (!bad.length || broken) failed++;
      console.log(`  ${!bad.length ? "MISSED" : broken ? "BROKEN" : "caught"}  ${f[0]}${bad.length ? ` (${bad[0].slice(0, 110)})` : ""}`);
    }
    console.log(failed ? "CHECK-DAY DRILL FAILED" : `CHECK-DAY DRILL OK: ${FAULTS.length} planted faults, each caught; the pages as they are pass`);
  } else {
    const e = await engines(), bad = [...e.bad, ...await pages(copy(null), SUBJECTS)];
    for (const m of bad) console.error(`  ✗ ${m}`);
    if (bad.length) { failed = 1; console.error("CHECK-DAY FAILED: a page would say more about the record than the check does."); }
    else console.log(`check-day: ${all.length} passports with both verifiers, and ${SUBJECTS.length} on Verify, Network and World: valid or revoked for ${DAY} as the record says, refused four days later; by this machine's clock ${e.today} are valid`);
  }
} finally { rmSync(work, { recursive: true, force: true }); }
process.exit(failed ? 1 : 0);

// SPDX-License-Identifier: Apache-2.0 OR MIT
// Switch an agent off, and watch a gate refuse it. One file, on your own machine:
//
//   make switch-off                  (builds what it needs, then runs this)
//   node examples/switch-off.mjs     (if the registrar, accredit and the edge WASM are already built)
//
// What happens, in order:
//   1. a registrar starts on 127.0.0.1, with a throwaway TEST root made here and now (it is not the real root);
//   2. it issues a passport for a placeholder agent;
//   3. a gate checks it. The gate is @ainra/edge (ainra-core compiled to WebAssembly) and it holds only what is public:
//      the signed directory and the two root keys. It never reads the registrar's files;
//   4. the registrar revokes the passport (one signed bit in its status list);
//   5. the gate checks again, as each new copy is fetched, until it refuses. The time between the revoke and the
//      refusal is measured on your clock and printed;
//   6. the copy the agent fetched BEFORE the switch-off is shown to the gate again, to say plainly how long a stale
//      copy still works.
//
// Nothing leaves this machine: every socket is loopback, nothing is sent anywhere, and the temporary registrar is
// deleted when the run ends. Exit 0 only if the passport was accepted before the revoke and refused as `revoked`
// after it; anything else exits 1 and says why.
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, existsSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { initAinra, createAinraEdgeGate, PRIME_PATH } from "../packages/edge/src/index.mjs"; // published: "@ainra/edge"

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const BIN = (n) => join(ROOT, "target/release", n);
const WASM = join(ROOT, "packages/edge/wasm/ainra_wasm_bg.wasm");
const AUDIENCE = "https://gate.example";
const bold = (s) => `\x1b[1m${s}\x1b[0m`, dim = (s) => `\x1b[2m${s}\x1b[0m`;
const grn = (s) => `\x1b[32m${s}\x1b[0m`, red = (s) => `\x1b[31m${s}\x1b[0m`;
const fail = (why) => { console.error(red(`\nFAILED: ${why}`)); process.exitCode = 1; throw new Error(why); };

for (const [what, path] of [["registrar-box", BIN("registrar-box")], ["accredit", BIN("accredit")], ["edge WASM", WASM]]) {
  if (!existsSync(path)) {
    console.error(`missing ${what} (${path}). Run \`make switch-off\`, which builds it first.`);
    process.exit(2);
  }
}

const freePort = () => new Promise((res, rej) => {
  const s = createServer().once("error", rej).listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => res(port)); });
});

const WORK = mkdtempSync(join(tmpdir(), "ainra-switch-off-"));
const PORT = await freePort();
const URL_ = `http://127.0.0.1:${PORT}`;
// Writes with no token are allowed only because this registrar listens on loopback and lives for one run.
const box = spawn(BIN("registrar-box"), [`127.0.0.1:${PORT}`, "registrar-07", join(WORK, "rb")], {
  env: { ...process.env, AINRA_OPEN_WRITES: "1" }, stdio: ["ignore", "ignore", "pipe"],
});
let boxErr = "";
box.stderr.on("data", (d) => { boxErr += d; });
const cleanup = () => { try { box.kill(); } catch { /* already gone */ } rmSync(WORK, { recursive: true, force: true }); };
process.on("exit", cleanup);
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => { cleanup(); process.exit(130); }); // Ctrl-C leaves nothing

const get = async (path) => { const r = await fetch(URL_ + path); if (!r.ok) fail(`GET ${path} → ${r.status}`); return r.json(); };
const post = async (path, body) => {
  const r = await fetch(URL_ + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  if (!r.ok) fail(`POST ${path} → ${r.status} ${await r.text()}`);
  return r.json();
};

try {
  console.log();
  console.log(bold("AINRA: switch an agent off, and watch a gate refuse it"));
  console.log(dim("  local only · a TEST root made for this run · nothing is sent anywhere"));
  console.log();

  // 1. the registrar, and a directory signed by a throwaway test root
  for (let i = 0; i < 50; i++) {
    try { if ((await fetch(URL_ + "/accreditation")).ok) break; } catch { /* not up yet */ }
    if (box.exitCode !== null) fail(`the registrar did not start: ${boxErr.trim().split("\n").pop()}`);
    await new Promise((r) => setTimeout(r, 100));
  }
  const acc = await get("/accreditation");
  const accFile = join(WORK, "accreditation.json");
  writeFileSync(accFile, JSON.stringify(acc));
  // The root: 32 fresh random bytes for this run only (without a seed file, accredit uses a PUBLIC fixed seed that
  // anyone can recompute). It is still a TEST root: one process holds all of it, where a real ceremony splits it.
  const seedFile = join(WORK, "root.seed");
  writeFileSync(seedFile, randomBytes(32), { mode: 0o600 });
  execFileSync(BIN("accredit"), [WORK, accFile], { // writes directory.json + roots.json
    env: { ...process.env, AINRA_ROOT_SEED_FILE: seedFile }, stdio: ["ignore", "ignore", "pipe"] });
  const directory = readFileSync(join(WORK, "directory.json"), "utf8");
  const roots = readFileSync(join(WORK, "roots.json"), "utf8");
  console.log(`1. a registrar is running on ${URL_}, accredited under a test root made just now`);

  // 2. a passport for a placeholder agent
  const sub = "ainra:registrar-07:acme:assistant@1.0.0";
  await post("/issue", { operator: "acme", lineage: "assistant", version: "1.0.0", tier: "L1", auth_class: "A2",
    principal_proof: "0011223344556677", capabilities: ["read:data"], scope_ceiling: ["read:data"], hops: [] });
  console.log(`2. issued ${bold(sub)}`);

  // 3. the gate: public inputs only. A copy of the passport is fetched and offered to it as an agent would offer it:
  //    the bundle (passport + the registrar's signed status list) plus the registrar's 30-second signed head.
  await initAinra(readFileSync(WASM));
  const gate = await createAinraEdgeGate({ directory, roots, audience: AUDIENCE });
  const fetchCopy = async () => {
    const bundle = await get(`/present?sub=${encodeURIComponent(sub)}`);
    return { ...bundle, fresh_head: await get("/fresh-head") };
  };
  const check = async (g, bundle) => {
    const r = await g(new Request(AUDIENCE + PRIME_PATH, { method: "POST", body: JSON.stringify(bundle) }));
    return r.response.status === 201 ? { ok: true } : { ok: false, reason: r.reason };
  };
  // A second gate, the same but with currency on (D-021): it also requires the fresh head and remembers the newest.
  const strict = await createAinraEdgeGate({ directory, roots, audience: AUDIENCE, currency: true });
  const before = await fetchCopy();
  const first = await check(gate, before);
  if (!first.ok) fail(`the gate refused a fresh passport (${first.reason}); nothing below would mean anything`);
  const firstStrict = await check(strict, before);
  if (!firstStrict.ok) fail(`the currency gate refused a fresh passport (${firstStrict.reason})`);
  console.log(`3. the gate checks it: ${grn("ACCEPTED")}  ${dim("(signatures, log inclusion and the status bit, all local)")}`);

  // 4. switch it off, and 5. time the refusal
  const t0 = process.hrtime.bigint();
  await post("/revoke", { sub });
  const tRevoked = process.hrtime.bigint();
  console.log(`4. the registrar revoked it ${dim(`(${(Number(tRevoked - t0) / 1e6).toFixed(1)} ms to sign and publish)`)}`);
  let after = null, tries = 0;
  const deadline = Date.now() + 60_000;
  while (Date.now() < deadline) {
    tries++;
    const copy = await fetchCopy();
    const r = await check(gate, copy);
    if (!r.ok) { after = r; await check(strict, copy); break; } // the currency gate sees the newer head too
    await new Promise((res) => setTimeout(res, 20));
  }
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  if (!after) fail("the gate still accepted the passport 60 s after the revoke");
  if (after.reason !== "revoked") fail(`the gate refused, but for ${after.reason}, not revoked`);
  console.log(`5. the gate checks the next copy: ${red("REFUSED · revoked")}`);
  console.log(`   ${bold(`${ms.toFixed(1)} ms`)} from the revoke to the refusal, measured here ${dim(`(${tries} check${tries > 1 ? "s" : ""})`)}`);

  // 6. honesty: the copy the agent fetched BEFORE the revoke. Each line below is checked, not asserted.
  console.log("6. the copy the agent kept from before the revoke:");
  const stale = await check(gate, before);
  if (!stale.ok) fail(`inside its 5-minute window the stale copy was refused (${stale.reason}); expected it accepted`);
  console.log("   this gate, now:                  still ACCEPTED");
  // The same gate a moment past its freshness window (F2 = 300 s after the copy's status list was signed).
  const later = before.status_issued_at + 301;
  const lateGate = await createAinraEdgeGate({ directory, roots, audience: AUDIENCE, now: () => later });
  const late = await check(lateGate, before);
  if (late.ok || late.reason !== "stale_status") fail(`past the 5-minute window the stale copy gave ${late.ok ? "ACCEPTED" : late.reason}, not stale_status`);
  console.log(`   this gate, 5 minutes later:      ${red(`REFUSED · ${late.reason}`)}`);
  // Currency mode, judged only while the copy's 30-second head is young enough that age cannot be the reason.
  const headAge = Math.floor(Date.now() / 1000) - before.fresh_head.ts;
  if (headAge < 25) {
    const cur = await check(strict, before);
    if (cur.ok || cur.reason !== "stale_status")
      fail(`the currency gate, having seen the revocation, gave ${cur.ok ? "ACCEPTED" : cur.reason} for the old copy`);
    console.log(`   a gate with currency on, now:    ${red(`REFUSED · ${cur.reason}`)}`);
    // Control: a currency gate that never saw the newer head, at the same moment, still accepts the old copy. So the
    // refusal above comes from the head that gate remembered, not from the copy's age or shape.
    const blind = await createAinraEdgeGate({ directory, roots, audience: AUDIENCE, currency: true });
    const control = await check(blind, before);
    if (!control.ok) fail(`control: a currency gate that never saw the revocation refused the old copy (${control.reason})`);
    console.log(`   ${dim("control: one that never saw it:")}  ${dim("ACCEPTED (so the refusal above is the newer head)")}`);
  } else {
    console.log(`   a gate with currency on:         ${dim(`not shown: this run took ${headAge} s and the copy's 30-second`)}`);
    console.log(`                                    ${dim("head has aged out, so age alone would refuse it. Run again.")}`);
  }
  console.log(dim("   A copy carries its own signed status list, trusted for the gate's freshness window (F2: 5 minutes)."));
  console.log(dim("   Currency mode also requires the registrar's 30-second head and remembers the newest it has seen."));
  console.log();
  console.log(grn("✓ the passport was accepted, revoked, and refused, all on this machine"));
  console.log(dim("  Run it again, change it, break it. If it breaks, tell us how: github.com/AINRA-organization/ainra/issues"));
} catch (e) {
  if (!process.exitCode) { console.error(red(`\nFAILED: ${e.message ?? e}`)); process.exitCode = 1; }
} finally {
  cleanup();
}

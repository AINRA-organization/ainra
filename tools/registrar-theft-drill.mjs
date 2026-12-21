// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// make registrar-theft — every online key of a registrar is stolen (D-130), end to end on this machine.
//
//   1. a registrar starts on loopback and issues passports for two agents; a TEST root made for this run lists it;
//   2. everything on the registrar's disk is copied. Only then does the honest registrar revoke the first agent;
//   3. the thief starts the copy. It signs a clean status list, with the real key, and issues a passport of its own.
//      At all three gates the revoked agent is back: that is the gap while nobody has acted;
//   4. the root distrusts the registrar and pins its real log head (D-111). The thief's new passport is dead, and the
//      revoked agent, shown at the pinned head with the thief's clean list, is still back;
//   5. the root pins the last honest status list too (D-130). The clean list is refused, the revoked agent is revoked,
//      and the honest agent goes on working, a day later and with the registrar gone.
//
// WITNESS: steps 3 and 4 are the controls. The same bundles are accepted there and refused in step 5, and the one thing
// that changed is the directory the root signed.

import { execFileSync, spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import { createServer } from "node:net";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";
import { Verifier, canonicalize } from "../packages/sdk-ts/dist/index.js";
import { initAinra, createAinraEdgeGate } from "../packages/edge/src/index.mjs";

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const BIN = join(process.env.AINRA_BIN_DIR ?? join(ROOT, "target/release"), "registrar-box");
const WASM = join(ROOT, "packages/edge/wasm/ainra_wasm_bg.wasm");
for (const p of [BIN, WASM])
  if (!existsSync(p)) { console.error(`registrar-theft: missing ${p} — run \`make registrar-theft\`, which builds it`); process.exit(2); }
await initAinra(readFileSync(WASM));

const sdkRequire = createRequire(new URL("../packages/sdk-ts/package.json", import.meta.url));
const load = async (m) => import(pathToFileURL(sdkRequire.resolve(m)).href);
const { slh_dsa_sha2_128s: slh } = await load("@noble/post-quantum/slh-dsa");
const { ed25519 } = await load("@noble/curves/ed25519");

let bad = 0;
const check = (c, m, why) => { if (c) console.log(`  ok    ${m}`); else { bad = 1; console.error(`  ✗     ${m} — got ${why}`); } };
const b64u = (b) => Buffer.from(b).toString("base64url");
const bytes = (o) => new TextEncoder().encode(canonicalize(o));
const now = () => Math.floor(Date.now() / 1000);

const WORK = mkdtempSync(join(tmpdir(), "ainra-registrar-theft-"));
const procs = [];
process.on("exit", () => { for (const p of procs) p.kill(); rmSync(WORK, { recursive: true, force: true }); });
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => process.exit(130));
const freePort = () => new Promise((res, rej) => {
  const s = createServer().once("error", rej).listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => res(port)); });
});
async function registrar(folder) {
  const at = `127.0.0.1:${await freePort()}`;
  const proc = spawn(BIN, [at, "registrar-07", join(WORK, folder)], { env: { ...process.env, AINRA_OPEN_WRITES: "1" }, stdio: "ignore" });
  procs.push(proc);
  const j = async (path, body) => {
    const r = await fetch(`http://${at}${path}`, body && { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    if (!r.ok) throw new Error(`${path} → ${r.status} ${await r.text()}`);
    return r.json();
  };
  for (let i = 0; ; i++) { try { await j("/accreditation"); break; } catch (e) { if (i > 80) throw e; await sleep(100); } }
  return {
    get: j, kill: () => proc.kill(),
    issue: async (lineage) => (await j("/issue", { operator: "acme", lineage, version: "1.0.0", tier: "L1", auth_class: "A2",
      principal_proof: "0011223344556677", capabilities: ["read:data"], scope_ceiling: ["read:data"], hops: [] })).sub,
    revoke: (sub) => j("/revoke", { sub }),
    present: (sub) => j(`/present?sub=${encodeURIComponent(sub)}`),
  };
}

// The TEST root of this run: one Ed25519 key where the real root has nine shares, and one SLH-DSA key.
const rootEd = ed25519.utils.randomPrivateKey(), rootSlh = slh.keygen(randomBytes(48));
const roots = { root_ed25519: b64u(ed25519.getPublicKey(rootEd)), root_slh: b64u(rootSlh.publicKey) };
function signDirectory(epoch, entry) {
  const body = { epoch, issued_at: now(), entries: [entry], revoked_delegates: [] };
  const m = bytes(body);
  const framed = new Uint8Array(m.length + 2); framed.set(m, 2); // FIPS 205's external interface, empty context
  return { ...body, sig_root_ed25519: b64u(ed25519.sign(m, rootEd)), sig_root_slh: b64u(slh.sign(rootSlh.secretKey, framed)) };
}

const PY = `
import json, sys
from ainra import Verifier
q = json.load(sys.stdin)
v = Verifier.from_directory(q["directory"], q["roots"]["root_ed25519"], q["roots"]["root_slh"])
r = v.verify(q["bundle"], q["now"])
print("valid" if r.valid else r.reason)`;
/** One bundle at the three gates, each built from this signed directory. One word when they agree. */
async function gates(directory, bundle, at = now()) {
  const ts = Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh).verify(bundle, at);
  const gate = await createAinraEdgeGate({ directory, roots, audience: "https://shop.example", now: () => at });
  const edge = (await gate(new Request("https://shop.example/", { headers: { "x-ainra-passport": b64u(JSON.stringify(bundle)) } }))).event;
  const py = execFileSync("python3", ["-c", PY], { input: JSON.stringify({ directory, roots, bundle, now: at }), encoding: "utf8",
    env: { ...process.env, PYTHONPATH: join(ROOT, "packages/sdk-py") } }).trim();
  const all = [ts.reason ?? ts.verdict, edge.reason ?? edge.status, py];
  return new Set(all).size === 1 ? py : `node ${all[0]}, edge ${all[1]}, python ${all[2]}`;
}
const STATUS = ["status_uri", "status_list", "status_len", "status_issued_at", "status_sig_ed25519", "status_sig_mldsa65"];
const withList = (bundle, from) => ({ ...bundle, ...Object.fromEntries(STATUS.map((k) => [k, from[k]])) });

console.log("registrar-theft: every online key of a registrar is stolen (TEST root, loopback only)\n");
const honest = await registrar("honest");
const a = await honest.get("/accreditation");
const entry = { registrar: a.registrar, issuer_ed25519: a.issuer_key.ed25519, issuer_mldsa65: a.issuer_key.mldsa65,
  log_root_slh: a.log_root_key, status_ed25519: a.status_key.ed25519, status_mldsa65: a.status_key.mldsa65, status_uri: a.status_uri };
const first = signDirectory(1, entry);
const badAgent = await honest.issue("bad-agent"), goodAgent = await honest.issue("good-agent");
console.log("1. two agents, one honest registrar");
let got = await gates(first, await honest.present(badAgent));
check(got === "valid", "the first agent is accepted at the Node, edge and Python gates", got);

console.log("\n2. the disk is copied, then the first agent is revoked");
cpSync(join(WORK, "honest"), join(WORK, "stolen"), { recursive: true });
await honest.revoke(badAgent);
const lastBad = await honest.present(badAgent), lastGood = await honest.present(goodAgent);
got = await gates(first, lastBad);
check(got === "revoked", "the honest registrar's next list switches it off at all three", got);

console.log("\n3. the thief starts the copy, and nobody has acted yet");
const thief = await registrar("stolen");
const clean = await thief.present(badAgent);
const madeUp = await thief.present(await thief.issue("ghost"));
got = await gates(first, clean);
check(got === "valid", "THE GAP: with a clean list signed by the stolen key, the revoked agent is back at all three", got);
got = await gates(first, madeUp);
check(got === "valid", "THE GAP: a passport the thief made up is accepted at all three", got);

console.log("\n4. the root distrusts the registrar and pins its real log head (D-111)");
const cut = { ...entry, distrust_from_leaf: lastGood.checkpoint.size, distrust_root: lastGood.checkpoint.root };
const head = signDirectory(2, cut);
got = await gates(head, madeUp);
check(got === "registrar_distrusted", "the made-up passport is refused at all three", got);
const back = withList(lastBad, clean);
got = await gates(head, back);
check(got === "valid", "THE GAP D-130 CLOSES: the revoked agent, shown at the pinned head with the clean list, is still back", got);
got = await gates(head, lastBad);
check(got === "revoked", "the revoked agent with the honest list is revoked", got);
const keep = withList(lastGood, lastBad), later = now() + 86_400;
for (const [d, what] of [[first, "nobody has acted"], [head, "only the head is pinned"]]) {
  got = await gates(d, keep, later);
  check(got === "stale_status", `an honest agent a day later, with nothing newer signed, while ${what}: too old`, got);
}

console.log("\n5. the root pins the last honest status list too (D-130)");
const pin = b64u(createHash("sha256").update(bytes({ bit_len: lastBad.status_len, issued_at: lastBad.status_issued_at,
  status_list: lastBad.status_list, uri: lastBad.status_uri })).digest());
const list = signDirectory(3, { ...cut, distrust_status: pin });
got = await gates(list, back);
check(got === "registrar_distrusted", "the clean list is refused at all three, though the real key signed it", got);
got = await gates(list, lastBad);
check(got === "revoked", "the revoked agent is revoked at all three", got);
got = await gates(list, madeUp);
check(got === "registrar_distrusted", "the made-up passport stays refused", got);
honest.kill(); thief.kill();
got = await gates(list, keep, later);
check(got === "valid", "the honest agent still works a day later, with the registrar gone and its list a day old", got);

console.log(bad ? "\nregistrar-theft: FAILED" : "\nregistrar-theft: OK (three gates)");
process.exit(bad);

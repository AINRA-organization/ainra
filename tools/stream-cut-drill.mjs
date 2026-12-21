// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// make stream-cut — an answer still open when its agent is switched off (D-128), end to end on this machine.
//
//   1. a registrar starts on loopback under a TEST root made for this run, and issues passports for two agents, each
//      bound to a key the agent made itself;
//   2. each agent signs a request (RFC 9421) and gets an answer that never ends, from the Node gate and from the edge
//      gate, with `streams` on; the first agent also gets one from a gate without it;
//   3. the registrar revokes the first agent, once, while all the answers are open. Its answers must be DROPPED at both
//      gates, unfinished; the other agent's must go on; the gate without `streams` must show the gap;
//   4. the registrar is killed. The other agent's answers go on, until the last list it signed is too old.
//
// WITNESS: could this observe a failure? Yes. Step 3's gate without `streams` is the control: the same revoke, and it
// keeps talking. If the drop came from anything but the watch, the control would drop too.

import http from "node:http";
import { execFileSync, spawn } from "node:child_process";
import { createRequire } from "node:module";
import { createServer } from "node:net";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";
import {
  Verifier, canonicalize, mintInstanceCredential, proveInstancePossession, signPresentation, splitPresentation,
  PRESENTATION_HEADER, PRIME_PATH, POP_HEADER,
} from "../packages/sdk-ts/dist/index.js";
import { b64uEncode } from "../packages/sdk-ts/dist/crypto.js";
import { ainraGate, ainraPrime, createPresentationStore } from "../packages/middleware/dist/index.js";
import { initAinra, createAinraEdgeGate } from "../packages/edge/src/index.mjs";

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const BINS = process.env.AINRA_BIN_DIR ?? join(ROOT, "target/release");
const WASM = join(ROOT, "packages/edge/wasm/ainra_wasm_bg.wasm");
for (const p of [join(BINS, "registrar-box"), join(BINS, "accredit"), WASM])
  if (!existsSync(p)) { console.error(`stream-cut: missing ${p} — run \`make stream-cut\`, which builds it`); process.exit(2); }

const sdkRequire = createRequire(new URL("../packages/sdk-ts/package.json", import.meta.url));
const load = async (m) => import(pathToFileURL(sdkRequire.resolve(m)).href);
const { ml_dsa65 } = await load("@noble/post-quantum/ml-dsa");
const { ed25519 } = await load("@noble/curves/ed25519");

const AUD = "https://shop.example", EVERY = 1000;
let ahead = 0; // the gates' clock, moved in step 4 instead of waiting five minutes
const clock = () => Math.floor(Date.now() / 1000) + ahead;
let bad = 0;
const ok = (m) => console.log(`  ok    ${m}`);
const fail = (m) => { console.error(`  ✗     ${m}`); bad = 1; };
const check = (c, m, why = "") => (c ? ok(m) : fail(`${m}${why ? ` — ${why}` : ""}`));
const until = async (f, ms) => { const end = Date.now() + ms; while (!f()) { if (Date.now() > end) return false; await sleep(5); } return true; };

const freePort = () => new Promise((res, rej) => {
  const s = createServer().once("error", rej).listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => res(port)); });
});
const WORK = mkdtempSync(join(tmpdir(), "ainra-stream-cut-"));
const REG = `http://127.0.0.1:${await freePort()}`;
const box = spawn(join(BINS, "registrar-box"), [REG.slice(7), "registrar-07", join(WORK, "rb")], {
  env: { ...process.env, AINRA_OPEN_WRITES: "1" }, stdio: "ignore" });
process.on("exit", () => { box.kill(); rmSync(WORK, { recursive: true, force: true }); });
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => process.exit(130));

const j = async (url, init) => {
  const r = await fetch(url, init);
  if (!r.ok) throw new Error(`${url} → ${r.status} ${await r.text()}`);
  return r.json();
};
const post = (path, body) => j(REG + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
const wire = (s) => ({ ed25519: b64uEncode(s.ed25519), mldsa65: b64uEncode(s.mldsa65) });
function newKey() {
  const ed = ed25519.utils.randomPrivateKey(), ml = ml_dsa65.keygen(randomBytes(32));
  return { public: { ed25519: ed25519.getPublicKey(ed), mldsa65: ml.publicKey },
    sign: (m) => ({ ed25519: ed25519.sign(m, ed), mldsa65: ml_dsa65.sign(ml.secretKey, m) }) };
}

/** An agent as a stranger runs one: its own key, a passport bound to it, one running copy that signs its requests. */
async function newAgent(lineage) {
  const key = newKey(), holder = wire(key.public);
  const proof = new TextEncoder().encode(canonicalize({ holder, purpose: "ainra-holder-pop-v1", registrar: "registrar-07" }));
  const { sub } = await post("/issue", { operator: "acme", lineage, version: "1.0.0", tier: "L1", auth_class: "A2",
    principal_proof: "0011223344556677", capabilities: ["read:data"], scope_ceiling: ["read:data"], hops: [],
    holder_key: holder, holder_pop: wire(key.sign(proof)) });
  const bundle = await j(`${REG}/present?sub=${encodeURIComponent(sub)}`);
  const copy = newKey();
  const ic = await mintInstanceCredential({ passportClaimsB64: bundle.claims, instancePublic: copy.public, capabilities: ["read:data"],
    audience: AUD, now: clock(), lifetimeSecs: 900, iid: `i-${randomBytes(4).toString("hex")}`, controlSign: key.sign });
  const full = async () => {
    const pop = await proveInstancePossession({ audience: AUD, credential: ic, nonce: `p-${randomBytes(6).toString("hex")}`, now: clock(), instanceSign: copy.sign });
    return { ...bundle, instance: { sub: ic.sub, iid: ic.iid, ikey: wire(ic.ikey), nbf: ic.nbf, exp: ic.exp, capabilities: ic.capabilities,
      aud: ic.aud, passport_leaf: b64uEncode(ic.passportLeaf), sig: wire(ic.sig), pop: { aud: pop.aud, nonce: pop.nonce, ts: pop.ts, sig: wire(pop.sig) } } };
  };
  /** Send the bundle once, then sign one request and follow its answer for as long as it is open. */
  const follow = async (authority) => {
    const { ref } = await j(`http://${authority}${PRIME_PATH}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(await full()) });
    const { pop } = splitPresentation(await full());
    const headers = { [PRESENTATION_HEADER]: ref, [POP_HEADER]: Buffer.from(JSON.stringify(pop)).toString("base64url"), host: authority };
    Object.assign(headers, await signPresentation({ req: { method: "GET", authority, path: "/answer", headers }, keyid: ic.iid,
      nonce: `r-${randomBytes(6).toString("hex")}`, created: clock(), instanceSign: copy.sign }));
    return new Promise((resolve, reject) => {
      const [host, port] = authority.split(":");
      http.get({ host, port, path: "/answer", headers, agent: false }, (r) => {
        const got = { status: r.statusCode, reason: r.headers["x-ainra-reason"], bytes: 0, whole: false, droppedAt: 0 };
        r.on("data", (d) => { got.bytes += d.length; });
        r.on("end", () => { got.whole = r.complete; });
        r.on("error", () => { got.droppedAt = performance.now(); });
        resolve(got);
      }).on("error", reject);
    });
  };
  return { sub, follow };
}

const servers = [];
async function serve(handler) {
  const s = http.createServer(handler);
  await new Promise((r) => s.listen(0, "127.0.0.1", r));
  servers.push(s);
  return `127.0.0.1:${s.address().port}`;
}
const cuts = [];
const source = () => j(`${REG}/status-list`);

function nodeSite(verifier, name, streams) {
  const store = createPresentationStore(), seen = new Set();
  const gate = ainraGate(verifier, { now: clock, requireSignature: true, store, seenNonce: (n) => { const had = seen.has(n); seen.add(n); return had; },
    ...(streams ? { streams: { source, everyMs: EVERY, onCut: (r) => cuts.push([name, r]) } } : {}) });
  const prime = ainraPrime(verifier, { store, now: clock });
  return serve((req, res) => {
    res.status = (c) => { res.statusCode = c; return res; };
    res.json = (b) => { res.setHeader("content-type", "application/json"); res.end(JSON.stringify(b)); };
    if (req.method === "POST" && req.url === PRIME_PATH) {
      let raw = ""; req.on("data", (c) => { raw += c; });
      req.on("end", () => { req.body = JSON.parse(raw); prime(req, res); });
      return;
    }
    gate(req, res, () => { const t = setInterval(() => res.write("word\n"), 20); res.on("close", () => clearInterval(t)); });
  });
}

async function edgeSite(directory, roots, name) {
  await initAinra(readFileSync(WASM));
  const gate = await createAinraEdgeGate({ directory, roots, audience: AUD, now: clock, streams: { source, everyMs: EVERY, onCut: (r) => cuts.push([name, r]) } });
  return serve(async (req, res) => {
    try {
      const chunks = []; for await (const c of req) chunks.push(c);
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) if (!["host", "connection", "content-length", "transfer-encoding"].includes(k)) headers.append(k, v);
      const g = await gate(new Request(`http://${req.headers.host}${req.url}`, { method: req.method, headers, body: chunks.length ? Buffer.concat(chunks) : undefined }));
      let out = g.response;
      if (g.allow) {
        let t;
        out = g.hold(new Response(new ReadableStream({
          start(c) { t = setInterval(() => c.enqueue(new TextEncoder().encode("word\n")), 20); }, cancel() { clearInterval(t); } })));
      }
      res.writeHead(out.status, Object.fromEntries(out.headers));
      // An edge runtime resets the connection when the body errors; so does this.
      try { for await (const piece of out.body ?? []) res.write(piece); res.end(); } catch { res.destroy(); }
    } catch (e) { res.statusCode = 500; res.end(String(e)); }
  });
}

try {
  console.log("stream-cut: an answer still open when its agent is switched off (TEST root, loopback only)\n");
  let up = false;
  for (let i = 0; i < 80 && !up && box.exitCode === null; i++) up = await fetch(`${REG}/accreditation`).then((r) => r.ok, () => sleep(100, false));
  if (!up) throw new Error("the registrar did not start");
  const acc = join(WORK, "accreditation.json"), seed = join(WORK, "root.seed");
  writeFileSync(acc, JSON.stringify(await j(`${REG}/accreditation`)));
  writeFileSync(seed, randomBytes(32), { mode: 0o600 });
  execFileSync(join(BINS, "accredit"), [WORK, acc], { env: { ...process.env, AINRA_ROOT_SEED_FILE: seed }, stdio: "ignore" });
  const directory = JSON.parse(readFileSync(join(WORK, "directory.json"), "utf8")), roots = JSON.parse(readFileSync(join(WORK, "roots.json"), "utf8"));
  const verifier = Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh, "F2", false, AUD);
  if (!verifier) throw new Error("no verifier from the directory");

  const off = await newAgent("switched-off"), stays = await newAgent("stays");
  const node = await nodeSite(verifier, "node", true), plain = await nodeSite(verifier, "plain", false), edge = await edgeSite(directory, roots, "edge");
  const open = { node: await off.follow(node), edge: await off.follow(edge), plain: await off.follow(plain), nodeStays: await stays.follow(node), edgeStays: await stays.follow(edge) };
  await sleep(EVERY * 2.5);
  for (const [k, g] of Object.entries(open)) check(g.status === 200 && g.bytes > 0 && !g.droppedAt, `${k}: accepted, and its answer is open after more than two looks`, `${g.status} ${g.reason ?? ""}`);

  const t0 = performance.now();
  await post("/revoke", { sub: off.sub });
  await until(() => open.node.droppedAt && open.edge.droppedAt, EVERY * 5);
  for (const k of ["node", "edge"]) {
    const g = open[k];
    check(g.droppedAt > 0 && !g.whole, `${k}: revoked while talking → dropped, unfinished${g.droppedAt ? `, ${Math.round(g.droppedAt - t0)} ms after the revoke was asked for (looks every ${EVERY} ms)` : ""}`);
    check(cuts.some(([n, r]) => n === k && r === "revoked"), `${k}: cut for the named reason, revoked`, JSON.stringify(cuts));
  }
  const then = { plain: open.plain.bytes, nodeStays: open.nodeStays.bytes, edgeStays: open.edgeStays.bytes };
  await sleep(EVERY * 1.5);
  check(!open.plain.droppedAt && open.plain.bytes > then.plain, "control: the gate without `streams` still talks to the revoked agent (the gap this closes)");
  check(["nodeStays", "edgeStays"].every((k) => !open[k].droppedAt && open[k].bytes > then[k]), "the other agent is not disturbed at either gate");

  box.kill();
  await sleep(EVERY * 2.5);
  check(!open.nodeStays.droppedAt && !open.edgeStays.droppedAt, "the registrar is gone: the last list it signed still counts");
  ahead = 301;
  await until(() => open.nodeStays.droppedAt && open.edgeStays.droppedAt, EVERY * 5);
  check(open.nodeStays.droppedAt > 0 && open.edgeStays.droppedAt > 0 && ["node", "edge"].every((n) => cuts.some(([m, r]) => m === n && r === "stale_status")),
    "five minutes later (the gates' clock is moved) nothing genuine is left: cut as stale_status", JSON.stringify(cuts));
} catch (e) { fail(e.stack ?? String(e)); }
for (const s of servers) { s.closeAllConnections(); s.close(); }
console.log(bad ? "\nstream-cut: FAILED" : "\nstream-cut: OK (both gates)");
process.exit(bad);

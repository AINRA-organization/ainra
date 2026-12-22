// SPDX-License-Identifier: Apache-2.0 OR MIT
// make shapes (D-133) — the three gates are asked the same thing in every wrong shape, and must give one answer.
//
// The vectors hold the gates to records a careful issuer makes. This holds them to what a careless or hostile one can
// make: every member of everything a gate reads is left out, set to null, true, 0, -1, 1.5, "", a list, an object, the
// same object written as a list, and so on. The signed parts are really signed again after the change, by keys made
// here, so a gate that says `valid` has said it of a true signature and not of a broken one.
//
//   node tools/shapes.mjs                 every subject, three at a time
//   node tools/shapes.mjs links heads     only these
//   node tools/shapes.mjs --rows=80 …     print more of what differs
//
// Asked: the Rust core as the edge gate carries it, @ainra/sdk, and the Python package; and the site's own copy of the
// SDK, run without Node's `Buffer` as a browser runs it, which must say what @ainra/sdk says. The last four subjects are
// the doors: the same passport written down badly, sent to the gates as requests, and a signed request whose body was
// added, changed or taken away on the way. Exit 1 on any difference that is
// not in REVIEWED below, and on any subject whose own unchanged record is not accepted (a sweep of refusals proves
// nothing).
import { readFileSync } from "node:fs";
import { execFileSync, execFile } from "node:child_process";
import { createHash, createPrivateKey, sign as nodeSign } from "node:crypto";
import { createRequire } from "node:module";
import { deflateSync } from "node:zlib";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = fileURLToPath(new URL("../", import.meta.url));

// Differences somebody looked at and kept, each with what the gates answer (edge, Node, Python) and why. Another answer
// fails, and so does a difference that is gone: the list says what is true today. All but the first are about the unsigned
// envelope as text.
const YES = /(^|then )20[01]( sha-256=:\S+)?$/, NO = /403 schema_violation$/, EITHER = /(20[01]( sha-256=:\S+)?|403 schema_violation)$/;
const REVIEWED = [
  [/^packed · its one distance code two bits long$/, [/^valid$/, /^stale_status$/, /^stale_status$/], "zlib takes a table with one code in it only when that code is one bit long, and the core's unpacker takes any length; no packer writes such a table, and only the registrar can sign one"],
  [/^(sent-once|asked) · .*written \d\S*(, as it is)?$/, [YES, YES, NO], "D-054: JavaScript cannot tell 16.0 or 16e0 from 16 once it has parsed them, and Python can"],
  [/^sent-once · with an unread "1\.0"$/, [YES, YES, NO], "D-054 again: to JavaScript it is 1, which has a digest; a fraction has none"],
  [/^asked · .*100000 lists deep(, as it is)?$/, [EITHER, YES, NO], "every JSON parser stops somewhere: Python's at a thousand levels or tens of thousands by its version, and on Node 22 the edge gate cannot write back what it read"],
];

const SUBJECTS = ["passport", "hop", "hop-resigned", "party", "bundle", "status-resigned", "checkpoint-resigned", "copy",
  "copy-resigned", "directory", "directory-resigned", "link", "link-resigned", "currency", "currency-resigned", "head",
  "head-resigned", "decision-resigned", "misnamed", "packed", "sent-once", "asked", "unsigned", "bodies"];

// ── The world: a root, a registrar, its status key, its log and a delegate, all made here ─────────────────────────
const req = createRequire(`${ROOT}packages/sdk-ts/package.json`);
const load = async (m) => import(pathToFileURL(req.resolve(m)).href);

const args = process.argv.slice(2);
const rows = Number(args.find((a) => a.startsWith("--rows="))?.slice(7) ?? 20);
const one = args.find((a) => a.startsWith("--one="))?.slice(6);
const asked = args.filter((a) => !a.startsWith("--"));
for (const s of [...asked, ...(one ? [one] : [])]) if (!SUBJECTS.includes(s)) { console.error(`no subject called ${s}: ${SUBJECTS.join(", ")}`); process.exit(2); }

if (!one) {
  const queue = [...(asked.length ? asked : SUBJECTS)];
  let failed = 0, total = 0, valid = 0, known = 0;
  const worker = async () => {
    for (let s; (s = queue.shift()); ) {
      const { code, out } = await new Promise((done) => execFile(process.execPath, [fileURLToPath(import.meta.url), `--one=${s}`, `--rows=${rows}`],
        { maxBuffer: 1 << 28 }, (e, stdout, stderr) => done({ code: e ? 1 : 0, out: stdout + stderr })));
      process.stdout.write(out);
      const n = /(\d+) asked, (\d+) valid/.exec(out);
      if (n) { total += +n[1]; valid += +n[2]; }
      known += +(/ and (\d+) as known/.exec(out)?.[1] ?? 0);
      failed += code;
    }
  };
  await Promise.all([worker(), worker(), worker(), worker()]);
  console.log(failed ? `\nSHAPES: ${failed} subject(s) disagree or did not run` : `\nSHAPES OK — ${total} records in every shape, ${valid} accepted, three gates, one answer each${known ? `, but for ${known} kept in a list with their reasons` : ""}`);
  process.exit(failed ? 1 : 0);
}

const { slh_dsa_sha2_128s: slh } = await load("@noble/post-quantum/slh-dsa");
const { ml_dsa65: mldsa } = await load("@noble/post-quantum/ml-dsa");
const { ed25519 } = await load("@noble/curves/ed25519");
const { Verifier, jwkThumbprintEd25519, signPresentation, PRIME_PATH, PRESENTATION_HEADER, POP_HEADER } = await import(`${ROOT}packages/sdk-ts/dist/index.js`);
const { runDecisionVector } = await import(`${ROOT}packages/sdk-ts/dist/conformance.js`);
const { ainraGate, ainraPrime, createPresentationStore } = await import(`${ROOT}packages/middleware/dist/index.js`);
const { createAinraEdgeGate, initAinra } = await import(`${ROOT}packages/edge/src/index.mjs`);
const { core } = await import(`${ROOT}packages/edge/src/_engine.mjs`);
await initAinra(readFileSync(`${ROOT}packages/edge/wasm/ainra_wasm_bg.wasm`));
// The page's copy brings a small `Buffer` of its own, and only where there is none: hide Node's while it loads and runs.
const nodes = globalThis.Buffer;
delete globalThis.Buffer;
const page = await import(`${ROOT}site/vendor/ainra-sdk.js`), its = globalThis.Buffer;
globalThis.Buffer = nodes;
const asPage = (f) => (...a) => { globalThis.Buffer = its; try { return f(...a); } finally { globalThis.Buffer = nodes; } };

const u = (b) => Buffer.from(b).toString("base64url");
const sha = (b) => createHash("sha256").update(b).digest();
const seed = (label, n = 32) => {
  let o = Buffer.alloc(0);
  for (let i = 0; o.length < n; i++) o = Buffer.concat([o, sha(`ainra shapes/${label}/${i}`)]);
  return new Uint8Array(o.subarray(0, n));
};
const isObj = (o) => o !== null && typeof o === "object" && !Array.isArray(o);
/** RFC 8785 for what is used here: ASCII member names, whole numbers and a few plain fractions. */
const canon = (v) => v === null || typeof v !== "object" ? JSON.stringify(v)
  : Array.isArray(v) ? `[${v.map(canon).join(",")}]`
  : `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canon(v[k])}`).join(",")}}`;
const bytes = (o) => new Uint8Array(Buffer.from(canon(o)));

function hybrid(label) {
  const ed = seed(`${label}/ed`), ml = mldsa.keygen(seed(`${label}/ml`));
  return { pub: { ed25519: u(ed25519.getPublicKey(ed)), mldsa65: u(ml.publicKey) },
    sign: (m) => ({ ed25519: u(ed25519.sign(m, ed)), mldsa65: u(mldsa.sign(ml.secretKey, m)) }) };
}
/** An SLH-DSA signature takes JavaScript four seconds and Node's own OpenSSL a seventh of one, so it is asked first. */
const nativeKey = (k) => { try { return createPrivateKey({ format: "jwk", key: { kty: "AKP", alg: "SLH-DSA-SHA2-128s", pub: u(k.publicKey), priv: u(k.secretKey) } }); } catch { return null; } };
/** FIPS 205 with an empty context: noble wants the two zero bytes before the message written out. */
const slhSigner = (k) => { const n = nativeKey(k); return (m) => u(n ? nodeSign(null, m, n) : slh.sign(k.secretKey, new Uint8Array([0, 0, ...m]))); };

const NOW = 1_300_000, REG = "registrar-07", URI = `status://${REG}/1`, AUDIENCE = "https://shop.example";
const issuer = hybrid("issuer"), statusKey = hybrid("status"), second = hybrid("second"), copyKey = hybrid("copy");
const rootEd = seed("root/ed"), rootSlh = slh.keygen(seed("root/slh", 48)), log = slh.keygen(seed("log", 48));
const signRoot = slhSigner(rootSlh), signLog = slhSigner(log);
const delegate = seed("delegate"), gateKey = seed("gate");
const signDelegate = (m) => u(ed25519.sign(m, delegate));
const roots = { root_ed25519: u(ed25519.getPublicKey(rootEd)), root_slh: u(rootSlh.publicKey) };

const entry = { registrar: REG, issuer_ed25519: issuer.pub.ed25519, issuer_mldsa65: issuer.pub.mldsa65, log_root_slh: u(log.publicKey),
  status_ed25519: statusKey.pub.ed25519, status_mldsa65: statusKey.pub.mldsa65, chains_bound_from_leaf: 0, status_uri: URI };
const directoryBody = { epoch: 1, issued_at: NOW - 1000, entries: [entry], revoked_delegates: [] };
function signDirectory(body) {
  const m = bytes(body);
  return { ...body, sig_root_ed25519: u(ed25519.sign(m, rootEd)), sig_root_slh: signRoot(m) };
}
const DIRECTORY = signDirectory(directoryBody);

const certBody = { delegate: u(ed25519.getPublicKey(delegate)), scopes: ["checkpoint-daily", "fresh-head"], nbf: 0, exp: NOW + 1_000_000 };
const CERT = { delegate_ed25519: certBody.delegate, scopes: certBody.scopes, nbf: certBody.nbf, exp: certBody.exp, sig_slh: signLog(bytes(certBody)) };

const statusBody = { uri: URI, bit_len: 16, status_list: u(deflateSync(Buffer.from([0b10, 0]))), issued_at: NOW - 10 };
function signStatus(b) {
  const s = statusKey.sign(bytes(b));
  return { status_uri: b?.uri, status_list: b?.status_list, status_len: b?.bit_len, status_issued_at: b?.issued_at, status_sig_ed25519: s.ed25519, status_sig_mldsa65: s.mldsa65 };
}
const STATUS = signStatus(statusBody);

// RFC 6962 over the few leaves a case needs.
const leafHash = (b) => sha(Buffer.concat([Buffer.from([0]), Buffer.from(b)]));
const pair = (l, r) => sha(Buffer.concat([Buffer.from([1]), l, r]));
const half = (n) => { let k = 1; while (k * 2 < n) k *= 2; return k; };
const treeRoot = (ls) => ls.length === 1 ? ls[0] : pair(treeRoot(ls.slice(0, half(ls.length))), treeRoot(ls.slice(half(ls.length))));
const proofOf = (i, ls) => {
  if (ls.length === 1) return [];
  const k = half(ls.length);
  return i < k ? [...proofOf(i, ls.slice(0, k)), treeRoot(ls.slice(k))] : [...proofOf(i - k, ls.slice(k)), treeRoot(ls.slice(0, k))];
};
const signCheckpoint = (c) => ({ checkpoint: c, checkpoint_sig: { mode: "delegate", cert: CERT, sig_ed25519: signDelegate(bytes(c)) } });
/** The leaves, logged: a signed checkpoint and each leaf's own proof. */
function logged(leaves) {
  const all = [sha("somebody else's leaf"), ...leaves];
  return { ...signCheckpoint({ origin: `ainra-log/${REG}`, size: all.length, root: u(treeRoot(all)) }),
    at: (i) => ({ leaf_index: i + 1, inclusion_proof: proofOf(i + 1, all).map(u) }) };
}
/** Claims are logged without their own `log` member; `log.leaf` is that hash, unless the case sets it. */
const prelog = (c) => { if (!isObj(c)) return leafHash(canon(c)); const { log: _, ...rest } = c; return leafHash(canon(rest)); };
const fillLeaf = (c) => isObj(c) && isObj(c.log) && c.log.leaf === "LEAF" ? { ...c, log: { ...c.log, leaf: u(prelog(c)) } } : c;

const hopBody = (h) => ({ from: h?.from, to: h?.to, granted: h?.granted, exp: h?.exp });
const hopLeaf = (h) => leafHash(canon(JSON.parse(JSON.stringify(hopBody(h)))));
function signHop(h, from, to) {
  const m = bytes(JSON.parse(JSON.stringify(hopBody(h)))), a = from.sign(m), b = to.sign(m);
  return { ...h, sig_ed25519: a.ed25519, sig_mldsa65: a.mldsa65, sig_child_ed25519: b.ed25519, sig_child_mldsa65: b.mldsa65, log_leaf: u(hopLeaf(h)) };
}

const name = (lineage) => `ainra:${REG}:acme:${lineage}@1.0.0`;
// Members in the order the core declares them: that is the order a list would have to hold them in.
const PASSPORT = { vct: "ainra/passport/v1", iss: `did:ainra:${REG}:acme:agent`, sub: name("agent"), nbf: 1000, exp: NOW + 500_000,
  authority: { class: "A2", principal_proof: "deadbeef" }, tier: "L1", capabilities: ["read:x"], scope_ceiling: ["read:x", "write:x"],
  keys: [issuer.pub], cnf: { jkt: "thumb" }, status: { status_list: { idx: 0, uri: URI } }, log: { leaf: "LEAF", root: "cm9vdA", checkpoint: "cp-1" },
  act_chain: [], mandates: [{ id: "m1", parent: null }, { id: "m2", parent: "m1" }], transfer_history: [{ note: "t" }], prev_leaf: u(sha("before")) };
const party = (lineage, key) => ({ ...PASSPORT, sub: name(lineage), iss: `did:ainra:${REG}:acme:${lineage}`, keys: [key], mandates: [], act_chain: [] });
const HOPS = [signHop({ from: name("owner"), to: name("middle"), granted: ["read:x"], exp: NOW + 600_000 }, issuer, second),
  signHop({ from: name("middle"), to: name("agent"), granted: ["read:x"], exp: NOW + 550_000 }, second, issuer)];
const PARTIES = [party("owner", issuer.pub), party("middle", second.pub)];

/** Claims, the hops as logged and the delegators' own claims: a signed, logged, dated presentation. */
function present(claims, { hops = [], parties = [], extra = {} } = {}) {
  const c = fillLeaf(claims), ps = parties.map(fillLeaf);
  const l = logged([prelog(c), ...hops.map(hopLeaf), ...ps.map(prelog)]);
  return { claims: u(canon(c)), issuer_sig: issuer.sign(bytes(c)), chain_keys: hops.length ? [issuer.pub, second.pub, issuer.pub] : [],
    ...(ps.length ? { chain_parties: ps.map((p, i) => ({ claims: u(canon(p)), issuer_sig: issuer.sign(bytes(p)), ...l.at(1 + hops.length + i) })) } : {}),
    hop_proofs: hops.map((_, i) => { const e = l.at(1 + i); return { leaf_index: e.leaf_index, proof: e.inclusion_proof }; }),
    ...STATUS, checkpoint: l.checkpoint, checkpoint_sig: l.checkpoint_sig, ...l.at(0),
    now: NOW, freshness: "F2", audience: AUDIENCE, mandate_revocations: [], revoked_delegates: [], ...extra };
}
const chained = (hops = HOPS, parties = PARTIES, sweptHops = hops) => present({ ...PASSPORT, mandates: [], act_chain: hops }, { hops: sweptHops, parties });

// A running copy (ADR-019): a credential the passport's key signs, and a proof the copy's key signs over it.
const copyBody = { sub: name("agent"), iid: "copy-1", ikey: copyKey.pub, nbf: NOW - 60, exp: NOW + 600, capabilities: ["read:x"], aud: AUDIENCE, passport_leaf: u(prelog(PASSPORT)) };
const popBody = { aud: AUDIENCE, nonce: "bm9uY2U", ts: NOW };
const signCopy = (c, p = popBody) => ({ ...c, sig: issuer.sign(bytes(c)), pop: { ...p, sig: copyKey.sign(bytes({ ...p, cred: u(sha(canon(c))) })) } });

// AINRA Link: an ordinary key, tied to a passport by its registrar.
const linkedSeed = seed("linked"), linkedKey = ed25519.getPublicKey(linkedSeed);
const LINK = { v: "ainra-link-1", registrar: REG, passport: name("agent"), subject: { kind: "jwk", alg: "Ed25519", thumbprint: jwkThumbprintEd25519(linkedKey) },
  scope: ["read:x"], nbf: 1000, exp: NOW + 500_000, status: { idx: 3, uri: URI }, passport_status: { idx: 0, uri: URI }, pop: "POP", log: { leaf: "LEAF" } };
function signLink(claims) {
  let c = claims;
  if (isObj(c) && c.pop === "POP") {
    const consent = { purpose: "ainra-link-pop-1", registrar: c.registrar, passport: c.passport, thumbprint: c.subject?.thumbprint, nbf: c.nbf };
    c = { ...c, pop: u(ed25519.sign(bytes(JSON.parse(JSON.stringify(consent))), linkedSeed)) };
  }
  c = fillLeaf(c);
  const l = logged([prelog(c)]);
  return { claims: u(canon(c)), registrar_sig: issuer.sign(bytes(c)), ...l.at(0), checkpoint: l.checkpoint, checkpoint_sig: l.checkpoint_sig, ...STATUS };
}

// Currency mode: a delegate's word on which status list is the current one.
const headBody = { uri: URI, seq: 4, ts: NOW - 5, status_hash: u(sha(canon({ bit_len: 16, status_list: statusBody.status_list, uri: URI }))) };
const signFresh = (h) => isObj(h) ? { ...h, sig_delegate: signDelegate(bytes(h)) } : h;
const current = (fresh_head, status_delegate_cert = CERT) => present(PASSPORT, { extra: { fresh_head, status_delegate_cert } });

// A gate's decision log and its logged head.
const gatePub = ed25519.getPublicKey(gateKey), signGate = (o) => canon({ ...o, sig: u(ed25519.sign(bytes(o), gateKey)) });
const DECISION = { v: "ainra-decision-1", gate: jwkThumbprintEd25519(gatePub), seq: 0, at: NOW - 50, kind: "passport", subject: name("agent"), operator: "acme", verdict: "invalid",
  reason: "expired", request: u(sha("request")), status: { uri: URI, issued_at: NOW - 60, list: u(sha("list")) },
  checkpoint: { origin: `ainra-log/${REG}`, size: 3, root: u(sha("root")) }, policy: { freshness: "F2", audience: AUDIENCE }, prev: "" };
const LINE = signGate(DECISION);
const HEAD = { v: "ainra-decision-head-1", gate: DECISION.gate, seq: 0, at: DECISION.at, head: u(sha(LINE)) };
const signedLine = (o) => isObj(o) ? signGate(o) : canon(o);
function receipt(statement) {
  const l = logged([leafHash(statement)]);
  return { registrar: REG, statement, ...l.at(0), checkpoint: l.checkpoint, checkpoint_sig: l.checkpoint_sig };
}
const decisionCase = (lines, r) => ({ kind: "decision", vector: { gate_key: u(gatePub), lines, anchor: null, ...(r === undefined ? {} : { receipt: r, directory: DIRECTORY, roots, now: NOW }) } });

// ── Every shape of a value ────────────────────────────────────────────────────────────────────────────────────────
// Optional members a passport may leave out still have a place in the list the core would read.
const ORDER = { "": [...Object.keys(PASSPORT).slice(0, 15), "mandates_root", "mandates_size", ...Object.keys(PASSPORT).slice(15)] };
function* variants(v, order, inObject) {
  if (inObject) yield ["left out", undefined];
  for (const x of [null, true, 0, 1, -1, 1.5, 2 ** 53, "", "x", [], {}, [null], [1], ["x"], { "\ud83d": 1 }]) yield [JSON.stringify(x), x];
  yield ["[itself]", [v]];
  yield ["{0: itself}", { 0: v }];
  if (typeof v === "string") {
    yield ["{itself: null}", { [v]: null }]; // how serde also spells a unit enum variant
    yield ["itself and a space", `${v} `];
    yield ["itself and =", `${v}=`];
    yield ["in capitals", v.toUpperCase()];
    yield ["itself and NUL", `${v}\u0000`];
    const raw = Buffer.from(v, "base64url");
    if (raw.length > 15 && u(raw) === v) { // reads well, and is the wrong length
      yield ["a byte short", u(raw.subarray(1))];
      yield ["a byte long", u(Buffer.concat([raw, Buffer.from([7])]))];
    }
    yield ["itself, 33 times é", `${v}${"é".repeat(33)}`]; // a length in letters is not a length in bytes
    for (const half of ["\ud83d", "\ude00"]) yield [`itself and ${JSON.stringify(half)}`, `${v}${half}`]; // half a surrogate pair is not text
  }
  if (typeof v === "number") for (const [n, x] of [["as text", String(v)], ["and a half", v + 0.5], ["2^64", 2 ** 64], ["1e21", 1e21]]) yield [n, x];
  if (Array.isArray(v)) {
    for (const x of [null, 1, ""]) yield [`with ${JSON.stringify(x)} after`, [...v, x]];
    yield ["twice over", [...v, ...v]];
    if (v.length) yield ["its first alone", v[0]];
    yield ["as an object", { ...v }];
  }
  if (isObj(v)) {
    const o = order ?? Object.keys(v);
    yield ["as a list", o.map((k) => v[k] ?? null)]; // how serde also reads a struct
    yield ["as a list of what it has", o.filter((k) => k in v).map((k) => v[k])];
    yield ["as pairs", Object.entries(v)];
    for (const k of ["zzz", "email", ""]) yield [`with a member ${JSON.stringify(k)}`, { ...v, [k]: 1 }];
    yield ["with an unread member of half a pair", { ...v, zzz: "\ud83d" }];
    yield ["with a member named half a pair", { ...v, "\ud83d": 1 }];
    yield ["with a member __proto__", JSON.parse(`{"__proto__":{"a":1}${Object.keys(v).length ? "," : ""}${JSON.stringify(v).slice(1)}`)];
  }
}
function* places(v, path = []) {
  yield [path, v];
  if (Array.isArray(v) || isObj(v)) for (const k of Object.keys(v)) yield* places(v[k], [...path, Array.isArray(v) ? +k : k]);
}
function put(v, [k, ...rest], x) {
  if (k === undefined) return x;
  const c = Array.isArray(v) ? [...v] : { ...v }, y = put(v[k], rest, x);
  if (y === undefined) delete c[k]; else c[k] = y;
  return c;
}
/** Every place in `base`, in every shape. `skip` names top members another subject asks about. */
function sweep(base, build, { order, skip = [] } = {}) {
  const out = [["unchanged", build(base)]];
  for (const [path, v] of places(base)) {
    if (skip.includes(path[0])) continue;
    for (const [n, x] of variants(v, path.length ? undefined : order, typeof path.at(-1) === "string"))
      if (path.length || x !== undefined) out.push([`${path.join(".") || "the whole"}: ${n}`, build(put(base, path, x))]);
  }
  return out;
}
/** Lists in lists, `n` of them. The core reads 127 levels, the record's own object counted, and not one more. */
const nest = (n) => { let v = []; while (--n) v = [v]; return v; };
const deep = (base, build, members) => members.flatMap((k) => [2, 126, 127, 500].map((n) => [`${k}: ${n} lists deep`, build({ ...base, [k]: nest(n) })]));
/** The bytes 2 and 0 packed by hand, in one block that brings its own tables. Its table of distances holds one code, `n`
 *  bits long (1 or 2) and never used. */
function byHand(n) {
  let bits = "";
  const put = (v, k) => { for (let i = 0; i < k; i++) bits += (v >> i) & 1; };
  put(1, 1); put(2, 2); put(0, 5); put(0, 5); put(14, 4); // the last block, its own tables: 257 letters, 1 distance, 18 lengths of lengths
  for (const x of [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1]) put([0, 1, 2, 18].includes(x) ? 2 : 0, 3);
  const L = { 0: "00", 1: "01", 2: "10", 18: "11" }, zeros = (k) => { bits += L[18]; put(k - 11, 7); };
  bits += L[2] + L[0] + L[2]; zeros(138); zeros(115); bits += L[1] + L[n]; // the letters 0 and 2 in two bits, the end in one, and the distance
  bits += "11" + "10" + "0"; // 2, 0, the end
  const out = [0x78, 1];
  for (let i = 0; i < bits.length; i += 8) out.push(parseInt([...bits.slice(i, i + 8).padEnd(8, "0")].reverse().join(""), 2));
  return Buffer.from([...out, 0, 6, 0, 3]); // Adler-32 of the two bytes
}
/** The signed list as it is packed, and all that can go wrong with that: each gate unpacks it with a library of its own. */
function packings() {
  const bits = Buffer.from([0b10, 0]), z = deflateSync(bits), stored = deflateSync(bits, { level: 0 }), out = [];
  const add = (n, bytes, bit_len = 16) => out.push([n, { ...statusBody, bit_len, status_list: u(bytes) }]);
  for (const [n, s] of [["packed", z], ["stored", stored]]) {
    for (let i = 0; i < s.length * 8; i++) { const d = Buffer.from(s); d[i >> 3] ^= 1 << (i & 7); add(`${n}, bit ${i} turned`, d); }
    for (let i = 0; i < s.length; i++) add(`${n}, ${i} bytes of it`, s.subarray(0, i));
    add(`${n}, twice`, Buffer.concat([s, s]));
  }
  for (let i = 0; i < 60; i++) add(`noise ${i} behind a good header`, Buffer.concat([Buffer.from([0x78, 1]), seed(`packed/${i}`, 8 + i)]));
  for (let i = 0; i < 60; i++) add(`noise ${i} for a code`, Buffer.concat([Buffer.from([0x78, 1, 5 | (i << 3 & 255)]), seed(`code/${i}`, 40)]));
  add("its one distance code one bit long", byHand(1));
  add("its one distance code two bits long", byHand(2));
  for (let n = 0; n < 14; n++) add(`${n} bytes where 16 entries want 2`, deflateSync(Buffer.alloc(n)));
  for (const [len, n] of [[0, 0], [1, 1], [8, 1], [9, 1], [9, 2], [2 ** 24, 2 ** 21], [2 ** 24 + 1, 2 ** 21 + 1]]) add(`${len} entries in ${n} bytes`, deflateSync(Buffer.alloc(n)), len);
  return out;
}
const gate = (bundle, directory = DIRECTORY) => ({ kind: "gate", directory, bundle });
const link = (l) => ({ kind: "link", directory: DIRECTORY, link: l });
const inTime = (bundle) => ({ kind: "currency", directory: DIRECTORY, bundle });

const CASES = {
  // What a registrar signs.
  passport: () => [...sweep(PASSPORT, (c) => gate(present(c)), { order: ORDER[""] }), ...deep(PASSPORT, (c) => gate(present(c)), ["cnf", "transfer_history"])],
  // Two faults at once: a name that is not one, and every other fault beside it. One of them has to be named first.
  misnamed: () => { const bad = [{ iss: "x" }, { sub: "x" }, { sub: `ainra:registrar-08:acme:agent@1.0.0` }]; let i = 0;
    return [["unchanged", gate(present(PASSPORT))], ...sweep(PASSPORT, (c) => gate(present(isObj(c) ? { ...c, ...bad[i++ % 3] } : c)), { skip: ["iss", "sub"] })]; },
  hop: () => sweep(HOPS[1], (h) => gate(chained([HOPS[0], h], PARTIES, HOPS))),
  "hop-resigned": () => sweep(hopBody(HOPS[1]), (h) => { const s = isObj(h) ? signHop(h, second, issuer) : h; return gate(chained([HOPS[0], s], PARTIES, [HOPS[0], h])); }),
  party: () => sweep(PARTIES[0], (p) => gate(chained(HOPS, [p, PARTIES[1]])), { order: ORDER[""] }),
  "status-resigned": () => sweep(statusBody, (b) => gate({ ...present(PASSPORT), ...signStatus(b) })),
  "checkpoint-resigned": () => { const b = present(PASSPORT); return sweep(b.checkpoint, (c) => gate({ ...b, ...signCheckpoint(c) })); },
  link: () => sweep(signLink(LINK), link),
  "link-resigned": () => sweep(LINK, (c) => link(signLink(c))),
  // What anybody can put around it.
  bundle: () => { const b = chained(); return [...sweep(b, (x) => gate(x)), ...deep(b, gate, ["zzz"])]; },
  // What the holder of a passport signs.
  copy: () => { const b = present(PASSPORT); return sweep(signCopy(copyBody), (i) => gate({ ...b, instance: i })); },
  "copy-resigned": () => {
    const b = present(PASSPORT);
    return [...sweep(copyBody, (c) => gate({ ...b, instance: isObj(c) ? signCopy(c) : c })),
      ...sweep(popBody, (p) => gate({ ...b, instance: isObj(p) ? signCopy(copyBody, p) : { ...signCopy(copyBody), pop: p } })).slice(1).map(([n, c]) => [`pop.${n}`, c])];
  },
  // What the root signs.
  directory: () => { const b = chained(); return sweep(DIRECTORY, (d) => gate(b, d)); },
  "directory-resigned": () => {
    const b = chained(), ask = (d) => gate(b, isObj(d) ? signDirectory(d) : d);
    // The same registrar distrusted from a later leaf on, and its log head pinned by the root.
    const pins = { distrust_from_leaf: 900, distrust_root: b.checkpoint.root };
    return sweep(directoryBody, ask).concat(sweep(pins, (p) => ask({ ...directoryBody, entries: [{ ...entry, ...(isObj(p) ? JSON.parse(JSON.stringify(p)) : {}) }] })).map(([n, c]) => [`pinned · ${n}`, c]),
    [["two registrars, in order", { entries: [entry, { ...entry, registrar: "registrar-08" }] }], ["two registrars, out of order", { entries: [entry, { ...entry, registrar: "registrar-06" }] }],
      // Its last status list pinned too: D-130, which the 0.10 line does not know, so all three refuse the directory whole.
      ["a status list pinned", { entries: [{ ...entry, ...pins, distrust_status: u(sha(canon(statusBody))) }] }]]
      .map(([n, x]) => [n, gate(b, signDirectory({ ...directoryBody, ...x }))])); },
  // What a delegate signs.
  currency: () => {
    const h = signFresh(headBody), b = present(PASSPORT), both = { fresh_head: h, status_delegate_cert: CERT }, ask = (o) => inTime(isObj(o) ? { ...b, ...o } : o);
    return [...sweep(both, ask), ...Object.keys(both).flatMap((k) => deep(both[k], (x) => ask({ ...both, [k]: x }), ["zzz"]).map(([n, c]) => [`${k}.${n}`, c]))];
  },
  "currency-resigned": () => sweep(headBody, (h) => inTime(current(signFresh(h)))),
  // What a gate signs, and the receipt for it.
  // The core has no other door for a receipt than its corpus runner, which reads the whole vector as one text and so
  // refuses half a surrogate pair before any receipt is read. `head-resigned` asks that where it counts.
  head: () => sweep(receipt(signGate(HEAD)), (r) => decisionCase([LINE], r === undefined ? null : r)).filter(([n]) => !/ud83d|ude00|half a pair/.test(n)),
  "head-resigned": () => sweep(HEAD, (h) => decisionCase([LINE], receipt(signedLine(h)))),
  "decision-resigned": () => sweep(DECISION, (d) => decisionCase([signedLine(d)])),
  packed: () => [["unchanged", gate(present(PASSPORT))], ...packings().map(([n, b]) => [n, gate({ ...present(PASSPORT), ...signStatus(b) })])],
  // The doors.
  "sent-once": () => [...texts(COPY)].map(([n, t]) => [n, door(send(t))]),
  asked: async () => {
    const out = [], b64 = (t) => u(Buffer.from(t)), whole = JSON.stringify(COPY), pop = b64(JSON.stringify(COPY.instance.pop));
    const ref = JSON.parse(await doorOfNode({ steps: [send(whole)] }).then((x) => JSON.stringify(x.split(" ")[1])));
    const one = async (n, value, more = {}, before = []) => {
      if (/^[\t\x20-\x7e\x80-\xff]*$/.test(value)) out.push([n, door(...before, await signed({ [PRESENTATION_HEADER]: value, ...more }))]);
    };
    for (const [n, t] of texts(COPY)) { await one(n, b64(t)); if (typeof t === "string") await one(`${n}, as it is`, t); }
    const odd = b64(`${whole}${" ".repeat((4 - (Buffer.byteLength(whole) % 3)) % 3)}`); // 3n + 1 bytes: two letters at the end, four bits of them unused
    await one("in base64url with padding", `${odd}==`);
    await one("in base64url that says more at its end", odd.slice(0, -1) + String.fromCharCode(odd.charCodeAt(odd.length - 1) + 1));
    await one("in the other base64", Buffer.from(whole).toString("base64"));
    await one("in base64url with a space in it", `${odd.slice(0, 40)} ${odd.slice(40)}`);
    await one("in base64url, twice", `${odd}, ${odd}`);
    for (const [n, x] of [["a space", " "], ["a tab", "\t"], ["spaces and tabs", " \t "], ["a no-break space", "\u00a0"]]) {
      await one(`in base64url with ${n} after it`, odd + x);
      await one(`in base64url with ${n} before it`, x + odd);
      await one(`named, with ${n} after it`, ref + x, { [POP_HEADER]: `${pop}${x === "\u00a0" ? "" : x}` }, [send(whole)]);
    }
    for (const [n, r] of [["named", ref], ["named, in capitals", ref.replace("sha", "SHA")], ["named with a letter after", `${ref}x`], ["named behind a no-break space", `\u00a0${ref}`], ["named behind a next line", `\u0085${ref}`], ["named twice", `${ref}, ${ref}`], ["named by half", ref.slice(0, 30)]]) {
      await one(`${n}, never sent`, r, { [POP_HEADER]: pop });
      await one(n, r, { [POP_HEADER]: pop }, [send(whole)]);
    }
    await one("named, without a proof", ref, {}, [send(whole)]);
    for (const [n, t] of texts(COPY.instance.pop)) {
      await one(`the proof: ${n}`, ref, { [POP_HEADER]: b64(t) }, [send(whole)]);
      if (typeof t === "string" && /^[\x20-\x7e]+$/.test(t)) await one(`the proof: ${n}, as it is`, ref, { [POP_HEADER]: t }, [send(whole)]);
    }
    for (const [n, p] of [["with padding", `${pop}=`], ["with a letter after", `${pop}A`], ["empty", ""]]) await one(`the proof ${n}`, ref, { [POP_HEADER]: p }, [send(whole)]);
    return out.sort(([a], [b]) => (b === "unchanged") - (a === "unchanged"));
  },
  // What the Node and Python gates alone take: a passport presented directly, on a request nobody signed, in a header or
  // in a JSON body. The edge gate reads the header only and always wants the request signed.
  unsigned: async () => {
    const { instance: _, ...plain } = COPY, whole = JSON.stringify(plain), b64 = (t) => u(Buffer.from(t)), good = b64(whole), out = [];
    const ref = JSON.parse(await doorOfNode({ steps: [send(whole)] }).then((x) => JSON.stringify(x.split(" ")[1])));
    const get = (headers) => ({ method: "GET", path: "/orders", headers: Object.entries({ host: "shop.example", ...headers }) });
    const post = (field, headers = {}) => ({ ...get({ "content-type": "application/json", ...headers }), method: "POST", body: Buffer.from(JSON.stringify(field === undefined ? {} : { ainra_passport: field })).toString("base64") });
    const ask = (n, ...steps) => out.push([n, { ...door(...steps), unsigned: true }]);
    ask("unchanged", get({ [PRESENTATION_HEADER]: good }));
    ask("nowhere", get({})); ask("nowhere, and a body", post(undefined));
    for (const [n, f] of [["the object", plain], ["its base64url", good], ["its text", whole], ["its digest", ref], ["null", null], ["a number", 7], ["a list", [plain]], ["nothing", ""], ["no text", "%%"], ["the base64url of null", b64("null")]]) {
      ask(`in the body: ${n}`, post(f));
      ask(`in the body, sent once before: ${n}`, send(whole), post(f));
      for (const [h, v] of [["empty", ""], ["no text", "%%"], ["the base64url of null", b64("null")], ["good", good]]) ask(`in the body: ${n}, beside a header that is ${h}`, post(f, { [PRESENTATION_HEADER]: v }));
    }
    for (const t of ["null", "true", "7", '"x"', "[]", "{}", "{", "", "not json"]) for (const [how, v] of [["", b64(t)], [", as it is", t]])
      ask(`a proof nobody asked for: ${t || "nothing"}${how}`, send(whole), get({ [PRESENTATION_HEADER]: ref, [POP_HEADER]: v }));
    return out;
  },
  // A signature speaks of one body, or of none (INC-2026-020). A GET can bring one too, and workerd hands it to the app.
  bodies: async () => {
    const passport = { [PRESENTATION_HEADER]: u(Buffer.from(JSON.stringify(COPY))) }, out = [];
    const digest = (t) => ["content-digest", `sha-256=:${sha(Buffer.from(t)).toString("base64")}:`];
    for (const method of ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]) {
      const bare = await signed(passport, { method }), paid = await signed(passport, { method, body: '{"pay":1}' });
      const ask = (n, r, t) => out.push([`${method}, ${n}`, door(t === undefined ? r : { ...r, body: Buffer.from(t).toString("base64") })]);
      const undigested = (r) => ({ ...r, headers: r.headers.filter(([k]) => k !== "content-digest") });
      ask("no body, and none came", bare); ask("no body, and an empty one came", bare, "");
      ask("no body, and one was added", bare, "EVIL"); ask("no body, and one was added with its digest", { ...bare, headers: [...bare.headers, digest("EVIL")] }, "EVIL");
      ask("a body, and it came", paid); ask("a body, and it was changed", paid, '{"pay":9}'); ask("a body, and it was cut short", paid, '{"pay":'); ask("a body, and it was taken away", paid, "");
      ask("a body, and its digest was taken away", undigested(paid)); ask("a body, and another came with its own digest", { ...undigested(paid), headers: [...undigested(paid).headers, digest("EVIL")] }, "EVIL");
    }
    return out;
  },
};

/** One presentation as text, in the ways text can be wrong. */
function* texts(whole) {
  const t = JSON.stringify(whole), open = t.slice(0, -1), lists = (n) => "[".repeat(n) + "]".repeat(n);
  yield ["unchanged", t];
  yield ["with space around it", ` \r\n\t${t}\n `];
  yield ["behind a byte order mark", `\ufeff${t}`];
  yield ["behind a no-break space", `\u00a0${t}`];
  yield ["in UTF-16", Buffer.from(t, "utf16le")];
  yield ["cut short", open];
  yield ["twice over", t + t];
  yield ["with a comma too many", `${open},}`];
  yield ["with a comment", `${t}//`];
  yield ["in a list", `[${t}]`];
  yield ["as the text of its text", JSON.stringify(t)];
  for (const x of ["", "null", "true", "0", '""', '"x"', "[]", "{}", "{", "NaN"]) yield [x || "nothing", x];
  for (const x of ["1.5", "1.0", "-0", "1e21", "1e999", "9007199254740993", "NaN", "Infinity", "-Infinity", "01", "+1", ".5", "0x10", "'x'", "", '"\\ud83d"', '"\\ud83d\\ude00"', '"\\u0000"', '"\u0001"', '"\\x41"', "[1,]"])
    yield [`with an unread ${JSON.stringify(x)}`, `${open},"zzz":${x}}`];
  yield ["with an unread number of 5,000 digits", `${open},"zzz":${"1".repeat(5000)}}`];
  for (const n of [126, 127, 500, 100_000]) yield [`with an unread member ${n} lists deep`, `${open},"zzz":${lists(n)}}`];
  for (const [n, b] of [["a byte that is no UTF-8", [0xff]], ["half a pair in UTF-8", [0xed, 0xa0, 0xbd]], ["an overlong letter", [0xc1, 0x81]]]) yield [`with ${n}`, Buffer.concat([Buffer.from(`${open},"zzz":"`), Buffer.from(b), Buffer.from('"}')])];
  for (const k of ['"é"', '"\\ud83d"', '"__proto__"', '""', "zzz", "'zzz'"]) yield [`with a member named ${k}`, `${open},${k}:1}`];
  const [first] = Object.keys(whole);
  yield ["with a member twice, the good one last", `{"${first}":"x",${t.slice(1)}`];
  yield ["with a member twice, the good one first", `${open},"${first}":"x"}`];
  for (const [at, k] of t.matchAll(/"([a-z_]+)":0(?=[,}])/g)) yield [`with ${k} written -0`, t.replace(at, `"${k}":-0`)];
  for (const [k, v] of Object.entries(whole)) if (Number.isInteger(v)) for (const x of [`${v}.0`, `${v}e0`, `${v}0e-1`]) yield [`with ${k} written ${x}`, t.replace(`"${k}":${v}`, `"${k}":${x}`)];
}
const COPY = (({ now: _n, freshness: _f, audience: _a, mandate_revocations: _m, revoked_delegates: _r, ...b }) => ({ ...b, instance: signCopy(copyBody) }))(present(PASSPORT));
const door = (...steps) => ({ kind: "door", directory: DIRECTORY, steps });
const send = (t) => ({ method: "POST", path: PRIME_PATH, headers: [["content-type", "application/json"]], body: Buffer.from(t).toString("base64") });
/** The spaces and tabs around a field are no part of it (RFC 9110 5.5), and it is signed without them (RFC 9421 2.1). */
const trimmed = (v) => v.replace(/^[ \t]+|[ \t]+$/g, "");
/** A request as the running copy signs it: whatever stands in the header is what it signed, and the body with it. */
async function signed(headers, { method = "GET", body } = {}) {
  const raw = (s) => ({ ed25519: Buffer.from(s.ed25519, "base64url"), mldsa65: Buffer.from(s.mldsa65, "base64url") });
  const sent = { host: "shop.example", ...headers }, all = Object.fromEntries(Object.entries(sent).map(([k, v]) => [k, trimmed(v)]));
  const add = await signPresentation({ req: { method, authority: all.host, path: "/orders", headers: all, ...(body && { body: Buffer.from(body) }) }, keyid: copyBody.iid, nonce: "n-1", created: NOW, instanceSign: (m) => raw(copyKey.sign(m)) });
  return { method, path: "/orders", headers: Object.entries({ ...sent, ...add }), ...(body && { body: Buffer.from(body).toString("base64") }) };
}

// ── The three gates ───────────────────────────────────────────────────────────────────────────────────────────────
const say = (r) => r.verdict ? (r.verdict === "valid" ? "valid" : r.reason) : r.ok ? "valid" : r.head ?? r.problem;
const keep = (make) => { const m = new Map(); return (k, ...a) => { const s = JSON.stringify(k); if (!m.has(s)) m.set(s, make(k, ...a)); return m.get(s); }; };

const trust = keep((d) => { const r = JSON.parse(core.accredit(JSON.stringify(d), JSON.stringify(roots))); return r.ok ? JSON.stringify(r.trust) : null; });
function edge(c) {
  if (c.kind === "decision") return say(JSON.parse(core.run_decision_vector(JSON.stringify(c.vector))));
  const t = trust(c.directory);
  if (t === null) return "no gate";
  if (c.kind === "link") { const r = JSON.parse(core.link_check(JSON.stringify(c.link), t, u(linkedKey), NOW, "F2", "read:x", undefined)); return r.reason ?? r.verdict ?? r.status; }
  const b = JSON.stringify(c.bundle);
  const e = c.kind === "currency" ? JSON.parse(core.credential_currency(b, t, NOW, AUDIENCE, "F2", "{}")).event : JSON.parse(core.credential(b, t, NOW, AUDIENCE, "F2"));
  return e.reason ?? e.status;
}
const reader = (Verifier, runDecisionVector) => {
  const gateOf = (d, currency = false) => Verifier.fromDirectoryB64(d, roots.root_ed25519, roots.root_slh, "F2", currency, AUDIENCE), kept = keep((d) => gateOf(d));
  return (c) => {
    if (c.kind === "decision") return say(runDecisionVector(c.vector));
    const g = c.kind === "currency" ? gateOf(c.directory, true) : kept(c.directory);
    if (!g) return "no gate";
    return say(c.kind === "link" ? g.verifyLink(c.link, linkedKey, NOW, "read:x") : g.verify(c.bundle, NOW));
  };
};
const sdk = reader(Verifier, runDecisionVector), site = asPage(reader(page.Verifier, page.conformance.runDecisionVector));

// The code around the three, asked as an HTTP server asks it. An answer is the status, the reason, and the name given.
// Node's server and a `Request` take the spaces around a field off; an ASGI server may leave them, so the Python gate is
// given them as they were sent. A body beside a passport in Node is what a JSON body parser made of it.
const answer = (...a) => a.filter(Boolean).join(" ");
async function doorOfNode({ steps, unsigned }) {
  const v = Verifier.fromDirectoryB64(DIRECTORY, roots.root_ed25519, roots.root_slh, "F2", false, AUDIENCE), o = { store: createPresentationStore(), now: () => NOW }, out = [];
  for (const s of steps) {
    const h = {};
    let code = 200, ref;
    const res = { setHeader: (k, x) => { h[k] = x; }, status: (c) => { code = c; return res; }, json: (b) => { ref = b.ref; } };
    const handler = s.path === PRIME_PATH ? ainraPrime(v, o) : ainraGate(v, { ...o, requireSignature: !unsigned });
    const rawBody = s.body === undefined ? undefined : Buffer.from(s.body, "base64");
    handler({ method: s.method, url: s.path, headers: Object.fromEntries(s.headers.map(([k, x]) => [k, trimmed(x)])), ...(rawBody && { rawBody }), ...(unsigned && rawBody && s.path !== PRIME_PATH && { body: JSON.parse(rawBody) }) }, res, () => {});
    out.push(answer(code, h["x-ainra-reason"], ref));
  }
  return out.join(", then ");
}
/** A request as an edge runtime hands it over. workerd gives a GET its body, and no `Request` can be made with that one. */
const arrived = ({ method, path, headers, body }) => {
  const url = `${AUDIENCE}${path}`, bytes = body === undefined ? undefined : Buffer.from(body, "base64");
  if (!bytes || !["GET", "HEAD"].includes(method)) return new Request(url, { method, headers, ...(bytes && { body: bytes }) });
  const clone = () => ({ method, url, headers: new Headers(headers), body: new Response(bytes).body, clone });
  return clone();
};
async function doorOfEdge({ steps }) {
  const g = await createAinraEdgeGate({ directory: DIRECTORY, roots, audience: AUDIENCE, now: () => NOW, maxPrimeBytes: 1 << 24 }), out = [];
  for (const s of steps) {
    const r = await g(arrived(s));
    out.push(r.allow ? "200" : answer(r.response.status, r.response.headers.get("x-ainra-reason"), (await r.response.json()).ref));
  }
  return out.join(", then ");
}
const never = (f) => async (c) => { try { return await f(c); } catch (e) { return `RAISED ${String(e?.message ?? e).slice(0, 60)}`; } };

const PYTHON = `
import asyncio, base64, json, sys
from ainra import AinraGate, PresentationStore, Verifier
from ainra.conformance import run_decision_vector
q = json.load(sys.stdin)
gates = {}
def gate(d, currency=False):
    key = json.dumps(d)
    if currency or key not in gates:
        g = Verifier.from_directory(d, q["roots"]["root_ed25519"], q["roots"]["root_slh"], audience=q["audience"], freshness="F2", currency=currency)
        if currency: return g
        gates[key] = g
    return gates[key]
async def app(scope, receive, send):
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"{}"})
async def step(door, s):
    got = {"body": b""}
    async def receive(): return {"type": "http.request", "body": base64.b64decode(s.get("body") or ""), "more_body": False}
    async def send(m):
        got["body"] += m.get("body", b"")
        if "status" in m: got["status"], got["headers"] = str(m["status"]), dict(m["headers"])
    await door({"type": "http", "method": s["method"], "path": s["path"], "raw_path": s["path"].encode(), "query_string": b"",
                "headers": [(k.encode("latin1"), v.encode("latin1")) for k, v in s["headers"]]}, receive, send)
    return " ".join(x for x in (got["status"], got["headers"].get(b"x-ainra-reason", b"").decode(), json.loads(got["body"]).get("ref")) if x)
async def through(c):
    door = AinraGate(app, gate(c["directory"]), now=q["now"], require_signature=not c.get("unsigned"), store=PresentationStore(), max_prime=1 << 24)
    return ", then ".join([await step(door, s) for s in c["steps"]])
def say(c):
    if c["kind"] == "door": return asyncio.run(through(c))
    if c["kind"] == "decision":
        r = run_decision_vector(c["vector"])
        return "valid" if r.get("ok") else r.get("head") or r["problem"]
    g = gate(c["directory"], c["kind"] == "currency")
    if g is None: return "no gate"
    if c["kind"] == "link":
        r = g.verify_link(c["link"], bytes.fromhex(q["linked"]), q["now"], "read:x")
        return "valid" if r["verdict"] == "valid" else r["reason"]
    r = g.verify(c["bundle"], q["now"])
    return "valid" if r.valid else r.reason
out = []
for c in q["cases"]:
    try: out.append(say(c))
    except Exception as e: out.append("RAISED " + repr(e)[:60])
print(json.dumps(out))`;

if (one === "directory-resigned" && !nativeKey(rootSlh)) {
  console.log(`skip ${one.padEnd(20)} this Node cannot sign SLH-DSA itself, and JavaScript would need half an hour (Node 24.7 or later can)`);
  process.exit(0);
}
const began = Date.now();
const cases = await CASES[one]();
const python = JSON.parse(execFileSync("python3", ["-c", PYTHON], { maxBuffer: 1 << 30, encoding: "utf8", env: { ...process.env, PYTHONPATH: `${ROOT}packages/sdk-py` },
  input: JSON.stringify({ roots, audience: AUDIENCE, now: NOW, linked: Buffer.from(linkedKey).toString("hex"), cases: cases.map(([, c]) => c) }) }));
const answers = [];
for (const [i, [n, c]] of cases.entries())
  answers.push({ name: `${one} · ${n}`, python: python[i], ...(c.kind === "door" ? { ...(c.unsigned ? {} : { edge: await never(doorOfEdge)(c) }), sdk: await never(doorOfNode)(c) } : { edge: await never(edge)(c), sdk: await never(sdk)(c), site: await never(site)(c) }) });

const said = (a) => [...("edge" in a ? [a.edge] : []), a.sdk, a.python, ...("site" in a ? [a.site] : [])];
const good = (x) => x === "valid" || /(^|then )20[01]( sha-256=:\S+)?$/.test(x);
const differ = answers.filter((a) => new Set(said(a)).size > 1);
const isReviewed = (a) => REVIEWED.some(([names, [edge, sdk, python]]) => names.test(a.name) && edge.test(a.edge) && sdk.test(a.sdk) && python.test(a.python) && (!("site" in a) || sdk.test(a.site)));
const fresh = differ.filter((a) => !isReviewed(a));
const sharp = fresh.filter((a) => said(a).some(good));
const gone = REVIEWED.filter(([names]) => answers.some((a) => names.test(a.name)) && !differ.some((a) => names.test(a.name)));
const raised = answers.filter((a) => said(a).some((x) => String(x).startsWith("RAISED")));
const accepted = answers.filter((a) => said(a).every(good)).length;
const whole = said(answers[0]).every(good);
const ok = whole && !fresh.length && !gone.length && !raised.length;

console.log(`${ok ? "ok  " : "FAIL"} ${one.padEnd(20)} ${answers.length} asked, ${accepted} valid, ${fresh.length} differ${fresh.length ? ` (${sharp.length} accepted by one and refused by another)` : ""}${differ.length > fresh.length ? ` and ${differ.length - fresh.length} as known` : ""}, ${((Date.now() - began) / 1000).toFixed(0)} s`);
const row = (a) => console.log(`     ${a.name.padEnd(56)} ${"edge" in a ? `edge ${String(a.edge).padEnd(22)} ` : ""}sdk ${String(a.sdk).padEnd(22)} python ${String(a.python).padEnd(22)}${"site" in a && a.site !== a.sdk ? ` site ${a.site}` : ""}`);
if (!whole) { console.log("     its own record is refused:"); row(answers[0]); }
[...sharp, ...fresh.filter((a) => !sharp.includes(a)), ...raised.filter((a) => !fresh.includes(a))].slice(0, rows).forEach(row);
for (const [names, , why] of gone) console.log(`     ${names}: kept as a difference (${why}), and the gates now agree. Take it off the list.`);
process.exit(ok ? 0 : 1);

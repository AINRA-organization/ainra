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
// Asked: the Rust core as the edge gate carries it, @ainra/sdk, and the Python package. Exit 1 on any difference that
// is not in REVIEWED below, and on any subject whose own unchanged record is not accepted (a sweep of refusals proves
// nothing).
import { readFileSync } from "node:fs";
import { execFileSync, execFile } from "node:child_process";
import { createHash, createPrivateKey, sign as nodeSign } from "node:crypto";
import { createRequire } from "node:module";
import { deflateSync } from "node:zlib";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = fileURLToPath(new URL("../", import.meta.url));

// Differences somebody looked at and kept, each with its reason. A name here that stops differing fails too: the list
// says what is true today.
const REVIEWED = new Map([]);

const SUBJECTS = ["passport", "hop", "hop-resigned", "party", "bundle", "status-resigned", "checkpoint-resigned", "copy",
  "copy-resigned", "directory", "directory-resigned", "link", "link-resigned", "currency", "currency-resigned", "head",
  "head-resigned", "decision-resigned", "misnamed"];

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
  let failed = 0, total = 0, valid = 0;
  const worker = async () => {
    for (let s; (s = queue.shift()); ) {
      const { code, out } = await new Promise((done) => execFile(process.execPath, [fileURLToPath(import.meta.url), `--one=${s}`, `--rows=${rows}`],
        { maxBuffer: 1 << 28 }, (e, stdout, stderr) => done({ code: e ? 1 : 0, out: stdout + stderr })));
      process.stdout.write(out);
      const n = /(\d+) asked, (\d+) valid/.exec(out);
      if (n) { total += +n[1]; valid += +n[2]; }
      failed += code;
    }
  };
  await Promise.all([worker(), worker(), worker()]);
  console.log(failed ? `\nSHAPES: ${failed} subject(s) disagree or did not run` : `\nSHAPES OK — ${total} records in every shape, ${valid} accepted, three gates, one answer each`);
  process.exit(failed ? 1 : 0);
}

const { slh_dsa_sha2_128s: slh } = await load("@noble/post-quantum/slh-dsa");
const { ml_dsa65: mldsa } = await load("@noble/post-quantum/ml-dsa");
const { ed25519 } = await load("@noble/curves/ed25519");
const { Verifier, jwkThumbprintEd25519 } = await import(`${ROOT}packages/sdk-ts/dist/index.js`);
const { runDecisionVector } = await import(`${ROOT}packages/sdk-ts/dist/conformance.js`);
const { core, initAinra } = await import(`${ROOT}packages/edge/src/_engine.mjs`);
await initAinra(readFileSync(`${ROOT}packages/edge/wasm/ainra_wasm_bg.wasm`));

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
  for (const x of [null, true, 0, 1, -1, 1.5, 2 ** 53, "", "x", [], {}, [null], [1], ["x"]]) yield [JSON.stringify(x), x];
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
    // The same registrar distrusted from a later leaf on, its log head and its last status list pinned by the root.
    const pins = { distrust_from_leaf: 900, distrust_root: b.checkpoint.root, distrust_status: u(sha(canon(statusBody))) };
    return sweep(directoryBody, ask).concat(sweep(pins, (p) => ask({ ...directoryBody, entries: [{ ...entry, ...(isObj(p) ? JSON.parse(JSON.stringify(p)) : {}) }] })).map(([n, c]) => [`pinned · ${n}`, c]),
    [["two registrars, in order", { entries: [entry, { ...entry, registrar: "registrar-08" }] }], ["two registrars, out of order", { entries: [entry, { ...entry, registrar: "registrar-06" }] }]]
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
};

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
const sdkGate = keep((d) => Verifier.fromDirectoryB64(d, roots.root_ed25519, roots.root_slh, "F2", false, AUDIENCE));
function sdk(c) {
  if (c.kind === "decision") return say(runDecisionVector(c.vector));
  const g = c.kind === "currency" ? Verifier.fromDirectoryB64(c.directory, roots.root_ed25519, roots.root_slh, "F2", true, AUDIENCE) : sdkGate(c.directory);
  if (!g) return "no gate";
  return say(c.kind === "link" ? g.verifyLink(c.link, linkedKey, NOW, "read:x") : g.verify(c.bundle, NOW));
}
const never = (f) => (c) => { try { return f(c); } catch (e) { return `RAISED ${String(e?.message ?? e).slice(0, 60)}`; } };

const PYTHON = `
import json, sys
from ainra import Verifier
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
def say(c):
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
const cases = CASES[one]();
const python = JSON.parse(execFileSync("python3", ["-c", PYTHON], { maxBuffer: 1 << 30, encoding: "utf8", env: { ...process.env, PYTHONPATH: `${ROOT}packages/sdk-py` },
  input: JSON.stringify({ roots, audience: AUDIENCE, now: NOW, linked: Buffer.from(linkedKey).toString("hex"), cases: cases.map(([, c]) => c) }) }));
const answers = cases.map(([n, c], i) => ({ name: `${one} · ${n}`, edge: never(edge)(c), sdk: never(sdk)(c), python: python[i] }));

const said = (a) => [a.edge, a.sdk, a.python];
const differ = answers.filter((a) => new Set(said(a)).size > 1);
const isReviewed = (a) => REVIEWED.has(a.name);
const fresh = differ.filter((a) => !isReviewed(a));
const sharp = fresh.filter((a) => said(a).some((x) => x === "valid"));
const gone = [...REVIEWED.keys()].filter((n) => n.startsWith(`${one} · `) && !differ.some((a) => a.name === n));
const raised = answers.filter((a) => said(a).some((x) => String(x).startsWith("RAISED")));
const accepted = answers.filter((a) => said(a).every((x) => x === "valid")).length;
const whole = said(answers[0]).every((x) => x === "valid");
const ok = whole && !fresh.length && !gone.length && !raised.length;

console.log(`${ok ? "ok  " : "FAIL"} ${one.padEnd(20)} ${answers.length} asked, ${accepted} valid, ${differ.length} differ${differ.length ? ` (${sharp.length} accepted by one and refused by another)` : ""}, ${((Date.now() - began) / 1000).toFixed(0)} s`);
const row = (a) => console.log(`     ${a.name.padEnd(56)} edge ${String(a.edge).padEnd(22)} sdk ${String(a.sdk).padEnd(22)} python ${a.python}`);
if (!whole) { console.log("     its own record is refused:"); row(answers[0]); }
[...sharp, ...fresh.filter((a) => !sharp.includes(a)), ...raised.filter((a) => !fresh.includes(a))].slice(0, rows).forEach(row);
for (const n of gone) console.log(`     ${n}: reviewed as a difference, and the gates now agree. Take it off the list.`);
process.exit(ok ? 0 : 1);

// SPDX-License-Identifier: Apache-2.0 OR MIT
// D-128 — a passport looked at again while something is open. The short look must never be kinder than the full one, so
// both are asked the same questions, over every list and clock here, and must give the same answer.
import test from "node:test";
import assert from "node:assert/strict";
import { deflateSync } from "node:zlib";
import { readFileSync } from "node:fs";
import { Verifier, canonicalize } from "../dist/index.js";

const fx = (n) => JSON.parse(readFileSync(new URL(`../../middleware/test/fixtures/${n}`, import.meta.url), "utf8"));
const NOW = 1776729600, roots = fx("roots.json"), directory = fx("directory.json");
const valid = fx("bundle-valid.json"), revoked = fx("bundle-revoked.json");
const make = (cls = "F2", currency = false, policy = {}) => Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh, cls, currency, "", policy);
const FIELDS = ["status_uri", "status_list", "status_len", "status_issued_at", "status_sig_ed25519", "status_sig_mldsa65", "fresh_head", "status_delegate_cert"];
const status = (b) => Object.fromEntries(FIELDS.map((k) => [k, b[k]]));
const flip = (s) => { const b = Buffer.from(s, "base64url"); b[5] ^= 1; return b.toString("base64url"); };

const LISTS = {
  clear: status(valid),
  revoked: status(revoked),
  "clear list, the other list's signatures": { ...status(valid), status_sig_ed25519: revoked.status_sig_ed25519, status_sig_mldsa65: revoked.status_sig_mldsa65 },
  "one bit of the classical signature": { ...status(valid), status_sig_ed25519: flip(valid.status_sig_ed25519) },
  "one bit of the post-quantum signature": { ...status(valid), status_sig_mldsa65: flip(valid.status_sig_mldsa65) },
  "re-dated": { ...status(valid), status_issued_at: NOW + 250 },
  "longer than signed": { ...status(valid), status_len: valid.status_len + 8 },
  "a list of its own": { ...status(valid), status_list: deflateSync(Buffer.alloc(512)).toString("base64url") },
  "another address": { ...status(valid), status_uri: "status://registrar-08/1" },
  "no signatures": { ...status(valid), status_sig_ed25519: undefined, status_sig_mldsa65: undefined },
  nothing: Object.fromEntries(FIELDS.map((k) => [k, undefined])),
};

test("the short look and the full check agree, for every list and every clock", () => {
  // The second policy refuses a directory that has become too old, 45 seconds after the passport was accepted.
  const policies = [{}, { maxDirectoryAgeS: NOW + 45 - Number(directory.issued_at) }, { deny: ["registrar-08"] }];
  let asked = 0;
  for (const cls of ["F1", "F2", "F3"]) for (const policy of policies) {
    const full = make(cls, false, policy), h = make(cls, false, policy).hold(valid, NOW);
    assert.equal(h.verdict, "valid");
    for (const [what, s] of Object.entries(LISTS)) for (const t of [NOW - 2, NOW, NOW + 29, NOW + 30, NOW + 45, NOW + 46, NOW + 59, NOW + 60, NOW + 299, NOW + 300, NOW + 86400]) {
      assert.deepEqual(h.held.recheck(s, t), full.verify({ ...valid, ...s }, t), `${cls} ${JSON.stringify(policy)} ${what} at ${t - NOW}`);
      asked++;
    }
  }
  assert.equal(asked, 3 * 3 * 11 * 11);
  assert.equal(make("F2", false, { deny: ["registrar-07"] }).hold(valid, NOW).reason, "denied_by_policy");
});

test("asked again and again in one minute, it still sees the revocation, the age and the forgery", () => {
  const v = make(), h = v.hold(valid, NOW);
  assert.equal(h.verdict, "valid");
  for (let i = 0; i < 5; i++) {
    assert.equal(h.held.recheck(LISTS.clear, NOW + i).verdict, "valid");
    assert.equal(h.held.recheck(LISTS["a list of its own"], NOW + i).reason, "stale_status");
    assert.equal(h.held.recheck(LISTS.revoked, NOW + i).reason, "revoked");
  }
});

test("a passport that does not verify cannot be held", () => {
  assert.deepEqual(make().hold(revoked, NOW), { verdict: "invalid", reason: "revoked" });
  assert.equal(make().hold({}, NOW).verdict, "invalid");
  assert.equal(make().hold({ ...valid, claims: revoked.claims.slice(0, -8) }, NOW).verdict, "invalid");
});

test("currency mode keeps its memory of heads: an older one is refused, held or not", () => {
  const v = make("F2", true), h = v.hold(valid, NOW);
  assert.equal(h.verdict, "valid");
  assert.equal(h.held.recheck(LISTS.revoked, NOW).verdict, "invalid");
  const plain = make("F2", true);
  plain.verify(valid, NOW); plain.verify({ ...valid, ...LISTS.revoked }, NOW);
  assert.deepEqual(h.held.recheck(LISTS.clear, NOW), plain.verify(valid, NOW));
});

test("at the far edges of its life the short look and the full check still agree", async () => {
  // Lists of any date need a key that signs them, so this test puts its own status key into two verifiers' anchors.
  const { ed25519 } = await import("@noble/curves/ed25519");
  const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa");
  const edKey = ed25519.utils.randomPrivateKey(), ml = ml_dsa65.keygen(new Uint8Array(32).fill(7));
  const own = (v) => { v.anchors["registrar-07"].statusKey = { ed25519: ed25519.getPublicKey(edKey), mldsa65: ml.publicKey }; return v; };
  const list = (t, of = valid) => {
    const m = new TextEncoder().encode(canonicalize({ bit_len: of.status_len, issued_at: t, status_list: of.status_list, uri: of.status_uri }));
    return { ...status(of), status_issued_at: t, status_sig_ed25519: Buffer.from(ed25519.sign(m, edKey)).toString("base64url"), status_sig_mldsa65: Buffer.from(ml_dsa65.sign(ml.secretKey, m)).toString("base64url") };
  };
  const claims = JSON.parse(Buffer.from(valid.claims, "base64url").toString("utf8")), cert = valid.checkpoint_sig.cert ?? valid.checkpoint_sig;
  // The second registrar is distrusted from a later leaf on, with no head pinned (D-044): its certificates still end.
  const cutoff = (v) => { v.anchors["registrar-07"].distrustFromLeaf = 2 ** 40; return v; };
  for (const as of [(v) => v, cutoff]) {
    const full = as(own(make())), h = as(own(make())).hold({ ...valid, ...list(NOW) }, NOW);
    assert.equal(h.verdict, "valid");
    const seen = new Set();
    for (const edge of [claims.nbf, claims.exp, cert.nbf, cert.exp].filter(Number.isSafeInteger)) for (const t of [edge - 1, edge, edge + 1]) for (const of of [valid, revoked]) {
      const s = list(t, of), a = h.held.recheck(s, t), b = full.verify({ ...valid, ...s }, t);
      assert.deepEqual(a, b, `at ${t}`);
      seen.add(a.reason ?? a.verdict);
    }
    assert.deepEqual([...seen].sort(), ["checkpoint_invalid", "expired", "not_yet_valid", "revoked", "valid"], "every edge was really met");
  }
});

test("a pinned list is read as the core reads it: an unreadable one is no status, a short one revokes", async () => {
  const { createHash } = await import("node:crypto");
  const g = JSON.parse(readFileSync(new URL("../../../vectors/v1-gate/g49-status-pinned-honest-work-stands.json", import.meta.url), "utf8"));
  // The pin is set here in memory: the root would sign the same digest.
  const pinned = (b) => {
    const v = Verifier.fromDirectoryB64(g.directory, g.roots.root_ed25519, g.roots.root_slh, g.freshness);
    const pub = { bit_len: b.status_len, issued_at: b.status_issued_at, status_list: b.status_list, uri: b.status_uri };
    for (const info of Object.values(v.anchors)) if (info.distrustStatus) info.distrustStatus = new Uint8Array(createHash("sha256").update(canonicalize(pub)).digest());
    return v.verify(b, g.now);
  };
  assert.equal(pinned(g.bundle).verdict, "valid");
  assert.equal(pinned({ ...g.bundle, status_list: g.bundle.status_list + "=" }).reason, "stale_status");
  assert.equal(pinned({ ...g.bundle, status_len: 0 }).reason, "revoked");
  assert.equal(pinned({ ...g.bundle, status_sig_ed25519: "\ud800" }).reason, "schema_violation");
});

test("a list remembered once counts only for the registrar and the key that vouched for it", () => {
  // Two registrars may publish under one address. Here the same entry's status key is replaced after the hold, which
  // is the case a list remembered by its bytes alone would answer for the wrong key.
  const g = (n) => JSON.parse(readFileSync(new URL(`../../../vectors/v1-gate/${n}.json`, import.meta.url), "utf8"));
  const v = g("g01-valid"), b = v.bundle;
  const verifier = Verifier.fromDirectoryB64(v.directory, v.roots.root_ed25519, v.roots.root_slh, v.freshness);
  const h = verifier.hold(b, v.now);
  assert.equal(h.verdict, "valid");
  const st = { status_uri: b.status_uri, status_list: b.status_list, status_len: b.status_len, status_issued_at: b.status_issued_at,
    status_sig_ed25519: b.status_sig_ed25519, status_sig_mldsa65: b.status_sig_mldsa65 };
  assert.equal(h.held.recheck(st, v.now).verdict, "valid");
  const info = Object.values(verifier.anchors)[0];
  info.statusKey = { ed25519: new Uint8Array(32).fill(1), mldsa65: info.statusKey.mldsa65 };
  assert.deepEqual(h.held.recheck(st, v.now), verifier.verify(b, v.now));
  assert.equal(h.held.recheck(st, v.now).reason, "stale_status");
});

test("a delegator's passport that ends first ends the held passport too (D-113)", async () => {
  // The corpus' delegators live as long as their delegate, so this re-signs g54 with an issuer key and a log of its own:
  // the first delegator's window is made shorter on both sides, and the log's new head is pinned instead of signed.
  const { ed25519 } = await import("@noble/curves/ed25519");
  const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa");
  const { sha256 } = await import("@noble/hashes/sha2");
  const g = JSON.parse(readFileSync(new URL("../../../vectors/v1-gate/g54-bound-chain-with-its-parties.json", import.meta.url), "utf8"));
  const b64 = (x) => Buffer.from(x).toString("base64url"), open = (c) => JSON.parse(Buffer.from(c, "base64url").toString("utf8"));
  const bytes = (o) => new TextEncoder().encode(canonicalize(o)), H = (...p) => sha256(Buffer.concat(p.map((x) => Buffer.from(x))));
  const leaf = (m) => H([0], m), body = ({ log, ...c }) => bytes(c);
  const edKey = ed25519.utils.randomPrivateKey(), ml = ml_dsa65.keygen(new Uint8Array(32).fill(9));
  const signed = (claims) => ({ claims: b64(claims), issuer_sig: { ed25519: b64(ed25519.sign(claims, edKey)), mldsa65: b64(ml_dsa65.sign(ml.secretKey, claims)) } });
  const subject = open(g.bundle.claims), [first, second] = g.bundle.chain_parties.map((q) => open(q.claims));
  Object.assign(first, { nbf: 1500, exp: 2500 });
  const leaves = [...subject.act_chain.map((h) => leaf(bytes({ from: h.from, to: h.to, granted: h.granted, exp: h.exp }))), leaf(body(first)), leaf(body(second)), leaf(body(subject))];
  while (leaves.length < 8) leaves.push(leaf([leaves.length]));
  const rows = [leaves]; while (rows.at(-1).length > 1) rows.push(rows.at(-1).filter((_, i) => i % 2 === 0).map((l, i) => H([1], l, rows.at(-1)[2 * i + 1])));
  const proof = (i) => rows.slice(0, -1).map((r, k) => b64(r[(i >> k) ^ 1]));
  const at = subject.act_chain.length, root = rows.at(-1)[0];
  const bundle = {
    ...g.bundle, ...signed(bytes(subject)), leaf_index: at + 2, inclusion_proof: proof(at + 2),
    hop_proofs: subject.act_chain.map((_, i) => ({ leaf_index: i, proof: proof(i) })),
    chain_parties: [first, second].map((c, i) => ({ ...signed(bytes(c)), leaf_index: at + i, inclusion_proof: proof(at + i) })),
    checkpoint: { ...g.bundle.checkpoint, size: 8, root: b64(root) },
  };
  const verifier = () => {
    const v = Verifier.fromDirectoryB64(g.directory, g.roots.root_ed25519, g.roots.root_slh, "F3");
    const info = v.anchors[subject.iss.split(":")[2]];
    Object.assign(info, { issuerKey: { ed25519: ed25519.getPublicKey(edKey), mldsa65: ml.publicKey }, distrustFromLeaf: 8, distrustRoot: root, chainsBoundFromLeaf: 0 });
    return v;
  };
  const full = verifier(), h = verifier().hold(bundle, g.now), seen = new Set();
  assert.equal(h.verdict, "valid", h.reason);
  for (const t of [g.now, 2499, 2500, 2501, 2999, 3000]) {
    const a = h.held.recheck(status(bundle), t);
    assert.deepEqual(a, full.verify(bundle, t), `at ${t}`);
    seen.add(`${t} ${a.reason ?? a.verdict}`);
  }
  assert.ok(seen.has("2499 valid") && seen.has("2500 chain_party_unbound") && seen.has("3000 expired"), [...seen].join(", "));
});

test("what is held is what was verified, whatever happens to the caller's object", () => {
  const mine = structuredClone(valid), h = make().hold(mine, NOW);
  mine.claims = "x"; mine.checkpoint_sig = null;
  assert.equal(h.held.recheck(LISTS.clear, NOW).verdict, "valid");
});

test("D-130: a held passport of a distrusted registrar stands beside the list the root pinned, and no other", () => {
  const g = (n) => JSON.parse(readFileSync(new URL(`../../../vectors/v1-gate/${n}.json`, import.meta.url), "utf8"));
  const honest = g("g49-status-pinned-honest-work-stands"), clean = g("g50-status-pinned-redated");
  for (const currency of [false, true]) {
    const v = Verifier.fromDirectoryB64(honest.directory, honest.roots.root_ed25519, honest.roots.root_slh, "F2", currency);
    const h = v.hold(honest.bundle, honest.now);
    assert.equal(h.verdict, "valid");
    // The pinned list has no age of its own; another one is refused although the registrar's key signed it.
    assert.deepEqual(h.held.recheck(status(honest.bundle), honest.now + 86400), { verdict: "valid" });
    assert.deepEqual(h.held.recheck(status(clean.bundle), honest.now), { verdict: "invalid", reason: "registrar_distrusted" });
  }
});

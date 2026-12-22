// SPDX-License-Identifier: Apache-2.0 OR MIT
// D-128 — an answer still open when its agent is switched off. Real sockets on loopback, and real signed lists: the
// two fixtures are one passport with the registrar's status list before and after it was revoked.
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { deflateSync } from "node:zlib";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";
import { Verifier, createDecisionLog, verifyDecisionChain } from "@ainra/sdk";
import { ainraGate, ainraLinkGate, watchPassport, holdStream, shareSource } from "../dist/index.js";

const fx = (n) => JSON.parse(readFileSync(new URL(`./fixtures/${n}`, import.meta.url), "utf8"));
const NOW = 1776729600;
const valid = fx("bundle-valid.json"), revoked = fx("bundle-revoked.json"), roots = fx("roots.json");
const verifier = Verifier.fromDirectoryB64(fx("directory.json"), roots.root_ed25519, roots.root_slh);
const asServed = (b) => ({ uri: b.status_uri, status_list_b64: b.status_list, bit_len: b.status_len, issued_at: b.status_issued_at, sig_ed25519: b.status_sig_ed25519, sig_mldsa65: b.status_sig_mldsa65 });
const CLEAR = asServed(valid), REVOKED = asServed(revoked);
const EVERY = 40;
const until = async (f, ms = 3000) => { const end = Date.now() + ms; while (!f()) { if (Date.now() > end) return false; await sleep(5); } return true; };

/** A server that streams a line every 10 ms for ever, behind the gate. `read()` follows it as a client does. */
async function streaming(gate) {
  const open = new Set();
  const server = http.createServer({ maxHeaderSize: 256 * 1024 }, (req, res) => { // whole bundles travel in a header here; real agents send them once
    res.status = (c) => { res.statusCode = c; return res; };
    res.json = (b) => { res.setHeader("content-type", "application/json"); res.end(JSON.stringify(b)); };
    gate(req, res, () => {
      const t = setInterval(() => res.write("word\n"), 10);
      open.add(t);
      res.on("close", () => { clearInterval(t); open.delete(t); });
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const read = (headers) => new Promise((resolve) => {
    const got = { bytes: 0, ended: false, dropped: false, status: 0 };
    http.get({ port: server.address().port, path: "/orders", headers, agent: false }, (r) => {
      got.status = r.statusCode;
      r.on("data", (d) => { got.bytes += d.length; });
      r.on("end", () => { got.ended = r.complete; });
      r.on("error", () => { got.dropped = true; });
      got.stop = () => r.destroy();
      resolve(got);
    });
  });
  return { read, open, close: () => { server.closeAllConnections(); server.close(); } };
}
const header = (b) => ({ "x-ainra-passport": Buffer.from(JSON.stringify(b)).toString("base64url") });

test("the gap itself: without `streams`, a stream opened before the switch-off keeps talking after it", async () => {
  const s = await streaming(ainraGate(verifier, { now: () => NOW }));
  try {
    const got = await s.read(header(valid));
    await sleep(EVERY * 6);
    const then = got.bytes;
    await sleep(EVERY * 2);
    assert.ok(got.bytes > then && !got.dropped, "nothing looks again, so it flows on");
  } finally { s.close(); }
});

test("switched off: the open stream is dropped, unfinished, and the cut is on the record", async () => {
  const sdkRequire = createRequire(new URL("../../sdk-ts/package.json", import.meta.url));
  const { ed25519 } = await import(pathToFileURL(sdkRequire.resolve("@noble/curves/ed25519")).href);
  const secret = ed25519.utils.randomPrivateKey(), pub = ed25519.getPublicKey(secret), lines = [];
  const decisions = createDecisionLog({ gatePublic: pub, sign: (m) => ed25519.sign(m, secret), append: (l) => lines.push(l), freshness: "F2" });
  let list = CLEAR; const cuts = [];
  const s = await streaming(ainraGate(verifier, { now: () => NOW, decisions, streams: { everyMs: EVERY, source: () => list, onCut: (r) => cuts.push(r) } }));
  try {
    const got = await s.read(header(valid));
    await sleep(EVERY * 6);
    assert.ok(got.bytes > 0 && !got.dropped, "an agent in good standing is not disturbed");
    list = REVOKED;
    assert.ok(await until(() => got.dropped), "the stream must be cut");
    assert.equal(got.ended, false, "half an answer must not look like a whole one");
    assert.deepEqual(cuts, ["revoked"]);
    assert.ok(await until(() => s.open.size === 0), "the handler hears the close and stops working");
    assert.deepEqual(verifyDecisionChain(lines, pub), { ok: true, count: 2 });
    const [a, b] = lines.map((l) => JSON.parse(l));
    assert.deepEqual([a.verdict, b.verdict, b.reason, b.operator], ["valid", "invalid", "revoked", undefined]);
  } finally { s.close(); }
});

test("the agent is refused at the door too, as before", async () => {
  const s = await streaming(ainraGate(verifier, { now: () => NOW, streams: { everyMs: EVERY, source: () => REVOKED } }));
  try { assert.equal((await s.read(header(revoked))).status, 403); } finally { s.close(); }
});

test("a source that lies, breaks or goes silent buys time only until the last genuine list is too old", async () => {
  const forged = { ...CLEAR, issued_at: NOW + 299, status_list_b64: deflateSync(Buffer.alloc(512)).toString("base64url") };
  for (const [what, source] of [
    ["a forged all-clear", () => forged],
    ["an error", () => { throw new Error("down"); }],
    ["a refused call", () => Promise.reject(new Error("down"))],
    ["silence", () => new Promise(() => {})],
    ["rubbish", () => null],
    ["the same old list for ever", () => CLEAR],
  ]) {
    let now = NOW;
    const w = watchPassport(verifier, valid, { source, everyMs: 15, now: () => now });
    await sleep(80);
    assert.equal(w.reason, undefined, `${what}: still inside the freshness class (5 minutes)`);
    now = NOW + 299; // the list was signed at NOW - 1: 300 seconds old, the last second it counts
    await sleep(60);
    assert.equal(w.reason, undefined, `${what}: 300 seconds old`);
    now = NOW + 300;
    assert.ok(await until(() => w.reason !== undefined), `${what}: must be cut when nothing genuine is left`);
    assert.equal(w.reason, "stale_status", what);
    assert.ok(w.signal.aborted);
    w.stop();
  }
});

test("news that comes late still cuts", async () => {
  let tell;
  const w = watchPassport(verifier, valid, { source: () => new Promise((r) => { tell ??= r; }), everyMs: 15, now: () => NOW });
  await sleep(70);
  assert.equal(w.reason, undefined);
  tell(REVOKED);
  assert.ok(await until(() => w.reason === "revoked"));
});

test("the passport or the running copy's credential ends while the stream is open", async () => {
  const exp = JSON.parse(Buffer.from(valid.claims, "base64url").toString("utf8")).exp;
  assert.ok(exp > NOW);
  let now = NOW;
  const copy = watchPassport(verifier, { ...valid, instance: { exp: NOW + 60 } }, { source: () => CLEAR, everyMs: 15, now: () => now });
  await sleep(50);
  assert.equal(copy.reason, undefined);
  now = NOW + 60;
  assert.ok(await until(() => copy.reason === "instance_expired"));
  const odd = watchPassport(verifier, { ...valid, instance: {} }, { source: () => CLEAR, everyMs: 15, now: () => NOW });
  assert.ok(await until(() => odd.reason === "instance_expired"), "a credential with no end is not an endless one");
});

test("a verifier replaced on a directory refresh is the one that judges", async () => {
  let current = verifier;
  const w = watchPassport(() => current, valid, { source: () => CLEAR, everyMs: 15, now: () => NOW });
  await sleep(50);
  assert.equal(w.reason, undefined);
  current = { hold: () => ({ verdict: "invalid", reason: "denied_by_policy" }) };
  assert.ok(await until(() => w.reason === "denied_by_policy"));
  const broken = watchPassport({ hold: () => { throw new Error("bug"); } }, valid, { source: () => CLEAR, everyMs: 15, now: () => NOW });
  assert.ok(await until(() => broken.reason === "schema_violation"), "a judge that breaks does not keep a stream open");
});

test("a gate given a function asks it at every request and every look; no verifier is a refusal", { timeout: 10_000 }, async () => {
  let current = verifier; const cuts = [];
  const s = await streaming(ainraGate(() => current, { now: () => NOW, streams: { everyMs: EVERY, source: () => CLEAR, onCut: (r) => cuts.push(r) } }));
  try {
    const got = await s.read(header(valid));
    await sleep(EVERY * 4);
    assert.ok(got.bytes > 0 && !got.dropped);
    // The directory was refreshed, and this gate's new verifier refuses the registrar.
    current = Verifier.fromDirectoryB64(fx("directory.json"), roots.root_ed25519, roots.root_slh, "F2", false, "", { deny: ["registrar-07"] });
    assert.ok(await until(() => got.dropped), "an answer already open is cut");
    assert.deepEqual(cuts, ["denied_by_policy"]);
    assert.equal((await s.read(header(valid))).status, 403, "and a new request is refused");
    for (const broken of [null, undefined, Promise.resolve(verifier), {}, 5]) {
      current = broken;
      assert.equal((await s.read(header(valid))).status, 403, String(broken));
    }
  } finally { s.close(); }
  const thrown = await streaming(ainraGate(() => { throw new Error("refresh failed"); }, { now: () => NOW }));
  try { assert.equal((await thrown.read(header(valid))).status, 403); } finally { thrown.close(); }
});

test("a registrar the new directory distrusts does not keep its open answers by never answering", { timeout: 5_000 }, async () => {
  let current = verifier;
  const w = watchPassport(() => current, valid, { source: () => new Promise(() => {}), everyMs: 30, now: () => NOW });
  current = { hold: () => ({ verdict: "invalid", reason: "registrar_distrusted" }) };
  await new Promise((r) => { const t = setTimeout(r, 2_000); w.signal.addEventListener("abort", () => { clearTimeout(t); r(); }); });
  assert.equal(w.reason, "registrar_distrusted");
});

test("the verifier that judged the request holds its answer, so a refresh right after it still reaches the answer", async () => {
  // A function that has the new directory by its second call: the gate must not mistake that one for the judge.
  const denying = Verifier.fromDirectoryB64(fx("directory.json"), roots.root_ed25519, roots.root_slh, "F2", false, "", { deny: ["registrar-07"] });
  let calls = 0; const cuts = [];
  const s = await streaming(ainraGate(() => (calls++ === 0 ? verifier : denying), { now: () => NOW, streams: { everyMs: EVERY, source: () => CLEAR, onCut: (r) => cuts.push(r) } }));
  try {
    const got = await s.read(header(valid));
    assert.equal(got.status, 200);
    assert.ok(await until(() => got.dropped), "cut by the new directory");
    assert.deepEqual(cuts, ["denied_by_policy"]);
  } finally { s.close(); }
});

test("after a refresh the new verifier judges the newest list, not the one held since the door", async () => {
  // Currency-like: every list counts for 30 seconds. The door's list is 40 seconds old by the refresh, the source's 5.
  const T = NOW, judged = [];
  const fresh = (b, t) => t - b.status_issued_at <= 30;
  const judge = (name) => ({ hold: (b, t) => { judged.push([name, b.status_issued_at]); return fresh(b, t)
    ? { verdict: "valid", held: { recheck: (st, u) => (fresh(st, u) ? { verdict: "valid" } : { verdict: "invalid", reason: "stale_status" }) } }
    : { verdict: "invalid", reason: "stale_status" }; } });
  const a = judge("door"), b = judge("refreshed");
  let current = a, clock = T;
  const bundle = { ...valid, status_issued_at: T };
  const w = watchPassport(() => current, bundle, { source: () => ({ ...CLEAR, issued_at: clock - 5 }), everyMs: 15, now: () => clock, held: a.hold(bundle, T).held, by: a });
  await sleep(60);
  clock = T + 40; current = b;
  assert.ok(await until(() => judged.some(([n]) => n === "refreshed")));
  await sleep(100);
  assert.equal(w.reason, undefined, `an honest answer stays open: ${JSON.stringify(judged)}`);
  w.stop();
});

test("at a refresh an older genuine list from the source does not take the place of the one held", async () => {
  // Every list counts for 120 seconds. The door's list is from T; the source serves one from T-100, genuine and still
  // fresh at the refresh. Kept in place of the newer one it would go stale 100 seconds early once the source is silent.
  const T = NOW, judged = [];
  let clock = T + 5, silent = false;
  const says = (b, t) => (t - b.status_issued_at <= 120 ? { verdict: "valid" } : { verdict: "invalid", reason: "stale_status" });
  const judge = (name) => ({ hold: (b, t) => { judged.push([name, b.status_issued_at]); const r = says(b, t);
    return r.verdict === "valid" ? { verdict: "valid", held: { recheck: (st, u) => says(st, u) } } : r; } });
  const a = judge("door"), b = judge("refreshed");
  let current = a;
  const bundle = { ...valid, status_issued_at: T };
  const source = () => { if (silent) throw new Error("unreachable"); return { ...CLEAR, issued_at: T - 100 }; };
  const w = watchPassport(() => current, bundle, { source, everyMs: 15, now: () => clock, held: a.hold(bundle, T).held, by: a });
  await sleep(60);
  current = b;
  assert.ok(await until(() => judged.some(([n]) => n === "refreshed")));
  await sleep(60);
  assert.deepEqual(judged.filter(([n]) => n === "refreshed").map(([, t]) => t), [T], "the new verifier judged only the newer list");
  silent = true; clock = T + 60; // the older list would be 160 seconds old now, the held one 60
  await sleep(100);
  assert.equal(w.reason, undefined, `an honest answer stays open: ${JSON.stringify(judged)}`);
  w.stop();
});

test("link mode: an older genuine list never replaces a newer one, and a refreshed verifier judges open answers", async () => {
  // No vector holds one list signed twice, so the judge here is a plain one: every list is genuine for 300 seconds.
  const ok = JSON.parse(readFileSync(new URL("../../../vectors/v1-link/l01-valid.json", import.meta.url), "utf8"));
  const tp = JSON.parse(Buffer.from(ok.link.claims, "base64url")).subject.thumbprint;
  const served = (at) => ({
    index: { registrar: "", checkpoint: ok.link.checkpoint, checkpoint_sig: ok.link.checkpoint_sig, links: [{ thumbprint: tp, claims: ok.link.claims, registrar_sig: ok.link.registrar_sig, leaf_index: ok.link.leaf_index, inclusion_proof: ok.link.inclusion_proof }] },
    status: { ...asServed(ok.link), issued_at: at },
  });
  const plain = (deny) => ({ verify() {}, hold() {}, verifyLink: (l, _k, t) => (deny ? { verdict: "invalid", reason: "denied_by_policy" }
    : t - l.status_issued_at > 300 ? { verdict: "invalid", reason: "stale_status" } : { verdict: "valid", passport: "p", operator: "o" }) });
  const T = ok.now; let clock = T + 200, answer = served(T + 200), asked = 0, current = plain(false); const cuts = [];
  const s = await streaming(ainraLinkGate(() => current, { verifiedKey: () => Buffer.from(ok.presented_key, "base64url"), source: () => { asked++; return answer; }, now: () => clock, streams: { everyMs: EVERY, onCut: (r) => cuts.push(r) } }));
  try {
    const got = await s.read({});
    assert.equal(got.status, 200);
    // The gate asks its source at most once a second; one real ask after a change, then a few looks at its answer.
    const looks = async () => { asked = 0; assert.ok(await until(() => asked >= 1)); await sleep(EVERY * 3); };
    await looks();
    answer = served(T); await looks(); // a mirror that fell behind
    clock = T + 450; await looks();
    assert.ok(!got.dropped, "judged by the newer list");
    current = plain(true);
    assert.ok(await until(() => got.dropped), "the refreshed verifier cuts it");
    assert.deepEqual(cuts, ["denied_by_policy"]);
  } finally { s.close(); }
});

test("an older genuine list never takes the place of a newer one", async () => {
  // Lists of any date need a key that signs them, so this verifier's anchor carries the test's own status key.
  const sdk = createRequire(new URL("../../sdk-ts/package.json", import.meta.url));
  const { ed25519 } = await import(pathToFileURL(sdk.resolve("@noble/curves/ed25519")).href);
  const { ml_dsa65 } = await import(pathToFileURL(sdk.resolve("@noble/post-quantum/ml-dsa")).href);
  const { canonicalize } = await import("@ainra/sdk");
  const edKey = ed25519.utils.randomPrivateKey(), ml = ml_dsa65.keygen(new Uint8Array(32).fill(5));
  const v = Verifier.fromDirectoryB64(fx("directory.json"), roots.root_ed25519, roots.root_slh);
  v.anchors["registrar-07"].statusKey = { ed25519: ed25519.getPublicKey(edKey), mldsa65: ml.publicKey };
  const list = (t) => {
    const m = new TextEncoder().encode(canonicalize({ bit_len: CLEAR.bit_len, issued_at: t, status_list: CLEAR.status_list_b64, uri: CLEAR.uri }));
    return { ...CLEAR, issued_at: t, sig_ed25519: Buffer.from(ed25519.sign(m, edKey)).toString("base64url"), sig_mldsa65: Buffer.from(ml_dsa65.sign(ml.secretKey, m)).toString("base64url") };
  };
  const first = list(NOW), newer = list(NOW + 200); // signed once: signing takes longer than a look
  let news = newer, now = NOW + 200, asked = 0;
  const bundle = { ...valid, status_issued_at: first.issued_at, status_sig_ed25519: first.sig_ed25519, status_sig_mldsa65: first.sig_mldsa65 };
  const w = watchPassport(v, bundle, { source: () => { asked++; return news; }, everyMs: 20, now: () => now });
  assert.ok(await until(() => asked >= 2) && w.reason === undefined);
  news = first; asked = 0; // a mirror that fell behind, or replays
  assert.ok(await until(() => asked >= 3));
  now = NOW + 450; asked = 0; // the older list is too old now, the newer one is not
  assert.ok(await until(() => asked >= 3));
  assert.equal(w.reason, undefined, "judged by the newer list");
  now = NOW + 501;
  assert.ok(await until(() => w.reason === "stale_status"), "and the newer one ages like any other");
});

test("a process that slept does not send one more piece on an old decision", async () => {
  let now = NOW;
  const w = watchPassport(verifier, valid, { source: () => CLEAR, everyMs: 30, now: () => now });
  now = NOW + 3600;
  const end = performance.now() + 60; while (performance.now() < end); // the timers cannot run here
  assert.equal(w.check(), false);
  assert.equal(w.reason, "stale_status");
});

test("a stream that ended is not watched; many streams ask the source once", async () => {
  let asked = 0;
  const source = shareSource(() => { asked++; return CLEAR; }, 1000);
  const many = Array.from({ length: 20 }, () => watchPassport(verifier, valid, { source, everyMs: 20, now: () => NOW }));
  await sleep(60);
  assert.equal(asked, 1);
  many.forEach((w) => w.stop());
  let after = 0;
  const w = watchPassport(verifier, valid, { source: () => { after++; return REVOKED; }, everyMs: 15, now: () => NOW });
  w.stop();
  await sleep(60);
  assert.equal(after, 0);
  assert.equal(w.signal.aborted, false, "an answer that finished is not called cut");
});

test("a web stream: the reader gets an error, never a quiet end, and the source is cancelled", async () => {
  let list = CLEAR, cancelled = false, timer;
  const body = new ReadableStream({
    start(c) { timer = setInterval(() => c.enqueue(new TextEncoder().encode("word\n")), 5); },
    cancel() { cancelled = true; clearInterval(timer); },
  });
  const w = watchPassport(verifier, valid, { source: () => list, everyMs: 20, now: () => NOW });
  const reader = holdStream(body, w).getReader();
  for (let i = 0; i < 10; i++) assert.equal((await reader.read()).done, false);
  list = REVOKED;
  await assert.rejects(async () => { for (;;) if ((await reader.read()).done) return; }, /revoked/);
  assert.ok(await until(() => cancelled));
  const short = holdStream(new Response("whole").body, watchPassport(verifier, valid, { source: () => CLEAR, everyMs: 20, now: () => NOW }));
  assert.equal(await new Response(short).text(), "whole");
});

test("a gate asked to cut answers on something that cannot be cut says so at once", () => {
  const res = { status: () => res, json() {}, setHeader() {} };
  const gate = ainraGate(verifier, { now: () => NOW, streams: { source: () => CLEAR } });
  assert.throws(() => gate({ headers: header(valid) }, res, () => assert.fail("must not pass")), /Node response/);
});

test("link mode: a linked key's stream is cut when its link is revoked", async () => {
  const vec = (n) => JSON.parse(readFileSync(new URL(`../../../vectors/v1-link/${n}.json`, import.meta.url), "utf8"));
  const ok = vec("l01-valid"), off = vec("l05-link-revoked");
  const served = (v, link = ok.link) => ({
    index: { registrar: "", checkpoint: link.checkpoint, checkpoint_sig: link.checkpoint_sig, links: [{ thumbprint: JSON.parse(Buffer.from(link.claims, "base64url")).subject.thumbprint, claims: link.claims, registrar_sig: link.registrar_sig, leaf_index: link.leaf_index, inclusion_proof: link.inclusion_proof }] },
    status: asServed(v.link),
  });
  let now = served(ok); const cuts = [];
  const v = Verifier.fromDirectoryB64(ok.directory, ok.roots.root_ed25519, ok.roots.root_slh, ok.freshness);
  const s = await streaming(ainraLinkGate(v, { verifiedKey: () => Buffer.from(ok.presented_key, "base64url"), source: () => now, now: () => ok.now, streams: { everyMs: EVERY, onCut: (r) => cuts.push(r) } }));
  try {
    const got = await s.read({});
    assert.equal(got.status, 200);
    await sleep(EVERY * 5);
    assert.ok(got.bytes > 0 && !got.dropped);
    now = served(off, off.link);
    assert.ok(await until(() => got.dropped, 4000));
    assert.deepEqual(cuts, ["revoked"]);
  } finally { s.close(); }
});

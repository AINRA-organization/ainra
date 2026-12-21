// SPDX-License-Identifier: Apache-2.0 OR MIT
// D-128 — an answer still open when its agent is switched off, at the edge. The judge here is the core in WebAssembly
// on real signed lists: one passport, with its registrar's status list before and after it was revoked. An ACCEPTED
// request needs an instance key no fixture publishes: `make stream-cut` proves the whole gate against a live registrar.
import test from "node:test";
import assert from "node:assert/strict";
import { deflateSync } from "node:zlib";
import { readFileSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";
import { initAinra, createAinraEdgeGate } from "../src/index.mjs";
import { watchBundle, shareSource, holdResponse, createWatch } from "../src/watch.mjs";
import { runGateVector } from "../src/conformance.mjs";

await initAinra(readFileSync(new URL("../wasm/ainra_wasm_bg.wasm", import.meta.url)));
const fx = (n) => JSON.parse(readFileSync(new URL(`../../middleware/test/fixtures/${n}`, import.meta.url), "utf8"));
const directory = fx("directory.json"), roots = fx("roots.json"), valid = fx("bundle-valid.json"), revoked = fx("bundle-revoked.json");
const NOW = 1776729600, AUD = "https://api.example";
const asServed = (b) => ({ uri: b.status_uri, status_list_b64: b.status_list, bit_len: b.status_len, issued_at: b.status_issued_at, sig_ed25519: b.status_sig_ed25519, sig_mldsa65: b.status_sig_mldsa65 });
const CLEAR = asServed(valid), REVOKED = asServed(revoked);
const judge = (bundleJson, t) => {
  const e = runGateVector({ directory, roots, audience: "", freshness: "F2", now: t, bundle: JSON.parse(bundleJson) });
  return { status: e.verdict, reason: e.reason };
};
const watch = (o) => watchBundle({ judge, bundle: valid, everyMs: 20, now: () => NOW, source: () => CLEAR, ...o });
const until = async (f, ms = 5000) => { const end = Date.now() + ms; while (!f()) { if (Date.now() > end) return false; await sleep(5); } return true; };

test("the judge in these tests tells the two lists apart", () => {
  assert.equal(judge(JSON.stringify(valid), NOW).status, "valid");
  assert.equal(judge(JSON.stringify(revoked), NOW).reason, "revoked");
});

test("switched off while the answer is open: the reader gets an error, never a quiet end", async () => {
  let list = CLEAR, cancelled = false, timer; const cuts = [];
  const body = new ReadableStream({
    start(c) { timer = setInterval(() => c.enqueue(new TextEncoder().encode("word\n")), 5); },
    cancel() { cancelled = true; clearInterval(timer); },
  });
  const w = watch({ source: () => list, onCut: (r, held) => cuts.push([r, held.status_uri]) });
  const res = holdResponse(new Response(body, { status: 206, headers: { "x-kept": "yes" } }), w);
  assert.deepEqual([res.status, res.headers.get("x-kept")], [206, "yes"]);
  const reader = res.body.getReader();
  for (let i = 0; i < 20; i++) assert.equal((await reader.read()).done, false, "an agent in good standing is not disturbed");
  list = REVOKED;
  await assert.rejects(async () => { for (;;) if ((await reader.read()).done) return; }, /revoked/);
  assert.ok(await until(() => cancelled), "the work behind the answer is told to stop");
  assert.deepEqual(cuts, [["revoked", valid.status_uri]]);
});

test("a source that lies, breaks or goes silent buys time only until the last genuine list is too old", async () => {
  const lies = [
    ["a forged all-clear", () => ({ ...CLEAR, issued_at: NOW + 299, status_list_b64: deflateSync(Buffer.alloc(512)).toString("base64url") })],
    ["a revocation nobody signed", () => ({ ...REVOKED, sig_ed25519: CLEAR.sig_ed25519, sig_mldsa65: CLEAR.sig_mldsa65 })],
    ["a genuine list under another address", () => ({ ...REVOKED, uri: `${REVOKED.uri}x` })],
    ["an error", () => { throw new Error("down"); }],
    ["silence", () => new Promise(() => {})],
    ["rubbish", () => null],
  ];
  await Promise.all(lies.map(async ([what, source]) => {
    let now = NOW;
    const w = watch({ source, now: () => now });
    await sleep(400);
    assert.equal(w.reason, undefined, `${what}: still inside the freshness class (5 minutes)`);
    now = NOW + 300;
    assert.ok(await until(() => w.reason !== undefined), `${what}: must be cut when nothing genuine is left`);
    assert.equal(w.reason, "stale_status", what);
  }));
});

test("the running copy's credential ends while the answer is open", async () => {
  let now = NOW;
  const w = watch({ bundle: { ...valid, instance: { exp: NOW + 60 } }, now: () => now });
  await sleep(100);
  assert.equal(w.reason, undefined);
  now = NOW + 60;
  assert.ok(await until(() => w.reason === "instance_expired"));
  const odd = watch({ bundle: { ...valid, instance: {} } });
  assert.ok(await until(() => odd.reason === "instance_expired"), "a credential with no end is not an endless one");
});

test("an answer that finished is whole, and nobody watches it; many streams ask the source once", async () => {
  let asked = 0;
  const w = watch({ source: () => { asked++; return REVOKED; } });
  assert.equal(await holdResponse(new Response("whole"), w).text(), "whole");
  const none = watch({ source: () => { asked++; return REVOKED; } });
  assert.equal(holdResponse(new Response(null, { status: 204 }), none).status, 204);
  await sleep(80);
  assert.deepEqual([asked, w.signal.aborted, none.signal.aborted], [0, false, false]);
  let shared = 0;
  const source = shareSource(() => { shared++; return CLEAR; });
  for (let i = 0; i < 50; i++) void source("a");
  void source("b");
  assert.equal(shared, 2);
});

test("a judge that breaks cuts; a reader who leaves ends the watch; an origin's own error reaches the reader", async () => {
  const broken = watch({ judge: () => { throw new Error("bug"); }, source: () => { throw new Error("down"); } });
  assert.ok(await until(() => broken.reason === "schema_violation"));
  let looks = 0;
  const left = createWatch({ held: () => null, news: () => { looks++; return null; }, everyMs: 15 });
  await holdResponse(new Response(new ReadableStream({})), left).body.cancel();
  await sleep(60);
  assert.equal(looks, 0);
  const origin = holdResponse(new Response(new ReadableStream({ pull(c) { c.error(new Error("origin broke")); } })), watch({}));
  await assert.rejects(origin.text(), /origin broke/);
});

test("an older genuine list never takes the place of a newer one", async () => {
  // No fixture holds one list signed twice, so the judge here is a plain one: every list is genuine for 300 seconds.
  let news = { ...CLEAR, issued_at: NOW + 200 }, now = NOW + 200, asked = 0;
  const plain = (json, t) => (t - JSON.parse(json).status_issued_at > 300 ? { status: "invalid", reason: "stale_status" } : { status: "valid" });
  const w = watch({ judge: plain, source: () => { asked++; return news; }, now: () => now });
  assert.ok(await until(() => asked >= 2) && w.reason === undefined);
  news = CLEAR; asked = 0;
  assert.ok(await until(() => asked >= 3));
  now = NOW + 450; asked = 0;
  assert.ok(await until(() => asked >= 3));
  assert.equal(w.reason, undefined, "judged by the newer list");
  now = NOW + 501;
  assert.ok(await until(() => w.reason === "stale_status"));
});

test("a process that slept does not send one more piece on an old decision", async () => {
  let now = NOW, give;
  const body = new ReadableStream({ pull(c) { return new Promise((r) => { give = () => { c.enqueue(new TextEncoder().encode("word\n")); r(); }; }); } });
  const w = watch({ everyMs: 1000, now: () => now });
  const reader = holdResponse(new Response(body), w).body.getReader();
  const next = reader.read();
  assert.ok(await until(() => give !== undefined));
  now = NOW + 3600;
  const end = performance.now() + 1010; give(); while (performance.now() < end); // the timers cannot run here
  await assert.rejects(next, /stale_status/);
});

test("a gate asked to cut answers with no way to hear of a switch-off refuses to start", async () => {
  await assert.rejects(createAinraEdgeGate({ directory, roots, audience: AUD, streams: {} }), /streams.source/);
  assert.throws(() => watch({ everyMs: 0 }), /everyMs/);
});

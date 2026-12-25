// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// PLAN-M34 Task 5 — the edge gate, hermetically, with web-standard Request objects.
//
// What these prove: the engine IS the core (every request-signature vector, answered by the WASM build); the gate
// trusts only a directory that verifies against both roots; every credential verdict equals what @ainra/sdk — an
// independently written verifier — gives the same bundle at the same time; the PRESENTER cannot choose its own
// freshness class (D-068); send-once stores only what verified and names it by the digest the TS SDK computes; a
// gate that lacks the bundle says 428; the stores are bounded. The SIGNED positive path needs an instance key no
// fixture publishes — `make edge-e2e` proves it against the live registrar.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { initAinra, createAinraEdgeGate, createStore, createNonceCache, PRIME_PATH } from "../src/index.mjs";
import { runPresentationVector, runGateVector, runDecisionVector, runLinkVector } from "../src/conformance.mjs";
import { Verifier, checkRequest } from "../../middleware/dist/index.js";
import { presentationRef } from "../../sdk-ts/dist/index.js";

const ROOT = new URL("../../../", import.meta.url);
await initAinra(readFileSync(new URL("../wasm/ainra_wasm_bg.wasm", import.meta.url)));

const F = new URL("packages/middleware/test/fixtures/", ROOT);
const load = (f) => JSON.parse(readFileSync(new URL(f, F), "utf8"));
const directory = load("directory.json"), roots = load("roots.json");
const valid = load("bundle-valid.json"), revoked = load("bundle-revoked.json");
const T = load("meta.json").now;
const AUD = "https://api.example";
const tsVerifier = Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh);
const make = (o = {}) => createAinraEdgeGate({ directory, roots, audience: AUD, now: () => T, ...o });
const b64u = (s) => Buffer.from(s).toString("base64url");
const req = (path, init = {}) => new Request(`https://api.example${path}`, init);
const present = (b) => req("/orders", { headers: { "x-ainra-passport": b64u(JSON.stringify(b)) } });

test("THE ENGINE IS THE CORE: all request-signature vectors answered by the WASM build as the core recorded them", () => {
  const dir = new URL("vectors/v1-presentation/", ROOT);
  const files = readdirSync(dir).filter((f) => f !== "manifest.json");
  assert.ok(files.length >= 33);
  const st = (o) => JSON.stringify(o, Object.keys(o).sort());
  for (const f of files) {
    const v = JSON.parse(readFileSync(new URL(f, dir), "utf8"));
    assert.equal(st(runPresentationVector(v)), st(v.expect), v.name);
  }
});

test("D-073: the gate corpus — answered by the WASM build, and by the gate itself, as the core recorded it", async () => {
  // vectors/v1-gate is what a GATE decides: a signed directory, a bundle as a presenter sends it, the gate's own
  // clock, audience and class. Twice over: the engine's own runner, and the JavaScript gate built from the same
  // directory — so the trust object this package passes between the two is held to the corpus as well.
  const dir = new URL("vectors/v1-gate/", ROOT);
  const files = readdirSync(dir).filter((f) => f !== "manifest.json");
  assert.ok(files.length >= 27);
  const st = (o) => JSON.stringify(o, Object.keys(o).sort());
  for (const f of files) {
    const v = JSON.parse(readFileSync(new URL(f, dir), "utf8"));
    assert.equal(st(runGateVector(v)), st(v.expect), `${v.name}: the engine`);
    const policy = v.policy ? { deny: v.policy.deny, maxDirectoryAgeS: v.policy.max_directory_age_s } : {};
    const build = () => createAinraEdgeGate({ directory: v.directory, roots: v.roots, audience: v.audience || "https://unused.example", freshness: v.freshness, now: () => v.now, policy });
    if (v.expect.verdict === "no_gate") { await assert.rejects(build(), /does not verify/, v.name); continue; }
    const g = await (await build())(present(v.bundle));
    assert.equal(g.event.status, v.expect.verdict, `${v.name}: the gate's verdict`);
    assert.equal(g.event.reason ?? undefined, v.expect.reason, `${v.name}: the gate's reason`);
  }
});

test("the gate refuses to exist on a directory that does not verify against the roots", async () => {
  const forged = { ...directory, epoch: directory.epoch + 1 };
  await assert.rejects(make({ directory: forged }), /does not verify/);
  const wrongRoots = { ...roots, root_ed25519: b64u("x".repeat(32)) };
  await assert.rejects(make({ roots: wrongRoots }), /does not verify/);
});

test("every credential verdict equals the independently written TS verifier's, on the same bundle and clock", async () => {
  for (const [name, b, at] of [["valid", valid, T], ["revoked", revoked, T], ["valid, an hour later", valid, T + 3600]]) {
    const g = await make({ now: () => at });
    const edge = await g(present(b));
    const ts = checkRequest(tsVerifier, b, { now: () => at });
    assert.equal(edge.event.status, ts.verdict.verdict, `${name}: status`);
    assert.equal(edge.event.reason ?? null, ts.verdict.verdict === "valid" ? null : ts.verdict.reason, `${name}: reason`);
  }
});

test("D-068: the presenter cannot choose its own freshness — an F3 bundle an hour later is stale under the gate's F2", async () => {
  assert.equal(valid.freshness, "F3", "the fixture declares the loosest class, which is the point");
  const g = await make({ now: () => T + 3600 });
  const r = await g(present(valid));
  assert.equal(r.allow, false);
  assert.equal(r.reason, "stale_status", "the wire said F3 (24 h); the gate's policy is F2 (5 min), and the gate decides");
  const lax = await make({ now: () => T + 3600, freshness: "F3" });
  assert.equal((await lax(present(valid))).event.status, "valid", "an operator who chooses F3 gets F3 — by choice, not by the presenter's");
});

test("a valid credential on an UNSIGNED request is refused by name — its own verdict still reads valid", async () => {
  const g = await make();
  const r = await g(present(valid));
  assert.equal(r.reason, "presentation_unsigned");
  assert.equal(r.event.status, "valid", "the credential is fine; the refusal is about the request");
  assert.equal(r.response.status, 403);
  assert.equal(r.response.headers.get("x-ainra-reason"), "presentation_unsigned");
});

test("send once: the gate stores a bundle that verifies and names it by the TS SDK's digest", async () => {
  const g = await make({ store: createStore() });
  const p = await g(req(PRIME_PATH, { method: "POST", body: JSON.stringify(valid) }));
  assert.equal(p.response.status, 201);
  const { ref } = await p.response.json();
  assert.equal(ref, presentationRef(valid), "WASM (core canon) and TS name a bundle by the same digest");
  const r = await g(req("/orders", { headers: { "x-ainra-passport": ref } }));
  assert.equal(r.reason, "presentation_unsigned", "the named bundle verifies; only the missing signature stops it");
  assert.equal(r.event.status, "valid");
});

test("a revoked or forged bundle is never stored — naming it afterwards is 428, not access", async () => {
  const g = await make({ store: createStore() });
  for (const bad of [revoked, { ...valid, status_list: valid.status_list.slice(0, -2) + "AA" }]) {
    const p = await g(req(PRIME_PATH, { method: "POST", body: JSON.stringify(bad) }));
    assert.equal(p.response.status, 403);
    const r = await g(req("/orders", { headers: { "x-ainra-passport": presentationRef(bad) } }));
    assert.equal(r.response.status, 428);
    assert.equal(r.response.headers.get("link"), `<${PRIME_PATH}>; rel="ainra-prime"`);
  }
});

test("D-072: the gate believes only status the registrar signed — every edit a presenter can make reads stale_status", async () => {
  // Before D-072 the Rust path did not look at the status signature at all. The only "forged" bundle this file
  // tried was one whose edit happened to break the list's compression, so it was refused for the wrong reason and
  // the test never asked which. Each edit here leaves a bundle that still DECODES; only the signature can refuse it.
  const g = await make();
  const without = (b, ...keys) => Object.fromEntries(Object.entries(b).filter(([k]) => !keys.includes(k)));
  const edits = {
    "the issue time moved": { ...valid, status_issued_at: valid.status_issued_at + 1 },
    "a byte appended to the list": { ...valid, status_list: valid.status_list + "A" },
    "the signature removed": without(valid, "status_sig_ed25519", "status_sig_mldsa65"),
    "one half of the signature removed": without(valid, "status_sig_mldsa65"),
    "published under another URI": { ...valid, status_uri: "status://someone-else/1" },
    "REVOKED, with an all-clear list of its own, issued now": { ...revoked, status_list: "eJztwAEBAAAAQCD_VxtCsDIBAgAAAQ", status_issued_at: T },
    "REVOKED, re-dating the list it was revoked in": { ...revoked, status_issued_at: T },
  };
  for (const [what, b] of Object.entries(edits)) {
    const edge = await g(present(b));
    const ts = checkRequest(tsVerifier, b, { now: () => T });
    assert.equal(edge.allow, false, what);
    assert.equal(edge.event.reason, "stale_status", `${what}: the edge gate`);
    assert.equal(ts.verdict.reason, "stale_status", `${what}: @ainra/sdk, on the same bundle`);
  }
  // and none of them can be sent once and named afterwards
  const s = await make({ store: createStore() });
  for (const b of Object.values(edits)) {
    const p = await s(req(PRIME_PATH, { method: "POST", body: JSON.stringify(b) }));
    assert.equal(p.response.status, 403);
    assert.equal(p.response.headers.get("x-ainra-reason"), "stale_status");
  }
});

test("D-133: how a presentation is written: one way, and whatever else is refused by name, never an exception", async () => {
  const g = await make({ store: createStore() }), text = JSON.stringify(valid);
  const say = (r) => `${r.response.status} ${r.response.headers.get("x-ainra-reason") ?? ""}`;
  const ask = async (value) => say(await g(req("/orders", { headers: { "x-ainra-passport": value } })));
  const prime = async (body) => say(await g(req(PRIME_PATH, { method: "POST", body })));
  assert.equal(await ask(b64u(text)), "403 presentation_unsigned", "read, valid, and only the signature is missing");
  assert.equal(await ask(text), "403 presentation_unsigned");
  for (const t of ["null", "true", "7", '"x"', "[]", "{}"]) {
    assert.equal(await ask(b64u(t)), "403 schema_violation", t);
    assert.equal(await prime(t), "403 schema_violation", `${t}, sent once`);
  }
  for (const [what, value] of [["padded", `${b64u(text + " ".repeat((4 - (Buffer.byteLength(text) % 3)) % 3))}==`], ["a space inside", `${b64u(text).slice(0, 9)} ${b64u(text).slice(9)}`],
    ["a byte order mark", b64u(`\ufeff${text}`)], ["UTF-16", Buffer.from(text, "utf16le").toString("base64url")], ["a no-break space", `\u00a0${text}`]])
    assert.equal(await ask(value), "403 schema_violation", what);
  assert.equal(await prime(`\ufeff${text}`), "403 schema_violation");
  // What nobody named is not read; what no digest can hold cannot be named by one, a number JavaScript cannot hold included.
  for (const odd of ["1.5", '"\\ud83d"', "1e999", "9".repeat(400), `${"[".repeat(200)}${"]".repeat(200)}`]) {
    const t = `${text.slice(0, -1)},"zzz":${odd}}`;
    assert.equal(await ask(b64u(t)), "403 presentation_unsigned", odd.slice(0, 20));
    assert.equal(await prime(t), "403 schema_violation", `${odd.slice(0, 20)}, sent once`);
  }
});

test("D-133, D-145: every question gets the answer of the main line, from the engine and from the gate itself", async () => {
  // Gate vectors g54 to g79, decision vectors d33 to d35 and link vectors l95 to l97 of the main line. On the 0.10 line they
  // stand beside the Python tests, and the published corpus is unchanged.
  const dir = new URL("packages/sdk-py/tests/data/", ROOT), st = (o) => JSON.stringify(o, Object.keys(o).sort());
  const mainLine = (names) => readdirSync(dir).filter((f) => names.test(f)).sort().map((f) => JSON.parse(readFileSync(new URL(f, dir), "utf8")));
  const gateSays = async (v) => {
    try {
      const g = await createAinraEdgeGate({ directory: v.directory, roots: v.roots, audience: v.audience || "https://unused.example", freshness: v.freshness, now: () => v.now });
      const r = await g(present(v.bundle)); // unsigned: a valid credential is refused for that alone
      return r.reason === "presentation_unsigned" ? { verdict: "valid" } : { verdict: "invalid", reason: r.reason };
    } catch (e) { return { verdict: /does not verify/.test(e.message) ? "no_gate" : `raised ${e.message}` }; }
  };
  const gate = mainLine(/^g(5[4-9]|6\d|7\d)-/), decision = mainLine(/^d3\d-/), link = mainLine(/^l9\d-/), wrong = [];
  assert.deepEqual([gate.length, decision.length, link.length], [26, 3, 3]);
  for (const v of gate) for (const [who, said] of [["the engine", runGateVector(v)], ["the gate", await gateSays(v)]]) if (st(said) !== st(v.expect)) wrong.push(`${v.name}: ${who} says ${st(said)}`);
  assert.deepEqual(wrong, []);
  for (const v of decision) assert.equal(st(runDecisionVector(v)), st(v.expect), v.name);
  for (const v of link) assert.equal(st(runLinkVector(v)), st(v.expect), v.name);
  // g47 pins a registrar's last honest status list (D-130). This line does not know the member, so the directory
  // accredits nobody.
  const [pinned] = mainLine(/^g47-/);
  assert.deepEqual([runGateVector(pinned), await gateSays(pinned)], [{ verdict: "no_gate" }, { verdict: "no_gate" }]);
});

test("INC-2026-020: a body is looked at whatever the method, and one the runtime dropped is not taken for none", async () => {
  // workerd hands over the body of a GET, and Node's `Request` cannot be made with one: these are made by hand. The
  // signed path is asked by `make shapes` (bodies), and workerd itself by `make edge-runtimes`.
  const gate = await make({ maxBodyBytes: 8 }), headers = { "x-ainra-passport": b64u(JSON.stringify(valid)) };
  const arrives = (method, more, text) => {
    const r = () => ({ method, url: `${AUD}/orders`, headers: new Headers({ ...headers, ...more }), body: text === null ? null : new Response(text).body, clone: r });
    return gate(r());
  };
  for (const m of ["GET", "HEAD", "DELETE", "POST"]) {
    assert.equal((await arrives(m, {}, null)).reason, "presentation_unsigned", `${m} without a body: on to its signature`);
    assert.equal((await arrives(m, { "content-length": "0" }, null)).reason, "presentation_unsigned", `${m} that says so`);
    assert.equal((await arrives(m, {}, "123456789")).response.status, 413, `${m}: its body is read, and here it is too long`);
    for (const said of [{ "content-length": "4" }, { "transfer-encoding": "chunked" }]) {
      const r = await arrives(m, said, null);
      assert.deepEqual([r.allow, r.response.status, r.reason], [false, 403, "schema_violation"], `${m}: announced, and not there`);
    }
  }
});

test("no presentation is refused; a gate without an audience or with an unknown class refuses to exist", async () => {
  assert.equal((await (await make())(req("/orders"))).response.status, 403);
  await assert.rejects(createAinraEdgeGate({ directory, roots }), /audience/);
  await assert.rejects(make({ freshness: "F9" }), /freshness/);
});

test("the stores are bounded and forget", () => {
  const s = createStore({ max: 2 });
  s.put("a", { n: 1 }, T + 10); s.put("b", { n: 2 }, T + 10); s.get("a", T); s.put("c", { n: 3 }, T + 10);
  assert.equal(s.get("b", T), undefined, "the idlest goes first");
  assert.equal(s.get("a", T + 10), undefined, "nothing outlives its expiry");
  const n = createNonceCache({ max: 2 });
  assert.equal(n.seen("x", T), false);
  assert.equal(n.seen("x", T), true, "a nonce is single use");
  assert.equal(n.seen("x", T + 400), false, "past the acceptance window it cannot verify anyway, so it is forgotten");
});

// 2026-11-07 review (D-104): a full nonce cache refuses instead of forgetting a nonce that is still inside the window.
// Evicting the oldest let anyone with a valid credential flush a captured request's nonce and replay it.
test("a full nonce cache refuses rather than forgets a live nonce", () => {
  const n = createNonceCache({ max: 2 });
  assert.equal(n.seen("captured", T), false);
  assert.equal(n.seen("filler", T), false);
  assert.equal(n.seen("flood", T + 1), true, "full of live nonces: refused, fail closed");
  assert.equal(n.seen("captured", T + 2), true, "the captured nonce was not evicted, so its replay is still refused");
  assert.equal(n.seen("later", T + 400), false, "once the window has passed, room returns");
});

test("a body over the limit that says no length is answered, also with a real Request on Node (INC-2026-021)", { timeout: 5_000 }, async () => {
  const gate = await make({ maxBodyBytes: 8, maxPrimeBytes: 8 });
  for (const path of ["/agent", "/.well-known/ainra-presentation"]) {
    const parts = new ReadableStream({ pull(c) { c.enqueue(new Uint8Array(6)); } }); // it never ends by itself
    const r = await gate(new Request(`https://shop.example${path}`, { method: "POST", headers: { "x-ainra-passport": "{}" }, body: parts, duplex: "half" }));
    assert.equal(r.response.status, 413, path);
  }
});

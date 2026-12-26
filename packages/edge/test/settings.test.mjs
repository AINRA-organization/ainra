// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// The edge gate's settings, asked over real HTTP/1.1 and HTTP/2.
//
// A setting written the wrong way used to be taken without a word. `maxBodyBytes: "1mb"` limited nothing, a deny entry
// in capitals denied nobody, `currency: "false"` switched currency on, and `createStore({ max: -1 })` never came back
// from its first `put`. Each setting is now read once, when the gate is made, and a wrong one stops the start with a
// sentence that names it. A server stands in front of the gate here and hands it each request as a worker gets one.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import http2 from "node:http2";
import { readFileSync } from "node:fs";
import { initAinra, createAinraEdgeGate, createAinraLinkCheck, createStore, createNonceCache, PRIME_PATH } from "../src/index.mjs";

await initAinra(readFileSync(new URL("../wasm/ainra_wasm_bg.wasm", import.meta.url)));
const load = (f) => JSON.parse(readFileSync(new URL(`../../middleware/test/fixtures/${f}`, import.meta.url), "utf8"));
const directory = load("directory.json"), roots = load("roots.json"), passport = load("bundle-valid.json"), T = load("meta.json").now;
const AUD = "https://shop.example", BIG = 1 << 18, u = (s) => Buffer.from(s).toString("base64url");
const make = (o = {}) => () => createAinraEdgeGate({ directory, roots, audience: AUD, now: () => T, ...o });

/** One request over a real connection (`h1` or `h2`) to a server that hands it to the gate `make()` gives. */
async function ask(make, kind, { headers = {}, body, method = "GET", path = "/orders" } = {}) {
  let gate;
  try { gate = await make(); } catch (e) { return `no start: ${e.message}`; }
  const app = async (req, res) => {
    const parts = []; for await (const c of req) parts.push(c);
    const h = new Headers();
    for (const [k, v] of Object.entries(req.headers)) if (!k.startsWith(":")) h.set(k, Array.isArray(v) ? v.join(", ") : v);
    const request = new Request(`https://${req.headers[":authority"] ?? req.headers.host}${req.url}`, { method: req.method, headers: h, body: parts.length ? Buffer.concat(parts) : undefined });
    const g = await gate(request);
    if (g.allow) return res.end("LET IN");
    res.statusCode = g.response.status; res.end(await g.response.text());
  };
  const srv = kind === "h2" ? http2.createServer({ settings: { maxHeaderListSize: BIG } }, app) : http.createServer({ maxHeaderSize: BIG }, app);
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;
  const out = await Promise.race([new Promise((r) => setTimeout(() => r("no answer in 5 s"), 5000)), new Promise((r) => {
    const done = (status, text) => r(text.startsWith("LET IN") ? text : `refused ${status}: ${(/"reason":"([^"]*)"/.exec(text) ?? [])[1] ?? text.slice(0, 60)}`);
    if (kind === "h2") {
      const s = http2.connect(`http://127.0.0.1:${port}`, { maxSendHeaderBlockLength: BIG, settings: { maxHeaderListSize: BIG } });
      const q = s.request({ ":method": method, ":path": path, ":authority": "shop.example", ...headers });
      let b = "", status = 0; q.on("response", (x) => { status = x[":status"]; }); q.on("data", (d) => { b += d; });
      q.on("end", () => { s.close(); done(status, b); }); q.on("error", (e) => r(`error ${e.message}`)); q.end(body);
    } else {
      const q = http.request({ port, host: "127.0.0.1", method, path, headers: { ...headers, host: "shop.example", ...(body === undefined ? {} : { "content-length": Buffer.byteLength(body) }) } }, (x) => {
        let b = ""; x.on("data", (d) => { b += d; }); x.on("end", () => done(x.statusCode, b));
      });
      q.on("error", (e) => r(`error ${e.message}`)); q.end(body);
    }
  })]);
  srv.close(); srv.closeAllConnections?.();
  return out;
}
const withPassport = { "x-ainra-passport": u(JSON.stringify(passport)) };

test("a deny entry that can match no passport stops the start: over HTTP/1.1 and HTTP/2 the policy is never passed over", async () => {
  for (const kind of ["h1", "h2"]) {
    // The control. The fixture is a passport nobody signed a request with, so this gate refuses it for that, and only for that.
    assert.equal(await ask(make(), kind, { headers: withPassport }), "refused 403: presentation_unsigned", kind);
    for (const right of ["registrar-07", "ainra:registrar-07:acme:invoicing", "ainra:registrar-07:acme:invoicing@1.0.0"])
      assert.equal(await ask(make({ policy: { deny: [right] } }), kind, { headers: withPassport }), "refused 403: denied_by_policy", `${kind}: ${right}`);
    for (const wrong of ["REGISTRAR-07", "registrar-07 ", "acme:invoicing", "ainra:registrar-07:acme", "did:ainra:registrar-07:acme:invoicing", "ainra:registrar-07:acme:*", "ainra:registrar-07:acme:invoicing@*", "", 7]) {
      const got = await ask(make({ policy: { deny: [wrong] } }), kind, { headers: withPassport });
      assert.match(got, /^no start: createAinraEdgeGate: policy\.deny\[0\] is .*, and that can match no passport\./, `${kind}: ${JSON.stringify(wrong)}: ${got}`);
    }
  }
});

test("a limit that is no whole number stops the start: over HTTP/1.1 and HTTP/2 a body is never read past a limit that was meant", async () => {
  const body = "y".repeat(100_000);
  for (const kind of ["h1", "h2"]) {
    assert.equal(await ask(make({ maxBodyBytes: 1000 }), kind, { headers: withPassport, method: "POST", body }), "refused 413: schema_violation", `${kind}: a body over the limit`);
    assert.equal(await ask(make({ maxPrimeBytes: 1000 }), kind, { method: "POST", path: PRIME_PATH, body }), "refused 413: schema_violation", `${kind}: a bundle over the limit`);
    for (const wrong of ["1mb", "1000", NaN, -1, 1.5, Infinity, true, null]) for (const name of ["maxBodyBytes", "maxPrimeBytes"]) {
      const got = await ask(make({ [name]: wrong }), kind, { headers: withPassport, method: "POST", path: name === "maxPrimeBytes" ? PRIME_PATH : "/orders", body });
      assert.match(got, new RegExp(`^no start: createAinraEdgeGate: ${name} must be a whole number of bytes, 0 or more\\. .* was given\\.$`), `${kind}: ${name} ${String(wrong)}: ${got}`);
    }
  }
});

test("a yes or a no is true or false, a limit is a whole number in its range, and each wrong one is named", async () => {
  const source = () => ({});
  for (const [what, o, says] of [
    ["currency as text", { currency: "false" }, /createAinraEdgeGate: currency must be true or false\. "false" \(text\) was given\./],
    ["currency as a number", { currency: 1 }, /currency must be true or false\. 1 \(a number\) was given\./],
    ["a class in small letters", { freshness: "f1" }, /freshness must be "F1", "F2" or "F3"\. "f1" \(text\) was given\./],
    ["a clock that is no function", { now: 5 }, /now must be a function\. 5 \(a number\) was given\./],
    ["a nonce cache that is none", { nonces: false }, /nonces must be an object with seen\(\)\. false was given\./],
    ["a store that is none", { store: {} }, /store must be an object with get\(\) and put\(\)/],
    ["a log that is none", { decisions: {} }, /decisions must be an object with record\(\)/],
    ["a blank audience", { audience: " " }, /audience must be text and not empty/],
    ["a prime path that is no path", { primePath: "prime" }, /primePath must be a path that begins with "\/"/],
    ["a policy that is no object", { policy: "strict" }, /policy must be a plain object/],
    ["a policy that is a Map", { policy: new Map([["deny", ["registrar-07"]]]) }, /policy must be a plain object/],
    ["no policy where one was meant", { policy: null }, /policy must be a plain object/],
    ["a deny list with a hole", { policy: { deny: [, "registrar-07"] } }, /policy\.deny\[0\] is nothing, and that can match no passport/],
    ["a floor of nothing", { minEpoch: null }, /minEpoch must be a non-negative integer/],
    ["currency of nothing", { currency: null }, /currency must be true or false/],
    ["a class of nothing", { freshness: null }, /freshness must be "F1", "F2" or "F3"/],
    ["a deny that is no list", { policy: { deny: "registrar-07" } }, /policy\.deny must be a list/],
    ["a directory's age as text", { policy: { maxDirectoryAgeS: "3600" } }, /policy\.maxDirectoryAgeS must be a whole number of seconds, 0 or more\. "3600" \(text\) was given\./],
    ["a floor as text", { minEpoch: "3" }, /minEpoch must be a non-negative integer/],
    ["streams without a source", { streams: {} }, /streams\.source must be a function/],
    ["a period as text", { streams: { source, everyMs: "10s" } }, /streams\.everyMs must be a number of milliseconds, more than 0\. "10s" \(text\) was given\./],
  ]) await assert.rejects(make(o)(), says, what);
  await assert.rejects(createAinraLinkCheck({ directory, roots, freshness: "f1" }), /createAinraLinkCheck: freshness must be "F1", "F2" or "F3"/);
  await assert.rejects(createAinraLinkCheck({ directory, roots, now: 5 }), /createAinraLinkCheck: now must be a function/);
  await assert.rejects(createAinraLinkCheck({ directory, roots, minEpoch: null }), /minEpoch must be a non-negative integer/);
  // A store of -1 never came back from its first put: it is asked here whether it can be made, and never used.
  for (const wrong of [-1, 0, "2", NaN, Infinity, 1.5, true]) {
    assert.throws(() => createStore({ max: wrong }), /createStore: max must be a whole number of bundles, 1 or more/, `createStore ${String(wrong)}`);
    assert.throws(() => createNonceCache({ max: wrong }), /createNonceCache: max must be a whole number of nonces, 1 or more/, `createNonceCache ${String(wrong)}`);
  }
});

test("every setting that was right is taken as before", async () => {
  const gate = await make({ freshness: "F1", store: createStore({ max: 4 }), nonces: createNonceCache({ max: 4 }), primePath: "/prime", maxPrimeBytes: 1024, maxBodyBytes: 1024,
    decisions: null, minEpoch: 0, currency: false, policy: { deny: ["registrar-08"], maxDirectoryAgeS: 10 ** 9 } })();
  assert.equal(typeof gate, "function");
  for (const o of [{}, { currency: true }, { policy: {} }, { store: undefined, nonces: undefined, decisions: undefined, minEpoch: undefined, freshness: undefined }])
    assert.equal(typeof await make(o)(), "function", JSON.stringify(o));
  assert.equal(typeof await make({ streams: { source: () => ({}), everyMs: 1000, onCut() {} } })(), "function");
  assert.equal(typeof await createAinraLinkCheck({ directory, roots, freshness: "F3", now: () => T, minEpoch: 0 }), "function");
  assert.ok(createStore() && createStore({ max: 1 }) && createNonceCache() && createNonceCache({ max: 1 }));
});

test("null says none for what the gate holds, and is a wrong value for everything else", async () => {
  const gate = await make({ store: null, nonces: null, decisions: null })();
  assert.equal(await ask(() => gate, "h1", { headers: withPassport }), "refused 403: presentation_unsigned");
  assert.ok(createStore({ max: null }) && createNonceCache({ max: null }));
});

test("a clock that gives no number: no gate is made with it, and one that goes wrong later refuses every request", async () => {
  for (const [what, clock] of [["an async clock", async () => T], ["a clock that gives nothing", () => undefined], ["NaN", () => NaN], ["text", () => "soon"], ["a Date", () => new Date(T * 1000)], ["a time before the beginning", () => -1]]) {
    await assert.rejects(make({ now: clock })(), /createAinraEdgeGate: now\(\) must give the time in seconds, a number, as Date\.now\(\) \/ 1000 is\. .* was given back\./, what);
    await assert.rejects(createAinraLinkCheck({ directory, roots, now: clock }), /createAinraLinkCheck: now\(\) must give the time in seconds/, what);
  }
  for (const kind of ["h1", "h2"]) {
    let asked = 0;
    assert.equal(await ask(make({ now: () => (asked++ === 0 ? T : NaN) }), kind, { headers: withPassport }), "refused 403: schema_violation", kind);
  }
  let asked = 0;
  const check = await createAinraLinkCheck({ directory, roots, now: () => (asked++ === 0 ? T : NaN) });
  assert.deepEqual(check({}, "AAAA"), { verdict: "invalid", reason: "schema_violation" });
});

test("each setting is read one time: a policy that answers differently later denies as it did when it was checked", async () => {
  for (const kind of ["h1", "h2"]) {
    let reads = 0;
    const policy = { get deny() { return reads++ < 3 ? ["registrar-07"] : []; } };
    assert.equal(await ask(make({ policy }), kind, { headers: withPassport }), "refused 403: denied_by_policy", kind);
    assert.equal(reads, 1, "asked once");
  }
  // a limit of nothing is a limit: no body at all
  assert.equal(await ask(make({ maxBodyBytes: 0 }), "h1", { headers: withPassport, method: "POST", body: "x" }), "refused 413: schema_violation");
});

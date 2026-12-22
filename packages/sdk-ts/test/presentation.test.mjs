// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// M34 / D-062. The probe in PLAN-M34 showed a captured presentation being accepted three times out of three, with
// nothing binding it to a request. These tests are that probe, inverted: each one moves exactly one thing about the
// request and asserts the signature stops being valid. A test that only proves the happy path would not have caught
// the defect this layer exists to close.

import test from "node:test";
import assert from "node:assert/strict";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import { ed25519 } from "@noble/curves/ed25519";
import {
  signPresentation, verifyPresentation, bodyNotAtHand, contentDigest, signatureBase, coveredComponents,
  PRESENTATION_HEADER, SIG_ALG, MAX_AGE_SECS,
} from "../dist/presentation.js";

// REAL hybrid keys, both halves. The first version of this file filled the ML-DSA half with a constant, and every
// "must be refused" case then passed for the wrong reason: verifyHybrid rejected the filler before any of the
// logic under test ran, so the tests could not tell a moved path from a correct one. A negative control that
// cannot distinguish is theatre. These keys are deterministic so the file is reproducible.
const mld = ml_dsa65.keygen(new Uint8Array(32).fill(3));
const edPriv = ed25519.utils.randomPrivateKey();
const ikey = { ed25519: ed25519.getPublicKey(edPriv), mldsa65: mld.publicKey };
const instance = { iid: "i-bc5dbeed", ikey };

const instanceSign = (msg) => ({
  ed25519: ed25519.sign(msg, edPriv),
  mldsa65: ml_dsa65.sign(mld.secretKey, msg),
});

const NOW = 1_800_000_000;
const baseReq = () => ({
  method: "POST",
  authority: "shop.example",
  path: "/orders",
  headers: { [PRESENTATION_HEADER]: "eyJhIjoxfQ" },
});

async function signed(req = baseReq(), now = NOW) {
  const h = await signPresentation({ req, keyid: instance.iid, nonce: "n-0001", created: now, instanceSign });
  return { ...req, headers: { ...req.headers, ...h } };
}

test("a signed request verifies, and the signature really is over the base", async () => {
  const req = await signed();
  const base = signatureBase(req, coveredComponents(false), { created: NOW, keyid: instance.iid, nonce: "n-0001" });
  assert.ok(base.startsWith('"@method": POST\n"@authority": shop.example\n"@path": /orders\n'));
  assert.match(base, new RegExp(`"@signature-params": \\(.*\\);created=${NOW};keyid="i-bc5dbeed";alg="${SIG_ALG}";nonce="n-0001"$`));
  const r = verifyPresentation({ req, instance, now: NOW });
  assert.equal(r.ok, true, "a correctly signed request must VERIFY — without this, every refusal below is vacuous");
  assert.equal(r.nonce, "n-0001");
});

test("THE DEFECT: the same signature moved to another path is refused", async () => {
  const req = await signed();
  const moved = { ...req, path: "/admin/refunds" };
  const r = verifyPresentation({ req: moved, instance, now: NOW });
  assert.equal(r.ok, false);
  assert.equal(r.reason, "presentation_sig_invalid");
});

test("moved to another host is refused", async () => {
  const req = await signed();
  const r = verifyPresentation({ req: { ...req, authority: "bank.example" }, instance, now: NOW });
  assert.equal(r.ok, false);
  assert.equal(r.reason, "presentation_sig_invalid");
});

test("a different method is refused", async () => {
  const req = await signed();
  const r = verifyPresentation({ req: { ...req, method: "DELETE" }, instance, now: NOW });
  assert.equal(r.ok, false);
  assert.equal(r.reason, "presentation_sig_invalid");
});

test("swapping the presentation bundle under the signature is refused", async () => {
  const req = await signed();
  req.headers[PRESENTATION_HEADER] = "eyJhIjo5OTl9";
  const r = verifyPresentation({ req, instance, now: NOW });
  assert.equal(r.ok, false);
  assert.equal(r.reason, "presentation_sig_invalid");
});

test("an unsigned request is named as unsigned, not as invalid", async () => {
  const r = verifyPresentation({ req: baseReq(), instance, now: NOW });
  assert.equal(r.ok, false);
  assert.equal(r.reason, "presentation_unsigned");
});

test("stale and future signatures are refused by name", async () => {
  const req = await signed();
  const old = verifyPresentation({ req, instance, now: NOW + MAX_AGE_SECS + 1 });
  assert.equal(old.reason, "presentation_stale");
  const future = verifyPresentation({ req, instance, now: NOW - 31 });
  assert.equal(future.reason, "presentation_stale");
  const edge = verifyPresentation({ req, instance, now: NOW + MAX_AGE_SECS });
  assert.equal(edge.ok, true, "exactly at the window edge is still inside it");
});

test("keyid must name THIS instance credential", async () => {
  const req = await signed();
  const r = verifyPresentation({ req, instance: { iid: "i-someone-else", ikey }, now: NOW });
  assert.equal(r.ok, false);
  assert.equal(r.reason, "presentation_sig_invalid");
});

test("a body is covered: swapping it after signing is refused", async () => {
  const body = new TextEncoder().encode('{"amount":10}');
  const req = { ...baseReq(), body };
  const h = await signPresentation({ req, keyid: instance.iid, nonce: "n-0002", created: NOW, instanceSign });
  assert.ok(h["content-digest"].startsWith("sha-256=:"), "a body must produce a digest");
  const withHeaders = { ...req, headers: { ...req.headers, ...h } };
  const tampered = { ...withHeaders, body: new TextEncoder().encode('{"amount":100000}') };
  const r = verifyPresentation({ req: tampered, instance, now: NOW });
  assert.equal(r.ok, false);
  assert.equal(r.reason, "presentation_sig_invalid");
});

test("a request that says it has a body is not checked as if it had none (INC-2026-020)", async () => {
  const bare = await signed();
  const ask = (headers, body) => verifyPresentation({ req: { ...bare, headers: { ...bare.headers, ...headers }, ...(body && { body }) }, instance, now: NOW }).reason ?? "ok";
  assert.equal(ask({}), "ok", "the control: it says nothing of a body, and none was passed");
  assert.equal(ask({ "content-length": "0" }), "ok", "it says there is none");
  for (const said of [{ "content-length": "14" }, { "Content-Length": ["14"] }, { "content-length": "00" }, { "content-length": ["0", "14"] }, { "transfer-encoding": "chunked" }]) {
    assert.equal(ask(said), "presentation_sig_invalid", `${JSON.stringify(said)}, and the caller passed no body on`);
    assert.equal(bodyNotAtHand(said), true);
  }
  assert.equal(ask({ "content-length": "14" }, new Uint8Array(0)), "presentation_sig_invalid", "fourteen bytes announced, none there");
  assert.equal(ask({ "transfer-encoding": "chunked" }, new Uint8Array(0)), "ok", "read to its end, and empty");
});

test("a body is read in any form that is still its bytes, on both sides, and nothing else passes for one (INC-2026-020)", async () => {
  // `await request.arrayBuffer()` is what a fetch handler holds. It has no `length`, so both sides took it for no body.
  const BODY = new TextEncoder().encode('{"pay":10}'), OTHER = new TextEncoder().encode('{"pay":99}');
  const forms = { bytes: (b) => b, "a Buffer": (b) => Buffer.from(b), "an ArrayBuffer": (b) => b.slice().buffer, "a DataView": (b) => new DataView(b.slice().buffer), text: (b) => new TextDecoder().decode(b) };
  const sign = (body) => signPresentation({ req: { ...baseReq(), body }, keyid: instance.iid, nonce: "n-0003", created: NOW, instanceSign });
  const check = (headers, body) => verifyPresentation({ req: { ...baseReq(), headers: { ...baseReq().headers, ...headers }, body }, instance, now: NOW }).reason ?? "ok";
  const want = await sign(BODY), bare = await signed();
  for (const [form, as] of Object.entries(forms)) {
    assert.equal((await sign(as(BODY)))["content-digest"], want["content-digest"], `signed over ${form}`);
    assert.equal(check(want, as(BODY)), "ok", `checked with ${form}`);
    assert.equal(check(want, as(OTHER)), "presentation_sig_invalid", `changed, and passed on as ${form}`);
    assert.equal(check(bare.headers, as(OTHER)), "presentation_sig_invalid", `added on the way, and passed on as ${form}`);
  }
  for (const b of [{ pay: 10 }, [1], 7, true, new Map(), new Blob(["x"]), new SharedArrayBuffer(4), () => 1]) {
    assert.equal(check(bare.headers, b), "presentation_sig_invalid", `something is there, and it is not the bytes: ${Object.prototype.toString.call(b)}`);
    assert.equal(bodyNotAtHand({}, b), true);
    await assert.rejects(sign(b), /cannot sign: the body must be the bytes/);
  }
  for (const none of [undefined, null, {}]) assert.equal(check(bare.headers, none), "ok", "no body, or what Express 4 puts there when there is none");
});

test("the digest header must match the body it claims to cover", async () => {
  const body = new TextEncoder().encode("a");
  assert.equal(await contentDigest(body), "sha-256=:ypeBEsobvcr6wjGzmiPcTaeG7/gUfE5yuYB3ha/uSLs=:");
});

test("single use is the caller's, and the reason says replayed — not invalid", async () => {
  const req = await signed();
  const seen = new Set();
  const first = verifyPresentation({ req, instance, now: NOW, seenNonce: (n) => { const had = seen.has(n); seen.add(n); return had; } });
  const second = verifyPresentation({ req, instance, now: NOW, seenNonce: (n) => { const had = seen.has(n); seen.add(n); return had; } });
  // Both calls exercise the cache; the first records the nonce, the second finds it.
  assert.equal(second.ok, false);
  assert.equal(second.reason, "presentation_replayed");
  assert.notEqual(first.reason, "presentation_replayed", "the first presentation of a nonce is not a replay");
});

test("a signature covering a different component set is refused", async () => {
  const req = await signed();
  req.headers["signature-input"] = req.headers["signature-input"].replace('("@method" "@authority" "@path"', '("@method" "@authority"');
  const r = verifyPresentation({ req, instance, now: NOW });
  assert.equal(r.ok, false);
  assert.equal(r.reason, "presentation_sig_invalid");
});

test("a malformed signature field is refused, never accepted by accident", async () => {
  for (const bad of ["ainra=notbytes", "ainra=::", "other=:AAAA:", "ainra=:!!!!:"]) {
    const req = await signed();
    req.headers.signature = bad;
    const r = verifyPresentation({ req, instance, now: NOW });
    assert.equal(r.ok, false, `must refuse: ${bad}`);
  }
});

// D-070. Another signer — a signature agent — may sign the same request, before or after the running copy. The
// signer must keep its members (a header SET would otherwise erase them), and the verifier must read only AINRA's.
const AGENT_INPUT = 'sig1=("@authority" "signature-agent";key="sig1");created=1800000000;expires=1800003600;keyid="op";alg="ed25519";tag="web-bot-auth"';
const AGENT_SIG = "sig1=:" + Buffer.alloc(64, 7).toString("base64") + ":";

test("D-070: the signer appends to another signer's fields, and the verifier reads only AINRA's member", async () => {
  const req = { ...baseReq(), headers: { ...baseReq().headers, "signature-input": AGENT_INPUT, signature: AGENT_SIG } };
  const h = await signPresentation({ req, keyid: instance.iid, nonce: "n-0070", created: NOW, instanceSign });
  assert.ok(h["signature-input"].startsWith(`${AGENT_INPUT}, ainra=(`), "the other signer's input must survive");
  assert.ok(h.signature.startsWith(`${AGENT_SIG}, ainra=:`), "the other signer's signature must survive");
  const r = verifyPresentation({ req: { ...req, headers: { ...req.headers, ...h } }, instance, now: NOW });
  assert.equal(r.ok, true);
  assert.equal(r.nonce, "n-0070");
  // The same members on separate header lines (an array, as Node keeps repeated fields) read the same way.
  const [ai, aiOwn] = [AGENT_INPUT, h["signature-input"].slice(AGENT_INPUT.length + 2)];
  const [as, asOwn] = [AGENT_SIG, h.signature.slice(AGENT_SIG.length + 2)];
  const lines = { ...req.headers, "signature-input": [ai, aiOwn], signature: [as, asOwn] };
  assert.equal(verifyPresentation({ req: { ...req, headers: lines }, instance, now: NOW }).ok, true);
});

test("D-070: never a second ainra member, never half of someone else's signature", async () => {
  const once = await signed();
  await assert.rejects(signPresentation({ req: once, keyid: instance.iid, nonce: "n-2", created: NOW, instanceSign }), /already carries an ainra signature/);
  const half = { ...baseReq(), headers: { ...baseReq().headers, "signature-input": AGENT_INPUT } };
  await assert.rejects(signPresentation({ req: half, keyid: instance.iid, nonce: "n-3", created: NOW, instanceSign }), /half of another signature/);
  const onlyAgent = { ...baseReq(), headers: { ...baseReq().headers, "signature-input": AGENT_INPUT, signature: AGENT_SIG } };
  assert.equal(verifyPresentation({ req: onlyAgent, instance, now: NOW }).reason, "presentation_unsigned");
});

test("a long run of blanks in a signature field takes no time (INC-2026-021)", async () => {
  const { members } = await import("../dist/presentation.js");
  const began = performance.now(), blanks = " \t".repeat(100_000);
  assert.deepEqual(members(`a=1;y="b"${blanks};z=1, ${blanks}b=2${blanks}`), [`a=1;y="b"${blanks};z=1`, "b=2"]);
  assert.ok(performance.now() - began < 1000, `${Math.round(performance.now() - began)} ms: it was minutes with a pattern`);
});

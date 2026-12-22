#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// make wimse-check, third part: AINRA's `verifyWimseRequest` and the independent WIMSE verifier (independent.mjs) are
// asked the same odd tokens and requests. Each has one thing changed. All are signed with the RIGHT keys, but for three
// about the signature's own key and bytes, so a refusal is about the thing and not about a broken signature.
//
// The rule is one-sided on purpose: whatever the independent verifier refuses, ours refuses, and ours never raises. Ours
// may be stricter. INC-2026-020 is why this exists: the positive and tampered requests in check.mjs agreed all along,
// while ours took a request whose body was gone, and tokens every JOSE library turns away.
//
// WITNESS: `node wrong.mjs <path to another build of @ainra/sdk>` asks that one instead. The published 0.10.2 fails here.
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import { wimseOnlyVerify, digestOf, TAG } from "./independent.mjs";

const HERE = new URL("../../packages/sdk-ts/", import.meta.url);
const { verifyWimseRequest } = await import(process.argv[2] ? pathToFileURL(process.argv[2]).href : new URL("dist/index.js", HERE).href);
const { ed25519 } = await import(pathToFileURL(createRequire(new URL("package.json", HERE)).resolve("@noble/curves/ed25519")).href);

const enc = new TextEncoder(), b64u = (u) => Buffer.from(u).toString("base64url");
const NOW = 1_800_000_000, AUD = "https://svcb.example/ledger", TD = "invoicing.acme.registrar-07.ainra.org", ID = `wimse://${TD}`;
const keypair = () => { const sk = ed25519.utils.randomPrivateKey(); return { pub: ed25519.getPublicKey(sk), sign: (m) => ed25519.sign(m, sk) }; };
const issuer = keypair(), copy = keypair(), stranger = keypair();
const bundle = { claims: b64u(JSON.stringify({ sub: "ainra:registrar-07:acme:invoicing@1.0.0", exp: NOW + 86_400, keys: [{ ed25519: b64u(issuer.pub) }] })) };

const HEADER = { alg: "EdDSA", typ: "wit+jwt" };
const CLAIMS = { iss: "did:ainra:registrar-07:acme:invoicing", sub: `${ID}/i-1`, iat: NOW, exp: NOW + 3600, jti: "i-1", cnf: { jwk: { kty: "OKP", crv: "Ed25519", x: b64u(copy.pub), alg: "EdDSA" } } };
const token = (header, claims, rawHeader, rawClaims) => { const a = `${b64u(rawHeader ?? JSON.stringify(header))}.${b64u(rawClaims ?? JSON.stringify(claims))}`; return `${a}.${b64u(issuer.sign(enc.encode(a)))}`; };
const PARTS = ["@method", "@path", "@query", "workload-identity-token"];
const PARAMS = [["created", NOW], ["expires", NOW + 120], ["nonce", '"n-12345678"'], ["tag", `"${TAG}"`], ["wimse-aud", `"${AUD}"`]];

function request({ wit = token(HEADER, CLAIMS), parts = PARTS, params = PARAMS, method = "GET", path = "/ledger?a=1", extra = {}, key = copy, signed, body, edit = (h) => h } = {}) {
  const headers = { "workload-identity-token": wit, ...extra };
  if (signed !== undefined) { headers["content-digest"] = digestOf(signed); parts = [...parts, "content-digest"]; }
  const i = path.indexOf("?"), value = { "@method": method, "@path": path.slice(0, i), "@query": path.slice(i), "@authority": "svcb.example" };
  const line = `(${parts.map((c) => `"${c}"`).join(" ")})${params.map(([n, v]) => (v === undefined ? "" : v === true ? `;${n}` : `;${n}=${v}`)).join("")}`;
  const base = [...parts.map((c) => `"${c}": ${value[c] ?? headers[c]}`), `"@signature-params": ${line}`].join("\n");
  return { method, authority: "svcb.example", path, body, headers: edit({ ...headers, "signature-input": `wimse=${line}`, signature: `wimse=:${Buffer.from(key.sign(enc.encode(base))).toString("base64")}:` }) };
}
async function ask(r) {
  let ours, theirs;
  try { const o = verifyWimseRequest({ req: r, verifier: { verify: () => ({ verdict: "valid" }) }, bundle, audience: AUD, now: NOW + 5 }); ours = o.ok ? "accepts" : `refuses, ${o.reason}`; }
  catch (e) { ours = `RAISES ${e.message}`; }
  try { await wimseOnlyVerify(new Request(`https://svcb.example${r.path}`, { method: r.method, headers: r.headers }), { trustDomain: TD, issuerX: b64u(issuer.pub), audience: AUD, now: NOW + 5, body: r.body }); theirs = "accepts"; }
  catch (e) { theirs = `refuses, ${String(e.cause?.message ?? e.message).slice(0, 60)}`; }
  return [ours, theirs];
}

const questions = [];
const put = (o, path, v) => { const c = structuredClone(o); let at = c; for (const k of path.slice(0, -1)) at = at[k]; const last = path.at(-1); if (v === undefined) delete at[last]; else at[last] = v === "LIST" ? [at[last]] : v; return c; };
const WRONG = { missing: undefined, null: null, true: true, zero: 0, negative: -1, "a fraction": 1.5, huge: 1e300, "a word": "x", empty: "", "digits as text": String(NOW + 60), "an empty list": [], "an empty object": {}, "a list of the right one": "LIST" };
for (const [how, v] of Object.entries(WRONG)) {
  for (const m of [["alg"], ["typ"]]) questions.push([`token header, ${m} ${how}`, request({ wit: token(put(HEADER, m, v), CLAIMS) })]);
  for (const m of [["iss"], ["sub"], ["iat"], ["exp"], ["nbf"], ["jti"], ["cnf"], ["cnf", "jwk"], ["cnf", "jwk", "kty"], ["cnf", "jwk", "crv"], ["cnf", "jwk", "x"], ["cnf", "jwk", "alg"]])
    questions.push([`token, ${m.join(".")} ${how}`, request({ wit: token(HEADER, put({ nbf: NOW, ...CLAIMS }, m, v)) })]);
}
for (const [what, more] of Object.entries({ "a critical parameter": { crit: ["x"] }, "a critical parameter, spelled wrong": { crit: "x" }, "an unencoded payload": { crit: ["b64"], b64: false }, "an unencoded payload, and it does not say so": { b64: false }, "no algorithm": { alg: "none" }, "another algorithm": { alg: "HS256" }, "a key id": { kid: "1" } }))
  questions.push([`token header, ${what}`, request({ wit: token({ ...HEADER, ...more }, CLAIMS) })]);
for (const [what, more] of Object.entries({ "not yet": { nbf: NOW + 600 }, "over since long": { iat: NOW - 3000, exp: NOW - 100 }, "from the future": { iat: NOW + 600, exp: NOW + 900 }, "ends before it began": { iat: NOW + 20, exp: NOW + 10 }, "another domain": { sub: "wimse://payroll.acme.registrar-07.ainra.org/i-1" },
  "a longer domain": { sub: `${ID}.elsewhere.example/i-1` }, "another scheme": { sub: `https://${TD}/i-1` }, "a user in the name": { sub: `wimse://x@${TD}/i-1` }, "a port in the name": { sub: `wimse://${TD}:443/i-1` } }))
  questions.push([`token, ${what}`, request({ wit: token(HEADER, { ...CLAIMS, ...more }) })]);
const plain = JSON.stringify(CLAIMS);
questions.push(["token, bytes that are no UTF-8", request({ wit: token(HEADER, CLAIMS, undefined, Buffer.from(plain.replace('"iss"', '"x":"\xff","iss"'), "latin1")) })],
  ["token, not JSON", request({ wit: token(HEADER, CLAIMS, undefined, plain.slice(1)) })], ["token, a list", request({ wit: token(HEADER, CLAIMS, undefined, `[${plain}]`) })], ["token, null", request({ wit: token(HEADER, CLAIMS, undefined, "null") })],
  ["token, four parts", request({ wit: `${token(HEADER, CLAIMS)}.x` })], ["token, two parts", request({ wit: token(HEADER, CLAIMS).split(".").slice(0, 2).join(".") })]);
for (const [i, [name]] of PARAMS.entries()) for (const [how, v] of Object.entries({ missing: undefined, "with no value": true, "empty text": '""', "a word": "abc", "a small number": "7", negative: "-7", "a fraction": `${NOW}.5`, bytes: ":AAAA:", "digits as text": `"${NOW}"`, false: "?0" }))
  questions.push([`signature, ${name} ${how}`, request({ params: PARAMS.map((p, j) => (j === i ? [p[0], v] : p)) })]);
for (const [what, params] of Object.entries({ "names a key": [...PARAMS, ["keyid", '"a"']], "names an algorithm": [...PARAMS, ["alg", '"ed25519"']], "lives an hour": PARAMS.map((p) => (p[0] === "expires" ? ["expires", NOW + 3600] : p)), "is over": PARAMS.map((p) => (p[0] === "created" ? ["created", NOW - 200] : p[0] === "expires" ? ["expires", NOW - 100] : p)), "made later than it ends": PARAMS.map((p) => (p[0] === "created" ? ["created", NOW + 130] : p)) }))
  questions.push([`signature, ${what}`, request({ params })]);
for (const c of PARTS) questions.push([`signature, leaves out ${c}`, request({ parts: PARTS.filter((x) => x !== c) })], [`signature, covers ${c} twice`, request({ parts: [...PARTS, c] })]);
questions.push(["signature, by another key", request({ key: stranger })], ["signature, a header it does not cover", request({ edit: (h) => ({ ...h, authorization: "Bearer x" }) })],
  ["signature, two with the tag", request({ edit: (h) => ({ ...h, "signature-input": `${h["signature-input"]}, again${h["signature-input"].slice(5)}`, signature: `${h.signature}, again${h.signature.slice(5)}` }) })],
  ["signature, a second one with a space before its tag", request({ edit: (h) => ({ ...h, "signature-input": `${h["signature-input"]}, again${h["signature-input"].slice(5).replace(";tag=", "; tag=")}`, signature: `${h.signature}, again${h.signature.slice(5)}` }) })],
  ["signature, two by one label", request({ edit: (h) => ({ ...h, "signature-input": `${h["signature-input"]}, ${h["signature-input"]}`, signature: `${h.signature}, ${h.signature}` }) })],
  ["signature, of no bytes", request({ edit: (h) => ({ ...h, signature: "wimse=::" }) })], ["signature, one byte short", request({ edit: (h) => ({ ...h, signature: `wimse=:${Buffer.alloc(63).toString("base64")}:` }) })]);
const BODY = enc.encode('{"amount":120}'), post = (o) => request({ method: "POST", ...o });
questions.push(["body, taken away", post({ signed: BODY, body: new Uint8Array(0) })], ["body, not passed on", post({ signed: BODY })], ["body, changed", post({ signed: BODY, body: enc.encode('{"amount":999}') })], ["body, attached", post({ body: BODY })], ["body, attached to a digest of nothing", post({ signed: "", body: BODY })],
  ["body, announced and not passed on", post({ extra: { "content-length": "14" } })], ["body, announced and empty", post({ extra: { "content-length": "14" }, body: new Uint8Array(0) })]);

let bad = 0, both = 0, stricter = 0, taken = 0;
for (const [what, good] of [["a good request", request()], ["a good request with a body", post({ signed: BODY, body: BODY })], ["a good request with a digest of no body", post({ signed: "", body: new Uint8Array(0) })]]) {
  const [ours, theirs] = await ask(good);
  if (ours !== "accepts" || theirs !== "accepts") { bad++; console.log(`  FAIL ${what}: ours ${ours}; independent ${theirs}`); }
}
for (const [what, r] of questions) {
  const [ours, theirs] = await ask(r);
  if (ours.startsWith("RAISES") || (ours === "accepts" && theirs !== "accepts")) { bad++; console.log(`  FAIL ${what}: ours ${ours}; independent ${theirs}`); }
  else ours === "accepts" ? taken++ : theirs === "accepts" ? stricter++ : both++;
}
console.log(bad
  ? `\nWIMSE WRONG SHAPES FAILED: ${bad} of ${questions.length} questions.`
  : `\nWIMSE WRONG SHAPES OK: ${questions.length} odd requests; nothing the independent verifier refuses is accepted (${both} refused by both, ${stricter} by ours alone, ${taken} taken by both: a claim neither reads, or a value that is odd and allowed).`);
process.exit(bad ? 1 : 0);

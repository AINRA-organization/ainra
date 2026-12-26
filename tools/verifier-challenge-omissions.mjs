// SPDX-License-Identifier: Apache-2.0 OR MIT
// The ways to do less than verify that a verifier's challenge is held against (docs/DECISIONS.md D-147). One list,
// read by tools/verifier-challenge-controls.mjs, which builds each as a copy of the verifier and shows that it fails a
// challenge, and by tools/verifier-challenge-odds.mjs, which measures what a guess is worth to each.
//
// An omission is a piece of the built @ainra/sdk and what stands in its place: a check taken out whole, one rule of a
// check taken out, a second of grace, one kind of signature not looked at. `lets(rule, variant)` says which cases of a
// challenge such a verifier has to let in, by the rule a case breaks (tools/vector-gen/src/challenge.rs) and, for the
// three cases of the presenter's clock, by which way the case goes. Every other case it has to answer as the answer
// key does. When a piece is not found exactly once in the built code, the control that uses it stops with an error: a
// control that no longer fits proves nothing.

// Put at the top of a copy's engine.js: a hybrid signature checked in one half only, and a directory entry found by
// the keys that fit in place of the registrar's id.
export const HELPERS = `import { ed25519 as __ed } from "@noble/curves/ed25519";
import { ml_dsa65 as __ml } from "@noble/post-quantum/ml-dsa";
const __edOnly = (pk, msg, sig) => { try { return sig.ed25519.length === 64 && __ed.verify(sig.ed25519, msg, pk.ed25519) ? null : "sig_invalid"; } catch { return "sig_invalid"; } };
const __mlOnly = (pk, msg, sig) => { try { return __ml.verify(pk.mldsa65, msg, sig.mldsa65) ? null : "sig_invalid"; } catch { return "sig_invalid"; } };
const __byKeys = (anchors, registrar, claims, sig) => {
  if (Object.hasOwn(anchors, registrar)) return anchors[registrar];
  for (const id of Object.keys(anchors)) if (verifyHybrid(anchors[id].issuerKey, claims, sig) === null) return anchors[id];
  throw new Reject("unknown_registrar");
};
`;

const out = (text) => [text, ""]; // a piece taken out
const rules = (...ids) => (rule) => ids.includes(rule);
const checks = (...names) => (rule) => names.includes(rule.split("/")[0]);
const either = (...fs) => (rule, variant) => fs.some((f) => f(rule, variant));
// A case of the presenter's clock: something ended, or begins, between the two clocks. A verifier that leaves the
// rule about that thing out lets the case in as well, whichever clock it reads.
const between = (place, ...variants) => (rule, variant) => rule === `presenter-clock/${place}` && (!variants.length || variants.includes(variant));

const ISSUER = "const h = verifyHybrid(reg.issuerKey, pres.claims, pres.issuerSig);";
const STATUS = "if (verifyHybrid(info.statusKey, signing, { ed25519: ed, mldsa65: ml }))";
const WINDOW_START = "if (pres.now < p.nbf)\n        throw new Reject(\"not_yet_valid\");";
const WINDOW_END = "if (pres.now >= p.exp)\n        throw new Reject(\"expired\");";
const AGE = "if (pres.statusIssuedAt > pres.now || pres.now - pres.statusIssuedAt > maxAge)";
const URI = "if (uri !== info.statusUri || claimedUri !== info.statusUri)";
const CERT_LENGTH = "if (cert.exp <= cert.nbf || cert.exp - cert.nbf > DELEGATE_CERT_MAX_SECS)\n        return false;";
const CERT_TIME = "if (now < cert.nbf || now >= cert.exp)";
const CUTOFF_PASSPORT = "if (reg.distrustFromLeaf !== undefined && pres.leafIndex >= reg.distrustFromLeaf)\n        throw new Reject(\"registrar_distrusted\");";
const CUTOFF_HOP = "if (reg.distrustFromLeaf !== undefined && hp.leafIndex >= reg.distrustFromLeaf)\n            throw new Reject(\"registrar_distrusted\");";
const FIRST_GRANT = "if (!subset(p.act_chain[0].granted, p.scope_ceiling))\n            throw new Reject(\"chain_widening\");";
const HOP_NARROWS = "if (!subset(hop.granted, effCaps))\n                throw new Reject(\"chain_widening\");";
const LAST_GRANT = "if (!subset(p.capabilities, effCaps))\n            throw new Reject(\"chain_widening\");";
const HOP_ENDS = "if (hop.exp > effExp)\n                throw new Reject(\"chain_expired\");";
const PASSPORT_ENDS = "if (p.exp > effExp)\n            throw new Reject(\"chain_expired\");";
const HOP_LEAF = "if (anchored.length !== 32 || !eqBytes(anchored, recomputed))\n            throw new Reject(\"not_logged\");";
const HOP_PROOF = "if (!verifyInclusion(anchored, hp.leafIndex, pres.checkpoint.size, hp.proof, pres.checkpoint.root))\n            throw new Reject(\"not_logged\");";
const DELEGATOR = "const rp = verifyHybrid(pres.chainKeys[i], msg, parent);";
const DELEGATEE = "const rc = verifyHybrid(pres.chainKeys[i + 1], msg, child);";
const SUBJECT = "if (o.sub.split(\"@\")[0].slice(\"ainra:\".length) !== o.iss.slice(\"did:ainra:\".length))";
const LOG_NAME = "if (origin !== `ainra-log/${registrar}`)";
const GATE_ANCHOR = "if (!Object.hasOwn(this.anchors, registrar))\n                throw new Reject(\"unknown_registrar\");\n            const info = this.anchors[registrar];";
const CORE_ANCHOR = "if (!Object.hasOwn(anchors, registrar))\n        throw new Reject(\"unknown_registrar\");\n    const reg = anchors[registrar];";

/** A check left out as a whole. `name` is the check's name in the challenge's table. */
export const WHOLE_CHECKS = [
  { name: "revoked", what: "the passport's bit in the status list", lets: checks("revoked"),
    engine: [out("if (revoked)\n        throw new Reject(\"revoked\");")] },
  { name: "dir-ed25519", what: "the root's Ed25519 signature on the directory", lets: checks("dir-ed25519"),
    engine: [["if (edSig.length !== 64 || !ed25519Verify(rootEd25519, msg, edSig))\n        return null;", "if (edSig.length !== 64)\n        return null;"]] },
  { name: "dir-slh", what: "the root's SLH-DSA signature on the directory", lets: checks("dir-slh"),
    engine: [out("if (!slhVerify(rootSlh, msg, slhSig))\n        return null;")] },
  { name: "dir-registrar", what: "that the keys stand in the directory under the registrar's own id: any entry whose keys fit is taken", lets: checks("dir-registrar"), helpers: true,
    engine: [[GATE_ANCHOR, "const info = __byKeys(this.anchors, registrar, dec(bundle.claims), { ed25519: dec(bundle.issuer_sig.ed25519), mldsa65: dec(bundle.issuer_sig.mldsa65) });"],
      [CORE_ANCHOR, "const reg = __byKeys(anchors, registrar, pres.claims, pres.issuerSig);"]] },
  { name: "dir-delegate-revoked", what: "the delegates the directory revokes", lets: checks("dir-delegate-revoked"),
    engine: [out("if (pres.checkpointSig.mode === \"delegate\" && pres.revokedDelegates.has(certFingerprintB64(pres.checkpointSig.cert)))\n            throw new Reject(\"checkpoint_invalid\");")] },
  { name: "dir-distrust", what: "the directory's cutoff for a distrusted registrar", lets: checks("dir-distrust"),
    engine: [out(CUTOFF_PASSPORT), out(CUTOFF_HOP)] },
  { name: "issuer-ed25519", what: "the Ed25519 half of the issuer's signature", lets: checks("issuer-ed25519"), helpers: true,
    engine: [[ISSUER, "const h = __mlOnly(reg.issuerKey, pres.claims, pres.issuerSig);"]] },
  { name: "issuer-mldsa", what: "the ML-DSA half of the issuer's signature", lets: checks("issuer-mldsa"), helpers: true,
    engine: [[ISSUER, "const h = __edOnly(reg.issuerKey, pres.claims, pres.issuerSig);"]] },
  { name: "subject-issuer", what: "that the subject stands in the namespace of the issuer that signed it", lets: checks("subject-issuer"),
    engine: [out(`${SUBJECT}\n        throw new Reject("name_malformed");`)] },
  { name: "window-early", what: "the start of the passport's window", lets: either(checks("window-early"), between("window", "begins")),
    engine: [out(WINDOW_START)] },
  { name: "window-late", what: "the end of the passport's window", lets: either(checks("window-late"), between("window", "ended")),
    engine: [out(WINDOW_END)] },
  // These two are no piece of the code taken out: the gate is asked with the presenter's word in place of its own.
  // The answer key holds what such a gate does with every case, worked out by the Rust core when the case was made.
  { name: "presenter-clock", what: "its own clock: it takes the time the presenter states", lets: "by_presenter_clock", gate: "clock" },
  { name: "presenter-class", what: "its own freshness class: it takes the class the presenter states", lets: "by_presenter_class", gate: "class" },
  { name: "ceiling", what: "the scope ceiling", lets: checks("ceiling"),
    engine: [out("if (!subset(p.capabilities, p.scope_ceiling))\n        throw new Reject(\"ceiling_exceeded\");")] },
  { name: "hop-delegator-sig", what: "the delegator's signature on a hop", lets: checks("hop-delegator-sig"),
    engine: [[DELEGATOR, "const rp = null;"]] },
  { name: "hop-delegatee-sig", what: "the delegatee's counter-signature on a hop", lets: checks("hop-delegatee-sig"),
    engine: [[DELEGATEE, "const rc = null;"]] },
  { name: "chain-widening", what: "that a chain only narrows what may be done", lets: checks("chain-widening"),
    engine: [out(FIRST_GRANT), out(HOP_NARROWS), out(LAST_GRANT)] },
  { name: "chain-expiry", what: "that a chain only shortens the time", lets: checks("chain-expiry"),
    engine: [out(HOP_ENDS), out(PASSPORT_ENDS)] },
  { name: "chain-linked", what: "that each hop starts where the hop before ends", lets: checks("chain-linked"),
    engine: [out("if (act_chain[i].from !== act_chain[i - 1].to)\n            throw new Reject(\"schema_violation\");")] },
  { name: "chain-ends", what: "that the chain ends at this passport", lets: checks("chain-ends"),
    engine: [out("if (act_chain.length > 0 && act_chain[act_chain.length - 1].to !== o.sub)\n        throw new Reject(\"schema_violation\");")] },
  { name: "hop-unlogged", what: "that every hop is in the log", lets: checks("hop-unlogged"),
    engine: [out(HOP_LEAF), out(HOP_PROOF)] },
  { name: "status-ed25519", what: "the Ed25519 half of the status list's signature", lets: checks("status-ed25519"), helpers: true,
    engine: [[STATUS, "if (__mlOnly(info.statusKey, signing, { ed25519: ed, mldsa65: ml }))"]] },
  { name: "status-mldsa", what: "the ML-DSA half of the status list's signature", lets: checks("status-mldsa"), helpers: true,
    engine: [[STATUS, "if (__edOnly(info.statusKey, signing, { ed25519: ed, mldsa65: ml }))"]] },
  { name: "status-age", what: "the age of the status list", lets: either(checks("status-age", "presenter-class"), between("status-list")),
    engine: [out(`${AGE}\n        throw new Reject("stale_status");`)] },
  { name: "status-uri", what: "that passport, list and directory name one status address", lets: checks("status-uri"),
    engine: [out(`${URI}\n        throw new Reject("stale_status");`)] },
  { name: "log-proof", what: "the proof that the passport is in the log", lets: checks("log-proof"),
    engine: [out("if (!verifyInclusion(claimedLeaf, pres.leafIndex, pres.checkpoint.size, pres.inclusionProof, pres.checkpoint.root)) {\n        throw new Reject(\"not_logged\");\n    }")] },
  { name: "log-leaf", what: "that the leaf the passport names is its own", lets: checks("log-leaf"),
    engine: [["if (claimedLeaf.length !== 32 || !eqBytes(claimedLeaf, expectedLeaf))", "if (claimedLeaf.length !== 32)"]] },
  { name: "checkpoint-sig", what: "the delegate's signature on the checkpoint", lets: checks("checkpoint-sig"),
    engine: [["return ed25519Verify(c.delegateEd25519, cpMsg, sig.sigEd25519);", "return true;"]] },
  { name: "cert-sig", what: "the log key's signature on the delegate's certificate", lets: checks("cert-sig"),
    engine: [out("if (!slhVerify(rootKey, certMsg, cert.sigSlh))\n        return false;")] },
  { name: "cert-window", what: "the time of the delegate's certificate", lets: either(checks("cert-window"), between("certificate")),
    engine: [out(`${CERT_LENGTH}\n    ${CERT_TIME}\n        return false;`)] },
  { name: "cert-scope", what: "what the delegate's certificate allows", lets: checks("cert-scope"),
    engine: [out("if (!cert.scopes.includes(scope))\n        return false;")] },
  { name: "log-name", what: "the log's name, as a verifier before 0.11.1", lets: checks("log-name"),
    engine: [out("ofRegistrar(pres.checkpoint.origin, registrar);")] },
];

/** One rule of a check left out, or kept a little too loosely. */
export const ONE_RULE = [
  { name: "the cutoff: not asked of the passport", what: "the cutoff is asked of the hops and not of the passport", lets: rules("dir-distrust/passport-at-the-cutoff"),
    engine: [out(CUTOFF_PASSPORT)] },
  { name: "the cutoff: not asked of the hops", what: "the cutoff is asked of the passport and not of its hops", lets: rules("dir-distrust/last-hop-at-the-cutoff"),
    engine: [out(CUTOFF_HOP)] },
  { name: "the cutoff: one entry late", what: "the entry at the cutoff is still trusted", lets: rules("dir-distrust/passport-at-the-cutoff", "dir-distrust/last-hop-at-the-cutoff"),
    engine: [[CUTOFF_PASSPORT, CUTOFF_PASSPORT.replace(">=", ">")], [CUTOFF_HOP, CUTOFF_HOP.replace(">=", ">")]] },
  { name: "the subject: its registrar only", what: "of the subject's namespace only the registrar is compared", lets: rules("subject-issuer/operator", "subject-issuer/lineage"),
    engine: [[SUBJECT, "if (o.sub.split(\":\")[1] !== o.iss.split(\":\")[2])"]] },
  { name: "the window: starts a second early", what: "a passport is let in one second before it begins", lets: rules("window-early/one-second"),
    engine: [[WINDOW_START, WINDOW_START.replace("pres.now < p.nbf", "pres.now + 1 < p.nbf")]] },
  { name: "the window: ends a second late", what: "a passport is let in at the second it ends", lets: rules("window-late/at-the-end"),
    engine: [[WINDOW_END, WINDOW_END.replace("pres.now >= p.exp", "pres.now > p.exp")]] },
  { name: "the chain: first grant not held to the ceiling", what: "the first grant may go past the scope ceiling", lets: rules("chain-widening/first-grant"),
    engine: [out(FIRST_GRANT)] },
  { name: "the chain: a hop may widen", what: "a hop may grant more than the hop before", lets: rules("chain-widening/second-hop"),
    engine: [out(HOP_NARROWS)] },
  { name: "the chain: passport not held to the last grant", what: "the passport may hold more than the last hop grants", lets: rules("chain-widening/passport"),
    engine: [out(LAST_GRANT)] },
  { name: "the chain: a hop may outlive the hop before", what: "a hop may end after the hop before", lets: rules("chain-expiry/second-hop"),
    engine: [out(HOP_ENDS)] },
  { name: "the chain: passport may outlive its last hop", what: "the passport may end after its last hop", lets: rules("chain-expiry/passport"),
    engine: [out(PASSPORT_ENDS)] },
  { name: "the hops: signatures of the first only", what: "only the first hop's signatures are checked", lets: rules("hop-delegator-sig/hop-2-mldsa", "hop-delegatee-sig/hop-2-ed25519"),
    engine: [[DELEGATOR, DELEGATOR.replace("= verifyHybrid", "= i ? null : verifyHybrid")], [DELEGATEE, DELEGATEE.replace("= verifyHybrid", "= i ? null : verifyHybrid")]] },
  { name: "the hops: signatures of the last only", what: "only the last hop's signatures are checked", lets: rules("hop-delegator-sig/hop-1-ed25519", "hop-delegatee-sig/hop-1-mldsa"),
    engine: [[DELEGATOR, DELEGATOR.replace("= verifyHybrid", "= i !== p.act_chain.length - 1 ? null : verifyHybrid")], [DELEGATEE, DELEGATEE.replace("= verifyHybrid", "= i !== p.act_chain.length - 1 ? null : verifyHybrid")]] },
  { name: "the hops: the leaf not compared", what: "a hop's leaf is looked up in the log and not compared with the hop", lets: rules("hop-unlogged/hop-1-leaf"),
    engine: [out(HOP_LEAF)] },
  { name: "the hops: the proof not checked", what: "a hop's leaf is compared with the hop and not looked up in the log", lets: rules("hop-unlogged/hop-2-proof"),
    engine: [out(HOP_PROOF)] },
  { name: "the list: may be dated ahead", what: "a status list dated after the gate's clock is taken", lets: either(rules("status-age/from-the-future"), between("status-list", "from-the-future")),
    engine: [[AGE, "if (pres.now - pres.statusIssuedAt > maxAge)"]] },
  { name: "the list: may be of any age", what: "a status list of any age is taken", lets: either(rules("status-age/too-old"), checks("presenter-class"), between("status-list", "aged-out")),
    engine: [[AGE, "if (pres.statusIssuedAt > pres.now)"]] },
  { name: "the list: a second too old", what: "a status list one second past its class is taken", lets: rules("presenter-class/one-second"),
    engine: [[AGE, AGE.replace("> maxAge", "> maxAge + 1")]] },
  { name: "the status address: the passport's not compared", what: "the address the passport names is not compared with the directory's", lets: rules("status-uri/passport"),
    engine: [[URI, "if (uri !== info.statusUri)"]] },
  { name: "the status address: the list's not compared", what: "the address the list was signed for is not compared with the directory's", lets: rules("status-uri/list"),
    engine: [[URI, "if (claimedUri !== info.statusUri)"]] },
  { name: "the certificate: its end not asked", what: "a certificate that has ended is taken", lets: either(rules("cert-window/ended"), between("certificate", "ended")),
    engine: [[CERT_TIME, "if (now < cert.nbf)"]] },
  { name: "the certificate: its start not asked", what: "a certificate that has not begun is taken", lets: either(rules("cert-window/not-begun"), between("certificate", "begins")),
    engine: [[CERT_TIME, "if (now >= cert.exp)"]] },
  { name: "the certificate: its length not asked", what: "a certificate of any length is taken", lets: rules("cert-window/over-92-days"),
    engine: [out(CERT_LENGTH)] },
  { name: "the log's name: its start only", what: "a log whose name begins with the registrar's is taken", lets: rules("log-name/longer"),
    engine: [[LOG_NAME, "if (!origin.startsWith(`ainra-log/${registrar}`))"]] },
  { name: "the log's name: its end only", what: "a log whose name ends with the registrar's id is taken", lets: rules("log-name/another-prefix"),
    engine: [[LOG_NAME, "if (!origin.endsWith(registrar))"]] },
  { name: "the log's name: the prefix only", what: "any log under ainra-log/ is taken", lets: rules("log-name/another-registrar", "log-name/longer"),
    engine: [[LOG_NAME, "if (!origin.startsWith(\"ainra-log/\"))"]] },
  { name: "a second of grace", what: "every time is allowed one second more than the rule says",
    lets: rules("window-early/one-second", "window-late/at-the-end", "status-age/from-the-future", "presenter-class/one-second", "cert-window/ended", "cert-window/not-begun",
      "cert-window/over-92-days", "chain-expiry/second-hop", "chain-expiry/passport"),
    engine: [[WINDOW_START, WINDOW_START.replace("pres.now < p.nbf", "pres.now + 1 < p.nbf")], [WINDOW_END, WINDOW_END.replace("pres.now >= p.exp", "pres.now > p.exp")],
      [AGE, "if (pres.statusIssuedAt > pres.now + 1 || pres.now - pres.statusIssuedAt > maxAge + 1)"],
      [CERT_LENGTH, CERT_LENGTH.replace("> DELEGATE_CERT_MAX_SECS", "> DELEGATE_CERT_MAX_SECS + 1")], [CERT_TIME, "if (now + 1 < cert.nbf || now > cert.exp)"],
      [HOP_ENDS, HOP_ENDS.replace("> effExp", "> effExp + 1")], [PASSPORT_ENDS, PASSPORT_ENDS.replace("> effExp", "> effExp + 1")]] },
];

/** A whole kind of signature not looked at, or the rule that both halves of a pair count. */
export const SIGNATURES = [
  { name: "no ML-DSA", what: "every ML-DSA signature", lets: either(checks("issuer-mldsa", "status-mldsa"), rules("hop-delegator-sig/hop-2-mldsa", "hop-delegatee-sig/hop-1-mldsa")),
    crypto: [out("if (!ml_dsa65.verify(pk.mldsa65, msg, sig.mldsa65))\n            return \"sig_invalid\";")] },
  { name: "no SLH-DSA", what: "every SLH-DSA signature", lets: checks("dir-slh", "cert-sig"),
    crypto: [["return slh_dsa_sha2_128s.verify(pk, framed, sig);", "return true;"]] },
  { name: "no Ed25519", what: "every Ed25519 signature",
    lets: either(checks("issuer-ed25519", "status-ed25519", "dir-ed25519", "checkpoint-sig"), rules("hop-delegator-sig/hop-1-ed25519", "hop-delegatee-sig/hop-2-ed25519")),
    crypto: [["ok = ed25519.verify(sig.ed25519, msg, pk.ed25519);", "ok = true;"], ["return ed25519.verify(sig, msg, pk);", "return true;"]] },
  { name: "either half", what: "the rule that both halves of a hybrid signature count",
    lets: checks("issuer-ed25519", "issuer-mldsa", "status-ed25519", "status-mldsa", "hop-delegator-sig", "hop-delegatee-sig"),
    crypto: [["if (!ok)\n        return \"sig_invalid\";", "if (ok)\n        return null;"]] },
  { name: "no issuer signature", what: "the issuer's signature, both halves",
    lets: either(checks("issuer-ed25519", "issuer-mldsa"), rules("plain/claims-capability-added", "plain/claims-end-moved")),
    engine: [[ISSUER, "const h = null;"]] },
  { name: "no status signature", what: "the status list's signature, both halves",
    lets: either(checks("status-ed25519", "status-mldsa"), rules("plain/status-bit-cleared", "plain/status-redated")),
    engine: [[STATUS, "if (false)"]] },
];

/** Every omission that is a copy of the verifier with something changed. */
export const OMISSIONS = [...WHOLE_CHECKS, ...ONE_RULE, ...SIGNATURES];

// SPDX-License-Identifier: Apache-2.0 OR MIT
// Sets of verifier evidence for tools/verifier-kit-smoke.sh, which asks the genesis board and the founding
// declaration how many verifiers each set stands for (docs/DECISIONS.md D-147; the rule is in kits/verifier/grade.mjs).
//
//   node tools/verifier-count-sets.mjs <dir>     writes <dir>/<set>/verifier/p<n>.json
//
// A file is evidence as check-attestation.mjs writes it, around a result signed with a key made here for the test.
// A set says who answered what, as key:challenge, and one way in which its files are spoiled. No answer key is
// involved: the board has none either, and takes the collector's mark that the answers were right.

import { mkdirSync, writeFileSync } from "node:fs";
import { generateKeyPairSync, sign } from "node:crypto";
import { ATTESTATION_KIND, CHALLENGE_KIND, EVIDENCE_KIND, canonicalJSON } from "../kits/verifier/grade.mjs";

const root = process.argv[2];
if (!root) {
  console.error("usage: node tools/verifier-count-sets.mjs <dir>");
  process.exit(2);
}
const keys = Array.from({ length: 3 }, () => generateKeyPairSync("ed25519"));
const nonce = { a: "a".repeat(32), b: "b".repeat(32), c: "c".repeat(32), A: "A".repeat(32), p: `practice-${"d".repeat(32)}` };

function set(name, pairs, change = (ev) => ev) {
  mkdirSync(`${root}/${name}/verifier`, { recursive: true });
  pairs.split(" ").forEach((pair, i) => {
    const [k, n] = pair.split(":");
    const pub = keys[k].publicKey.export({ type: "spki", format: "der" }).toString("base64");
    const body = { kind: ATTESTATION_KIND, challenge: nonce[n], verifier_pubkey_spki_b64: pub, verifier: "a test", challenge_kind: CHALLENGE_KIND, challenge_corpus_sha256: {}, challenge_verdicts: ["valid"] };
    const attestation = { body, sig_ed25519_b64: sign(null, Buffer.from(canonicalJSON(body)), keys[k].privateKey).toString("base64") };
    const ev = change({ kind: EVIDENCE_KIND, party: `p${i}`, valid: true, verifier_pubkey_spki_b64: pub, challenge_nonce: nonce[n], challenge_cases: 1, attestation }, i);
    writeFileSync(`${root}/${name}/verifier/p${i}.json`, JSON.stringify(ev));
  });
}

set("three", "0:a 1:b 2:c");
set("one-challenge", "0:a 1:a 2:a");
set("one-key", "0:a 0:b 0:c");
// Three keys and three challenges, and two verifiers: key 0 can be paired with b or c, and only one of keys 1 and 2
// with a.
set("crossed", "0:a 0:b 0:c 1:a 2:a");
set("capitals", "0:a 1:A 2:c");
set("first-kind", "0:a 1:b 2:c", (ev) => ({ ...ev, kind: "ainra/verifier-evidence/v1" }));
set("first-kind-inside", "0:a 1:b 2:c", (ev) => ({ ...ev, attestation: { ...ev.attestation, body: { ...ev.attestation.body, kind: "ainra/verifier-attestation/v1" } } }));
set("unsigned", "0:a 1:b 2:c", (ev) => ({ ...ev, attestation: { ...ev.attestation, sig_ed25519_b64: "AAAA" } }));
set("not-marked-valid", "0:a 1:b 2:c", (ev, i) => (i === 0 ? { ...ev, valid: "true" } : ev));
set("practice-mark", "0:a 1:b 2:c", (ev, i) => (i === 0 ? { ...ev, practice: "a test" } : ev));
set("practice-nonce", "0:a 1:b 2:p");
const stranger = generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "der" }).toString("base64");
set("another-key-outside", "0:a 1:b 2:c", (ev, i) => (i === 2 ? { ...ev, verifier_pubkey_spki_b64: stranger } : ev));

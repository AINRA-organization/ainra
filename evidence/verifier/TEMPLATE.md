<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Verifier attestation — file format

Produced for you by `make verify-as-external CHALLENGE=<dir>`; you do not hand-write it. This page explains what
the fields mean so you can read what you are signing before you sign it.

```jsonc
{
  "body": {
    "kind": "ainra/verifier-attestation/v2", // the first kind answered a challenge without forged passports and is not counted
    "challenge": "a1b2c3…",            // the nonce WE issued you: this is the challenge you were given
    "verifier_pubkey_spki_b64": "…",   // YOUR public key (one made for this run is fine). The signature below is checked against it.
    "verifier": "@ainra/sdk 0.11.1",   // what you ran, in your words: with a verifier of your own, the name you gave it. The file cannot show it.
    "now": 1776729600,                 // the clock of the three sample checks
    "artifacts_sha256": { … },         // hashes of the four published sample files
    "verdicts": { … },                 // your answers to the three sample checks (their right answers are public)
    "challenge_kind": "ainra/verifier-challenge/v2",
    "challenge_corpus_sha256": { … },  // the hash of challenge.json and of every case file you answered
    "challenge_verdicts": [ … ]        // your answer to each case: "valid", "invalid:<reason>" or "no_gate"
  },
  "sig_ed25519_b64": "…"               // detached Ed25519 signature over the canonical body
}
```

- **Your key is yours.** Generate a throwaway; we never see a private key, and the file carries no personal data.
- **Nothing leaves your machine but this file.** The kit makes no network calls.
- **Check it yourself first:** `node tools/intake-check.mjs verifier-attestation.json` runs exactly the public
  checks CI runs.
- **Then:** add it as `evidence/verifier/<your-id>.json` in a pull request. Keep the id short and kebab-case.

The maintainer then runs the private half (`kits/verifier/check-attestation.mjs --secret …`) against the answer key
for your challenge. Only that decides whether it counts — see [`../README.md`](../README.md).

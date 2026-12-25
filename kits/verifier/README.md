<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Verifier kit: check AINRA yourself

> **`@ainra/sdk` is published.** `npm i @ainra/sdk` installs the latest release from the public registry, with a
> Sigstore attestation from the GitHub-hosted runner that built it. `npm audit signatures` shows you where it was built. If you'd
> rather read the source that you run, clone the repository and use `make verifier-kit-smoke`. That needs no registry.

We need people from outside who check our work, and this kit is for them. It takes less than 10 minutes on your own machine and
uses **only the published `@ainra/sdk`**. First you see that a real passport is valid while the **root is offline**, that a
revoked one is refused, and that a *forged* status list can't bring it back. Then you check a **fresh set of passports** that
the maintainer made for you and send us a **signed result**. Only we know the right answers to that set, so your result shows
that somebody **really ran a verifier**.

The kit uses only `@ainra/sdk` (its public `Verifier`) and what comes with Node. It makes no network calls when you run it on
local files, and it has **no telemetry**.

## If you wrote a verifier of your own

Then you can also test it with our [conformance programme](../../docs/conformance/PROGRAMME.md). It has the full corpus and a
runner that works with any language. You connect the runner to your program and get a report that you sign (`ssh-keygen -Y`) and
that anyone can run again. We don't certify anybody. Both together take about an afternoon. Start with `make conformance` and
`tools/conformance/CONTRACT.md`.

## Why we send you fresh passports

The three sample checks below use **published** files, and the right answers are public too. Anybody could write those answers
down without running anything. (An earlier version of this kit claimed more than that; see `DECISIONS.md` D-024.)

To make the attestation actually require verification, the maintainer hands you a **fresh challenge corpus**: `K`
bundles whose revocation state is a **secret coin flip**, minted just for your challenge and **never published**. You
verify each one root-dark and report your verdicts. You can only report the correct set **by verifying** — a party who
guesses succeeds with probability `2^-K`. The maintainer checks your verdicts against a **private answer key** you
never see.

## Quickstart (≤ 10 min)

Requires Node 18+ (built-in `crypto`, `zlib`). The maintainer sends you **(1)** a single-use challenge **nonce**, and
**(2)** a `challenge/` directory (`directory.json`, `roots.json`, `challenge.json`, and `K` `bundle-*.json`). From this
directory:

```sh
npm install                                                          # installs @ainra/sdk (see the note below)
node verify-kit.mjs --challenge <NONCE> --challenge-dir /path/to/challenge
```

You'll see the three sample checks, then the execution binding — verdicts on the fresh bundles:

```
✓ genuine passport (root dark) → valid
✓ revoked passport             → invalid:revoked
✓ forged all-clear status      → invalid:stale_status
execution binding — verifying 8 FRESH challenge bundles root-dark (nonce …):
  · bundle-0.json → valid
  · bundle-1.json → invalid:revoked
  …
✓ wrote a signed EXECUTION-BOUND attestation → verifier-attestation.json
```

Then send us `verifier-attestation.json`. We confirm it **without trusting you** — the decisive gate is that your
fresh-bundle verdicts match the private answer key:

```sh
node check-attestation.mjs --attestation verifier-attestation.json --challenge <NONCE> --secret <answer-key.json>
# → ATTESTATION VALID (EXECUTION-BOUND) — correctly verified K fresh bundles whose answers we never published
```

`--secret` is **required** — without the answer key, execution cannot be checked and the collector refuses to certify
(fail closed). Running `verify-kit.mjs` **without** `--challenge-dir` produces a *conformance-only* attestation that is
explicitly marked non-counting.

**What a pass proves — and doesn't.** It proves a party holding key *K*, answering the challenge we issued, **correctly
verified `K` fresh bundles whose answers we never published** — i.e. they **actually performed AINRA verification**
(not merely asserted public constants). It does **not** prove they used our exact `@ainra/sdk` *binary* vs. a
conformant reimplementation, and a fresh keypair is free so it is **not** Sybil-proof. Operator distinctness is
established **out of band**: we mint **one** challenge per separately-vetted party. See **SECURITY.md** and
`GENESIS-CHECKLIST.md §3`.

### Installing the published SDK
The bundled `package.json` uses a local path dependency so the kit runs inside this repo. As a stranger, replace it
with the published package and reinstall:

```json
"dependencies": { "@ainra/sdk": "^0.11.1" }
```

## What the three sample checks mean
- **Genuine, root dark** — the verifier holds only the signed **directory** + the two **root public keys** (never a
  root secret). It verifies a real passport → `valid`. This is the §29 "outsider verifies from public artifacts".
- **Revoked** — the same passport after revocation → `invalid` with reason `revoked` (the status list, authenticated
  against the registrar's key, has its bit set).
- **Forged all-clear** — we take the revoked bundle and rewrite its status bitmap to "nobody revoked", re-stamped
  fresh, *without* re-signing. A conformant verifier rejects it → `invalid:stale_status`. If your SDK returned
  `valid` here, that would be a revocation bypass — the kit fails loudly and writes no attestation.

These are a **demonstration** of the core promise; the fresh challenge corpus is what makes your attestation *evidence*.

## For maintainers: minting a challenge
`mint-challenge.mjs` is the maintainer's side (it needs a running `registrar-box`; `tools/verifier-kit-smoke.sh` shows
the full flow):

```sh
node mint-challenge.mjs --registrar <url> --now <unix> --count 8 --out ./challenge --secret ./answer-key.json --nonce <NONCE>
```

It issues `K` fresh lineages, revokes a **secret** random subset, records the ground-truth verdicts (with the real SDK)
into `answer-key.json` (**keep private**), and writes the public `./challenge` you hand the verifier. Use a `K` large
enough that `2^-K` is negligible for your bar (8 → 1/256; 16 → 1/65536).

## The attestation (what we collect)
`verifier-attestation.json` is `{body, sig_ed25519_b64}` whose `body` records: the **challenge** nonce, an
`execution_bound` flag, your **Ed25519 public key**, the SHA-256 of the sample corpus, your sample **verdicts**, and —
the evidence — the **hashes of the fresh challenge corpus** and your **per-bundle verdicts** on it. The signature
covers the **whole body** (recursive canonical JSON — nested objects included). `check-attestation.mjs` verifies the
signature, confirms the challenge matches the answer key, requires the sample corpus complete + byte-matching, and —
decisively — requires the challenge corpus byte-identical to what we minted **and every fresh-bundle verdict to equal
the private answer key**. `K` separately-vetted strangers producing `K` execution-bound attestations from `K` machines
satisfies the §29 "≥3 external verifiers" bar — with no trust in any of them, and no way to fake having verified.

See **SECURITY.md** for how to run this isolated.

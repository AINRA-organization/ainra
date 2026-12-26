<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Verifier kit: check AINRA yourself

> **`@ainra/sdk` is published.** `npm i @ainra/sdk` installs the latest release from the public registry, with a
> Sigstore attestation from the GitHub-hosted runner that built it. `npm audit signatures` shows you where it was built. If you'd
> rather read the source that you run, clone the repository and use `make verifier-kit-smoke`. That needs no registry.

We need people from outside who check our work, and this kit is for them. It takes less than 10 minutes on your own machine and
uses **only the published `@ainra/sdk`**. First you see that a real passport is valid while the **root is offline**, that a
revoked one is refused, and that a *forged* status list can't bring it back. Then you check a **fresh set of passports** that
the maintainer made for you and send us a **signed result**. Only we know the right answers to that set. Some of its passports
are forged, each in a different place, so a verifier gets the whole set right only if it makes every check the set asks.

The kit uses only `@ainra/sdk` (its public `Verifier`) and what comes with Node. It makes no network calls when you run it on
local files, and it has **no telemetry**.

## If you wrote a verifier of your own

Then you can also test it with our [conformance programme](../../docs/conformance/PROGRAMME.md). It has the full corpus and a
runner that works with any language. You connect the runner to your program and get a report that you sign (`ssh-keygen -Y`) and
that anyone can run again. We don't certify anybody. Both together take about an afternoon. Start with `make conformance` and
`tools/conformance/CONTRACT.md`.

The kit can put the challenge to your verifier too. Give it the command of your adapter, the same one the conformance runner
uses, and a name for your verifier. It sends every case to `<command> gate` and signs the answers:
`node verify-kit.mjs --impl "<command>" --impl-name "<name>" …`. The result you send us carries the name. The command stays
on your machine, because it can hold a path or a host of yours. If your verifier refuses a forged passport under another
reason than ours, your result still passes, and we tell you where the reasons differ.

## Why we send you fresh passports

The three sample checks below use **published** files, and the right answers are public too. Anybody could write those answers
down without running anything. (An earlier version of this kit claimed more than that; see `DECISIONS.md` D-024.)

So that nobody can answer from published files, the maintainer hands you a **fresh challenge**: 117 cases, minted for you
and never published. A case is a small network of its own, with two root keys, a directory, one passport and the clock of the
gate that is shown it. 40 cases are valid and 2 are revoked. Each of the other 75 is forged in one place: a signature that
was made over other bytes, a proof that belongs to another log entry, a status list that is one second too old, a log under
another name. Only the check for that one place refuses the case, so a verifier that leaves the check out lets the passport
in and gets the case wrong. A check with several rules has a case for each rule: the certificate of a log's delegate has one
that has ended, one that has not begun and one that runs a second longer than 92 days. The maintainer compares your answers
with a **private answer key** you never see.

Times are compared to the second. The cases that ask about a time stand at the edge, one second early or at the very second
of the end, so a verifier that allows itself a second of grace gets them wrong. A bundle also states the presenter's clock
and a freshness class. A gate reads neither and uses its own, and three cases ask about the clock and two about the class.

The first kind of challenge held only valid and revoked passports, and reading one bit of the status list answered all of
it. Results of that kind are not counted (`DECISIONS.md` D-147 has the list of checks and the chance each kind of shortcut
keeps).

## Quickstart (≤ 10 min)

Requires Node 18+ (built-in `crypto`, `zlib`). The maintainer sends you **(1)** a single-use challenge **nonce**, and
**(2)** a `challenge/` directory (`challenge.json` and the `case-NNN.json` files it lists, about 8 MB). From this
directory:

```sh
npm install                                                          # installs @ainra/sdk (see the note below)
node verify-kit.mjs --challenge <NONCE> --challenge-dir /path/to/challenge
```

You'll see the three sample checks, then your answer to every case of the challenge:

```
  ✓ genuine passport, root offline → valid
  ✓ revoked passport → invalid:revoked
  ✓ revoked passport, status list edited → invalid:stale_status

the challenge: 117 cases whose answers only the maintainer knows (nonce …)
  · case-001.json → invalid:stale_status
  · case-002.json → valid
  …
✓ wrote a signed result with your answers to 117 cases → verifier-attestation.json
```

Then send us `verifier-attestation.json`. We check your answers against the private answer key:

```sh
node check-attestation.mjs --attestation verifier-attestation.json --challenge <NONCE> --secret <answer-key.json>
# → ATTESTATION VALID: whoever holds key … answered all 117 cases of challenge … right.
```

`--secret` is **required**. Without the answer key no answer can be judged, and the collector counts nothing. Running
`verify-kit.mjs` **without** `--challenge-dir` gives a result of the three sample checks only. Their answers are public, so
it is not counted.

**What a pass shows, and what it doesn't.** It shows that whoever holds the key that signed your result gave the right
answer for every case of the challenge we issued. That takes every check the challenge asks. A verifier that leaves a whole
check out gets two to four cases wrong. One that leaves out a single rule of a check gets at least one wrong. Somebody who
knows how a challenge is made could still guess which of the cases their verifier let in are the forged ones. We measured
that guess on 200,000 plans of the case minter. For a whole check it is right once in 216 tries when the check is
about a delegation chain, and once in 549 tries or less often for every other check. For a single rule it is right
once in 21 to once in 41 tries. A pass does **not** show which program gave the answers: `@ainra/sdk` and any other
verifier that makes these checks pass alike. It does **not** show that two results come from two people, because a key
costs nothing: we mint **one** challenge for each person we have looked at. And it does **not** show who did the work,
because the folder can be passed on to somebody else who runs a verifier and hands the answers back. See **SECURITY.md**
and `GENESIS-CHECKLIST.md §3`.

### Installing the published SDK
The bundled `package.json` uses a local path dependency so the kit runs inside this repo. As a stranger, replace it
with the published package and reinstall:

```json
"dependencies": { "@ainra/sdk": "^0.11.2" }
```

Use 0.11.1 or later (0.10.4 or later on the 0.10 line). An older one does not read the name of the log (D-145) and gets
the three cases that ask for it wrong.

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
`mint-challenge.mjs` is the maintainer's side. It needs the case minter built once
(`cargo build --release -p ainra-vector-gen`) and no registrar. `tools/verifier-kit-smoke.sh` shows the full flow:

```sh
node mint-challenge.mjs --out ./challenge --secret ./answer-key.json --nonce <NONCE>
```

It makes the cases with keys that exist only while it runs, has the Rust core and `@ainra/sdk` answer every case, and writes
nothing unless both give the answer the case was made for. `answer-key.json` holds the answers (**keep it private**), and
`./challenge` is what you hand to the person. The script refuses an answer key that would lie inside that folder. It prints
what a guess is worth against the challenge it just made, and writes the same numbers into the answer key. `--valid 56`
makes a challenge with 56 valid cases where the usual one has 40, and a forged case then has more to hide among.

A challenge with fewer than 40 valid cases, or one made with `--seed-hex` for a test, is a **practice challenge**. Its nonce
begins with `practice-`. Its result can be checked like any other, and nothing counts it.

## The attestation (what we collect)
`verifier-attestation.json` is `{body, sig_ed25519_b64}`. The `body` records the **challenge** nonce, your **Ed25519
public key**, the name of the verifier you ran (your word for it), the SHA-256 of the sample files, your three sample
**verdicts**, the **hash of every challenge file** and your **answer to every case**. The signature covers the **whole
body** (recursive canonical JSON, nested objects included). `check-attestation.mjs` verifies the signature, wants the
nonce to be the one in the answer key, the sample files complete and byte for byte ours, the challenge files byte for
byte the ones we minted, and every answer to let in what the answer key lets in and to refuse what it refuses. It
compares the reasons as well and prints every difference, and a different reason does not fail a result. Three people
we have looked at, with three such results from three machines, are what the §29 "≥3 external verifiers" bar counts.
What such a file can't show stands above.

See **SECURITY.md** for how to run this isolated.

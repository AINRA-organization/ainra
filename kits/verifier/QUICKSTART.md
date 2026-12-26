<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Check AINRA from outside: the 10-minute quickstart

> **`@ainra/sdk` is published.** `npm i @ainra/sdk` installs the latest release from the public registry, with a
> Sigstore attestation from the GitHub-hosted runner that built it. `npm audit signatures` shows you where it was built. If you'd
> rather read the source that you run, clone the repository and use `make verifier-kit-smoke`. That needs no registry.

You check three things about AINRA on your own machine: a genuine passport is valid while the **root is offline**, a
revoked one is refused, and a revoked one whose status list was edited is refused too. Then you answer a **challenge**
that was minted for you, and send back one signed file. Nothing else leaves your machine, and you talk to nobody but
the maintainer who sends you the challenge.

## 0. What you need (2 min)
- **Node 18+** (built-in `crypto`, `zlib`, nothing else).
- The **`@ainra/sdk`** package, which is the kit's only dependency. Inside this repo it points at the local build. As an
  outsider, set `"@ainra/sdk": "^0.11.2"` in `kits/verifier/package.json` and run `npm install`. An SDK older than
  0.11.1 (or 0.10.4 on the 0.10 line) gets two cases of the challenge wrong.

## 1. Get a challenge from the maintainer (1 min)
Ask the AINRA maintainers to **mint you a challenge**. They send you a folder, call it `challenge/`, with
`challenge.json` and 82 files named `case-01.json` to `case-82.json`, about 4.5 MB together. They keep a private *answer
key* that you never see. One challenge is minted for each person.

> The samples alone would not do. They are public and so are their right answers, so anybody can write those down. In
> a challenge 24 cases are valid, 2 are revoked and 56 are forged, each in one place: a signature that was made over
> other bytes, a proof that belongs to another log entry, a status list that is too old. Only the check for that one
> place refuses the case, so a verifier that leaves a check out lets those cases in and fails. See `SECURITY.md`.

## 2. Run one command (2 min)
From the repo root:

```sh
make verify-as-external CHALLENGE=/path/to/challenge
```

(or directly: `node kits/verifier/verify-kit.mjs --challenge-dir /path/to/challenge`). You'll see the three sample checks
pass, then your answer to each case, then:

```
✓ wrote a signed result with your answers to 82 cases → verifier-attestation.json
```

If you wrote a verifier of your own, the kit asks it in place of `@ainra/sdk`:

```sh
make verify-as-external CHALLENGE=/path/to/challenge IMPL="<your command>"
```

The command follows `tools/conformance/CONTRACT.md` for the kind `gate`: it reads one case a line and prints the case's
name, a tab and its result.

## 3. Send back `verifier-attestation.json` (1 min)
That one file is all that leaves your machine. It holds your public key, the hashes of the files you answered, your
answers, the name of the verifier you ran and a signature. It holds no private data. The maintainer checks it against
the answer key:

```sh
node kits/verifier/check-attestation.mjs --attestation verifier-attestation.json --challenge <NONCE> --secret <answer-key>
# → ATTESTATION VALID: whoever holds key … answered all 82 cases of challenge … right.
```

## Try the whole loop yourself first (optional)
You can see both sides before you get a real challenge. This mints one, answers it with `@ainra/sdk` and with the
Rust core (and with the Python package, where your Python can verify), checks the results, and shows that a verifier
with any one check taken out fails. It needs Rust and Node, and no running network:

```sh
make verifier-kit-smoke
```

## What a pass shows, and what it doesn't (read this)
An accepted result shows that whoever holds your key gave the right answer for every case of the challenge you were
sent. That takes every check the challenge asks: a verifier that leaves one out gets two cases wrong. It does **not**
show which program gave the answers, because `@ainra/sdk` and any other verifier that makes these checks pass alike.
It does **not** show that you are another person than the last one, because a key costs nothing: the maintainer mints
**one** challenge for each person they have looked at. And it does **not** show who did the work, because a folder can
be passed on. `DECISIONS.md` D-147 has the whole list, and nobody should claim more from a result than that.

**TROUBLESHOOTING.md** has the usual problems, and **SECURITY.md** says how to run the kit isolated.

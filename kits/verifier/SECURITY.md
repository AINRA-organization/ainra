<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Running the Verifier Kit safely

AINRA asks you to check things yourself, and that goes for this kit and for the people who wrote it. This page says how
to run the kit apart from everything else on your machine, and what its result shows.

## What the kit does on your machine
- It reads the files you give it, asks the verifier for an answer to each, and writes one signed result. It makes **no
  network calls**, and there is **no telemetry** in the kit or in `@ainra/sdk`. You can look:
  `grep -rIn "fetch\|http\|net\|telemetry\|analytics" verify-kit.mjs check-attestation.mjs grade.mjs` finds nothing.
- With `--impl "<command>"` it starts that command, which is your own verifier, and gives it the cases on its standard
  input. It starts no other program. The command is written into no file. The signed result carries the name you give
  with `--impl-name` and nothing else about your machine.

## Run it isolated
- Use a throwaway container or VM with no inbound ports. Once `npm install` is done it needs no outbound ones either:
  ```sh
  # example: a disposable container, no secrets mounted (the challenge folder is the one the maintainer sent you)
  docker run --rm -v "$PWD":/kit -v /path/to/challenge:/challenge:ro -w /kit node:22-alpine \
    sh -c 'npm install && node verify-kit.mjs --challenge-dir /challenge'
  ```
- Nothing here needs root, secrets or your real identity. The signing key is an Ed25519 key that the kit makes for one
  run and never writes down. If you want one verifier identity across runs, keep your key outside the container and
  change the kit to load it. Never commit it.

## Verify what you install
- Pin `@ainra/sdk` to a version you know and check its integrity (`npm install` records a lockfile hash). You can check
  what the SDK does as well: it is tested against the Rust core on the public CC0 vectors (`make diff` in the main
  repository), so you can find out whether your SDK agrees with the specification, and you don't need us for it.

## What a result shows, and what it doesn't
A challenge is 117 cases. 40 are valid and 2 are revoked. Each of the other 75 breaks one rule, and only the check that
keeps that rule refuses it. The main repository has the table of the 32 checks and their rules (`docs/DECISIONS.md`
D-147). The maintainer accepts your result when every answer lets in what the private answer key lets in and refuses
what it refuses.

So an accepted result shows that whoever holds the key that signed it gave the right answer for every case, and that
takes every rule the challenge asks. A verifier that leaves a whole check out answers `valid` for the two to four cases
of that check and is refused. One that leaves out a single rule of a check, or keeps it a second too loosely, gets at
least one case wrong and is refused as well. A reader of the status bit gets 75 cases wrong.

Somebody who leaves something out can still guess. They know how a challenge is made, they see which cases their
verifier let in, and they name the likeliest of those as forged. We measured that guess by playing it against 200,000
plans of the case minter (`make verifier-challenge-odds`):

| What is left out | Wrong answers | The best guess is right |
|---|---|---|
| a whole check about a delegation chain (its signatures, its links, where it ends, its hops in the log) | 2 | once in 216 tries |
| the scope ceiling | 3 | once in 671 |
| the gate's own freshness class | 2 | once in 549 |
| any other whole check | 2 to 4 | once in 857, or less often |
| one rule of a check that needs a chain of two hops | 1 | once in 21 |
| one rule of any other check | 1 or 2 | once in 33, or less often |
| every time allowed one second more | 9 | less than once in 9 million |
| every signature of one algorithm | 4 to 10 | once in 134,908 at best (SLH-DSA) |
| everything but the status bit | 75 | less than once in 1.8 × 10^25 |

These are averages over the plans. In the plan that was kindest to the guess, the worst of them was once in 13
for a single rule and once in 91 for a whole check. Every challenge's answer key holds the numbers for that
challenge.

An accepted result does **not** show:

- **which program gave the answers.** `@ainra/sdk` and any other verifier that keeps these rules pass alike. The result
  names a verifier, and that name is your word. Tying a result to one binary would take a TEE or a proof system, and we
  have built neither.
- **that two results come from two people.** A fresh key costs nothing. The maintainer mints **one** challenge for each
  person they have looked at, and that is done by hand. The board pairs each key with one challenge and counts the
  pairs, so one person with three keys, or one key on three challenges, is counted once.
- **who did the work.** You can pass the folder to somebody else, or to a service, that runs a verifier and gives you
  the answers.
- **that the same verifier keeps these rules anywhere else.** The result is about one run.

## What a challenge still leaves open
A challenge leaves things open, and this is the list: what a verifier can get wrong and still pass.

- **Checks no case asks.** No case asks about the running copy's credential and the audience it is bound to, about
  delegation parties bound to passports of their own, about a head of the log or a status list that the root pinned,
  about currency mode (where a gate also wants the newest head), about a gate's own policy, or about an older
  directory shown again after a newer one. None asks about links and decision logs, the grammar of names, the shape
  of a bundle, whether the signed bytes are in canonical form, a checkpoint that the log key signed itself, or
  mandates. The conformance corpus asks all of these, and its answers are public.
- **One case for a rule.** Most rules have one case. A verifier that leaves the rule out fails, but a guess at that
  one case is right once in 21 to 41 tries.
- **Pairings that have no case.** The signatures on a chain's hops have four cases. They cross the hop, the signer
  and the half of the signature, so a verifier fails that skips the delegators, the delegatees, one algorithm, the
  first hop or the last. One that skips only the delegatee's ML-DSA half on the second hop passes: four of the eight
  pairings have a case. In the same way a hop's leaf is asked on the first hop and its proof on the second, and the
  cutoff is asked of the passport and of the last hop.
- **Longer chains.** No chain here has more than two hops. A verifier that is wrong from the third hop on passes.
- **Too strict.** No valid case stands at an edge. The status list of a valid case is at least four seconds inside its
  class, and its certificate began at least a minute ago. A verifier that refuses an honest passport one second before
  its end would pass. So would one that refuses whatever has a chain of three hops, a kind of case that is not here.
- **Edges without a case.** The cases at an edge are one second or one entry past it, and that catches a verifier
  that is looser there by any amount. A rule whose edge has no case is asked nowhere. A certificate whose window is
  turned around, ending before it begins, is one.

Three more things you should know:

- A result of the three sample checks alone (no `--challenge-dir`) has public answers. The collector does not count it,
  and it counts nothing at all without `--secret`.
- The collector compares your reasons with ours and tells the maintainer every difference. A refusal under another
  reason does not fail your result, because one rule is broken in a case and you found it.
- If a sample check fails, the kit exits nonzero and writes **no** result. That is a finding, and we'd like to hear of
  it (see the main repository's `SECURITY.md`).

An earlier version of this page said that a result proves verification was performed, because the answers were a
secret coin flip. Every passport was valid or revoked then, so one bit of the status list answered all of it, and the
sentence was wrong. Results of that first kind are not counted.

## Reporting
Security issues in AINRA go to the process in the repository root `SECURITY.md`. If you can make a revoked or a forged
passport come out VALID, that is a critical bug and we want to know.

<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Running the Verifier Kit safely

AINRA asks you to check things yourself, and that goes for this kit and for the people who wrote it. This page says how
to run the kit apart from everything else on your machine, and what its result shows.

## What the kit does on your machine
- It reads the files you give it, asks the verifier for an answer to each, and writes one signed result. It makes **no
  network calls**, and there is **no telemetry** in the kit or in `@ainra/sdk`. You can look:
  `grep -rIn "fetch\|http\|net\|telemetry\|analytics" verify-kit.mjs check-attestation.mjs grade.mjs` finds nothing.
- With `--impl "<command>"` it starts that command, which is your own verifier, and gives it the cases on its standard
  input. It starts no other program.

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
A challenge is 82 cases. 24 are valid and 2 are revoked. Each of the other 56 is forged in one place, and only the
check for that place refuses it (the list is in the main repository, `docs/DECISIONS.md` D-147). The maintainer accepts
your result when every answer lets in what the private answer key lets in and refuses what it refuses.

So an accepted result shows that whoever holds the key that signed it gave the right answer for every case, and that
takes every check the challenge asks. A verifier that leaves one check out answers `valid` for the two cases of that
check and is refused. If it guessed those two among the cases that look valid to it, it would pass about once in 325
tries, and once in 91 for the eight checks where the shape of a passport or a member of the directory narrows the
search. A reader of the status bit gets 56 cases wrong.

An accepted result does **not** show:

- **which program gave the answers.** `@ainra/sdk` and any other verifier that makes these checks pass alike. The result
  names a verifier, and that name is your word. Tying a result to one binary would take a TEE or a proof system, and we
  have built neither.
- **that two results come from two people.** A fresh key costs nothing. The maintainer mints **one** challenge for each
  person they have looked at, and that is done by hand.
- **who did the work.** You can pass the folder to somebody else, or to a service, that runs a verifier and gives you
  the answers.
- **that the same verifier makes these checks anywhere else.** The result is about one run.
- **the checks a challenge does not ask.** The list is in D-147: among them the running copy's credential, bound
  delegation parties, pinned heads and the name grammar. The conformance corpus asks those, and its answers are public.

Three more things you should know:

- A result of the three sample checks alone (no `--challenge-dir`) has public answers. The collector does not count it,
  and it counts nothing at all without `--secret`.
- The collector compares your reasons with ours and tells the maintainer every difference. A refusal under another
  reason does not fail your result, because one thing is wrong in a case and you found it.
- If a sample check fails, the kit exits nonzero and writes **no** result. That is a finding, and we'd like to hear of
  it (see the main repository's `SECURITY.md`).

An earlier version of this page said that a result proves verification was performed, because the answers were a
secret coin flip. Every passport was valid or revoked then, so one bit of the status list answered all of it, and the
sentence was wrong. Results of that first kind are not counted.

## Reporting
Security issues in AINRA go to the process in the repository root `SECURITY.md`. If you can make a revoked or a forged
passport come out VALID, that is a critical bug and we want to know.

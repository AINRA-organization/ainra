<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Verifier kit: troubleshooting

> **`@ainra/sdk` is published.** `npm i @ainra/sdk` installs the latest release from the public registry, with a
> Sigstore attestation from the GitHub-hosted runner that built it. `npm audit signatures` shows you where it was built. If you'd
> rather read the source that you run, clone the repository and use `make verifier-kit-smoke`. That needs no registry.

These are the problems people run into, and what to do about each. When something is wrong the kit exits nonzero and
writes no result. That is meant so.

### 1. `Cannot find package '@ainra/sdk'`
The kit's only dependency isn't installed. Run `npm install` inside `kits/verifier/`. As an outsider, first set
`"@ainra/sdk": "^0.11.2"` in `kits/verifier/package.json` (inside this repo it points at the local build, which you
won't have). If you cloned the whole repo, run `make sdk-build` once at the root first.

### 2. `the directory is not trust-anchored by the given roots`
The sample `directory.json` and `roots.json` don't belong together, so your copy of `sample-artifacts/` is damaged or
mixed up. Get the kit again. (A challenge has no directory of its own beside the cases: each case carries one.)

### 3. `--challenge <X> does not match the challenge corpus nonce <Y>`
You passed a nonce that isn't the one inside `challenge.json`. Use `make verify-as-external CHALLENGE=<dir>`, which
reads the nonce for you, or leave `--challenge` out.

### 4. A sample check prints `✗`
Your verifier let a revoked passport in, or refused the genuine one. If it let in the one with the edited status list,
that is a **revocation bypass** and a real finding. The kit writes no result. Please report it (repo `SECURITY.md`),
and don't work around it.

### 5. `this folder holds a challenge of kind "ainra/verifier-challenge/v1"`
You were sent a challenge of the first kind. It held only valid and revoked passports and is not counted any more
(`DECISIONS.md` D-147). Ask the maintainer for a new one.

### 6. Collector says `the result answers no challenge`
You ran the kit without `--challenge-dir`, so the result holds the three sample checks only. Their answers are
public. Run it again with `--challenge-dir /path/to/challenge`.

### 7. Collector says `N of K cases answered WRONG`
Some of your answers let in a passport that the answer key refuses, or the other way round. With `@ainra/sdk` this
nearly always means an SDK older than 0.11.1 (0.10.4 on the 0.10 line): it does not read the name of the log and gets
three cases wrong. With a verifier of your own it means that a check is missing or decides differently. The maintainer
does not tell you which cases were wrong, because that would help somebody who guesses. Update or repair the verifier
and ask for a new challenge. If you are sure that `@ainra/sdk` at the current version gave a wrong answer, that is a
bug in it or in the minter, and we want to hear of it.

### 8. Collector says `--secret is required`
That is the maintainer's side: they ran the check without the answer key. There is nothing for you to do, and your
result was not refused.

### 9. `challenge corpus set differs from the answer key`, or `challenge files are not the ones we minted`
The files you answered aren't the files that were minted: a download that stopped early, a file added to the folder,
or a file that was changed (an editor that reformats JSON is enough). Get the folder again. It has `challenge.json`
and exactly the `case-NN.json` files that `challenge.json` lists.

### 10. Times
The kit decides each case at the clock written into that case (`now`), so the time on your machine does not matter.
If you check files of your **own** in place of the samples, pass `--now $(date +%s)`.

### 11. `--impl needs --impl-name`, or `--impl-name … holds no path`
With `--impl` you also say what you call your verifier: `--impl-name "acme-verify 0.3 (Go)"`. That name goes into the
signed result. The command does not, because it can hold a path, a user name or a host of yours. A name is 1 to 80
letters, digits, spaces and `. _ + ( ) @ : , -`.

### 12. `the verifier gave no readable answer for N of K cases` (only with `--impl`)
Your command has to print one line for each case it reads: the case's `name`, a tab, and the result as JSON
(`{"verdict":"valid"}`, `{"verdict":"invalid","reason":"…"}` or `{"verdict":"no_gate"}`). See
`tools/conformance/CONTRACT.md`, kind `gate`.

### 13. A nonce that begins with `practice-`, or `PRACTICE CHALLENGE` from the collector
You hold a practice challenge: one with fewer cases than a full one, or one made from a seed for a test. You can answer
it and the maintainer can check it, and nothing counts it. Ask for a full challenge when you want your result counted.

### 14. Your verifier allows a few seconds of clock skew, and a case is wrong
The specification compares times to the second: a passport is expired at the second of its end, a status list dated one
second after the gate's clock is refused, and a certificate of a log's delegate may run 92 days and no second longer.
The cases that ask about a time stand at that edge. A bundle also states the presenter's own clock (`bundle.now`) and a
freshness class (`bundle.freshness`). A gate reads neither of them: it uses the clock and the class of the case
(`now`, `freshness`).

### 15. Corporate proxy, or a machine without a network
The kit makes **no** network calls: `grep -rIn "fetch\|http\|net" verify-kit.mjs` finds nothing. If `npm install` is
blocked, install `@ainra/sdk` from an internal mirror, or copy `node_modules` from a machine that can reach npm. You
can run the kit on a machine with no network at all (see `SECURITY.md`).

If you're still stuck, open an issue with the exact command and the full output. It holds no secret: your key is made
for one run.

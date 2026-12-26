<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Operator runbook: bring an outside verifier in

This is the **maintainer's** side of a row that is still open in the Definition of Done: *≥3 independent external
verifiers* (`GENESIS-CHECKLIST.md` §3). You mint a challenge, give it to a person you have looked at, and check what
they send back against an answer key that only you hold. Three accepted results, each under a key of its own and for a
challenge of its own, turn that row ✅ on `make genesis-status`.

> Try the whole loop first on dry-run parties: `make verifier-operator-drill`.

## One verifier, from the start

**0. Build the case minter once:** `cargo build --release -p ainra-vector-gen`. You need no registrar and no network.
The passports of a challenge are of small networks that the minter makes for it and whose keys it throws away
(`docs/DECISIONS.md` D-147).

**1. Mint a challenge for the party** (use a stable id, their handle for example):

```sh
node kits/verifier/mint-challenge.mjs --party alice
```

This writes, under the **gitignored** `ops-verifier/alice/`:
- `challenge/`: the PUBLIC folder with `challenge.json` and 117 case files, about 8 MB (6 MB as a zip). You send this.
- `answer-key.json`: the **PRIVATE** answer key. It says for each case what the right answer is and which rule the
  case breaks. **Never send it and never commit it** (`ops-verifier/` is gitignored, and the folder you send holds no
  answer). If you pick the paths yourself with `--out` and `--secret`, the script refuses a key inside the folder.

40 of the cases are valid and 2 are revoked. 70 break one of the 53 rules of 31 checks, and 5 are plain forgeries that
those checks refuse as well. The script prints what a guess is worth against this one challenge, and the answer key
holds the same numbers under `chance_left`. They differ a little from challenge to challenge, because the shape of every
case is drawn. Over 200,000 plans the best guess for a whole check left out was right once in 216 to once in
857 tries for most checks, and for a single rule once in 21 to once in 41
(`make verifier-challenge-odds` measures it again). `--valid 56` gives a forged case 56 valid ones to hide among where
the usual challenge has 40.

Don't mint with `--seed-hex` or with fewer than 40 valid cases for a person you want to count. Both make a **practice
challenge**: its nonce begins with `practice-`, the collector says so, and neither the board nor the declaration counts
it.

**2. Send them two things:** the `ops-verifier/alice/challenge/` folder (a zip is fine) and the one-pager
[`outreach/EXTERNAL-VERIFIER-CALL.md`](../../outreach/EXTERNAL-VERIFIER-CALL.md). Nothing else.

**3. They run one command** and send back `verifier-attestation.json`:

```sh
make verify-as-external CHALLENGE=<the folder you sent>
```

**4. Check it** and write the evidence:

```sh
node kits/verifier/check-attestation.mjs --attestation <their-file> \
  --challenge <the nonce from ops-verifier/alice/challenge/challenge.json> \
  --secret ops-verifier/alice/answer-key.json --party alice
# → ATTESTATION VALID: … wrote evidence evidence/verifier/alice.json
```

For every case their answer has to let in what your answer key lets in and refuse what it refuses, over exactly the
files you minted. A result without answers, with one wrong answer, for another challenge, of the first kind, or edited
after it was signed is **refused with the reason and writes no evidence**. A pass writes `evidence/verifier/alice.json`.
It holds their signed result, your verdict and a *hash* of the answer key. The key itself is **never** in it.

**When a result is refused,** the collector lists the wrong cases and the rule each of them breaks. That list is for
you. Don't send it back, because it tells a guesser where to look. Tell the person that it failed and find out why
together. Most often the SDK is older than 0.11.1 and gets exactly the three `log-name` cases wrong, or the folder was
changed on the way. A verifier of their own that allows a second of clock skew gets the cases at an edge wrong. A
second try is a **new** challenge.

**When the reasons differ,** somebody ran a verifier of their own that refuses a case under another reason than ours.
The collector prints those cases and still accepts the result. Read the list: it shows where their verifier and ours
call things differently.

**5. Look at the board:**

```sh
make genesis-status     # the "≥3 external verifiers" row counts pairs of one key and one challenge
```

Do this for three people you have looked at, and the row goes ✅. The board pairs every key with one challenge and
counts the pairs. A second result for a challenge that already has one adds nobody, whatever key signed it, and neither
does a second challenge answered under the same key. The founding declaration counts by the same rule.

## What three accepted results show, and what they don't (D-147)

> An accepted result shows that whoever holds the key that signed it gave the right answer for every case of the
> challenge you issued. One rule is broken in each forged case, so that takes every rule the challenge asks: a
> verifier that leaves a check out gets two to four cases wrong, and one that leaves out a single rule at least one.
> It does **not** show which program gave the answers (`@ainra/sdk` and any other verifier that keeps these rules
> pass alike). It does **not** show that two results come from two people (a key costs nothing). It does **not** show
> who did the work (a folder can be passed on to somebody who runs a verifier). `SECURITY.md` lists what a challenge
> leaves open.

So the answer key settles whether the answers are right, and **you** settle that three results are three people. Mint
one challenge for each person you have looked at, and write down who got which challenge, outside the repository.
Don't count one person twice, and don't count the parties of `verifier-operator-drill`: they are named `dryrun-*` for
that reason.

## Challenges minted before D-147

A challenge of the first kind (`ainra/verifier-challenge/v1`) holds only valid and revoked passports, and one bit of
the status list answers it. The kit refuses such a folder, and the collector, the intake check and the board count no
result of it. Mint every packet again before you send it to anybody, and send a new one to whoever still holds an old
one.

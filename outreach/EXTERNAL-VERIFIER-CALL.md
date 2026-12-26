<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Be an independent AINRA verifier

**The ask:** spend ~10 minutes confirming, on your own machine, that AINRA's root actually works — then send back one
signed file. That's it.

## What you'd do
1. We mint you a **challenge** (a folder of 117 fresh cases, about 8 MB) and send it over. One challenge per person.
2. You run one command (`make verify-as-external CHALLENGE=<folder>`) from a clone of the repo; it builds the
   in-repo `@ainra/sdk`, the kit's only AINRA dependency — so you verify the source you are running, not a
   download. (It is also on npm, with Sigstore provenance, if you prefer the registry: `@ainra/sdk`.)
3. With the **root offline** it verifies that a genuine passport is valid, a revoked one is rejected and a forged
   all-clear can't un-revoke it. Then it answers each case of your challenge: 40 are valid, 2 are revoked, and each
   of the other 75 is forged in one place.
4. You send back `verifier-attestation.json`. **Nothing else leaves your machine** (the kit makes no network calls;
   your signing key is a throwaway).

Full steps: `kits/verifier/QUICKSTART.md`. Stuck: `kits/verifier/TROUBLESHOOTING.md`.

## What your attestation publicly means
That whoever holds your key gave the right answer for every case of a challenge whose answers only we knew. Each
forged case breaks one rule, so that takes every rule the challenge asks, and a verifier that leaves a check or a
single rule out fails. It does **not** show which program gave the answers (ours and any other verifier that keeps
these rules pass alike), it does **not** show who ran it, and it isn't a proof of personhood: that you are another person than the
last one rests on our giving you a challenge of your own. `docs/DECISIONS.md` D-147 has the whole list, and we won't
claim more from your work than that.

## Building your own verifier?
If you've written (or want to write) your own AINRA verifier, the same afternoon gets you a **conformance
self-attestation**. The [conformance programme](../docs/conformance/PROGRAMME.md) publishes the full corpus + a
language-agnostic runner (`make conformance`): point it at your implementation, get a signed, re-runnable report,
publish it — and anyone re-checks it. The root **certifies no one**; the challenge attestation above and a conformance
attestation use the same signing mechanism and the same "trust the re-run" principle.

## Why it matters
The whole point of a neutral root is *verify, don't trust* — including not trusting us. Three unaffiliated people, on
three machines, each independently reaching the correct verdicts is one of the last things standing between the
prototype and a founded root (`GENESIS-CHECKLIST.md` §3). You'd be one of them.

## Cost to you
~10 minutes, one machine, no account, no data shared, no ongoing commitment. Reply and we'll send a challenge.

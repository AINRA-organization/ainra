<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# @ainra/sdk

With this package you check the passport of an AI agent. The passports come from [AINRA](https://ainra.org/), the identity
layer of the internet for AI agents. It is an open standard. Registrars sell the passports and earn on them, and the root
above them is meant to be a neutral non-profit. A check runs on your own machine and takes about 15 milliseconds. Today
AINRA is a test network.

You don't need an account or an API key. The SDK works offline and sends nothing to anyone. It looks only at the bundle the
agent gave you and at the root keys and the directory that you already have. If something is missing, too old, malformed or
ambiguous, the answer is `invalid`, with a reason.

```sh
npm install @ainra/sdk
npm audit signatures    # optional: check the Sigstore provenance before you trust it
```

## Verify a presentation

Try it in an empty folder with the test network's sample files (a valid passport, the same one revoked, and the
directory and root keys they verify against):

```sh
npm i @ainra/sdk
for f in roots.json directory.json bundle-valid.json bundle-revoked.json meta.json; do
  curl -sLO https://github.com/AINRA-organization/ainra/raw/main/kits/verifier/sample-artifacts/$f
done
```

```js
// verify.mjs, run it with: node verify.mjs
import { Verifier } from "@ainra/sdk";
import { readFileSync } from "node:fs";

const j = (f) => JSON.parse(readFileSync(f, "utf8"));
const roots = j("roots.json");

// Build a verifier from the directory, which both root keys have signed. It is `null` if the directory isn't authentic.
const verifier = Verifier.fromDirectoryB64(j("directory.json"), roots.root_ed25519, roots.root_slh);

// The samples were signed for one moment, kept in meta.json. With today's clock they answer `stale_status`, because
// their status list is from that day. For a live passport, pass Math.floor(Date.now() / 1000).
const now = j("meta.json").now;
console.log(verifier.verify(j("bundle-valid.json"), now));    // { verdict: 'valid' }
console.log(verifier.verify(j("bundle-revoked.json"), now));  // { verdict: 'invalid', reason: 'revoked' }
```

`reason` is one of the frozen strings in the `Reason` type this package exports. The same list, with an
explanation of each reason, is [`docs/reasons.json`](https://github.com/AINRA-organization/ainra/blob/main/docs/reasons.json) in the
repository, and `make reasons-check` fails the build if that file and this type ever differ. You can branch on these strings. So
far we have only added a reason in a minor release and never in a patch.

**`verify` needs the time,** in seconds, as its second argument: `verifier.verify(bundle, Math.floor(Date.now() /
1000))`. If it is left out, or is anything but a number, the answer is `invalid` with the reason `schema_violation`, and
the verifier says once on the error stream that it was given no time. A policy's settings are read where the verifier is
made. The freshness class is `F1`, `F2` or `F3`, a deny entry is a registrar id, a lineage or an exact name, and a wrong
one throws a sentence that names it.

## What it checks

- Both signatures are right, Ed25519 **and** ML-DSA-65. With only one of them you get `alg_downgrade`.
- The passport is valid at this moment.
- Nobody in the chain of authority passed on more than they had.
- The passport is in the registrar's log, under a signed checkpoint.
- The passport isn't revoked, and the status list is fresh enough. *You* decide how fresh that is, and the agent can't change it.

The cryptography is from RFCs and FIPS standards, and the code for it is
[`@noble`](https://www.npmjs.com/package/@noble/curves), with one exception: the RSA check for links is our own code
(D-112). `@noble/curves` and `@noble/hashes` have had outside audits. `@noble/post-quantum`, which checks ML-DSA-65 and
SLH-DSA, says that it has had none yet.

## Also here

- `verify(presentation, anchors)` gives the same decision without a `Verifier`, when you already have the anchors.
- `canonicalize` writes JSON with sorted keys, always in the same way. Everything in AINRA is signed in this form.
- `verifyDelta` and `verifyFreshHead` check updates to a status list and the head that shows a list is the newest one.
- `verdictEvent` and `serializeVerdictEvent` write the verdict in the form that the CLI and the middleware use too.
- To put the check in front of a web service, use
  **[`@ainra/middleware`](https://www.npmjs.com/package/@ainra/middleware)**.

## Never go back to an older directory

The two root keys signed every old directory too, so its signatures are still right when somebody replays it. But an old
directory may still list a registrar that the root has withdrawn, or a delegate it has revoked. If you refresh the directory,
keep a holder. It remembers the highest epoch it accepted and refuses anything older:

```js
import { createDirectoryHolder } from "@ainra/sdk";
const holder = createDirectoryHolder({ rootEd25519, rootSlh, minEpoch: savedFloor });
const v = holder.verifier(fetchedDirectory);   // a Verifier, or { ok: false, refusal: "rollback" | "unauthentic" }
saveFloor(holder.floor());                      // persisting it across restarts is yours to do
```

`verifyDirectoryAtLeast(directory, rootEd25519, rootSlh, minEpoch)` does the same in one call. The Rust core, the Python
package and this one are tested on the same vectors (`vectors/v1-directory-epoch`).

`verifyLogCheckpoint(directory, rootEd25519, rootSlh, checkpoint, checkpointSig, now)` tells you which
accredited registrar's log signed a checkpoint, or `null`. A witness checks this before it signs, and so does anyone who counts
witnesses.

## Replaying the test vectors is a different import

```ts
import { Verifier } from "@ainra/sdk";                 // decides whether to trust a presenter
import { runVector } from "@ainra/sdk/conformance";    // replays a test vector; decides nothing
```

`runVector` believes the clock, the freshness class and the status list inside the vector. The tests need that, but never use
it to decide whether to trust somebody (D-074). The corpus runners live in
`@ainra/sdk/conformance` only: since 0.7.0 the package root no longer exports them (0.6.0 kept them there,
deprecated).
`Verifier.verify` takes a `PresentedBundle`: the fields a vector uses to pin policy are typed as ignored.

## Check us

This SDK is one of **four implementations, written separately by the same project**: a Rust core, this one, a Node
reference CLI, and a Python verifier. The Rust core, this SDK and the Python verifier agree on all **1221** conformance
vectors, on the verdict *and* the reason (`make diff`). The CLI agrees with them on the canonical encoding. The vectors
are CC0 and the runner works with any language, so you can write a fifth and test us with it:

```sh
git clone https://github.com/AINRA-organization/ainra && cd ainra && make conformance
```

What works today and what is still missing is on [ainra.org](https://ainra.org/foundation.html) and in the repository's
`ROADMAP.md`.

Licensed Apache-2.0 OR MIT.

## Verify a running copy (ADR-019)

A **passport** identifies the agent, and an **instance credential** identifies one *running copy* of it. The passport's control
key signs the credential and never enters the container. The credential allows less than the passport does, lasts an hour at
most and is bound to a key that only this copy holds. If the bundle has an `instance` object, the verifier checks it by itself,
as step 10.

You only have to say **who you are**, which is the audience:

```ts
const verifier = Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh, "F2", false,
  "https://api.example");           // ← YOUR audience. Never taken from the bundle.
verifier.verify(bundle, now);        // same call as before; the instance layer is checked when present
```

If you leave it empty, every instance credential is refused.

There are four reasons for refusing a running copy: `instance_expired`, `instance_scope_exceeds`, `instance_sig_invalid` and
`instance_pop_invalid`. If the *passport* is revoked, you get `revoked`.

The operator makes these credentials with `mintInstanceCredential` and `proveInstancePossession`. You pass in a function that
signs, so the library never sees your keys. [`docs/PRESENTATION.md`](../../docs/PRESENTATION.md) describes the format, and
[`examples/instance-deployment.mjs`](../../examples/instance-deployment.mjs) is an example you can run.

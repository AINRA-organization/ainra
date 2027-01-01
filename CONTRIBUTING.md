<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Contributing to AINRA

Thank you for helping. Many people will have to rely on AINRA's root, so we are strict about what goes in, and most of the
rules below are checked by a program.

## Ground rules

These are fixed. If one of them seems to conflict with the Master Technical Specification (MTS), the MTS is right.
- **Nothing is faked.** Don't stub a verdict, don't write down a number you haven't measured, and don't leave a
  "TODO: real crypto".
- **When in doubt, refuse.** If something is ambiguous, the answer is no. A gate that answers 500, or lets a request in after
  an error, has a bug.
- **A passport needs both signatures, and it must be in the log before it is valid.** Don't weaken either.
- **No new cryptography of our own.** Use the libraries we already have. In what we ship, the one exception so far is
  the RSA check in the TypeScript SDK (D-112); the test vector generator also signs with RSA by hand, with public test
  keys. To change an algorithm you need an ADR and an entry in DECISIONS.
- **No third-party names as examples** in code, fixtures or docs, and none in prose unless the text is about them, as in
  `docs/LANDSCAPE.md`. Registrars are `registrar-NN`, and operators are
  `acme`, `globex` or `operator-NN`. The S7 linter checks it.
- **No telemetry in what we ship** (`ainra-core`, the SDKs). A kit or tutorial may count its use if the user turns that on,
  and then it only counts (see the READMEs of the kits).
- **Never weaken a test to make it pass.** Fix the code, or open an issue explaining why the test is wrong.
- If you deviate from the specification on purpose, write it down in `docs/DECISIONS.md` (continue the `D-0xx` sequence).

## Build & gates (what your PR must pass)
Requires Rust `1.96` (pinned in `rust-toolchain.toml`) and Node 18+.

```sh
make preflight      # the board a reviewer wants to see green
make audit          # S7 (commit messages too), license headers, gitleaks over the full history
make ci             # most of what CI runs: format, lints, tests, vectors, the differential, S7, licenses, N7, fuzzing
```
CI (`.github/workflows/ci.yml`) runs these checks on every push and every PR, together with `make repro`,
`make verify-mirror`, `make check-freeze` and the end-to-end tests. **`make test` uses `--release` on purpose,** because in a
debug build one test with a lot of cryptography overflows the stack.

- If you change `ainra-core`, keep it **pure**. It uses no `std::net`, no `std::fs`, no clock and no environment, and the N7
  gate checks that.
- The verify path and the reason strings are a **frozen contract** (D-004). To change them you need an ADR and new vectors,
  the differential must still pass, and you will almost certainly need an entry in DECISIONS.
- The normative documents (`AINRA_I_The_Standard`, the MTS, `DESIGN.md`) are **frozen** (`make check-freeze`). If you have to
  change one, update `docs/FREEZE.sha256` with `make freeze` in the same PR and say why in its description.

## If your PR touches the verify logic

There are four implementations, written separately by the same project. The Rust core, the TypeScript SDK and the Python
verifier must agree on the verdict *and* the reason for **every vector**, and the reference CLI must encode the same
JSON to the same bytes. People rely on AINRA because these programs agree, so we look at that first:

1. **`make diff` stays green** over the full corpus (`1221` passport + `17` delta + `9` directory). If two programs disagree,
   either your change has a bug or the Standard is ambiguous. Write down which of the two it is before the PR goes on.
2. **Check a claim everywhere it is made.** A public fact, such as a version or a count, has ONE source of truth and usually
   stands in several places. The gate has to look at all of them, including **generated files and what they are generated
   from**. `make claims-check` does this, and the list is in [`docs/CLAIMS.md`](docs/CLAIMS.md).

   We made this mistake three times. `reasons-check` compared three of the four implementations, and so a reason was missing
   from the Python SDK for a whole milestone. Another gate read the built page, but the edit had gone into the include that the
   page is made from, so it passed while the footer on the live site said the opposite. And a line about an RFC adapter was
   corrected in one file and stayed wrong in a second. If you repeat a claim in a new place, **the build fails until you
   register it**, and before you do that, make sure it is true there.

3. **The corpus can't test everything.** `make diff` shows that the implementations give the same verdict and the same reason
   on the same bytes. It can't show that they agree about **who supplies a value, what a default constructor trusts, or what
   happens when a caller leaves out an argument.** `make policy-parity` checks that
   ([`docs/POLICY-PARITY.md`](docs/POLICY-PARITY.md)).

   The differential passed three faults of this kind, all in the Python SDK. It took the **audience** from the bundle and not
   from the verifier. It let the **presenter choose the freshness class**, so a status that was an hour old passed as `F3`.
   And it **required `act_chain`**, which is optional in the Rust core, and so it refused the bundle in our own verifier kit.
   If you change a constructor, a default or where a field comes from, add it to the parity harness.

4. **Explain every change to the corpus in the PR.** Say which vectors you add, remove or change, and what they now test that
   nothing tested before. A reviewer will always reject a change to the corpus that the PR doesn't mention.
5. **New behaviour needs a vector as well as a unit test.** A unit test protects one implementation, and a vector protects
   all that run the corpus.
6. **`make conformance` stays green.** Our three verifiers pass over the same corpus, *and* the runner still catches the adapter
   that we broke on purpose and names what it got wrong. If your change makes the broken adapter pass, you have broken the
   runner.

To add vectors, generate them with `cargo run -p ainra-vector-gen -- --out vectors/v1 …` and then run `make diff`. Never write
one by hand. If you want to change the specification, open a spec-question issue first. The ADR goes into
`docs/DECISIONS.md`, and the code comes after that.

## A check that has never passed does not exist

**Before a check counts, show that it can fail and that it can pass.** Run it both ways and paste both outputs into the PR.

In one milestone (M26) we found three checks in this repository that had never once done their job, although each of them
looked fine:

| Check | What we thought it did | What it really did |
|---|---|---|
| `scorecard` | published an OpenSSF score | it used `ossf/scorecard-action@v2`, a tag that does not exist, so no score was ever published |
| `clusterfuzzlite` | fuzzed the parsers all the time | it failed at the *build* (`rustc 1.91 is not supported`) on every run and never fuzzed a single input |
| `cargo-audit` | stopped us on security advisories | it gave up at an "unmaintained" notice, hiding a real timing side-channel in a **direct dependency of the verify path** |

When a job is red, people think the check found something. In two of these three cases the check had never run. That is worse
than having no check, because everybody feels safe and learns to ignore the red.

### Worked example: a check that passed while checking nothing

`tools/interop-verify.mjs` verifies that freshly-signed material is accepted by our two independent ML-DSA
implementations, and that each refuses a flipped bit. The first version did this:

```js
if (sdk.verifyHybrid(pk, msg, sig) !== "ok") bad("rejected a genuine signature");   // WRONG
if (sdk.verifyHybrid(pk, msg, tampered) === "ok") bad("accepted a flipped bit");    // WRONG, and silent
```

`verifyHybrid` returns **`null`** when all is well (`HybridResult = null | "alg_downgrade" | "sig_invalid"`), so there is no
`"ok"`. The first line therefore reported every genuine signature as rejected, and we saw that at once. The second line
compared with a value that never occurs. It reported **"3/3 flipped-bit refused" while testing nothing**, and we nearly
missed it.

So when you write a negative control, make sure it can go off. If it can't, it looks just like one that passes.

### What this means for your PR

- Add a **negative control** together with the check. Usually that is an environment variable that spoils the input, as in
  `NEGATIVE_CONTROL=1 node tools/interop-verify.mjs` or `make wasm-diff-negative`. Show that it exits
  non-zero.
- **Paste both runs** into the PR, the failing one and the passing one.
- If you can't make a check fail on demand, say so in the PR.
- A gate that skips when its tooling is missing must **say so in the board output** (`[SKIP]` with the reason).
  Otherwise people take it for a pass.

## Developer Certificate of Origin (DCO)
There is no contributor licence agreement (CLA). You keep your copyright, and with the **DCO** you certify that you have the
right to contribute under our licences (Apache-2.0 OR MIT for code, CC0 for vectors). Sign off every commit:

```sh
git commit -s -m "your message"     # adds a "Signed-off-by: Your Name <you@example.com>" trailer
```

By signing off you agree to the DCO (https://developercertificate.org/). If your commits aren't signed off, we'll
ask you to amend them.

## Style
- Rust: `cargo fmt` + `clippy -D warnings`; match the surrounding code's comment density and naming.
- Every source file carries the SPDX header `SPDX-License-Identifier: Apache-2.0 OR MIT` (data artifacts that are CC0
  use `CC0-1.0`); `make ci` checks headers.
- Keep security-critical bespoke code minimal (two maintainers, at most 1,000 lines, N11), and use the
  libraries we already have where you can.

## Reporting security issues
Please don't open a public issue for a vulnerability. [SECURITY.md](SECURITY.md) says how to report it.

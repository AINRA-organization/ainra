<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# AINRA, the identity layer of the internet for AI agents

<!-- The repository's owner appears in many links; `tools/org-rename.sh <new-owner>` moves every current repository
     link and leaves the records alone (docs/ORG-MOVE.md).
     The repository is public and the badge resolves; the historical pre-publication audit is docs/_archive/PUBLISH-AUDIT.md. -->
[![CI](https://github.com/AINRA-organization/ainra/actions/workflows/ci.yml/badge.svg)](https://github.com/AINRA-organization/ainra/actions/workflows/ci.yml)

The live site is https://ainra.org/. The code and the releases are at https://github.com/AINRA-organization/ainra. See also
the [roadmap](ROADMAP.md) and the [governance](GOVERNANCE.md).

With AINRA, an AI agent carries a passport. It says who is behind the agent and what it may do, and you can see whether it
is still trusted. A company buys the passport from a registrar. Anyone can check it on their own machine, in about five
lines of code and without going online, and the check reports to nobody.

Registrars issue the passports. Each of them writes what it issues into a public log and can revoke it. One shared root
stands above them and has four jobs, **accredit, anchor, revoke and log**, and no others. It issues no passports and gives
no scores. You get facts about an agent, and you decide whether to let that agent in.

Checking is free. Registrars will be companies of their own that sell passports and keep what they earn. There are two
today, and both are ours, because this is a test network. They will pay the root a flat
accreditation fee and at most 10 cents per agent per year, and that fee can only stay or fall. We have applied for
grants to cover the start and haven't received one. The root is going to be a non-profit, and it isn't registered yet
([who pays, who earns](https://ainra.org/foundation.html#economics)). Nothing is charged before the real root exists.
**Today AINRA is a test network under a test root.** The real root will be made in a public ceremony that hasn't happened
yet.

We call the web in which software acts for people **Web4**, and AINRA is made for it. There is no token and no coin.
[What we mean by Web4, and where the word stops](docs/WEB4.md).

**Try it without installing anything.** There are two ways, and each uses a different verifier. The folder
[`examples/verify-in-browser/`](examples/verify-in-browser/) has four static files that run the JavaScript verifier. Open
it, change one byte of a signature and watch it refuse. The [**Verify** page](https://ainra.org/verify.html#try) of the
site (`make site SERVE=1` runs it locally) uses **`ainra-core` itself**, the Rust verifier compiled to WebAssembly
(`make wasm`). `make wasm-diff` runs the whole corpus through that same file in a headless browser, and every verdict
*and* reason must agree. Both ways check the passport inside the page, and nothing is uploaded.

## Start here

**Install the verifier.** You can check where the package was built before you use it:

```sh
npm i @ainra/sdk        # or: pip install ainra
npm audit signatures    # checks the signed statement of where it was built
```

**Or run it from a clone of this repository:**

```sh
make verify        # the real verifier checks a valid and a revoked passport, offline
make issue-first   # starts a local registrar, issues your first passport and checks it; the registrar stays for next time
```

Measured on a warm toolchain, `make verify` takes about **1.7 s** and `make issue-first` about **2.2 s**. The first
`make issue-first` also builds the Rust tools, which takes about a minute. `make doctor` checks that you have what you need
([TOOLCHAIN.md](TOOLCHAIN.md)).

From there you can go to the [cookbook](docs/quickstarts/), the [examples](examples/), the
[MCP server](docs/quickstarts/mcp.md), which gives an agent AINRA as native tools, or the
[registrar console](docs/quickstarts/console.md) (`make registrar-console`). An agent can set itself up from one file,
**[`skills.md`](skills.md)**. The commands say when you are on a test network (`LOCAL TESTBED` or `STAGING · TEST-ROOT`),
and when one fails it tells you what to do next.

**Or try the check on your own traffic.** It runs beside one route of a service you run and refuses nothing:

```sh
make watch UPSTREAM=http://127.0.0.1:3000        # then: node kits/pilot/watch-report.mjs watch.jsonl
```

It builds what it needs, reads the published test directory, and writes one line per request to a file that stays on
your machine: which signatures the request carried, what the check would have decided, and how long that took here.
A request's operator is named only when a registrar links its key; `make live-up` runs a local test registrar.
Details: [watch mode](kits/pilot/README.md#watch-mode).

This repository is the reference implementation, and we mean to run the production network with it.

## What to read

| | |
|---|---|
| **[The Standard](docs/AINRA_I_The_Standard.md)** | what AINRA is, in public terms |
| **[IDENTITY.md](docs/IDENTITY.md)** | what *identity* means here, in five parts, and where the identity of a workload inside a mesh ends and this begins |
| **[Master Technical Specification](docs/AINRA_Master_Technical_Specification_v1.md)** | the normative text; when two documents disagree, **this one is right** |
| **[DECISIONS.md](docs/DECISIONS.md)** | every time we chose to do something differently, from D-001 on, and why |
| **[STATUS.md](docs/STATUS.md)** | the state of each component, including what isn't built |
| **[ARTIFACTS.md](docs/ARTIFACTS.md)** | the public files, how to mirror them, and which of them you can rebuild |
| **[SETTLERS.md](docs/SETTLERS.md)** | what went wrong for other projects, and which of those mistakes we made anyway |
| **[PROBES.md](docs/PROBES.md)** and **[DISCLOSURE.md](docs/DISCLOSURE.md)** | two proposed terms for registrars: we measure them from outside, and they have 72 hours to disclose any incident, however small |
| **[HISTORY.md](docs/HISTORY.md)** | how it was built, on one page, with the old plans archived under it |

## What works today

<!-- STATUS-LINE -->The code is written, public and released as signed versions. We have closed six of the seven failure modes in docs/SETTLERS.md (with the instance credential ADR-019, graduated distrust D-044, a log that can only grow D-045, compliance probes from outside D-046, a deadline for disclosure and a threshold for rollback). What is left has to happen in the real world and needs people to do it. Logs sealed by the real root: 0.

Three things are missing before the prototype is finished, and none of them is code: a recorded ceremony, at least 3
independent external verifiers, and 14 days of measuring revocation in 3 regions. The tools for all three are built and
have passed short tests. The **genesis board** shows how far along we are:

```sh
make genesis-status   # a row is ✅ ONLY when there is an artifact for it whose signature checks out
```

Today that board reads **7/12**. The 7 rows that one laptop can prove are green. The other 5 are ⏳ and wait for people
to run the events (see [outreach/](outreach/), [docs/DOD.md](docs/DOD.md), [GENESIS-CHECKLIST.md](GENESIS-CHECKLIST.md)).

> Every green mark here has a `make` target behind it that you can run. Logs sealed by the real root: **0**, because the
> Genesis ceremony has not happened yet.

## Clone it and run every check

```sh
make preflight        # builds, runs the tests and drills, and rebuilds the test vectors and samples
```

On a fresh clone the board should end up all green:

```
AINRA preflight — clone-and-it-works board          (68 rows; a representative slice)
  [PASS] build + tests          release test suite
  [PASS] differential           core, TS, Python: every vector
  [PASS] genesis-local          whole stack boots on 1 host
  [PASS] verifier kit           a skipped check fails the challenge
  [PASS] ceremony dry-run       witness-reproducible
  [PASS] soak instrument        measured p95, signed report
  [PASS] witness quorum         fork refused over HTTP
  [PASS] compliance probe       honest passes, 5 dishonest caught
  [PASS] reason contract        docs name every reason impls return
  [PASS] browser verifier       whole corpus agrees in-browser
  [PASS] status honesty         README == STATUS claim
  [PASS] doc freeze             normative docs unchanged
  [PASS] reproducibility        vectors, samples rebuild exact
  ALL GREEN — a stranger can clone this repo and every gate passes.
```

`make audit` runs the checks we need before publishing: the S7 name check, the licence headers, and gitleaks over the
full history. `make ci` runs most of what CI runs on every push; CI adds the live drills, the edge
tests and more (see `.github/workflows/ci.yml`).

> **Use `make test` and not a debug build.** `make test` uses `--release` because in a *debug* build one test with a lot of
> cryptography overflows the stack (the unoptimized ML-DSA and SLH-DSA stack frames are large). That isn't a bug in the code.

## See it work

```sh
make drill            # 5 test witnesses refuse a planted fork of the log (3 are needed to certify it)
make drill-networked  # the same over HTTP, with 5 separate processes on your machine (kits/witness)
make ceremony-dry-run # rehearse the 5-of-9 ceremony; a witness computes the transcript hash again
make soak-smoke       # three verifiers on your machine measure how fast a revocation reaches them (p50/95/99), in a signed report
make repro            # rebuild the test vectors and samples byte for byte from source (1,266 files)
make verify-mirror MIRROR=<dir>   # check a mirror byte for byte, without contacting the root
make probe-drill      # measure a registrar from outside, holding nothing it issued; five dishonest ones are caught
make miri             # undefined behaviour in the byte-handling code (needs nightly + miri)
```

## Kits for the outside events (`kits/`)

You can work through each kit without our help, and it checks its own result. Start with the kit's `QUICKSTART`, `DEPLOY`
or `RUNBOOK`.

| Kit | What you do | Start here | Test the kit itself |
|---|---|---|---|
| [`kits/verifier/`](kits/verifier/) | check a valid, a revoked and a forged passport without the root, then a fresh challenge whose answers only we know and whose forged cases each break one rule, so a verifier that leaves a check or one of its rules out gets your signed result refused | [QUICKSTART](kits/verifier/QUICKSTART.md), `make verify-as-external` | `make verifier-triple-drill` |
| [`kits/ceremony/`](kits/ceremony/) | rehearse the 5-of-9 ceremony, each person in a role; somebody from outside computes the transcript hash again | [RUNBOOK](kits/ceremony/RUNBOOK.md) | `make ceremony-dry-run`, `make verify-transcript` |
| [`kits/soak/`](kits/soak/) | measure from at least 3 regions how long a revocation takes (p95); the signed report works out from the data whether the target was met | [DEPLOY](kits/soak/DEPLOY.md) | `make soak-smoke`, `make soak-verify` |
| [`kits/witness/`](kits/witness/) | run a witness of your own over HTTP; the more independent witnesses a check asks for, the more of them have to cheat before a forked log gets through | [WITNESS-CALL](outreach/WITNESS-CALL.md) | `make drill-networked` |

`make genesis-status` shows the evidence we have collected. In **[outreach/](outreach/)** you'll find what we send to the
people we need, and in **[campaign/](campaign/)** the plan for asking them, with two public checkpoints
([GATES.md](campaign/GATES.md), `make campaign-status`).

## Website

The pages of ainra.org are in [`site/`](site/). They are plain HTML and CSS with a little JavaScript, with **no framework
and no analytics**, and the fonts are our own copies. The pages load nothing from other sites, except one video on the docs
page when you press play. [What works today](https://ainra.org/foundation.html) is on the Foundation page. To build the
site and serve it locally:

```sh
make site SERVE=1     # serves it at http://127.0.0.1:8088
```

`bash tools/export-site.sh` rebuilds `site/` and pushes it to a separate repository, which the host deploys to
https://ainra.org/. A maintainer runs it. Pushing this repository does not change the live site.

## Architecture

```
            the Standard and the CC0 conformance vectors (vectors/): anyone can build against these
                                          │
  crates/ainra-core     the pure library that verifies and issues (N7: no I/O, no clock). Nine steps, a tenth for a
        │               running copy's credential, 22 reasons. Ed25519 and ML-DSA-65 (both or invalid),
        │               RFC 6962 Merkle tree, Token Status List.
        ▼
  crates/ainra-adapter  the ONE place where bytes from outside become verify types, and where the verdict event is
        │               written. Every Rust program goes through it; `make one-decode-path` fails the build if a
        │               second parser appears anywhere else (L5).
        ├──▶ crates/ainra-wasm  the same path compiled to WebAssembly for the browser. It doesn't parse, has no
        │                       network and no clock. `make wasm-diff` runs the full corpus in a headless browser.
        ▼
  crates/ainra-ceremony   FROST 5-of-9 and SLH-DSA, the two keys of the root. For signing, NEVER used to verify.
  services/ainra-services logd, statusd, witnessd with its k-of-N quorum, and registrar-box
        │
        ▼
  packages/sdk-ts      @ainra/sdk, a second verifier, written separately from the Rust one, with the 5-line Verifier
  packages/middleware  the gate in front of a web service
  apps/cli-node        the Node CLI (P0)
        │
        ▼
  make genesis-local                 runs all of it on one laptop
  make repro, make verify-mirror     rebuild the vectors and samples, check a mirror
```

The verify path uses **only RFCs, FIPS standards and dependencies with an OSI licence**. Its cryptography comes from
libraries that others wrote, with one exception: the TypeScript SDK checks RSA signatures with a small piece of our own
code ([D-112](docs/DECISIONS.md)). Not every library has had an outside audit. The ones that check ML-DSA-65 and SLH-DSA
in the Rust core and in the TypeScript SDK say in their own READMEs that nobody independent has audited them.

There are four implementations, written separately by the same project. `ainra-core`, the TypeScript SDK and the Python
SDK give the same verdict and the same reason on every one of the **1221** passport vectors (`make diff`), and the Node
CLI (P0) matches their canonical encoding byte for byte. The core compiled to WebAssembly gives the same answers in a
browser.

**How long a passport lasts (ADR-017).** An agent keeps its *identity*, that is its lineage, for good. Its AINRA Number
stays the same through renewals and new versions. The number names the registrar and the operator, so it changes when the
agent moves to another registrar (D-102) or gets another owner (D-103), and the new passport's signed history names the
old one. The *credential* is valid for **366 days** unless you choose otherwise, and `ainra renew` issues the next one before it
runs out. The log entry of each new passport points to the one before (`prev_leaf`), so you can follow the whole line back.
A year is a long time for a key that might be stolen, so a passport can be revoked, and a verifier whose status list is too
old **refuses**: after 30 seconds at the strict setting and after five minutes by default. An expired passport is refused
at once, without a grace period.

## Rules we don't break

- Nothing here is faked. If something is simulated, it says so.
- In examples and test data we use no real company names. Registrars are `registrar-NN`, operators are `acme`, `globex`
  or `operator-NN`, and the S7 linter checks it.
- What we ship has **no telemetry**. `ainra-core` makes no network calls. A kit may count its own use, but only if you turn
  that on, and then it only counts.
- What we ship takes its cryptography from established libraries, with one exception: the RSA check in the TypeScript
  SDK is our own code (D-112). The generator of our test vectors also makes RSA signatures by hand, with public test
  keys. Some of the libraries have had an outside audit and some haven't.
- A passport needs **both signatures**, and it has to be **in the log before it is valid**.
- When a check can't be completed, the answer is no.

## Contributing & security

- [CONTRIBUTING.md](CONTRIBUTING.md) says how to build, which checks your PR must pass, and how to sign off your commits
  (we use the **DCO**, so there is no CLA).
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) is the Contributor Covenant.
- [SECURITY.md](SECURITY.md) says how to report a security problem and what we have fixed so far.
- **Contact:** [info@ainra.org](mailto:info@ainra.org). For a security problem, please use the private advisory
  in SECURITY.md.

## Licensing

Source **code** is dual-licensed **Apache-2.0 OR MIT** ([LICENSE-APACHE](LICENSE-APACHE), [LICENSE-MIT](LICENSE-MIT)).
The **conformance vectors** and other CC0-marked data artifacts are in the public domain under **CC0**
([LICENSE-CC0](LICENSE-CC0)), so nobody owns the shared tests. [THIRD-PARTY.md](THIRD-PARTY.md) lists every dependency with
its licence. You can use all of them under a
permissive licence.

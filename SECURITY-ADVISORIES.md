<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Security advisories affecting AINRA

Every advisory that reaches a dependency on a path we ship gets an entry here: what it is, where it actually
touches us, what we did, and how we proved the fix. `SECURITY.md` promises a public post-mortem for every finding;
this file is where the technical scoping lives, and the post-mortem links to it.

Scoping an advisory is **not** the same as softening it. The scope decides how loudly we have to talk about
exposure; it never decides whether we fix it. Every advisory below is fixed regardless of blast radius, with two
exceptions that no release of ours can remove yet, each recorded with what would: RUSTSEC-2023-0089 (a notice) and
RUSTSEC-2026-0620.

---

## RUSTSEC-2026-0649, -0650, -0659 — `serde_json` 1.0.150, on the verify path

| | |
|---|---|
| **Advisories** | [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650) — parsing a `Value` from untrusted input can overflow the stack · [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649) — deserializing a `RawValue` from a `Map` skips JSON validation · [RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659) — a `bool` map key can produce a non-UTF-8 error message |
| **Crate** | `serde_json`, a normal dependency of `ainra-core`, `ainra-adapter`, `ainra-wasm`, `ainra-cli-rs`, `ainra-services`, `ainra-ceremony` and the vector generator |
| **Affected** | `1.0.150` — locked by every release up to and including v0.10.1 |
| **Fixed in** | `1.0.157` — on main 2026-12-10; not yet in a release |
| **Published** | all three dated 2026-12-06 · **found by us**: the scheduled `cargo-audit` job was green on 3 December and red on 9 December; seen on 10 December |

**Where it touches us: RUSTSEC-2026-0650 reaches the verify path, shown by a test; the other two do not.**

RUSTSEC-2026-0650 is a stack overflow while building a `Value`: a key named `$serde_json::private::RawValue` let
nested text slip past the parser's depth limit of 128. The trick needs `serde_json`'s `raw_value` feature, which
`ainra-adapter` turns on, so every build that links the adapter has it: the CLI, the vector generator and both
WebAssembly builds (the site's browser verifier and the edge package). A workspace build unifies features, so it
has it too. `Passport::parse_checked` (`crates/ainra-core/src/passport.rs`) parses a presented passport into a
`Value` before any check. `crates/ainra-adapter/tests/inc_2026_015.rs` feeds it the advisory's own payload: on
1.0.150 the thread overflows its stack and the process aborts; on 1.0.157 the passport is refused as
`SchemaViolation`. Nothing wrong is accepted either way; the harm is a verifier that stops. How much input it
takes depends on the build and the stack: on a 2 MB thread stack, about 48 KB for a release build.

`registrar-box` and `witnessd` read request bodies into a `Value`, and when built in one command with the CLI they
have the feature. The registrar kit and the managed hand-over build `registrar-box` that way; a registrar's `POST
/decision-head`, transfer doors and ownership doors (`/ownership-open`, `/ownership-contest`) take a body without a
token in every mode. `witnessd` has the feature only in our home-node and staging builds; the witness kit builds it
without the feature. No registrar outside the project runs one yet; ours listen only on `127.0.0.1`, and the home
node's binaries dated from 23 November, before the fix, until it was rebuilt: it ran 0.11.0 from 23 December 2026
and has run 0.11.2 since 27 December 2026. The services image builds `ainra-services` alone, without the feature, and is not affected.

RUSTSEC-2026-0649 needs a `RawValue` deserialized from a `serde_json::Map`. The advisory states that reading a
`RawValue` from JSON text, or from a `Value` with `from_value`, is not affected. Our two `RawValue` fields (the
currency-mode fresh head and delegate certificate) are read from text by the live gate (`gate_json`) and through
`from_value` by the two conformance-vector runners (`gate_vector_result`, `currency_vector_result`, exported by the
edge build as `run_gate_vector` and `run_currency_vector`). Neither is the affected path.

RUSTSEC-2026-0659 needs a map with `bool` keys deserialized from text; we have none.

**What we did.** `cargo update -p serde_json` (1.0.150 → 1.0.157, lockfile only), and the pinning test above.
`cargo audit` exits 0 and the workspace tests pass. The CI gate runs `cargo audit --deny warnings`, which also
refused a yanked `ecdsa` 0.17.0 in the same lockfile; it was moved to 0.17.1 the same day, and the strict audit
exits 0. The site's browser verifier was rebuilt on the fixed crates. The next release carries the fix to the
packages; until then, a relying party building from source gets it from main. Incident INC-2026-015; post-mortem
in `SECURITY.md`.

---

## RUSTSEC-2025-0144 — timing side-channel in ML-DSA decomposition

| | |
|---|---|
| **Advisory** | [RUSTSEC-2025-0144](https://rustsec.org/advisories/RUSTSEC-2025-0144) · [GHSA-hcp2-x6j4-29j7](https://github.com/RustCrypto/signatures/security/advisories/GHSA-hcp2-x6j4-29j7) |
| **Crate** | `ml-dsa` — the ML-DSA-65 half of our hybrid signature |
| **Affected** | `< 0.1.0-rc.2` — we shipped **0.0.4** |
| **Fixed in** | `>= 0.1.0-rc.3` — we moved to **0.1.1** |
| **Severity** | 6.4 medium · adjacent network · low privileges · high attack complexity |
| **Published** | 2025-12-12 · **found by us 2026-08-06** (see "Why our CI missed it") |

### What the defect is

`decompose` computed `r1.0 / TwoGamma2::U32` with a **hardware division instruction**, whose latency is
operand-dependent on common CPUs. It is reached through `high_bits()` and `low_bits()`.

Per the advisory, those are called during **signing**, over values derived from two secret key components:

* `s2`, via `(&w - &cs2).low_bits()`
* `t0`, via `Hint::new()`

An attacker who can trigger many signatures and measure their timing precisely can, in principle, recover
information about those secret components.

### Where this touches AINRA — traced, not assumed

**The verify path: no secret to leak.**
`ainra_core::crypto::verify_hybrid` ([crates/ainra-core/src/crypto.rs](crates/ainra-core/src/crypto.rs)) takes a
`HybridPublic`, a message, and signature bytes. Every input is public by construction — a verifier holds no ML-DSA
secret at any point, and the passport it checks was signed by someone else. ML-DSA *verification* does reach
`Decompose` (through `UseHint`/`HighBits` when recomputing `w'`), so the vulnerable code executes; but it executes
over public values, and a timing channel that leaks public data leaks nothing.

That covers, with no exposure:

* the browser verifier (`crates/ainra-wasm`) and everything the live site runs
* `ainra verify` in the CLI, `@ainra/sdk`, `@ainra/middleware`, `packages/sdk-py`
* `crates/ainra-adapter` — it has no signing entry point at all

**The signing path: this is the real concern.**
`HybridKeypair::sign` holds `ml_dsa::KeyPair<MlDsa65>` and calls `sign_deterministic`. Ranked by how reachable an
attacker's timing measurements are:

| Signer | Long-lived secret? | Network-reachable? | Assessment |
|---|---|---|---|
| **`registrar-box`** ([services/.../bin/registrar_box.rs](services/ainra-services/src/bin/registrar_box.rs)) — "a live AINRA registrar over HTTP" wrapping `RegistrarBox`, which signs issued claims and delegation hops on request | **yes** — the issuer key | **yes** — HTTP daemon | **The genuine exposure.** An adjacent attacker who can request issuance repeatedly and time the responses matches the advisory's model directly. |
| `crates/ainra-ceremony` | yes — ceremony material | no — run air-gapped, one-shot, by design | Low. Not exposed to an online timing oracle, but ceremony material is the most valuable key we have, so it is fixed on the same schedule. |
| `tools/vector-gen`, tests, examples | no — seeded, published TEST keys | no | None. The "secret" is a public seed printed in the corpus. |

**Was it exploited?** No evidence either way, and we will not claim otherwise. No production root exists, no
registrar has ever issued to a real counterparty, and logs sealed by the real root remain **0** — so the population
of secrets that could have leaked is the staging TEST-ROOT and locally-run boxes. That is a statement about how
early we are, not a mitigating control, and it stops being true the day a real registrar runs.

### Why our CI missed it for eight months

`security.yml` ran `cargo audit --deny warnings` on every push. `--deny warnings` **short-circuits on the first
denied finding**, and the first finding was an unrelated *unmaintained* notice (RUSTSEC-2023-0089,
`atomic-polyfill`, reached only through the signing-side FROST dependency). The job went red on the notice and
never reached the real vulnerability underneath it. The red was being read as "that known unmaintained crate
again".

Three separate failures made that possible, and all three are fixed:

1. **One finding could hide another.** `cargo-audit` now reports *every* finding before failing, so a notice can
   never mask a vulnerability again.
2. **A permanently-red job teaches people to ignore it.** The two long-red security jobs
   (`clusterfuzzlite` had never built; `scorecard` referenced a tag that does not exist) are green, and every
   security job now carries a negative control proving it *can* pass — see [docs/_archive/plans/PLAN-M26.md](docs/_archive/plans/PLAN-M26.md).
3. **We had no ground truth outside our own corpus.** The 745 conformance vectors were generated *by* the
   vulnerable crate, so they could never have adjudicated a change to it. FIPS 204 known-answer tests are now
   wired in as an external oracle.

### The fix

`ml-dsa` `0.0.4` → **`0.1.1`** across the workspace, proven against evidence that does not originate with the
crate being replaced. The full proof — KATs, corpus, four-way differential, cross-implementation signing, byte
reproducibility, clean-clone board — is in [docs/_archive/plans/PLAN-M26.md](docs/_archive/plans/PLAN-M26.md) and the post-mortem in
[SECURITY.md](SECURITY.md).

**The wire format is fixed by FIPS 204.** A signature produced under 0.0.4 must still verify under 0.1.1; if any
existing vector had flipped, that would have been a conformance finding to investigate — never a reason to
regenerate the corpus.

---

## RUSTSEC-2026-0385 — non-constant-time masks in `ctutils`

| | |
|---|---|
| **Advisory** | [RUSTSEC-2026-0385](https://rustsec.org/advisories/RUSTSEC-2026-0385) · upstream fix [RustCrypto/utils#1569](https://github.com/RustCrypto/utils/pull/1569) |
| **Crate** | `ctutils`, reached from `ml-dsa` through `hybrid-array` |
| **Affected** | `0.4.2` — locked by every tag from v0.3.3 to v0.4.1 |
| **Fixed in** | `0.4.6` — on main 2026-10-28; first released in **v0.5.0** |
| **Published** | 2026-10-23 · **found by us** on the first push after it (the `cargo-audit` job turned red) |

Some masks and `u128` comparisons took operand-dependent time. As with RUSTSEC-2025-0144 above, the exposure is
the **signing** side, where ML-DSA holds a secret key: `registrar-box` issuance, ceremony delegates and the CLI.
Verification — the browser verifier, `@ainra/sdk`, `@ainra/middleware`, the Python package — consumes only public
inputs, and the npm and PyPI packages do not contain the crate. No production key exists; the keys that signed with
0.4.2 are TEST-ROOT staging keys. The fix is the version bump; the corpus did not change. Narrative and timeline:
`SECURITY.md`.

---

## RUSTSEC-2026-0387 — `crypto-bigint` 0.5.5, through `k256` 0.13 (never in a release)

`k256` came in for ES256K Link keys (D-082) at 0.13, which pulls `crypto-bigint` 0.5.5. The `cargo-audit` job went red
on the push that added it; `k256` moved to 0.14 (on `crypto-bigint` 0.7) before v0.6.0 was cut, and no tag ever
locked 0.13. Recorded because the gate caught it, which is the gate's job, and because the push that went red should
not have been made: a dependency change is audited before it is pushed, not after.

---

## RUSTSEC-2026-0486 — `rustix` 1.1.4, reached only by the tests

| | |
|---|---|
| **Advisory** | [RUSTSEC-2026-0486](https://rustsec.org/advisories/RUSTSEC-2026-0486) — unsound: the xattr functions mark unwritten bytes as initialized when given a zero-length buffer |
| **Crate** | `rustix`, reached as `ainra-core` (dev-dependency) → `proptest` → `tempfile` → `rustix` |
| **Affected** | `1.1.4` — locked by every tag from v0.3.0 to v0.8.0 |
| **Fixed in** | `1.1.6` — on main 2026-11-12; not yet in a release |
| **Published** | dated 2026-10-27 · **found by us**: the `cargo-audit` job was green on the push of 7 November and red on its weekly run of 11 November |

**Where it touches us: the test suite, and nothing a relying party runs.** `cargo tree -i tempfile -e normal,build`
prints nothing: no shipped crate reaches `tempfile` or `rustix` outside `ainra-core`'s property tests. The verifier,
the adapter, the WASM build, the CLI, the services, the ceremony tools and the vector generator do not link it, and
no AINRA code calls an xattr function. No published artifact changes: the reproducibility check rebuilds the same
bytes before and after.

**What we did.** `cargo update -p rustix` (1.1.4 → 1.1.6, lockfile only). `cargo audit --deny warnings` is clean,
and the workspace tests pass on the new lock.

**What we got wrong.** The weekly run went red on 11 November and nobody saw it until the next push, a day later:
a scheduled run that fails tells no one. Two commits were then pushed onto a red check, because the gate that was
run before pushing (`make preflight`) did not run `cargo audit`. Since 13 November it does (the "advisories" row),
and CI now holds the incident log and the month's report on every push, which until then only that board did. Still
open: a weekly run that fails should reach a person.

---

## RUSTSEC-2026-0620 — `curve25519-dalek` 4.1.3, AVX-512 backend (recorded, not fixed)

| | |
|---|---|
| **Advisory** | [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620) · upstream [curve25519-dalek#934](https://github.com/dalek-cryptography/curve25519-dalek/issues/934) |
| **Crate** | `curve25519-dalek`, under `ed25519-dalek` 2.2.0 (the verify path) and under `frost-ed25519` 3.0.0 (the ceremony) |
| **Affected** | 1.1.0 to 5.0.0, only in the AVX-512 backend — we lock **4.1.3** |
| **Fixed in** | `>= 5.1.0` — **we have not moved** (see below) |
| **Published** | 2026-11-29 · **found by us** 2026-11-30, reading that day's advisories; `cargo audit` failed on it the same day |

**What the defect is.** Scalar multiplication on a point an attacker chooses can come out wrong, only in the AVX-512
backend. The advisory says `ed25519-dalek` "may" be affected, and that its worst case is a valid signature under an
attacker-chosen public key appearing invalid: a wrong refusal, not a wrong acceptance. For other uses of the library,
the ceremony's FROST code among them, it gives no such bound: outputs on attacker-chosen points can be wrong.

**Where it touches us: nothing we ship.** In 4.1.3 the AVX-512 backend is compiled only by a nightly compiler: its
`build.rs` sets the cfg `nightly` from the compiler's channel, and every AVX-512 use is behind it (read in the
crate's source). The repository pins a stable toolchain, and no flag, target-cpu or backend override is set. The
binaries of the local release build (the command line, the registrar, the witness) and the published Linux build of
v0.10.1 contain no AVX-512 IFMA instruction (`vpmadd52`). It **is** compiled in the fuzz and miri builds, which run on
nightly: a local fuzz target contains 277 of them. Those builds look for panics and undefined behaviour, are not
shipped, and no one relies on their verdicts. We did not test the fault on a CPU that has these instructions; which
CPU the hosted fuzz runs used is not recorded.

**Who could be affected.** Someone who builds these crates with a nightly compiler and runs them on an x86_64 CPU
with `avx512ifma` and `avx512vl`: a valid signature could be refused, and a ceremony run that way could compute a
wrong result on a point an attacker chose. Two workarounds from the advisory: build on stable, or set
`--cfg curve25519_dalek_backend="serial"`.

**Why it is not fixed.** `frost-ed25519` 3.0.0 is the current release and requires exactly `=4.1.3`, so the ceremony
code keeps it in the lockfile whatever else moves, and a fixed 4.x would not remove it either (none is published).
The verify path alone can move, by `ed25519-dalek` 3, which resolves to 5.1.0; it changes the signature library and is
being tried separately, with the whole corpus as its test.

Recorded as one ID in [.cargo/audit.toml](.cargo/audit.toml) with its revisit conditions; any other finding still fails
the gate.

---

## RUSTSEC-2023-0089 — `atomic-polyfill` unmaintained

Not a vulnerability: an unmaintained notice. Reached only as
`ainra-ceremony → frost-ed25519 3.0 → frost-core → postcard → heapless 0.7 → atomic-polyfill`, i.e. the signing
side. `cargo tree -p ainra-core` is clean, as are `ainra-adapter`, `ainra-wasm`, `ainra-cli-rs`,
`ainra-services` and the vector generator — nothing a relying party executes touches it. `frost-ed25519 3.0.0` is
the current release and pins the dependency internally, so no upgrade removes it today.

Recorded as a single narrowly-scoped ignore in [.cargo/audit.toml](.cargo/audit.toml) with its revisit condition.
It is one advisory ID, not a category: any other finding — including a future real vulnerability in that same
crate — still fails the gate. Silencing this notice is what let RUSTSEC-2025-0144 become visible.

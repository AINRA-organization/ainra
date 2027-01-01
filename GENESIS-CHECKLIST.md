<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# GENESIS CHECKLIST — how we declare the AINRA prototype DONE

The engineering ladder (M1–M8) is complete and CI-gated. The prototype is **not** done until the three real-world
§29 events happen — and they must happen so that **outsiders can confirm them without trusting us**. This is the
ordered runbook that ties the kits together into that declaration. Every row names the **artifact that proves it**.

Nothing here is faked. A step is ✅ only when its artifact exists and independently verifies; until then it is ⏳.

> **Track it live:** `make genesis-status` renders this table from the actual collected artifacts — a row is ✅ only
> when a signature-checked artifact backs it. **Recruit the people** for the three real-world steps via
> [outreach/](outreach/): [external verifiers](outreach/EXTERNAL-VERIFIER-CALL.md) (§3),
> [witnesses](outreach/WITNESS-CALL.md) (§4), [ceremony custodians](outreach/CEREMONY-CUSTODIAN-BRIEF.md) (§2). Each
> step's cold-open runbook is in its kit (`kits/verifier/QUICKSTART.md`, `kits/ceremony/RUNBOOK.md`, `kits/soak/DEPLOY.md`).

## Ordered runbook

### 0. Pre-flight (done — CI-gated)
- [x] Repo public, CI green on every push (`.github/workflows/ci.yml`): test · diff · wedge · drill · testbed ·
  genesis-local · repro · verify-mirror · check-freeze · fuzz · S7 · license · N7.
- [x] The test vectors and samples byte-reproducible (`make repro`) and mirror-verifiable root-dark
  (`make verify-mirror`).
- **Proof:** the green CI run + `MANIFEST.sha256`.

### 1. Rehearse (done — smoke-proven)
- [x] Ceremony choreography rehearsed, transcript witness-reproducible, skipped step fails loud
  (`make ceremony-dry-run`, `kits/ceremony/RUNBOOK.md`).
- [x] Witness quorum runs over the network, fork refused (`make drill-networked`, `kits/witness/`).
- [x] Verifier kit produces a valid, collectible attestation (`make verifier-kit-smoke`, `kits/verifier/`).
- [x] Soak instrument measures propagation into a signed, tamper-evident report (`make soak-smoke`, `kits/soak/`).
- **Proof:** each `make *-smoke`/`*-dry-run` green; the kit READMEs.

### 2. Run the recorded ceremony (⏳ real-world event)
- [ ] 9 custodians on air-gapped, ephemeral-OS machines; 5-of-9 FROST + SLH-DSA; on-camera commit → cross-read →
  reveal; publish `directory.json`, `roots.json`, `transcript.json` + hash to ≥2 mirrors; publish the recording.
- **Runbook:** `kits/ceremony/RUNBOOK.md` (the one real-secret step is marked).
- **Proof:** a published transcript whose SHA-256 an independent witness recomputes (`kits/ceremony/witness.mjs`),
  plus the recording; ≥2 mirrors byte-verify (`make verify-mirror`).

### 3. Enroll ≥3 independent external verifiers (⏳ real-world) — the easiest row; **operator runbook: `kits/verifier/OPERATOR.md`**
- [ ] For **each** person you have looked at, `mint-challenge.mjs --party <id>` a **fresh challenge** (117 cases: 40
  valid, 2 revoked and 75 forged, every forged case breaking one rule, D-147) and its **private answer key**
  (stored under the gitignored `ops-verifier/<id>/`). Give them the public folder and the one-pager
  `outreach/EXTERNAL-VERIFIER-CALL.md`, and keep the answer key. Write down who got which challenge, outside the
  repository: that is what makes three results three people.
- [ ] Three people who have nothing to do with each other, on three machines, each run
  `kits/verifier/verify-kit.mjs --challenge-dir <their-folder>` and send us a signed `verifier-attestation.json`.
- **Proof:** three results that each pass
  `kits/verifier/check-attestation.mjs --challenge <nonce> --secret <that person's answer key> --party <id>`: every
  answer lets in what the answer key lets in and refuses what it refuses. Each pass writes a durable
  `evidence/verifier/<id>.json` that `make genesis-status` counts, and the row turns ✅ at three pairs of one verifier
  key and one challenge. What this shows: the right answer for every case, which takes every rule the challenge asks. What it does not
  show: which program answered, who ran it, or that three keys are three people (that is the one challenge for each
  person). Try the whole loop with `make verifier-operator-drill`. (Kill-gate K4.)

### 4. Stand up witnesses on independent infra (⏳ real-world)
- [ ] ≥3 `witnessd` run by separate operators (TLS-fronted); a relying party assembles a quorum certificate over the
  network; an injected fork is refused by their quorum, not by us.
- **Proof:** a signed quorum certificate for the honest head + a refused fork, verifiable against the published
  witness roster (`kits/witness/`). The board's row turns on `evidence/cosignatures/`: at least three distinct
  witness keys, none in `witnesses/project-keys.json`, cosigning one checkpoint the registrar's log signed (verified
  against the root-signed directory in `evidence/anchors/`). It reads "independent cosignatures observed" — a quorum
  is constituted through the charter, not by a file.
- **Also gates something later:** witness cosignatures are the only evidence available to us that a *new* root is
  being honoured — the charter forbids the telemetry that would tell us directly. So a root roll cannot be
  scheduled before this row is ✅ ([`docs/genesis-day/ROLLBACK.md`](docs/genesis-day/ROLLBACK.md)).

### 5. Run the 14-day / 3-region soak (⏳ real-world)
- [ ] `kits/soak/` running from ≥3 regions against the live registrar/mirrors for 14 days; revocation **p95 < 60 s**.
- **Proof:** signed `soak-report.json` per region + the append-only hash-chained logs, all passing
  `kits/soak/verify-log.mjs --slo-p95-sec 60 --challenge <nonce-we-pinned>`, with the target SLO and challenge
  **pinned by the collector out of band** (never read from the report) and the verdict **recomputed from the data** —
  a re-signed `PASS` over a breaching log is rejected. A `BREACH` is recorded honestly and blocks the declaration.

### 6. Declare (⏳ — gated on 2–5)
- [ ] The DoD table below is all ✅ with an independently-verifiable artifact per row. The founding table convenes
  with the live artifacts. Publish the declaration + links to every proof.

## The §29 Definition-of-Done table (which artifact proves each row)

| Criterion | Status | Artifact that proves it |
|---|---|---|
| Dual-root ceremony (FROST 5-of-9 + SLH-DSA), self-verified | ✅ (rehearsal) / ⏳ (recorded) | `make ceremony`; step 2 transcript + recording |
| Two registrar classes live | ✅ | `make genesis-local` → `directory.json` with two distinct issuer keys |
| Logged-before-valid | ✅ | inclusion proofs in the vectors; `make demo` |
| Offline / external verify (root dark) | ✅ | `make genesis-local` stage 3; `kits/verifier/` |
| Revocation fails closed (< 60 s class) | ✅ (local) / ⏳ (p95×3-region×14d) | `make genesis-local` stage 4; step 5 `soak-report.json` |
| Injected fork caught by witnesses, not us | ✅ (in-proc + networked) / ⏳ (independent operators) | `make drill` / `make drill-networked`; step 4 |
| Outsider forks the root from public artifacts | ✅ (machinery) / ⏳ (3rd-party infra) | `make repro` / `make verify-mirror`; a 3rd-party rebuild statement in `evidence/rebuild/` whose manifest digest matches the tag |
| ≥3 external verifiers | ⏳ | step 3 — three passing `verifier-attestation.json`, distinct keys |
| Recorded ceremony + 14-day soak | ⏳ | steps 2 + 5 — recording + transcript; regional soak-reports |
| Registrar compliance measured from outside, not reported | ✅ (instrument) / ⏳ (a second registrar to point it at) | `make probe-drill` — honest registrar COMPLIANT, five dishonest ones caught ([D-046](docs/DECISIONS.md), [docs/PROBES.md](docs/PROBES.md)) |
| Incident disclosure is a deadline, not a judgement | ✅ (written) / ⏳ (an entity to bind anyone) | [docs/DISCLOSURE.md](docs/DISCLOSURE.md) — 72 h, no severity threshold, binds the root first |

## The one-line honest summary
**Engineering: done. Machinery for the external events: done and smoke-proven. The events themselves: pending, and
each will be provable by an artifact an outsider can check without trusting us.**

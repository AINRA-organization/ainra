<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Amendment record

Every change to constitutional or normative text, in order, with its rationale and who approved it. Required by
[GOVERNANCE-AMENDMENT.md](../GOVERNANCE-AMENDMENT.md) §4 and enforced by `make amendment-check`.

**An empty section below means no amendment has been made — not that one went unrecorded.** The gate fails a
commit that touches the protected text without adding an entry here, so silence in this file is evidence.

## Format

Each entry: a heading `## <date> — <what changed>`, then the era, the approver, the rationale, and the files
touched. The public diff is the commit itself; the entry names it once it exists.

---

## 2026-08-26 — This record established (no text amended)

- **Era:** operator-run
- **Approved by:** the operator, with this public record
- **Files touched:** none of the protected texts. `GOVERNANCE-AMENDMENT.md` and this file are new.
- **Rationale:** the charter, the four rules and the constitutional prohibitions changed because one person
  changed them, with no requirement to say why. That is survivable while the project is small and is exactly the
  property an institution cannot have. The amendment path is written now, while nothing is at stake, because a
  rule about amendment written during a dispute is written by the winner of that dispute.

  This entry amends nothing. It exists so the file is not empty at the moment the gate starts running, and so the
  first real amendment has a format to follow.

## 2026-09-23 — The Standard §5: who signs a presentation

- **Era:** operator-run
- **Approved by:** the operator, with this public record
- **Files touched:** `docs/AINRA_I_The_Standard.md` §5 (one sentence). Decision record: `D-062` in
  `docs/DECISIONS.md`. Plan: `docs/_archive/plans/PLAN-M34.md`.
- **Rationale:** the sentence said "the request signature names the passport key". ADR-019 (D-047) says the
  passport's control key never enters the container. A running copy cannot sign with a key it is forbidden to
  hold, so the two normative texts could not both be honoured for the case that matters — an agent making a
  request in production. Neither was implemented, which is why the conflict survived unnoticed until the
  presentation layer was actually built (`docs/_archive/plans/PLAN-M34.md`, Task 0: a captured presentation replayed three times
  out of three against the shipped middleware).

  The amended sentence says the **instance key** signs and its `keyid` names the instance credential, which names
  the passport. The chain a verifier walks is unchanged; what changes is that the signing key is one a container
  is allowed to hold. The same sentence described instance credentials as "bound to the connection (mTLS)"; what
  shipped in ADR-019 is audience binding plus proof-of-possession, and the text now says so.

  This is a correction of drift between two normative texts, not a new power. Nothing here touches P1–P6.

## 2026-11-04 — The Standard and the MTS say what the code does: privacy, human backing, delegation depth (D-090)

- **Era:** operator-run
- **Approved by:** the operator, with this public record. The operator's instruction, given after D-090 was proposed
  with its full table of changes: "do all your self automatically and fully continue to all".
- **Files touched:** `docs/AINRA_I_The_Standard.md` §1 (P4 gloss), §5 (one sentence), §6 (A1, A3), §7 (L3 row), §10
  (two clauses), closing line; `docs/AINRA_Master_Technical_Specification_v1.md` — a dated amendment note under
  Provenance, the one-paragraph architecture, ADR-004, ADR-011, §11 (data minimisation), §12 ledger row 9, §15
  (passport), §31; the Standard's renderings in `site/docs.html`; `docs/FREEZE.sha256`. Decision record: `D-090` in
  `docs/DECISIONS.md`. Study: `docs/ZK-STUDY.md` §3.2.
- **Rationale:** four statements in the normative texts were not true of any implementation. The passport is canonical
  JSON signed whole with Ed25519 and ML-DSA-65 — not an SD-JWT, with no KB-JWT, no X.509 bridge and no field-level
  disclosure; every claim is shown. Human backing is not proven in zero-knowledge by AINRA: since D-089 the registrar
  issues A1 only on evidence its principal checker accepts, and the passport carries a digest. The trust ledger's
  Groth16 demo plugin does not exist, and BBS, named on its removal path, is not post-quantum. No implementation caps
  delegation depth. A Standard that describes what was not built is a claim without a gate (`docs/CLAIMS.md`), so the
  texts are brought to the code, not the other way round. Enforcing a depth cap, or adding real selective disclosure,
  would each be their own decision with a corpus. P1–P6 are untouched: P4 holds, and only the sentence describing its
  mechanism was wrong.

## 2026-11-05 — The Standard §9: a revocation reaches each verifier within its freshness class (D-092)

- **Era:** operator-run
- **Approved by:** the operator, with this public record. The operator's instruction, given with an outside summary
  of AINRA's trade-offs: "do we solve this make sure we fix if not already".
- **Files touched:** `docs/AINRA_I_The_Standard.md` §9 (one sentence); its rendering and the charter's Death rule in
  `site/docs.html`; `apps/landing/index.html`; `site/llms.txt`; `docs/FREEZE.sha256`. Decision record: `D-092` in
  `docs/DECISIONS.md`. Evidence: `docs/drills/REGISTRAR-DARK.md` (`make outage-drill`).
- **Rationale:** the sentence promised "a global SLO of <60 seconds issue-to-rejection". The SDK's verifier defaults
  to freshness class F2 (300 s), so a default verifier can accept a revoked passport for up to five minutes; under a
  minute holds at F1. Making F1 the default would make every agent refresh every 30 s and every registrar outage a
  30-second stop, so the text is brought to the code: each verifier refuses within its own class — under 60 s at F1,
  5 minutes at F2, a day at F3 — every class failing closed. P1–P6 are untouched.

## 2026-11-06 — The Standard §3 and §4: who certifies the online delegates; what de-accreditation does (D-093)

- **Era:** operator-run
- **Approved by:** the operator, with this public record. The operator's instruction, given after D-093 was proposed
  with its table of changes: "i accept and fully continue all i approve all".
- **Files touched:** `docs/AINRA_I_The_Standard.md` §3 (the enforcement ladder's last step) and §4 (the delegated
  online keys); `docs/AINRA_Master_Technical_Specification_v1.md` — a dated amendment note under ADR-002; the
  Standard's renderings in `site/docs.html`, `site/standard.md`, `site/AINRA_I_The_Standard.md`;
  `docs/FREEZE.sha256`. Decision record: `D-093` in `docs/DECISIONS.md`. Found by PLAN-M52 step 14.
- **Rationale:** §4 said delegates are "quarterly-certified by the root" and a compromise "bounded to one quarter".
  In the code each registrar's own log-root key certifies its delegate (≤ 92 days) and the root signs only directory
  epochs; the bound holds only while the log root is kept apart from the delegate. §3 said a de-accredited
  registrar's passports "enter a grace window for supervised transfer"; nothing transfers, supervises or grants grace,
  P6 forbids the root choosing a gaining registrar, and what the code does is distrust from a log position (D-044) or
  withdrawal. The texts are brought to the code; holder-driven portability is named as planned (PLAN-M52 step 12).
  P1–P6 are untouched.

## 2026-11-07 — The Standard §3: holder-driven portability is built (D-102)

- **Era:** operator-run
- **Approved by:** the operator, with this public record. The operator was shown the proposed sentence and replied
  "i approve 1,,3,4 to you do them", item 1 being this amendment.
- **Files touched:** `docs/AINRA_I_The_Standard.md` §3 (one clause); its renderings in `site/docs.html`,
  `site/standard.md`, `site/AINRA_I_The_Standard.md`; `docs/FREEZE.sha256`. Decision record: `D-102` in
  `docs/DECISIONS.md`. Evidence: `services/ainra-services/tests/transfer_door.rs` and `transfer_http.rs`.
- **Rationale:** the 2026-11-06 amendment (D-093) named holder-driven portability as planned: "its holders may move to
  another accredited registrar of their own choosing, by holder-driven portability, not built yet". D-102 built it:
  the operator signs a move, the window is public, a distrusted registrar cannot keep its customers, and the root
  never chooses the gaining registrar. "Not built yet" became untrue, so the clause now cites the decision that built
  it. Only those three words change. P1–P6 are untouched.

## 2026-12-25 — The Master Technical Specification §8: whose log a passport is proven to (D-145)

- **Era:** operator-run
- **Approved by:** the operator, with this public record. The operator was shown the proposed sentence on
  25 December 2026 with two answers to choose from, the recommended one marked as such, and chose the recommended one:
  "Yes, I approve it".
- **Files touched:** `docs/AINRA_Master_Technical_Specification_v1.md` §8 (one sentence in the verify path);
  `docs/FREEZE.sha256`. Decision record: `D-145` in `docs/DECISIONS.md`.
- **Rationale:** the verify path said that a passport is proven to a log by a checkpoint its key signed, and not to which
  log. The names are defined elsewhere: D-098 and `docs/ACCREDITATION-CHECKS.md` give a registrar one log,
  `ainra-log/<registrar>`, and the monitor, the witnesses and the root's door hold it to that. No verifier did, because
  no normative text asked for it, and a passport kept in a log nobody watches was valid. The sentence says which log it
  is. It takes nothing from a registrar whose log has that name, which is true of both that are accredited. A passport in
  a log of another name stops being valid, also where the registrar only called its one log something else. It gives
  nobody a new power. P1–P6 are untouched.

  The text before: "④ log inclusion: leaf → tile path → checkpoint (root/delegate sig + ≥k witness cosigs). Any failure
  ⇒ INVALID". The text after: the same, with this sentence before "Any failure": "The checkpoint is of the registrar's
  own log: its origin is `ainra-log/<registrar>`, the registrar that issued what is proven, compared to the byte."

<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Roadmap

Short and truthful. What shipped, what is left, and the exact conditions under which "left" becomes "done".
Counts here are read from the intake registries (`evidence/`, `witnesses/`), not asserted.

## Shipped

| | What | Where |
|---|---|---|
| **v0.2.0** | The downloadable reference CLI goes hybrid Ed25519 + ML-DSA-65; suite-migration drill; distributable ceremony; witness kit v2 | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.2.0) · signed · board-proven |
| **v0.3.0** | A fourth independent verifier (Python); the self-serve conformance programme; SSH-signed releases with provenance + SBOM | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.3.0) · signed · board-proven |
| **v0.3.1–v0.3.3** | A dependency advisory fixed end to end (ML-DSA timing side-channel) and the CI failure that hid it; the standing staging network; the release that could actually be published to npm and PyPI | `CHANGELOG.md` · boards in `docs/releases/` |
| **v0.4.0–v0.4.1** | The instance credential — a short-lived, audience-bound credential for one running copy (ADR-019) — with its proof of possession bound to the credential (D-049); the MCP server made installable | `CHANGELOG.md` · boards in `docs/releases/` |
| **v0.5.0** | The network keeps time (wall-clock registrar); send-once presentations and signed requests with their own corpus; the edge gate; a Python agent; one answer from every gate; a gate corpus; a running copy as an IETF WIMSE workload (D-076); AINRA Link for keys that already exist (D-078). A security release: it fixes two published packages (D-074, D-075) | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.5.0) · signed · board-proven |
| **v0.6.0** | Link for secp256k1 keys, as ES256K (D-082); a decision log whose cut tail is visible once its head is logged at a registrar (D-081); a public demo door for links; test replay moved out of the paths that decide | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.6.0) · signed · board-proven |
| **v0.7.0** | The corpus runners leave the package roots (breaking, as 0.6.0 announced); currency mode in every gate (D-086); a witness a stranger can run (D-087); A1 only on a checked principal proof (D-089); a negative control for every gate; five new fuzz targets; the first `@ainra/edge` on npm | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.7.0) · signed · board-proven |
| **v0.8.0** | The first independent adversarial review's fixes in every verifier, gate and the registrar (D-104); a lineage moves between registrars (D-102) and changes owner (D-103); a gate's own policy, `denied_by_policy` (D-100); the remote emergency ceremony (D-101) | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.8.0) · signed · board-proven |
| **v0.8.1** | A security release: a presenter's name could make the `@ainra/middleware` gate throw while writing the verdict header (D-106); both command-line tools print a stranger's text escaped; the pilot can watch before it enforces (D-105) | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.8.1) · signed · board-proven |
| **v0.9.0** | AINRA reaches beneath other identity systems: a key on the P-256 curve, the key an identity system issues tokens with, and an RSA key can each be linked (D-108, D-110, D-112, PLAN-M55 steps 1–3); a distrust cutoff pins the registrar's log head (D-111) | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.9.0) · signed · board-proven |
| **v0.9.1** | The security fix of 0.10.1 for the 0.9 line: a passport whose signed claims repeat a key is refused by every verifier (D-118, INC-2026-014) | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.9.1) · signed · board-proven |
| **v0.10.0** | A delegation chain names parties that hold passports: where the directory binds a registrar's chains, every delegator presents its own passport and the keys that signed the hops must be theirs (D-113, from the first independent review) | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.10.0) · signed · board-proven |
| **v0.10.1** | A security release (INC-2026-014, HIGH): a passport whose signed claims repeat a key is refused by every verifier (D-118); with it, tools that change no rule (the log monitor D-116, the sealed root seed and home node D-117, a node light enough for a small board D-119) | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.10.1) · signed · board-proven |
| **v0.10.2** | A security release (INC-2026-015, MEDIUM): a crafted passport can no longer crash the Rust engine (`serde_json` 1.0.157); with it, changes to no verify rule: a registrar the network does not run (D-120), logs any public witness can cosign (D-121), the test network keeps real time (D-122, D-123, D-125), a registrar handed over to its organisation (D-124), the repository's home in the organisation (D-126), the counterfeit drill, AINRA World on the site, and the MCP registry name `org.ainra/ainra` | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.10.2) · signed · board-proven |
| **v0.10.3** | The seven security fixes of 0.11.0 for the 0.10 line, and none of its new features (INC-2026-016 to INC-2026-022): the Python gates check WebSockets (D-129) and ask a delegation chain for its passports (D-131); the gates give one answer about a malformed passport (D-133); a signed request is checked with its body at every door (D-134); what a gate does for a request nobody has checked has a limit (D-139); a passport key is never made from public facts (D-142) | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.10.3) · signed · board-proven |
| **v0.10.4** | The security fix of 0.11.1 for the 0.10 line, and nothing else (INC-2026-023, HIGH): a checkpoint proves a passport, a link or a receipt only when it is of the registrar's own log, `ainra-log/<registrar>` (D-145) | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.10.4) · signed · board-proven |
| **v0.11.0** | A security release (INC-2026-016 to INC-2026-022): the Python gates check WebSockets (D-129) and ask a delegation chain for its passports (D-131); the gates give one answer about a malformed passport, and one header can no longer stop a Node server (D-133); a signed request is checked with its body at every door (D-134); what a gate does for a request nobody has checked has a limit (D-139); a passport key is never made from public facts (D-142). With it: an answer still being sent is cut when its agent is switched off (D-128); verifiers read a status list the root pins when a registrar is stolen (D-130; no directory carries the field, [ACP-0006](docs/proposals/ACP-0006-pinned-status-list.md) is open until 6 January 2027); the root's suite policy, in reference CLI 0.4.0 (D-127); the switch-off example, run on your own machine | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.11.0) · signed · board-proven |
| **v0.11.1** | A security release (INC-2026-023, HIGH): a checkpoint proves a passport, a link or a receipt only when it is of the registrar's own log, `ainra-log/<registrar>` (D-145); it does not find a second history that a registrar signs under its log's right name. With it: the site's own words are written again in plain sentences; the TEST network's passports with a computable key are replaced; `make genesis-verify` no longer depends on one named passport, and the verify page offers a valid delegated example | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.11.1) · signed · board-proven |
| Unreleased | Since 0.11.1: nothing in the packages yet | `CHANGELOG.md` → Unreleased |
| Public | Repository, CI (nightly board), branch protection, the live site | github.com/AINRA-organization/ainra · https://ainra.org/ |
| Trust scaffolding | Security policy, contribution + conformance-first rules, governance, and self-verifying intake pipelines | `SECURITY.md` · `CONTRIBUTING.md` · `GOVERNANCE.md` · `evidence/README.md` |
| **Settlers pass** | Six of seven documented industry failure modes closed before we could walk into them: the instance credential (**ADR-019**), graduated distrust keyed on log position (**D-044**), a log that may never come back shorter (**D-045**), compliance measured adversarially from outside (**D-046**), a 72-hour disclosure term with no severity threshold, and rollback thresholds agreed before any root roll | [`docs/SETTLERS.md`](docs/SETTLERS.md) · [`docs/PROBES.md`](docs/PROBES.md) · [`docs/DISCLOSURE.md`](docs/DISCLOSURE.md) · [`docs/genesis-day/ROLLBACK.md`](docs/genesis-day/ROLLBACK.md) |

Four independent implementations of the verify path exist; the three written in Rust, TypeScript and Python
agree on all **1221** conformance vectors, on the verdict *and* the named reason, and the fourth — a Node
reference CLI — agrees byte-for-byte on canonical encoding. The same core compiled to WebAssembly agrees again
in a browser; every artifact rebuilds byte-for-byte from tagged source; a stranger's cold
clone passes the full 18-row board (`docs/releases/stranger-test-2026-07-31.md`).

## The three real-world rows (the only work that moves the DoD)

These are **events, not code**. The machinery for all three is built and rehearsed; none is done until the real
event happens, and nothing on this repository claims otherwise. Production log entries sealed under a real root: **0**.

| Row | Flip condition | Current | How it flips |
|---|---|---|---|
| **Independent verifiers** | ≥3 distinct valid attestations | **0 / 3** | strangers submit `evidence/verifier/<id>.json` (CI checks the public half); the maintainer confirms execution against the private answer key; `make genesis-status` counts. `evidence/README.md` |
| **Recorded ceremony** | a recorded FROST 5-of-9 ceremony with independent custodians | **not held** | custodians recruited → ceremony day run from `docs/genesis-day/RUNBOOK.md`; the declaration renders only when the transcript is real |
| **14-day / 3-region soak** | ≥14 days, ≥3 regions, signed reports, p95 < 60s | **not started** | operator starts the instruments on the 3-host platform; the clock does not pause (`outreach/ready/SOAK-REALITY-CHECK.md`) |

One further item is open from the settlers pass, and it is not code:

- **Witnesses.** Zero operators today, which blocks the split-view guarantee, the witness-anchored half of D-045, and
  any future root roll ([`docs/genesis-day/ROLLBACK.md`](docs/genesis-day/ROLLBACK.md)).

The other item that list once held — the instance-credential rung, without which a 366-day passport was also the
runtime credential — is built: a running copy carries a credential of minutes to an hour, bound to one audience and
to its own key, and signs each request with it (ADR-019, D-047, D-049, D-062).

Witness candidacies (a prerequisite for the ceremony's witness quorum): **0** in `witnesses/candidates.json`.
Candidacies are candidate-not-production and confer no standing until the charter process constitutes them.

Every one of those numbers moves only when a stranger decides to spend an afternoon on this, so the asking got
the same treatment the engineering did: [`campaign/`](campaign/) holds the ordered sequence of asks, the
templates, and two public kill-gates — **K1** (demand evidence) and **K4** (three independent attestations) — in
[`campaign/GATES.md`](campaign/GATES.md), with every gate reading on the record. Gates are bars, not deadlines.
`make campaign-status` reads the counts above from their registries rather than restating them, and
`node tools/campaign.mjs check` fails the build if this file's numbers ever drift from what the registries hold.

## The order changed (PLAN-M47, 26 October 2026)

The recorded ceremony now comes **after the first design partner**, not before: a root is worth creating once
something real depends on it. Nothing about the three real-world rows changes: their flip conditions, the public
gates, and the Definition of Done stay exactly as above. What comes first instead is AINRA Link (D-078), which ties
the credentials agents already carry to an accountable operator and a revocation anyone can check, plus signed
decision records and online verification (D-079). The path to a recognised neutral home is in
[`docs/GOVERNANCE-PATH.md`](docs/GOVERNANCE-PATH.md).

## After genesis

The root becomes what its charter describes: a member-governed federation with custodians holding threshold keys and
independent witnesses cosigning the log — see `GOVERNANCE.md`. From there the plan is Anchor → Endure → **Disappear**,
and *disappear* means **become unnecessary**, not vanish. The goal is not an ecosystem that depends on us; it is one
that no longer needs us — that is how you know the job was done. This is a relay race, not a solo marathon: you take
the baton, run your section, hand it off, and somebody else carries it on. What that looks like from outside is
verification as boring as the clock — everywhere, invisible, with a public record behind it. The standard is built to
outlive whoever is carrying it; a managed-migration clause is written for the day a legitimate successor emerges.

_This file is updated when a count changes or a version ships — not before._

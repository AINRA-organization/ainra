<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Roadmap

This page lists what we have shipped and what is left, and says when we may call each of those things done. The counts come
from the files in `evidence/` and `witnesses/`.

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
| **v0.8.0** | The fixes from our own review by six AI agents, in every verifier, gate and the registrar (D-104); a lineage moves between registrars (D-102) and changes owner (D-103); a gate's own policy, `denied_by_policy` (D-100); the remote emergency ceremony (D-101) | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.8.0) · signed · board-proven |
| **v0.8.1** | A security release: a presenter's name could make the `@ainra/middleware` gate throw while writing the verdict header (D-106); both command-line tools print a stranger's text escaped; the pilot can watch before it enforces (D-105) | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.8.1) · signed · board-proven |
| **v0.9.0** | AINRA reaches beneath other identity systems: a key on the P-256 curve, the key an identity system issues tokens with, and an RSA key can each be linked (D-108, D-110, D-112, PLAN-M55 steps 1–3); a distrust cutoff pins the registrar's log head (D-111) | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.9.0) · signed · board-proven |
| **v0.9.1** | The security fix of 0.10.1 for the 0.9 line: a passport whose signed claims repeat a key is refused by every verifier (D-118, INC-2026-014) | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.9.1) · signed · board-proven |
| **v0.10.0** | A delegation chain names parties that hold passports: where the directory binds a registrar's chains, every delegator presents its own passport and the keys that signed the hops must be theirs (D-113, from our own AI review) | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.10.0) · signed · board-proven |
| **v0.10.1** | A security release (INC-2026-014, HIGH): a passport whose signed claims repeat a key is refused by every verifier (D-118); with it, tools that change no rule (the log monitor D-116, the sealed root seed and home node D-117, a node light enough for a small board D-119) | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.10.1) · signed · board-proven |
| **v0.10.2** | A security release (INC-2026-015, MEDIUM): a crafted passport can no longer crash the Rust engine (`serde_json` 1.0.157); with it, changes to no verify rule: a registrar the network does not run (D-120), logs any public witness can cosign (D-121), the test network keeps real time (D-122, D-123, D-125), a registrar handed over to its organisation (D-124), the repository's home in the organisation (D-126), the counterfeit drill, AINRA World on the site, and the MCP registry name `org.ainra/ainra` | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.10.2) · signed · board-proven |
| **v0.10.3** | The seven security fixes of 0.11.0 for the 0.10 line, and none of its new features (INC-2026-016 to INC-2026-022): the Python gates check WebSockets (D-129) and ask a delegation chain for its passports (D-131); the gates give one answer about a malformed passport (D-133); a signed request is checked with its body at every door (D-134); what a gate does for a request nobody has checked has a limit (D-139); a passport key is never made from public facts (D-142) | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.10.3) · signed · board-proven |
| **v0.10.4** | The security fix of 0.11.1 for the 0.10 line, and nothing else (INC-2026-023, HIGH): a checkpoint proves a passport, a link or a receipt only when it is of the registrar's own log, `ainra-log/<registrar>` (D-145) | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.10.4) · signed · board-proven |
| **v0.10.5** | The two security fixes of 0.11.2 for the 0.10 line, and nothing else (INC-2026-024 and INC-2026-025, both HIGH): a gate reads every setting once at its start and a wrong one stops the start (D-148), and a check whose time is no number refuses (D-149) | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.10.5) · signed · board-proven |
| **v0.10.6** | The security fix of 0.11.3 for the 0.10 line, and nothing else (INC-2026-027, HIGH): what `registrar-box` cannot save it does not answer as done, and at every start it holds its log against its records (D-151); `ainra log-check` compares the two in an existing registrar. No package changes: those of this line stay at 0.10.5 | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.10.6) · signed · board-proven |
| **v0.11.0** | A security release (INC-2026-016 to INC-2026-022): the Python gates check WebSockets (D-129) and ask a delegation chain for its passports (D-131); the gates give one answer about a malformed passport, and one header can no longer stop a Node server (D-133); a signed request is checked with its body at every door (D-134); what a gate does for a request nobody has checked has a limit (D-139); a passport key is never made from public facts (D-142). With it: an answer still being sent is cut when its agent is switched off (D-128); verifiers read a status list the root pins when a registrar is stolen (D-130; no directory carries the field, [ACP-0006](docs/proposals/ACP-0006-pinned-status-list.md) is open until 6 January 2027); the root's suite policy, in reference CLI 0.4.0 (D-127); the switch-off example, run on your own machine | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.11.0) · signed · board-proven |
| **v0.11.1** | A security release (INC-2026-023, HIGH): a checkpoint proves a passport, a link or a receipt only when it is of the registrar's own log, `ainra-log/<registrar>` (D-145); it does not find a second history that a registrar signs under its log's right name. With it: the site's own words are written again in plain sentences; the TEST network's passports with a computable key are replaced; `make genesis-verify` no longer depends on one named passport, and the verify page offers a valid delegated example | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.11.1) · signed · board-proven |
| **v0.11.2** | A security release with two fixes (INC-2026-024 and INC-2026-025, both HIGH): a gate reads every setting once at its start and a wrong one stops the start (D-148), and a check whose time is no number refuses (D-149). A setting of the right kind is still taken as written, and so is a time that is a number and wrong. With it: the README, the package pages and the kits in plain sentences; three corrected sentences; AINRA Neural's pages at /ainra-n | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.11.2) · signed · board-proven |
| **v0.11.3** | A security release for whoever runs a registrar (INC-2026-027, HIGH): what `registrar-box` cannot save it does not answer as done, and at every start it holds its log against its records (D-151); `ainra log-check` compares the two in an existing registrar. No package changes: npm and PyPI stay at 0.11.2. With it: reference CLI 0.4.1 (INC-2026-026, D-150) and 0.4.2 (INC-2026-028, D-152); the verifier kit's challenge of forged cases (D-147); ACP-0008, open for comment until 10 January 2027 | [release](https://github.com/AINRA-organization/ainra/releases/tag/v0.11.3) · signed · board-proven |
| Unreleased | Since 0.11.3: corrected sentences about ourselves; Verify, Network and World name the day a check is for and can check with today's clock | `CHANGELOG.md` → Unreleased |
| Public | Repository, CI (nightly board), branch protection, the live site | github.com/AINRA-organization/ainra · https://ainra.org/ |
| Trust scaffolding | Security policy, contribution + conformance-first rules, governance, and self-verifying intake pipelines | `SECURITY.md` · `CONTRIBUTING.md` · `GOVERNANCE.md` · `evidence/README.md` |
| **Settlers pass** | Six of seven documented industry failure modes closed before we could walk into them: the instance credential (**ADR-019**), graduated distrust keyed on log position (**D-044**), a log that may never come back shorter (**D-045**), compliance measured adversarially from outside (**D-046**), a 72-hour disclosure term with no severity threshold, and rollback thresholds agreed before any root roll | [`docs/SETTLERS.md`](docs/SETTLERS.md) · [`docs/PROBES.md`](docs/PROBES.md) · [`docs/DISCLOSURE.md`](docs/DISCLOSURE.md) · [`docs/genesis-day/ROLLBACK.md`](docs/genesis-day/ROLLBACK.md) |

There are four implementations, written separately by the same project. The ones in Rust, TypeScript and Python agree on
all **1221** conformance vectors, on the verdict *and* the reason. The fourth, a Node reference CLI, agrees with them
byte for byte on the canonical encoding. The Rust core compiled to WebAssembly gives the same answers in a browser. You
can rebuild the published corpus byte for byte from the tagged source. On 31 July 2026 a fresh clone passed the whole
board, which had 18 rows then (`docs/releases/stranger-test-2026-07-31.md`).

## The three things that are left

The Definition of Done (`docs/DOD.md`) waits for three events in the real world. The tools for all three are built and
rehearsed, but none of them counts as done until it has happened. Production log entries sealed under a real root: **0**.

| Event | Done when | Today | How we get there |
|---|---|---|---|
| **Independent verifiers** | ≥3 distinct valid attestations | **0 / 3** | people from outside send in `evidence/verifier/<id>.json`, and CI checks the public half; the maintainer compares it with the private answer key; `make genesis-status` counts it. `evidence/README.md` |
| **Recorded ceremony** | a recorded FROST 5-of-9 ceremony with independent custodians | **not held** | we find the custodians and hold the ceremony as `docs/genesis-day/RUNBOOK.md` says; the declaration can only be produced from a real transcript |
| **14-day / 3-region soak** | ≥14 days, ≥3 regions, signed reports, p95 < 60s | **not started** | the operator starts the measurement on three hosts, and the 14 days then run without a pause (`outreach/ready/SOAK-REALITY-CHECK.md`) |

One more thing is open:

- **Witnesses.** There are zero operators today. Without them nobody would notice a registrar that shows two people two
  different logs, half of D-045 is missing, and we can't replace the root key
  ([`docs/genesis-day/ROLLBACK.md`](docs/genesis-day/ROLLBACK.md)).

The credential for running copies used to be on this list too, and it is built now. Before, every copy of an agent had to
carry the 366-day passport itself. Now each copy carries a credential that lasts from minutes to an hour, is meant for one
service and is bound to a key of its own, and it signs each request with that key (ADR-019, D-047, D-049, D-062).

The ceremony needs a quorum of witnesses. Witness candidacies so far: **0** in `witnesses/candidates.json`. A candidate isn't a
production witness yet, and becomes one only through the process in the charter.

These numbers only change when people from outside spend an afternoon on AINRA. How we ask them is in
[`campaign/`](campaign/): the steps, the templates, and two public checkpoints in [`campaign/GATES.md`](campaign/GATES.md),
**K1** (do people need this?) and **K4** (have three outside parties checked us?). Neither has a deadline, and every reading is
kept there. `make campaign-status` shows the counts, and `node tools/campaign.mjs check` fails the build when a number on this
page differs from the files.

## The order changed (PLAN-M47, 26 October 2026)

The recorded ceremony now comes **after the first design partner**, because it makes sense to create a root once somebody
depends on it. The three events above, their conditions, the public checkpoints and the Definition of Done all stay the same.
First we work on AINRA Link (D-078), which ties the credentials that agents already carry to an operator who answers for them
and to a revocation that anyone can check. Signed decision records and online verification (D-079) also come first. The path to a recognised neutral home is in
[`docs/GOVERNANCE-PATH.md`](docs/GOVERNANCE-PATH.md).

## After genesis

The root then becomes what its charter describes, a federation that its members run. Custodians hold shares of its keys and
independent witnesses sign the log (see `GOVERNANCE.md`). In the end the network should run without the people who started it,
and checking an agent should be as ordinary as looking at a clock. If people one day choose a better successor, the
Standard has a clause (Part V.4) for moving everybody there in good order.

_We update this file when a count changes or a version ships._

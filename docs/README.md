<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# The documents, mapped

Every document in this folder, grouped by what you would open it for. Where two disagree, the
[Master Technical Specification](AINRA_Master_Technical_Specification_v1.md) wins ([DECISIONS.md](DECISIONS.md), rule 1).

## Start here

| Document | What it is |
|---|---|
| [../README.md](../README.md) | The project in one page |
| [WEB4.md](WEB4.md) | What we mean by Web4, where the word stops, the three Web4-ready tests, and why one root is not a monopoly |
| [IDENTITY.md](IDENTITY.md) | Agent identity, in five parts |
| [WIRE-FORMAT-PRIMER.md](WIRE-FORMAT-PRIMER.md) | The wire format, from first principles |
| [STATUS.md](STATUS.md) | What exists today, with counts held to the code |
| [quickstarts/](quickstarts/README.md) | Sixty-second paths: CLI, SDK, Python, middleware, MCP, registrar, console, conformance |

## The rules (normative)

| Document | What it is |
|---|---|
| [AINRA_I_The_Standard.md](AINRA_I_The_Standard.md) | The Standard (frozen; changes only by amendment) |
| [AINRA_Master_Technical_Specification_v1.md](AINRA_Master_Technical_Specification_v1.md) | The Master Technical Specification (frozen) |
| [DESIGN.md](DESIGN.md) | The visual system (frozen) |
| [DECISIONS.md](DECISIONS.md) | Every decision, D-001 onward: problem, decision, what holds it, limits |
| [CHANGE-PROPOSALS.md](CHANGE-PROPOSALS.md) · [proposals/](proposals/README.md) | How AINRA changes: proposals anyone writes, soft and hard changes, releases (D-114) |
| [AMENDMENTS.md](AMENDMENTS.md) | Every change to the charter and the frozen texts |
| [reasons.json](reasons.json) | The 22 refusal reasons, in plain words |

## How it works

| Document | What it is |
|---|---|
| [PRESENTATION.md](PRESENTATION.md) | One envelope, one verdict event |
| [LINKS.md](LINKS.md) | Link: an owner and an off-switch for keys agents already have, issuer keys, certificates |
| [SIGNATURE-AGENTS.md](SIGNATURE-AGENTS.md) · [WIMSE.md](WIMSE.md) | AINRA beside signature agents, and beneath workload identity |
| [DECISION-RECORDS.md](DECISION-RECORDS.md) | What a gate decided, provably |
| [ONLINE-VERIFICATION.md](ONLINE-VERIFICATION.md) | Online verification, never an authority |
| [STALENESS.md](STALENESS.md) | When our published pages stop calling themselves current |
| [CRYPTO-AGILITY.md](CRYPTO-AGILITY.md) | Adding and retiring a cryptographic primitive |
| [ARTIFACTS.md](ARTIFACTS.md) | The public artifact surface, mirrors, reproducibility |
| [ACCREDITATION-CHECKS.md](ACCREDITATION-CHECKS.md) | Every check on a directory change (generated from the code) |
| [SCALE.md](SCALE.md) · [BENCHMARKS.md](BENCHMARKS.md) | Can it serve billions; measured numbers |

## Trust, privacy and security

| Document | What it is |
|---|---|
| [../SECURITY.md](../SECURITY.md) | Reporting, supported versions, every post-mortem |
| [DISCLOSURE.md](DISCLOSURE.md) | Mechanical, deadlined disclosure |
| [LEAK-LEDGER.md](LEAK-LEDGER.md) | What each party learns from one verification |
| [SECURITY-STAGING.md](SECURITY-STAGING.md) | The test network's posture |
| [TRADEOFFS.md](TRADEOFFS.md) | Trade-offs, checked against the code |
| [POLICY-PARITY.md](POLICY-PARITY.md) | Who decides, and what a default trusts |
| [CLAIMS.md](CLAIMS.md) | Every public claim and what proves it (generated) |
| [PROBES.md](PROBES.md) | Compliance measured adversarially |
| [../kits/monitor/](../kits/monitor/README.md) | Watch a registrar's log for passports nobody expected (D-116) |
| [../deploy/home-node/](../deploy/home-node/README.md) | The test network on an always-on node, watched; its root seed sealed with the operator (D-117) |
| [../kits/registrar/](../kits/registrar/README.md) | Run a registrar the network does not run, and how the root signs it in (D-120) |
| [drills/](drills/) | The drills: root dark, registrar dark, succession, staleness, crossed withdrawal, fuzz, negative controls |

## Governance and the root

| Document | What it is |
|---|---|
| [../GOVERNANCE.md](../GOVERNANCE.md) · [../GOVERNANCE-AMENDMENT.md](../GOVERNANCE-AMENDMENT.md) | Who decides, today and later; the charter and its amendment path |
| [GOVERNANCE-PATH.md](GOVERNANCE-PATH.md) | The path to a recognised neutral root |
| [ICANN-STUDY.md](ICANN-STUDY.md) | What AINRA takes from how ICANN works |
| [SUCCESSION.md](SUCCESSION.md) | What a successor inherits |
| [DOD.md](DOD.md) · [../GENESIS-CHECKLIST.md](../GENESIS-CHECKLIST.md) · [genesis-day/](genesis-day/) | Genesis: definition of done, checklist, runbook, go/no-go, rollback |
| [ORG-MOVE.md](ORG-MOVE.md) | Moving the repository to an organization |

## The world around it

| Document | What it is |
|---|---|
| [LANDSCAPE.md](LANDSCAPE.md) | The agent-identity landscape, counted |
| [SETTLERS.md](SETTLERS.md) | The arrows, and where we stand |
| [REGULATION.md](REGULATION.md) | What regulators ask, and what AINRA answers |
| [GLOBAL.md](GLOBAL.md) | Working in every country, language and stack |
| [ZK-STUDY.md](ZK-STUDY.md) | Zero-knowledge proofs: a study |
| [ietf/](ietf/README.md) | The Internet-Draft |

## Plans and history

| Document | What it is |
|---|---|
| [PLAN-M52.md](PLAN-M52.md) | The control system: control room, workbench, ceremony |
| [PLAN-M53.md](PLAN-M53.md) | The protocol, finished: emergency stops, portability, key rolls |
| [PLAN-M54.md](PLAN-M54.md) | Global: every country, language and stack |
| [PLAN-M55.md](PLAN-M55.md) | The root beneath other identity systems |
| [_archive/plans/](_archive/plans/) | Every finished plan, M1 to M51 |
| [HISTORY.md](HISTORY.md) | The milestone ladder, as built |
| [../ROADMAP.md](../ROADMAP.md) · [../CHANGELOG.md](../CHANGELOG.md) | What shipped, release by release |

## Releasing and publishing

| Document | What it is |
|---|---|
| [../RELEASING.md](../RELEASING.md) · [../RELEASE-VERIFY.md](../RELEASE-VERIFY.md) | Cutting a release; verifying one without trusting us |
| [releases/](releases/) | The board at every release commit |
| [PUBLISHING.md](PUBLISHING.md) | Publishing to npm and PyPI with provenance |
| [conformance/PROGRAMME.md](conformance/PROGRAMME.md) | The conformance programme |
| [BEST-PRACTICES.md](BEST-PRACTICES.md) | OpenSSF Best Practices answers |
| [MCP-REGISTRY.md](MCP-REGISTRY.md) | Listing `@ainra/mcp` in the MCP registry: the name, the DNS record, the commands |
| [WASM-DEMO.md](WASM-DEMO.md) | The demo that runs a verifier in a browser, with nothing to install |
| [runbooks/](runbooks/) | Operating runbooks |

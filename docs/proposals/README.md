<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# AINRA Change Proposals

The register of proposed changes to AINRA. How it works: [../CHANGE-PROPOSALS.md](../CHANGE-PROPOSALS.md).

To propose a change, copy the header of any proposal below into `ACP-NNNN-short-name.md` with the next number, set
`Status: Draft`, and open a pull request. `make proposals-check` checks the form, nothing else.

An Open proposal says in its header when it was published and until when it can be commented on, which is 14 days later.
`node tools/proposals-check.mjs --open ACP-NNNN` enters both dates on the day of publication, and dates the news entry
that covers the proposal.

| Number | Title | Kind | Status |
|---|---|---|---|
| [ACP-0001](ACP-0001-change-proposals.md) | Change proposals | process | Active |
| [ACP-0002](ACP-0002-no-governance-token.md) | No governance token, ever | process | Draft |
| [ACP-0003](ACP-0003-neutrality-commitments.md) | Neutrality commitments of a shared root | process | Open |
| [ACP-0004](ACP-0004-proof-of-service.md) | Proof of service: how the network rewards the people who run it | process | Draft |
| [ACP-0005](ACP-0005-witnessed-logs.md) | Logs any public witness can cosign, with their keys in the directory | soft | Draft |
| [ACP-0006](ACP-0006-pinned-status-list.md) | The root can pin a stolen registrar's last honest status list | soft | Open |
| [ACP-0007](ACP-0007-hash-anchor.md) | The root signs a second root of every log, under another hash | process | Draft |
| [ACP-0008](ACP-0008-stays-withdrawn.md) | A withdrawn agent stays withdrawn, and the passports it delegated stop with it | soft | Open |

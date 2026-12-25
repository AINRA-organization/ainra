<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# AINRA compliance probe

With this kit you check from outside whether a registrar keeps the rules it was accredited under. You need nothing from the
registrar for that. [`docs/PROBES.md`](../../docs/PROBES.md) has the rules, and [D-046](../../docs/DECISIONS.md) says why we do
it this way.

```bash
npm install                       # links @ainra/sdk from the repo
node probe.mjs --registrar https://registrar.example \
               --directory directory.json --roots roots.json --now $(date +%s)
```

`directory.json` and `roots.json` are the directory that the root signed and the root's keys. Every verifier has these
two files. You need nothing else, and above all **no credential from the registrar you are measuring**. Exit code 0 means
COMPLIANT, and 1 means NON-COMPLIANT or INVALID-RUN. `probe-report.json` has the result of every check, how long the revocation
took, and why a check was skipped.

| Flag | Default | |
|---|---|---|
| `--slo-revocation-sec` | 60 | how many seconds a revocation may take |
| `--poll-ms` | 200 | how often to re-present while waiting for the revocation |
| `--timeout-sec` | 240 | when to stop waiting; the report then says that the revocation never arrived |
| `--out` | `out` | where `probe-report.json` is written |

## Read this before you run it against something you operate

**The first check, P0, tries to write without permission.** The registrar has to refuse. If the write goes through, the run is
**VOID** and is reported as `INVALID-RUN`, because then the probe has write access, and it looks as if the operator is measuring
itself. So don't give the probe a token, and don't put it on an allowlist.

**Do not mark the probe.** No reserved operator name, no header, no account flag, no cache exemption. A registrar that
can tell the probe from a customer will eventually treat it differently, and then the measurement is worth nothing. The
report publishes the subject only as a salted commitment, SHA-256(salt ‖ subject), for the same reason: a named probe subject is a marked probe, and so is a plain hash of its name, which the registrar finds by hashing every name in its own log. The salt is written beside the report as `probe-subject.secret.json` (owner-only) and is revealed when the probe identity retires; `node commitment.mjs --drill` shows both halves.

**Run it unannounced.** A known schedule is an audit date, and the point of this kit is that audit dates were never
where the failures were found.

## Proving the instrument works

```bash
make probe-drill      # from the repo root
```

Runs the probe against an honest registrar, then against five dishonest ones (four through
[`dishonest-registrar.mjs`](dishonest-registrar.mjs), and the real registrar built to revoke only one generation of a
renewed lineage), requiring the **named** check to fail each time. All five are
real behaviours, not synthetic errors — the sharpest is `suppress-revocation`, which forges nothing: every byte it
serves was signed by the real registrar, it just keeps serving a genuine pre-revocation snapshot forever.

A probe that has never been shown failing is decoration. This is how we know it isn't.

## The ladder: from reports to notices (D-096)

```bash
node probe.mjs … --vantage vp-a --network net-1 --out a     # each vantage point says where it stood
node probe.mjs … --vantage vp-b --network net-2 --out b
node notice.mjs step --state ladder/registrar-11.json --now $(date +%s) --registrar registrar-11 a/probe-report.json b/probe-report.json
node notice.mjs evidence --state ladder/registrar-11.json --for DISTRUST_FROM_LEAF --now $(date +%s) --out evidence.json
```

A failure becomes a notice only when the same check fails from two vantage points on distinct networks. The ladder
waits its days (D-094: a 30-day cure, notices 14 days apart, 90 days of grace before WITHDRAW), and `evidence`
refuses, by name, until the ladder allows it. Its output is the `evidence` an adverse request carries, and
`ainra directory check-request` holds it to the same numbers. `node notice.mjs --drill` shows every rung waiting.


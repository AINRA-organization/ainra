# ainra — reference implementation v0.4.2
Agent passports: issue, verify, revoke, with a hash-chained, checkpoint-signed transparency log. **Hybrid Ed25519 +
ML-DSA-65** throughout — both signatures mandatory, both-or-invalid — at parity with the Rust core and the browser SDK.
The download is **one self-contained file**: the ML-DSA of `@noble/post-quantum` (which has had no outside audit yet) is
bundled in, so it runs with just `node` — no install, no `node_modules`, zero runtime dependencies. Node >= 18.

## The suite (measured on the reference machine)
Ed25519 (32 B key, 64 B sig) + ML-DSA-65 (1952 B key, 3309 B sig), so a hybrid signature is ~3.3 KB. One hybrid
sign ≈ 7 ms, one hybrid verify ≈ 3 ms (both halves). The single-file bundle is ~75 KB (~22 KB zipped); `make site`
builds it as `site/ainra-cli-v<version>.zip`.

## Honest limits
Single-key root — the threshold ceremony (FROST 5-of-9 + SLH-DSA) runs in the network's genesis; the participant
CLI is v0.2 work · 3 witness keys generated locally and labeled `(local)` (independent witnesses pending) · status
list is poll-based (push fabric pending). Everything else is real: tamper with any byte of a passport, cert, or log
line and verification fails. `verify` checks the signatures, that the passport has not expired, revocation and the
log. It does not check that the validity window has opened (the Rust core and the SDKs refuse that as
`not_yet_valid`). It prints the KYB flag and whether an authority proof is present, and checks neither: `issue`
writes random bytes as the A1 proof. When the chain fails, it marks those fields and the tier as not authenticated.

## What 0.4.1 and earlier let through
**A revoked passport was VALID again when an older list of revoked passports lay in `log/`** (INC-2026-028 in
`SECURITY.md`). The root signs that list, and an older one carries a good signature too. The log beside it still had the
entry of the withdrawal, and nobody asked it. From 0.4.2 `verify`, `instance verify` and `migrate` go by both, and
`verify` says when only the log has the withdrawal. If the log in the folder is as old as the list, the answer is still
VALID: nothing in a folder says that all of it is old. Fetch the log and the list together, and often.

A file that names a member twice is refused. `JSON.parse` keeps the last one, and a person who reads the file sees the
first.

## What 0.4.0 and earlier let through
**A switched-off agent could still get VALID from `instance verify` by writing its own files** (INC-2026-026 in
`SECURITY.md`). The command took any `.json` file under `passports/` for the passport of a copy, the copies' own files
among them, and checked no signature on it. From 0.4.1 the passport goes through every check of `verify` first, and the
answer says what was checked. `revoke <name>` and `migrate` picked their passports in the same way. `revoke` goes by
the log now and asks no file; a name reaches every passport by it. `migrate` takes only passports that a registrar of
the folder signed, and gives no successor to one that is revoked or has ended.

The times in a credential and in a proof were compared as the file gave them. Text that is no number answers "no" to
every comparison, so an `exp` of `"never"` never came. From 0.4.1 a time is a whole number of seconds. A file that is
no JSON, lacks something, or is no regular file of at most 1 MiB is `schema_violation`, and nothing in it is printed as
it stands. `instance issue --ttl` takes a whole number of seconds and refuses anything else.

`verify` accepted a passport that one accredited registrar had signed in another's name (now `name_malformed`), and one
that points at another passport's entry in the log (now `not_logged`).

## What the folder is trusted for
`verify` and `instance verify` trust the root in `root/root.json` and nobody else. The registrars' certificates, the
log and the list of revoked passports count because that root signed them. A service that checks copies needs these in
its folder, and the passport as `passports/<serial>.json`. The two files of a copy, `<iid>.instance.json` and
`<iid>.pop.json`, are its presenter's, and are believed only where a signature says so. `instance verify` takes the
flags of `verify` about old suites as well.

So the service decides what gets into that folder. The root, the log and the list of revoked passports come from the
network's operator and never from a presenter. Check a serial or a copy's name before you make a file name of it:
letters, digits, `.`, `_` and `-`, with a letter or a digit in front. A serial of `../root/root` would put the
presenter's file in the place of your root. Write the files yourself, each as a new regular file with a limit on its
size. Never let a presenter write `root/`, `log/`, `registrar/`, `witness/`, a `.key` file or another agent's file.

## What 0.3.3 and earlier printed
Up to 0.3.3, `verify` printed claims it had not checked: "KYB verified" whenever the KYB flag was set; a green check
and "PII: none" on every authority line, with "(zk-commitment)" for class A1; "version ✓"; the suite as hybrid from
the cert's declared algorithm; a forged tier in green; and a green "ACTIVE ✓" when the status list's signature had
failed. `instance verify` said the passport underneath had verified when it had read only the local revocation list,
without its signature, and the expiry date. Verdicts and exit codes are the same in 0.3.4.

## What 0.3.4 and earlier printed from a stranger's file
`verify some.json` reads a passport file anyone may have written. Up to 0.3.4 its name, operator, jurisdiction, tier
and dates were printed as written, so a name carrying a newline could put a line of its own on the screen ("✓ VALID")
and a terminal escape could recolour or clear it. From 0.3.5 every character outside printable ASCII is printed as its
`\uXXXX` escape. Verdicts and exit codes are the same in 0.3.5; `make cli-check` holds it.

## Suite migration (Drill 01)
A legacy Ed25519-only credential is **recognized and named**, never silently reinterpreted: by default it fails closed
as `alg_downgrade`; it verifies **only** during a migration overlap you opt into with `--accept-legacy`. A credential
whose ML-DSA half is present but broken or non-canonical is `sig_invalid` — rejected under **every** policy, the flag
included. `ainra migrate` REISSUEs every legacy (Ed25519-only) credential in its home (`./.ainra`, or `AINRA_HOME`)
that is neither revoked nor ended to hybrid, carrying `prev_leaf` continuity to the legacy leaf (nothing is deleted;
`--dry-run` prints the plan first).

## The suite policy (0.4.0, Drill 02)
From 0.4.0 the root can sign one **suite policy** (MTS §14; D-127) instead of each verifier choosing its own window:

    node bin/ainra.js policy sign --suites ainra-hybrid-v1=current,ainra-ed25519-v0=retiring@2030-01-01
    node bin/ainra.js policy show

Each suite is `current`, `successor`, `retiring` (accepted until its date) or `retired`. The signer refuses:
- a new window shorter than 366 days (a passport's life; N12 asks for 180), or shortening one already announced;
- retiring a suite before its window ends;
- bringing a retired name back.

`--break-glass` retires at once, for a broken primitive, and the log says so. Every policy is written to the log.
`--as-of <past date>` signs a rehearsal: it is marked in the policy and in the log, and `verify` obeys it only with
`--rehearsal`. A date in the future is refused. Rehearsals and real policies never mix in one log: start a rehearsal
in its own home.
`verify` obeys the latest policy:
- a credential on a retired suite, or past its window, is refused as `alg_downgrade`;
- `--accept-legacy` cannot reopen what the policy closed;
- an edited, older or deleted policy stops `verify`.

With no policy signed, `--accept-legacy-until` works as before. `make suite-retire-drill` runs SUITE-MIGRATION-02.

## Try it
    node bin/ainra.js demo          # full lifecycle in a clean directory (prints the hybrid suite line)
    node bin/ainra.js init
    node bin/ainra.js accredit registrar-07
    node bin/ainra.js issue ainra:registrar-07:acme-corp:invoicing@4.2.1 --operator "Acme Corp" --tier L3
    node bin/ainra.js verify ainra:registrar-07:acme-corp:invoicing@4.2.1
    node bin/ainra.js revoke ainra:registrar-07:acme-corp:invoicing@4.2.1 --reason key-compromise
    node bin/ainra.js verify ainra:registrar-07:acme-corp:invoicing@4.2.1   # → INVALID, exit 1
    node bin/ainra.js log verify

`--json` on verify gives machine output (`suite`, `reason`, `legacy_credential`, …); exit codes are 0 valid /
1 invalid for CI use. Two fields say less than their names: `suite` is the algorithm the registrar's cert declares,
not the one that verified (`legacy_credential` is true when the passport's or the cert's signature is Ed25519-only),
and `checks.dates` is true when the passport has not expired, whatever its start date. Apache-2.0. Specification:
AINRA Standard v5.1.

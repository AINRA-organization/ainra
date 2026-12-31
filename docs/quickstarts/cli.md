<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# CLI quickstart — `ainra`

The `ainra` command is the registrar power surface: init a registrar, issue / renew / revoke / verify. Real crypto,
local, zero telemetry. (`make issue-first` wraps the first three; this is the full set.)

```bash
cargo build --release -p ainra-cli-rs           # once; binary at ./target/release/ainra
ainra=./target/release/ainra

$ainra init my-registrar registrar-07            # a registrar to try things out (keys + log + status live in the dir)
$ainra issue my-registrar --operator acme --lineage assistant --version 1.0.0 --tier L2 --cap read:data
$ainra verify my-registrar ainra:registrar-07:acme:assistant@1.0.0
$ainra revoke my-registrar ainra:registrar-07:acme:assistant@1.0.0
$ainra verify my-registrar ainra:registrar-07:acme:assistant@1.0.0
```

Real output (each `verify` also says on the error stream that it checked for 21 April 2026):

```
initialized registrar 'registrar-07' at my-registrar (seed 0x5b4a2f0ac0732fb)
issued ainra:registrar-07:acme:assistant@1.0.0
VALID
revoked ainra:registrar-07:acme:assistant@1.0.0 — signed delta seq 0 → 1
INVALID (revoked)
```

**Which day it checks for.** Without `--now`, `verify`, `list`, `renew` and `revoke` work for 21 April 2026, the day
this trial registrar was made for, and `verify` and `list` say so. `--now <seconds>` gives another time. A check for
today refuses, since the certificate of the log's key has run out.

**For trying things out only.** `ainra init` makes the registrar's keys from its id, so anybody can compute them (D-142). A
registrar for real passports is made by `registrar-box`: see the [registrar kit](../../kits/registrar/README.md).

More: `ainra renew <dir> <sub> --version 1.0.1` (ADR-017, add `--dry-run` to preview), `ainra list <dir>`,
`ainra events <registry.json>` (the [verdict event](../PRESENTATION.md) per record), `ainra demo` (one-process end
to end). Every error names the next command to run. Against a **network** registrar you control, the same verbs are
HTTP endpoints — see the registrar console (`make registrar-console`).

## The instance rung (ADR-019)

These three run in the Node reference CLI (`apps/cli-node`, as `node apps/cli-node/bin/ainra.js instance …`), on a
passport that CLI issued. The Rust binary above has no `instance` command.

```sh
ainra instance issue   <serial> --aud https://api.example --caps read:invoices --ttl 900   # operator
ainra instance present <iid>    --aud https://api.example                                  # in the container
ainra instance verify  <iid>    --aud https://api.example                                  # receiving service
```

`issue` runs where the passport key lives and hands the container two files (both `0600`) — the credential and the
instance key. `present` runs **inside** the container and signs `{aud, nonce, ts}` with the instance key; without
it a service refuses you with `instance_pop_invalid`, because holding the credential bytes is not holding the key.
`verify` is what a receiving service does. The service needs in its folder (`.ainra`, or `AINRA_HOME`) what `ainra
verify` needs: the root it trusts, the log, the list of revoked passports, and the passport as
`passports/<serial>.json`. The copy's two files go beside it, as `<iid>.instance.json` and `<iid>.pop.json`. The
command puts the **passport** through every check of `ainra verify` first, and then checks the credential and the
proof. Revoke the passport and every live copy is refused with `revoked`. It cannot tell whether a proof was shown
before: it prints the proof's nonce, and remembering it for the 35 seconds that a proof can last is up to the service.
Use 0.4.2 or later. Up to 0.4.0 it did not check the passport's signatures, and a switched-off agent could get a VALID
(INC-2026-026). Up to 0.4.1 an older list of revoked passports in `log/` made a revoked passport VALID again
(INC-2026-028).

**What a presenter may write in that folder, and what never.** The command trusts the folder, so your service has to
watch what gets into it:

- The root (`root/`), the log and the list of revoked passports (`log/`) come from the operator of the network you
  trust. Never take them from somebody who presents a copy.
- A serial or a copy's name that a presenter sends you is only text. Before you make a file name of it, check that it
  is letters, digits, `.`, `_` and `-`, with a letter or a digit in front. With a serial of `../root/root` your service
  would put the presenter's file in the place of its own root. Somebody who can write the root and the files in `log/`
  decides what is VALID.
- Write the files yourself. Read what the presenter sends up to a limit (1 MiB is plenty), and put it into a new
  regular file. Don't unpack an archive of theirs there, and don't write through a link that is already there.
- Never let a presenter write anything in `root/`, `log/`, `registrar/` or `witness/`, a file that ends in `.key`, or
  another agent's file.

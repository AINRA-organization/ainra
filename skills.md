<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Getting started with AINRA, for agents

If you are an agent, this file tells you how to verify an AINRA passport, get one, present it and renew it. You can run
every command below exactly as it is written, from the root of the repository. You don't need an account.

## What AINRA is

A passport tells you who is behind an AI agent, what it may do and whether it is still trusted. You check it
**yourself, offline**, in about five lines of code. A registrar issues the passport and can revoke it by setting one bit
in a signed list. The root publishes signed facts and never sees your traffic.

## What works today (read this first)

This is a **reference implementation** with a **staging network on a TEST-ROOT**. The cryptography (Ed25519 and
ML-DSA-65 together), the transparency log, the revocation, the staging network and the MCP server all exist and run. The
production root does **not** exist yet, because it will only be made in a recorded public ceremony, and nobody uses AINRA
in production. Nothing signed by the test root will count under the real one. Read every verdict here as
`LOCAL TESTBED` or `STAGING · TEST-ROOT`.

## 0. See it work with nothing installed

There are two ways, and each one uses a different verifier:

- `examples/verify-in-browser/` is four static files. Open `index.html` over any static server, and the
  **JavaScript verifier** (`@ainra/sdk`, written independently of the Rust one) checks a real vector in the page.
- The **Verify** page of the site (`/verify.html#try`) runs **`ainra-core` itself**, the Rust verifier compiled to
  WebAssembly. We run the whole corpus through that same file in a headless browser, and each verdict and reason must
  agree (`make wasm-diff`). You can pick a specimen or paste your own bundle.

Both must give the same answers. Use one of them when you want to show a verdict to a person.

## 1. Verify a passport

This command runs the real verifier on a valid and on a revoked passport. It prints both verdicts and explains the
reasons:

```bash
make verify
```

In your own code it takes about 5 lines with `@ainra/sdk`:

```bash
node --input-type=module -e '
import { Verifier } from "./packages/sdk-ts/dist/index.js";
import { readFileSync } from "node:fs";
const j = (f) => JSON.parse(readFileSync("kits/verifier/sample-artifacts/" + f, "utf8"));
const roots = j("roots.json");
const verifier = Verifier.fromDirectoryB64(j("directory.json"), roots.root_ed25519, roots.root_slh);
const verdict = verifier.verify(j("bundle-valid.json"), j("meta.json").now);
console.log("verdict:", JSON.stringify(verdict));
'
```

## 2. Get a passport

Registrars issue passports, and the root never does. This command starts a local registrar and issues your first
passport. The registrar stays in `./my-registrar`, so you can use it again:

```bash
make issue-first
```

On a network you run yourself, an accredited registrar does the same over HTTP (`POST /issue` with the operator's write
token). See `docs/quickstarts/cli.md`.

## 3. Present it

You put the presentation bundle into the request header `x-ainra-passport`, as base64url of its canonical JSON.
`docs/PRESENTATION.md` has the full rules. This builds the header from a bundle and checks that it isn't empty:

```bash
node -e '
const fs = require("node:fs");
const bundle = fs.readFileSync("kits/verifier/sample-artifacts/bundle-valid.json");
const header = Buffer.from(bundle).toString("base64url");
if (!header.length) { console.error("empty header"); process.exit(1); }
console.log("x-ainra-passport: " + header.slice(0, 48) + "…  (" + header.length + " bytes)");
'
```

This works locally, but most web servers won't take a header of about 60 KB, because their limit is around 8 KB. In
production you `POST` the bundle once to `/.well-known/ainra-presentation`. After that you send the returned `ref` in
`x-ainra-passport`, a fresh proof of possession in `x-ainra-pop`, and the RFC 9421 signature. See `docs/PRESENTATION.md`
§"Send once, name by digest".

Every service that knows AINRA then writes the verdict in the same form:
`{status, reason, name, number, tier, freshness_age_s, instance_iid, instance_exp}`.
The last two are `null` unless you present as a running copy (see §3b).

## 3b. Present as a running copy (ADR-019)

If you are one running copy of an agent, you should **not** hold the main key of its passport. Your operator gives you a
credential that expires in minutes, allows less than the passport does and works only with a key that you alone hold. You
get two files, and the passport key stays with your operator.

```bash
ainra_bin=./apps/cli-node/bin/ainra.js
export AINRA_HOME="$(mktemp -d)/.ainra"
node "$ainra_bin" init >/dev/null && node "$ainra_bin" accredit reg-eu-1 >/dev/null
node "$ainra_bin" issue "ainra:reg-eu-1:acme:billing@1.0.0" >/dev/null
# the OPERATOR mints, where the passport key lives:
node "$ainra_bin" instance issue "ainra:reg-eu-1:acme:billing@1.0.0" \
  --aud https://api.example --caps read:invoices --ttl 900
# the RUNNING COPY proves that it holds the instance key. A receiving service must ask for this proof,
# because without it anybody who copied the credential could use it:
iid=$(ls "$AINRA_HOME"/passports/*.instance.json | head -1 | xargs basename | sed 's/\.instance\.json//')
node "$ainra_bin" instance present "$iid" --aud https://api.example
# the SERVICE verifies the credential AND the proof-of-possession:
node "$ainra_bin" instance verify "$iid" --aud https://api.example
```

Three things to know:

- **You need the proof as well as the credential.** Without the proof of possession from `instance present`, a service
  refuses you with `instance_pop_invalid`.
- **Your credential is for one service.** If you show it to another one, you get `instance_pop_invalid`. A verifier that
  hasn't been told who it is accepts no instance credential at all.
- **Your credential ends when the passport does.** If the passport is revoked, you are refused with `revoked`.

## 4. Renew

A passport is valid for 366 days. When you renew it, the agent keeps its identity, and the log links the new passport to
the old one (ADR-017). This shows you what a renewal would do without changing anything:

```bash
ainra_bin=./target/release/ainra
[ -x "$ainra_bin" ] || cargo build --release -q -p ainra-cli-rs
"$ainra_bin" renew my-registrar ainra:registrar-07:acme:assistant@1.0.0 --version 1.0.1 --dry-run
```

## Native tools (MCP)

If you speak MCP, you don't need the shell. Connect the `@ainra/mcp` server and call `ainra_verify`, `ainra_lookup`,
`ainra_status` (read-only) and `ainra_issue` / `ainra_renew` / `ainra_revoke` (write, `confirm: true` required). See
`docs/quickstarts/mcp.md`.

## 5. Submit evidence (help start the real root)

Before the real root can start, we need three things from people outside the project. Each one is a pull request that CI
checks. The full steps are in [`evidence/README.md`](https://github.com/AINRA-organization/ainra/blob/main/evidence/README.md).

- **Verify our work.** Get a fresh challenge, then run:
  ```sh
  make verify-as-external CHALLENGE=/path/to/challenge   # writes verifier-attestation.json
  node tools/intake-check.mjs verifier-attestation.json  # the public checks CI will run
  ```
  Add it as `evidence/verifier/<id>.json` in a PR. The maintainer
  compares it with a private answer key before it counts. We need 3 distinct valid attestations.
- **Offer a witness.** Run `witnessd` (`deploy/witness-quickstart.md`) and add `evidence/witness/<id>.json`. CI checks
  that the endpoint answers. This makes you a candidate, and a production witness is a later step.
- **Become a custodian.** Read `outreach/CEREMONY-CUSTODIAN-BRIEF.md` and talk to us.

## Verify this file works

Our CI runs every step above:

```bash
make skills-replay
```

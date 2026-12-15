<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# MCP registry — listed as `org.ainra/ainra`

**State: listed.** `org.ainra/ainra` 0.10.2 was published to the official MCP registry on 15 December 2026 (UTC) and is
active. The listing is `packages/mcp/server.json`, under AINRA's own name. It was published once two things were true:

1. the DNS record below is on `ainra.org`;
2. `@ainra/mcp` 0.10.2 is on npm. The registry reads `mcpName` from the published package and refuses a listing whose
   name differs. 0.10.1 carries the earlier personal name, so it cannot be listed under this one.

Each later release is listed the same way: bump both versions in `server.json` with the package, publish the package,
then run the publishing commands below. To check what is listed:

```sh
curl -s "https://registry.modelcontextprotocol.io/v0.1/servers?search=org.ainra"
```

The registry is free, self-serve, needs no legal entity and no approval. It hosts **metadata only**: the package
itself lives on npm.

## The name

| Route | Namespace | Verification |
|---|---|---|
| Account auth | `io.github.<user>/ainra` | sign in as that account |
| **DNS auth, the one we use** | **`org.ainra/ainra`** | a TXT record on `ainra.org` |

The account route reads as one person's project, and a namespace is hard to change once adopters have wired it into
configuration files. The listing waited for the domain and then for a release that carries the name.

`packages/mcp/test/registry.test.mjs` holds the name, the version and the length limits of `server.json` to the
package it ships with.

## The key and the DNS record

The registry checks a signature made with an Ed25519 key whose public half is published in DNS. The private half stays
with the maintainer, outside every repository: `KEY` below may be any path outside every repository. The last line
prints the public key for the record below. The blocks hold no comments, so they paste into sh, bash or zsh.

```sh
KEY="$HOME/mcp-registry.key.pem"
(umask 077; openssl genpkey -algorithm Ed25519 -out "$KEY")
openssl pkey -in "$KEY" -pubout -outform DER | tail -c 32 | base64
```

```
Type   TXT
Name   ainra.org          (the domain itself; some DNS panels write this as @)
Value  v=MCPv1; k=ed25519; p=<the public key printed above>
```

It is added beside the domain's other TXT records and replaces none of them. When the key changes, remove the old
record.

## Publishing

`mcp-publisher` is a release binary of the registry project; check its published checksum before the first run.
`publish` reads `./server.json`.

```sh
KEY="$HOME/mcp-registry.key.pem"
cd packages/mcp
MCP_PRIVATE_KEY="$(openssl pkey -in "$KEY" -noout -text | sed -n '/priv:/,/pub:/p' | sed '1d;$d' | tr -d ' :\n')" \
  mcp-publisher login dns --domain ainra.org
mcp-publisher publish
```

A published version cannot be erased, only marked deleted, so read `server.json` once more first.

## What follows from the listing

- A curated directory **ingests the registry daily**, so it picks the listing up with no submission and no extra task.
- Two further listings are not done yet. Each needs a submission, about 25 minutes combined: a tool-level index (via its
  account-auth flow) and a large community list (fork → alphabetical entry → pull request).
- The tool-level index withholds distribution from servers whose inferred container build fails, so a working
  `Dockerfile` and a `LICENSE` are the real bar there, not the form.

## Caveats to carry into any listing

- **The registry is in preview** — its own documentation warns of breaking changes and data resets. Do not treat a
  listing as durable infrastructure.
- **Buy no placement.** Paid slots exist on at least one directory; a neutral root paying for ranking is exactly
  the thing it tells everyone else not to do.
- The upstream "servers" list in the protocol repository is **retired** in favour of the registry — the most common
  stale advice in MCP distribution guides. Do not submit there.
- The container catalog is **LATER**: it is a reasonable channel, but its licence gate accepts permissive licences
  and rejects copyleft, and every submission is human-reviewed. The registry entry is live, so it can be revisited;
  not started.

<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# @ainra/mcp

This MCP server gives an assistant the tools of [AINRA](https://ainra.org/). It can check the passport of another agent and look
somebody up in the public record. If you point it at a registrar that you control, it can also issue, renew and revoke
passports. Its only dependency is `@ainra/sdk`. Today AINRA is a test network.

> It is **on npm as `@ainra/mcp`**, published from signed tags with provenance. The source is `packages/mcp/` in
>
> [github.com/AINRA-organization/ainra](https://github.com/AINRA-organization/ainra).

## Configure

```json
{
  "mcpServers": {
    "ainra": {
      "command": "node",
      "args": ["packages/mcp/src/server.mjs"],
      "env": { "AINRA_TARGET": "genesis-out" }
    }
  }
}
```

`AINRA_TARGET` says which network the tools work with:

| Value | Means |
|---|---|
| `genesis-out` (default) | a **local** registrar directory, made by `make genesis-local` or `ainra init`; the server uses the CLI on it |
| `http://127.0.0.1:8091` | a running AINRA network you control (`make stage-up`) |

We host no network for this, and the server never switches to another target. If it can't reach yours, the tools say so and stop.

## Tools

**Tools that only read.** `ainra_verify` decides whether a presentation that somebody gave you is valid, and explains why. It
takes the signed `directory` and the `roots` you trust (or fetches those of a URL target) and checks one against the other. It
also checks that the registrar signed the status list. The clock, the freshness class and the audience are **yours**, and the
tool never takes them from the bundle. The result carries
`decision: "accept" | "refuse"` and the policy that decided.

> **In 0.4.1 this tool worked differently, and you should upgrade.** It replayed the bundle through the fixture-semantics verifier with the
> bundle's own clock, freshness class and status list, so a revoked or expired presenter could be reported `valid`
> (D-074). In 0.5.0 replay was a separate, labelled mode (`anchors` plus `fixture: true`); since 0.6.0 the
> tool has no replay mode at all and every answer is a decision. To replay a conformance vector, use
> `@ainra/sdk/conformance`.

`ainra_lookup` finds the public record of a name. `ainra_status` tells you about the target: the network, its root, how many
registrars it has and the freshness window.

**Tools that change something.** `ainra_issue`, `ainra_renew` and `ainra_revoke` each need `confirm: true`, so an agent doesn't
call one by accident. Be careful with `ainra_revoke`: every verifier refuses the passport within its freshness window. The tools
only work on a registrar whose write token you have.

## No telemetry

This server only calls the `AINRA_TARGET` that you set, and it reports nothing to us. The source is a few hundred lines, so you
can read it and see.

Licensed Apache-2.0 OR MIT.

### Verifying a running copy (ADR-019)

`ainra_verify` takes an optional **`audience`**, which is your own address. It is never read from the bundle, and without it
every instance credential is refused. The result then has an `instance` object that says what went wrong and where:

```json
{ "verdict": "invalid", "reason": "instance_expired",
  "instance": { "presented": true, "iid": "i-0794", "expires": 2600, "layer": "instance",
                "note": "the RUNNING COPY is not entitled — the passport may be fine; mint a fresh instance credential" } }
```

`layer` is `"instance"`, `"passport"` or `"ok"`. With `"instance"` the copy needs a new credential, and with `"passport"` you
should no longer trust the agent. There is **no** MCP tool for making instance credentials, because that takes the passport's
control key, and an agent should never be able to reach that key.

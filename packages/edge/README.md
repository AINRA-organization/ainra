<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# @ainra/edge, the AINRA gate at the edge

This gate checks the passports of AI agents at the CDN edge, before a request reaches your server. You give it a standard
`Request` and it gives you a decision. Today AINRA is a test network. The gate uses web-standard APIs only (`Request`, `Response`, `URL`, `atob`, WebAssembly: no Node `Buffer`, no
filesystem), so the same file runs in a Worker, in Deno and in Node's fetch server.

**The engine is `ainra-core` itself,** compiled to WebAssembly. This is the same Rust code that generates the conformance corpus, and the package adds no
verification logic to it. It only keeps what the core can't, because the core has no state:

- **The send-once store** (D-065): bundles sent to `/.well-known/ainra-presentation`, verified in full and named
  by digest.
- **The nonce cache:** each request nonce is used once, checked only after the signature holds (D-062).

Both are bounded and kept per isolate. Behind several isolates, pass shared ones.

```sh
npm i @ainra/edge
```

```js
import { initAinra, createAinraEdgeGate } from "@ainra/edge";
import wasm from "@ainra/edge/wasm";             // wasm/ainra_wasm_bg.wasm
await initAinra(wasm);
const gate = await createAinraEdgeGate({
  directory, roots,                               // the published directory + the two ceremony root keys
  audience: "https://shop.example",               // who THIS service is (ADR-019), never taken from the request
});
export default {
  async fetch(request) {
    const g = await gate(request);
    return g.allow ? fetch(request) : g.response;  // 403 by name · 428 "send the bundle first" · 201 on send-once
  },
};
```

## You decide what to trust

- **The directory must verify against both ceremony roots** (FROST Ed25519 and SLH-DSA), once, when the gate is
  created. If it doesn't, the gate refuses to exist.
- **The freshness class is the gate's** (default `F2`, five minutes, the same as `@ainra/sdk`).
- **Revoked delegates come from the trusted directory.**
- **The registrar must have signed the status list.** The gate checks the registrar's signature over the list,
  its length, its issue time and its URI, under the status key the directory publishes, before it reads a bit of it.
  Anything else is `stale_status`. Before D-072 this gate didn't check that signature; it has never been published
  in that state.

A presenter can't loosen any of these (D-068, D-072).

**`currency: true`** (D-021) goes further: every request must carry the registrar's fresh head, F1-fresh and bound
to its status list, and the gate refuses a head that is older than one it has seen. So a real list from before a
revocation stops working as soon as the gate has seen the revocation. A bundle primed once carries the head it was primed with,
so under currency it is usable only while that head is fresh (30 s). Held to `vectors/v1-currency`.

**Settings are read once, when the gate or a store is made.** If one is wrong, `createAinraEdgeGate` or `createStore`
throws a sentence that names the setting, what was given and what is taken, and nothing is made. A name it does not know
stops it too.

## Answers that stay open

An answer that is still being sent when its agent is switched off goes on, unless you ask the gate to cut it:

```js
const gate = await createAinraEdgeGate({ directory, roots, audience: "https://shop.example",
  streams: { source: () => fetch("https://registrar.example/status-list").then((r) => r.json()), everyMs: 10_000 } });

const g = await gate(request);
return g.allow ? g.hold(await fetch(request, { signal: g.signal })) : g.response;
```

- `g.hold(response)` gives back the same response, tied to a watch. When the passport is revoked the reader gets an
  error, and `g.signal` aborts at the same moment, for the work behind the answer. Deno, Bun and Node then break the
  connection. **`workerd` stops the answer too, but tells the client of a normal end.** Give an answer a mark at its
  end there, or a known length through `FixedLengthStream`, so that half of one cannot pass for the whole.
- It is cut within about `everyMs`, plus a second and the time your source takes. If the source is down, silent or
  lying, the answer goes on only until the last list the registrar really signed is too old for `freshness`.
- **Each look here is a full check, about 7 ms of CPU.** A thousand open answers at the default ten seconds are most of
  one core; raise `everyMs` if that is too much.
- For a WebSocket, close it yourself when `g.signal` aborts.
- **This gate keeps the directory it was made with,** for open answers too. After a refresh, make a new gate. Set
  `policy: { maxDirectoryAgeS }` so that a gate nobody replaced stops accepting.

## Replaying the test vectors is a different import

`@ainra/edge/conformance` holds the corpus runners (`runPresentationVector`, `runGateVector`, `runCurrencyVector`,
`runLinkVector`, `runDecisionVector`), so a deployment can show which engine answers the published corpus. Each one
believes the vector's own clock, directory and lists, which is why none of them may decide whether to trust a
request: that is the gate's job, with your directory and your clock. The same split as `@ainra/sdk/conformance`
and `ainra.conformance` (D-074, D-075).

```js
import { initAinra } from "@ainra/edge";
import { runGateVector } from "@ainra/edge/conformance";
```

## Proof

- **`make edge-test`:** the WASM build answers every request-signature vector as the core recorded it. Every
  credential verdict equals what the independently written `@ainra/sdk` gives on the same bundle and clock. An `F3`
  bundle checked an hour later is `stale_status` under the gate's `F2`. Only verified bundles are stored.
- **`make edge-runtimes`:** the same checks under Deno, Bun, Node and inside the workerd runtime itself (the WASM
  loaded as a compiled module, like a deployed worker). A runtime that isn't installed is reported SKIPPED, except
  with `REQUIRE_ALL_RUNTIMES=1`, where a missing runtime is red. Our CI uses that, with Deno and Bun pinned.
- **`make edge-e2e`:** the whole journey against the live registrar, served by this gate:
  - the agent's own key, a passport, an instance credential;
  - send-once 201;
  - a signed request allowed with 10.7 KiB of headers;
  - an unknown digest answered 428;
  - moved, unsigned and replayed requests refused by name;
  - a revoked credential refused at the door.
- **`make signature-agent-e2e`:** the same gate with a signature agent's signature on the same request (D-070). Each
  verifier reads its own label, in either order, and after revocation this gate refuses a request the operator
  signed. See [`docs/SIGNATURE-AGENTS.md`](../../docs/SIGNATURE-AGENTS.md).

<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# @ainra/middleware

A fail-closed gate for requests made by AI agents. Five lines in front of your handler, and a request gets through
only if it carried a valid [AINRA](https://ainra.org/) passport.

**Offline. Fail-closed. Zero telemetry.** The check is local — no account with us, no per-request call, nothing that
can be down. A request with no passport, a revoked one, or one whose status cannot be freshly confirmed is refused
with a machine-readable reason.

```sh
npm install @ainra/middleware
npm audit signatures    # optional: check the Sigstore provenance before you trust it
```

## Connect / Express

```js
import express from "express";
import { Verifier, ainraGate } from "@ainra/middleware";

const verifier = Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh);

const app = express();
app.use("/agent", ainraGate(verifier));      // every /agent request must carry a valid passport

app.post("/agent/order", (req, res) => {
  req.ainra;   // the GateResult: { allow, reason?, verdict, event }
});
```

The passport arrives in the `x-ainra-passport` header (raw JSON or base64url of it). Only when there is no such header
does the gate look in `body.ainra_passport`.

**In production, send the bundle once** (M36, D-065). A full bundle is ~60 KB — over every common header limit —
so a running copy posts it once and names it by digest after that:

```ts
import { ainraGate, ainraPrime, createPresentationStore, PRIME_PATH, Verifier } from "@ainra/middleware";
const verifier = Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh, "F2", false,
  "https://api.example");                                         // YOUR address: a copy proves it speaks to you
const store = createPresentationStore();                         // bounded, in memory; share one behind a pool
const raw = (req, _res, buf) => { req.rawBody = buf; };         // the bytes as sent: the gate reads these itself
app.post(PRIME_PATH, express.json({ limit: "256kb", verify: raw }), ainraPrime(verifier, { store }));   // 201 {ref}
app.use("/agent", ainraGate(verifier, { store, requireSignature: true, seenNonce }));      // requests name the ref
```

**A signed request brings its body into the signature,** so the gate must see the raw bytes: capture them as above on
every route that takes a body. A signed request with a body the gate was not shown is refused (`schema_violation`), and
a body that turns up after the gate ends the request before your handler can read it. Over HTTP/2 a request need not
announce its body, and body parsers that look for a length pass it by. On such a server, read it yourself before the
gate, and before `ainraPrime`:

```js
const LIMIT = 256 * 1024;
app.use([PRIME_PATH, "/agent"], (req, res, next) => {
  const parts = [];
  let size = 0;
  req.on("data", (part) => { if ((size += part.length) <= LIMIT) parts.push(part); });
  req.on("end", () => {
    if (size > LIMIT) return void res.writeHead(413).end();
    req.rawBody = Buffer.concat(parts);                            // your handler reads this: the request is spent
    next();
  });
});
```

Put no body parser behind it, for there is nothing left to read: the route that takes the bundle is then
`app.post(PRIME_PATH, ainraPrime(verifier, { store }))`, without `express.json`. Your handler can call
`JSON.parse(req.rawBody)`.

**What is signed** is the method, the host, the path with its query, the passport header, the time and the body. Other
headers are not. Somebody on the way can change a cookie and the request still passes, so do not decide by one.

Each request then carries `x-ainra-passport: <ref>`, `x-ainra-pop` and the RFC 9421 signature — ~11 KB in total,
no line over 8 KB. A gate that does not hold the named bundle answers **428** `presentation_unknown`: send it again.
Only bundles that verify VALID are stored, and every request re-verifies what it names.
On refusal the gate answers **403** with `{ error, reason }`. Every response — allowed or refused — carries
`x-ainra-verdict`, the canonical verdict event.

Options: `header` (default `x-ainra-passport`), `now` (your clock, for tests and fixed demo windows), and `onDeny`
for logging. It never receives secrets and never throws.

## Answers that stay open

A gate decides when a request arrives. A streamed answer can stay open for an hour after that. Turn on `streams`, and
an answer still being sent is cut when its agent is switched off:

```js
const list = () => fetch("https://registrar.example/status-list").then((r) => r.json());
app.use("/agent", ainraGate(verifier, { streams: { source: list, everyMs: 10_000 } }));
```

- **Your handler doesn't change.** The gate looks again every `everyMs` while the answer is open. When the passport is
  revoked it drops the connection. It never ends the answer politely, so half an answer can't pass for a whole one.
- **`req.ainraWatch.signal`** aborts at the same moment. Pass it to the model call or query behind the answer, so that
  work stops too.
- **How fast:** within about `everyMs`, plus a second (all open answers share one question to the source) and the time
  your source takes.
- **If the source is down, silent or lying,** the answer goes on only until the last list the registrar really signed is
  too old for the gate's freshness class (five minutes by default). Then it is cut as `stale_status`.
- **What it costs:** one more look takes about a microsecond; the full check stays at the door. In currency mode every
  look is a full check, about 15 ms.
- **When you refresh the directory,** open answers should be judged by the new one too. Give the gate a function,
  `ainraGate(() => current, …)`, and put the new verifier in `current`. It must return a verifier, not a promise; if it
  fails or returns anything else, the gate refuses. A gate given a verifier keeps that one for as long as it runs.
- A cut is written to `decisions` like a refusal, with its reason.
- `ainraLinkGate` takes `streams: { everyMs, onCut }` and asks its own `source` again.
- **A WebSocket upgrade does not pass through Connect middleware.** Check it in your `upgrade` handler with
  `checkRequest`, then `watchPassport(verifier, bundle, { source })`, and close the socket when its `signal` aborts.

Without `streams` nothing changes: new requests are refused, and an answer already open runs to its end.

## Any other framework

`checkRequest` is the same decision without the Connect shape — hand it the bundle, get a result:

```js
import { checkRequest } from "@ainra/middleware";

const result = checkRequest(verifier, req.headers.get("x-ainra-passport"));
if (!result.allow) return new Response(result.reason, { status: 403 });
```

It accepts a decoded object or the base64url-of-JSON string a header carries, and returns
`{ allow, reason?, verdict, event }`. Anything that is not a bundle verifying `valid` — including a parse failure —
comes back `allow: false`.

## What "fail-closed" costs you

Nothing on the happy path, and it is the whole point on the unhappy one. When status freshness cannot be
established this gate refuses, rather than admitting the request and logging a warning. That is the behaviour you
want on the day a key is stolen, and it is the behaviour that becomes impossible to add later, once something
depends on the lenient path.

## Underneath

Verification is [`@ainra/sdk`](https://www.npmjs.com/package/@ainra/sdk) — one of the three implementations that
agree on all 1187 conformance vectors, on verdict and reason. This package adds only the request plumbing: header decoding, the 403, the
verdict event, and `req.ainra`.

Licensed Apache-2.0 OR MIT.

## Gating a running copy (ADR-019)

The gate accepts an instance credential wherever it accepts a passport — build the `Verifier` with your audience
and nothing else changes:

```js
const verifier = Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh, "F2", false,
  "https://api.example");           // ← YOUR audience; a presenter can never supply it
app.use("/agent", ainraGate(verifier));
```

Refusals arrive with their own reason, so a 403 tells the caller what to fix:

| reason | what the caller should do |
|---|---|
| `instance_expired` | mint a fresh credential — the passport is fine |
| `instance_scope_exceeds` | the copy asked for more than its passport holds |
| `instance_sig_invalid` | not minted by that passport's control key, or bound to another passport |
| `instance_pop_invalid` | wrong audience, stale timestamp, or no proof of possession |
| `revoked` | the **passport** is revoked — every live copy under it is dead |

The verdict event gains `instance_iid` and `instance_exp` (both `null` for a plain passport), so an operator
watching the log sees short expiries and can spot a long one. Proven by `make instance-gate`.

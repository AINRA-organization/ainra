<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# @ainra/middleware

This package puts a gate in front of a web service that AI agents use. It takes about five lines of code, and after that a
request only gets through if it carries a valid [AINRA](https://ainra.org/) passport. Today AINRA is a test network.

The check runs inside your own server. You need no account with us, and the gate calls nobody while it checks a request and reports nothing. It
refuses a request that has no passport or a revoked one, and also when it can't tell from a fresh list whether the passport is
revoked. The answer always has a reason that a program can read.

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

**In production, send the bundle once** (M36, D-065). A full bundle is about 60 KB, and common
servers don't accept a header of that size. So a running copy posts it once and after that sends only its digest:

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

Each request then carries `x-ainra-passport: <ref>`, `x-ainra-pop` and the RFC 9421 signature. That is about 11 KB in
total, with no line over 8 KB. Node takes that as it comes. Some other servers stop at 8 KB for all headers together,
and there you raise the limit. If the gate doesn't have the bundle, it answers **428** `presentation_unknown`, and the
agent sends it again. The gate keeps only bundles that are VALID, and it checks the bundle again for every request that
names it. When it refuses, it answers **403** with `{ error, reason }`. Every response, allowed or refused, has the
verdict in `x-ainra-verdict`.

Options: `header` (default `x-ainra-passport`), `now` (your clock, for tests and demos), and `onDeny` for
logging, which never receives secrets.

**Settings are read once, when the gate is made.** A yes or a no is exactly `true` or `false`, a limit is a whole
number, and a deny entry is a registrar id, a lineage or an exact name. If a setting is wrong, or has a name the gate
does not know, `ainraGate` throws a sentence that names it, and no gate is made. A value that comes from a file or from
the environment is text, so turn it into `true` or `false` yourself before you pass it on. If you give the gate a clock
of your own (`now`), it must give the time in seconds, as a number. The gate asks it once at the start and is not made
if it gives anything else.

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

`checkRequest` makes the same decision without Connect. You give it the bundle and get a result:

```js
import { checkRequest } from "@ainra/middleware";

const result = checkRequest(verifier, req.headers.get("x-ainra-passport"));
if (!result.allow) return new Response(result.reason, { status: 403 });
```

It accepts a decoded object or the base64url-of-JSON string a header carries, and returns
`{ allow, reason?, verdict, event }`. If the bundle isn't `valid`, or can't even be parsed, you get
`allow: false`.

## When the status list is too old

If the gate can't get a fresh status list, it refuses requests. It doesn't let them in with a warning in the log. Plan for that,
because it also turns away good agents when your source of the list is down for too long. We chose this because otherwise a
stolen key would work again as soon as somebody blocks the list.

## Underneath

[`@ainra/sdk`](https://www.npmjs.com/package/@ainra/sdk) does the verifying. It is one of the three implementations that agree
on all 1221 conformance vectors, on verdict and reason. This package adds what a web service needs around it: it reads the
header, keeps the bundles, checks the request signature, answers with the 403 and fills `req.ainra`.

Licensed Apache-2.0 OR MIT.

## Gating a running copy (ADR-019)

The gate also accepts the credential of a running copy. You only have to build the `Verifier` with your audience:

```js
const verifier = Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh, "F2", false,
  "https://api.example");           // ← YOUR audience; a presenter can never supply it
app.use("/agent", ainraGate(verifier));
```

The reason in the 403 tells the caller what to fix:

| reason | what the caller should do |
|---|---|
| `instance_expired` | mint a fresh credential; the passport is fine |
| `instance_scope_exceeds` | the copy asked for more than its passport holds |
| `instance_sig_invalid` | not minted by that passport's control key, or bound to another passport |
| `instance_pop_invalid` | wrong audience, stale timestamp, or no proof of possession |
| `revoked` | the **passport** is revoked, and no copy under it is accepted any more |

The verdict event gains `instance_iid` and `instance_exp` (both `null` for a plain passport), so an operator
who watches the log can see how long each credential lasts. `make instance-gate` tests all of this.

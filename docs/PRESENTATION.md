<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Presentation & the verdict event — one envelope, one shape

An agent presents its passport one way; every AINRA-aware surface reports the result one way. No new protocol —
this pins the two conventions so integrations line up.

## The request envelope

Present the passport bundle in a single request header:

| | |
|---|---|
| **Header** | `x-ainra-passport` |
| **Encoding** | the presentation bundle as **base64url of its JSON in UTF-8**, unpadded and canonical (D-029); the JSON itself is also read, for local testing. Any other spelling (padding, the `+/` alphabet, a byte order mark) is `schema_violation` at every gate (D-133) |
| **Size** | AINRA bundles are **tens of KB** (`make identity-e2e` measures ~62 KB for a running copy) — the post-quantum signatures and delegate certificates dominate. That is **over every common header limit** (Apache refuses one header line over 8190 bytes, nginx over 8 KB, Node 16 KB in total), and a signed request (D-062) covers the header, so the body fallback cannot carry a signed presentation. **Send the bundle once and name it by digest** — next section. The full-bundle header still works for local tests. |
| **Streaming-safe** | the header is set once, before the body streams; checking a passport never needs the body, checking a signed request does (below) |

The middleware reads exactly this (`ainraGate` / `checkRequest`), in `x-ainra-passport`. A header that is there is the
presentation, whatever it says; only without one do the Node and Python gates look in the body field `ainra_passport`.
Gate a path in ~5 lines:

```ts
import { ainraGate, Verifier } from "@ainra/middleware";
const verifier = Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh)!;
app.use("/agent", ainraGate(verifier));   // every /agent request must carry a valid passport, or 403 fail-closed
```

## Send once, name by digest (M36, D-065)

The part of a bundle that holds for the credential's lifetime is sent **once**; every request after that names it.

1. `POST /.well-known/ainra-presentation` with the full bundle (JSON body, a fresh proof of possession included).
   The gate verifies it **in full** and keeps it only if it is VALID, answering `201 {"ref": "sha-256=:…:"}`. A bundle
   with a member that has no canonical form, such as a fraction, has no digest and is refused as `schema_violation`.
2. Each request carries three small things: `x-ainra-passport: <that ref>`, `x-ainra-pop: <base64url JSON of a
   fresh proof of possession>`, and the RFC 9421 `signature-input` / `signature` (which cover `x-ainra-passport`,
   so the signature binds the digest, and a SHA-256 digest names exactly one bundle).
3. The gate puts the bundle back together and runs every check it always ran — at the current time, on every
   request. A gate that does not hold the named bundle (never sent, evicted, expired) answers **428**
   `presentation_unknown` with `link: </.well-known/ainra-presentation>; rel="ainra-prime"`: send it again, retry.

The signature covers the digest of the request's body, or shows that there was none. So a gate must see the raw body,
and refuses a signed request (`schema_violation`) when it cannot tell whether there is one. `ainraGate` in Node takes
the bytes from `req.rawBody`; over HTTP/2, where a request need not announce a body, read it before the gate (D-134).
The Python and edge gates read it themselves.

What is signed is the method, the host, the path with its query, the passport header, the time and the body. Nothing
else is. Somebody on the way can change any other header, a cookie or a content type for example, and the request still
passes. So decide by what is signed, and put what matters in the path or the body.

Measured by `make identity-e2e`: **10.7 KiB of headers per request, the largest line 6.0 KiB**, on a server left at
Node's default limits — which refuses the full-bundle header with **431**. The digest is over the bundle's canonical
JSON without the proof of possession (`presentationRef` in `@ainra/sdk`), so it is the same from request to request.
What caching does not change: a copy that keeps naming a bundle it sent before a revocation is judged exactly as if it
re-sent that bundle in full — by the verifier's status-freshness policy (default F2, ≤ 5 min; F1 / currency ≤ 30 s).

## Next to other signatures (D-070)

`signature-input` and `signature` are dictionaries: one request can carry a signature agent's signature (the Web Bot
Auth profile, label `sig1` by convention) and the running copy's (`ainra`) side by side. Every AINRA gate reads the
`ainra` member only and leaves the rest to their own verifiers. A field sent on several lines is one field. The
fields must split cleanly into members, with exactly one `ainra` member in each. A request signed only by someone else
is `presentation_unsigned`; two `ainra` members, or a field that does not split, is `presentation_sig_invalid`.
`signPresentation` appends to another signer's fields and never overwrites them. How to run both:
[SIGNATURE-AGENTS.md](SIGNATURE-AGENTS.md).

A running copy can also present as a standard IETF WIMSE workload. It carries a Workload Identity Token signed by its
passport's key, and signs the request with the WIMSE profile of RFC 9421. A WIMSE-only service accepts it, and an
AINRA-aware one also checks the passport and its revocation status: [WIMSE.md](WIMSE.md).

## The verdict event

Every surface emits the same event when it reports a verdict. Fields, in this fixed order:

```json
{"status":"valid","reason":null,"name":"ainra:registrar-07:acme:invoicing@4.2.1","number":"did:ainra:registrar-07:acme:invoicing","tier":"L3","freshness_age_s":1}
```

| Field | Type | Meaning |
|---|---|---|
| `status` | `"valid"` \| `"invalid"` | the verdict |
| `reason` | named reason \| `null` | one of the 22 frozen reasons (see [`reasons.json`](reasons.json); `denied_by_policy` only from a gate with its own policy, D-100); `null` when valid |
| `instance_iid` | string \| `null` | ADR-019 — the running copy's opaque instance id; `null` when a passport was presented directly |
| `instance_exp` | number \| `null` | ADR-019 — when that copy's credential expires. An operator watching these sees short numbers; a long one is a finding |
| `name` | string \| `null` | the full **versioned credential** name (`…@version`) |
| `number` | string \| `null` | the **AINRA Number**, the version-less DID `did:ainra:reg:op:lineage`. It stays through renewals and new versions, and changes when the agent moves to another registrar or gets a new owner (D-102, D-103) |
| `tier` | `L0`…`L4` \| `null` | accreditation level (never a score) |
| `freshness_age_s` | integer \| `null` | age of the revocation info: `now − status_issued_at`, seconds |

`null` fields appear when the bundle can't be decoded (e.g. `schema_violation`) — the event is always well-formed.

### Where it's emitted

- **Middleware** — response header `x-ainra-verdict` on every request (allow and deny), and `req.ainra.event`.
- **MCP** — the `ainra_verify` tool returns `event`.
- **CLI** — `ainra events <registry.json>` prints one event line per record.

### Proven identical

`make presentation-diff` seeds a real registry and asserts the CLI (Rust), the middleware, and the MCP server
serialize every record's event **byte-for-byte identically**:

```
$ make presentation-diff
✓ one verdict-event shape: CLI ≡ SDK byte-identical over 13 records; middleware ≡ MCP ≡ SDK confirmed.
```


## The instance envelope (ADR-019 / D-047)

A running copy presents its passport bundle **plus** an `instance` object. Absent on a plain passport
presentation, so every pre-M28 bundle is byte-unchanged and still verifies.

```json
{
  "claims": "…", "issuer_sig": {…}, "…": "…the passport bundle, unchanged…",
  "audience": "https://api.example",
  "instance": {
    "sub": "ainra:registrar-07:acme:billing@1.0.0",
    "iid": "i-0f3a2b71",
    "ikey": { "ed25519": "…", "mldsa65": "…" },
    "nbf": 1776729600, "exp": 1776730500,
    "capabilities": ["read:invoices"],
    "aud": "https://api.example",
    "passport_leaf": "…",
    "sig": { "ed25519": "…", "mldsa65": "…" },
    "pop": { "aud": "https://api.example", "nonce": "…", "ts": 1776729600, "sig": {…} }
  }
}
```

**`audience` is not the presenter's to set.** It is on the wire so the conformance corpus can pin audience
cases deterministically — exactly as `now` and `revoked_delegates` are — and the GA `Verifier` **never reads
it**: `decodePresentation` takes the audience as an argument, and the verifier passes its own, which is a
constructor parameter defaulting to the empty string. A service that has not said who it is cannot be the
intended recipient of anything, so the default refuses every instance credential.

**The members a gate never reads.** `now`, `audience`, `freshness`, `revoked_delegates` and `mandate_revocations` are
the verifier's own to choose (D-068, D-133). A presenter may leave them out; whatever it writes there, of any type,
changes nothing. A test vector carries them because it has to say which clock and policy it was made for. Any other
member of the wrong type is `schema_violation`, and a member nobody defined is ignored in this envelope and refused
inside the claims. Half a surrogate pair is not text, in a name either, and claims nest 127 levels at most, their own
object counted.

**Verify order.** The nine passport steps run first, unchanged; the instance rung is step 10. That ordering is
what makes revoking a passport kill every live copy under it *and* report `revoked` rather than an
instance-layer reason — the lineage failed, not the container, and the reason must send a debugging integrator
to the right place.

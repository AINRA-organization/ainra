<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# ainra, the Python verifier

With this package you check the passport of an AI agent in Python. The passports come from [AINRA](https://ainra.org/), which
today is a test network. The check runs offline on your own machine and reports nothing to anyone. If it can't be completed,
the answer is no.

We wrote this verifier from the AINRA specification (`docs/AINRA_I_The_Standard.md`,
`docs/AINRA_Master_Technical_Specification_v1.md`) and the CC0 conformance vectors, and didn't translate it from our Rust or
TypeScript code. On every vector the three give the same verdict *and* the same reason (`make diff`). The Node reference CLI
is compared with them only on the canonical encoding.

It helps to have another implementation. If a program that was written from the text alone gave a different answer, either the
text would be unclear or one of the programs would be wrong. So far they agree on every passport, delta and directory vector.

## Install

```
pip install ainra                  # from PyPI
pip install -e packages/sdk-py     # or editable, from a checkout
```

We publish to PyPI by **trusted publishing**, so there is no API token that somebody could steal. Each release has PEP 740
attestations that name the GitHub Actions workflow it was built by, and you can check them before you use the package.

Requires Python ≥ 3.10 and `cryptography` ≥ 48, which ships Ed25519 and ML-DSA-65. The floor is measured: 46 has
no ML-DSA module, and 47's wheels refuse ML-DSA-65. SLH-DSA-SHA2-128s, SHA-256, and zlib need no
extra dependency (see below).

## Quickstart

```python
import json
from ainra import Verifier

S = "kits/verifier/sample-artifacts/"
load = lambda f: json.load(open(S + f))
directory, roots, now = load("directory.json"), load("roots.json"), load("meta.json")["now"]

# 1) Build a verifier from a directory that verifies against both ceremony roots (None if it does not).
verifier = Verifier.from_directory(directory, roots["root_ed25519"], roots["root_slh"])

# 2) Verify a bundle. The caller supplies `now`; there is no I/O.
verdict = verifier.verify(load("bundle-valid.json"), now)
print("valid :", verdict.valid, "| reason:", verdict.reason)
print("event :", json.dumps(verdict.event()))

# 3) A revoked lineage fails closed with a named reason.
rv = verifier.verify(load("bundle-revoked.json"), now)
print("revoked ->", rv.valid, "| reason:", rv.reason)

# 4) The verifier owns the clock and the status. An hour later the same bundle is stale; and a status list the
#    registrar did not sign is no status, so a revoked passport cannot bring its own all-clear.
print("an hour later ->", verifier.verify(load("bundle-valid.json"), now + 3600).reason)
forged = dict(load("bundle-revoked.json"), status_list=load("bundle-valid.json")["status_list"], status_issued_at=now)
print("forged status ->", verifier.verify(forged, now).reason)
```

Real output (run from the repo root):

```
valid : True | reason: None
event : {"status": "valid", "reason": null, "name": "ainra:registrar-07:acme:invoicing@1.0.0", "number": "did:ainra:registrar-07:acme:invoicing", "tier": "L3", "freshness_age_s": 1}
revoked -> False | reason: revoked
an hour later -> stale_status
forged status -> stale_status
```

All AINRA programs write the verdict in this form (`docs/PRESENTATION.md`): `status`, `reason`, `name`, `number` (the
version-less AINRA Number, which stays the same through renewals and new versions and changes after a move to another
registrar or a change of owner), `tier`, `freshness_age_s`.

## Put a gate in front of a route

This works with any ASGI app, for example Starlette, FastAPI or Quart. A request without a valid passport gets a **403**, and
`x-ainra-reason` says why. When a request is allowed, the response has the verdict in `x-ainra-verdict`.

```python
from ainra import Verifier, ainra_gate

verifier = Verifier.from_directory(directory, root_ed25519, root_slh)  # None if not authentic
app.add_middleware(ainra_gate(verifier))   # or: AinraGate(app, verifier)
```

The gate reads the bundle from the `x-ainra-passport` header (base64url of canonical JSON, or raw JSON for local tests). If
the header is missing, it looks at the field `ainra_passport` in a JSON body. With the header it doesn't need the body to
check a passport, so you can stream.

## What it verifies

There are nine steps, and a tenth when a running copy shows its credential. The first step that fails gives the reason. The
reasons are in `docs/reasons.json` in the repository, and `make reasons-check` fails the build if that list differs from
`ainra.reasons.ALL`. The verifier never returns `denied_by_policy`, because only a gate with its own policy does.

- The AINRA name is written the way the rules require.
- The JSON is canonical: sorted keys, no spaces, no floats, no non-ASCII keys and no integers beyond 2⁵³. Base64url is read
  strictly too (D-029).
- Both signatures are right, **Ed25519 and ML-DSA-65**. Otherwise you get `alg_downgrade` or `sig_invalid`.
- The passport is valid now. `nbf` is included and `exp` isn't, and there is no allowance for clocks that run differently.
- Permissions stay under their ceiling, and in a delegation chain they only get smaller.
- The status list is fresh enough for the class you chose: F1 is 30 s, F2 is 5 min and F3 is 24 h.
- The passport is in its registrar's own log (RFC 6962). The checkpoint names that log, and it is signed with the registrar's
  log key (**SLH-DSA-SHA2-128s**) or by a delegate that this key certified for checkpoints and that is still valid and not
  revoked.
- Status deltas and fresh heads are signed, and both root keys have signed the directory.

`.verify` never raises. If something goes wrong, the answer is no.

## Never go back to an older directory

The two root keys signed every old directory too, so its signatures are still right when somebody replays it. If you refresh
the directory, keep a `DirectoryHolder`. It remembers the highest epoch it accepted and refuses anything older
(`refusal: "rollback"`). It also refuses a forged directory with a higher epoch, and keeps its floor where it was.

```python
from ainra.directory import DirectoryHolder
holder = DirectoryHolder(root_ed25519, root_slh, min_epoch=saved_floor)
v = holder.verifier(fetched_directory)   # a Verifier, or {"ok": False, "refusal": ...}
save_floor(holder.floor)                 # persisting it across restarts is yours to do
```

## Currency mode

A status list is a signed snapshot. By default a real one from before a revocation keeps working until it is older than your
freshness class. `Verifier.from_directory(..., currency=True)` is
stricter. Every bundle must have the registrar's fresh head, at most 30 s old (F1) and made for exactly this list, and the
verifier refuses a head that is older than one it has seen. So once it has seen the revocation, the old list no longer works.
`@ainra/sdk` and the edge gate follow the same rule and are tested on the same vectors (`vectors/v1-currency`). Keep one
verifier per process, because it has to remember. If it never sees a newer head, it can't know there is one, and then the 30 s
are the limit.

## Where the cryptography comes from (D-041)

We wrote the **logic** of this verifier separately from the Rust and TypeScript ones. The **signature schemes** come
from OpenSSL, most of them through `cryptography`, because writing our own would be less safe:

| Primitive | Sizes (confirmed) | Source |
|---|---|---|
| Ed25519 | 32 B key / 64 B sig | `cryptography` (pyca, wraps OpenSSL 3.5+) |
| ML-DSA-65 (FIPS 204) | 1952 B key / 3309 B sig | `cryptography` (pyca / OpenSSL 3.5+) |
| SLH-DSA-SHA2-128s (FIPS 205) | 32 B key / 7856 B sig | OpenSSL `libcrypto` via `ctypes` (EVP raw-public-key verify), only for this scheme |
| SHA-256 (RFC 6962 prefixes) | | Python stdlib `hashlib` |

So when `make diff` compares the implementations, it tests the logic and doesn't test these libraries. `cryptography` 49 has no
SLH-DSA yet, and that is why we call OpenSSL directly for it. If your OpenSSL can't verify SLH-DSA, the check returns `False`.

## How we compare the implementations

`make diff` (or `node tools/diff-harness/run.mjs`) runs this verifier over the whole corpus and compares each answer with the one
the Rust core gave. These are some of the lines it prints:

```
(A) verdict diff  core↔sdk : 1221/1221 agree
(B) canon 3-way  core↔sdk↔P0 : 10/10 byte-identical
(C) canon reject core↔sdk : 4/4 both refuse
(D) delta diff   core↔sdk : 17/17 agree
(E) directory diff core↔sdk : 9/9 agree
(F) verdict diff  core↔py : 1221/1221 agree
(F) delta diff   core↔py : 17/17 agree
(F) directory diff core↔py : 9/9 agree

DIFF OK: all implementations agree (core ↔ sdk ↔ P0 ↔ py)
```

## Replaying the test vectors is a different import

`ainra.conformance` holds the corpus runners (`run_vector`, `run_gate_vector`, `run_link_vector`, …). `run_vector`
believes the clock, the class and the status list inside the vector, so never use it to decide whether to trust somebody. Use
`Verifier` for that (D-075).
Since 0.7.0 the package root no longer exports the fixture-semantics `verify` (0.6.0 kept it, for compatibility).

## Tests

```
cd packages/sdk-py && PYTHONPATH=. python3 -m unittest discover -s tests
```

The tests run the whole corpus, and every reason comes up in it at least once. They also cover the `Verifier`, the ASGI gate
and the strict reading of base64url and JSON. They don't use the network.

## License

Apache-2.0 OR MIT (dual). The conformance vectors are CC0 (`vectors/LICENSE`).

## Build the verifier from the directory

```python
v = Verifier.from_directory(directory, roots["root_ed25519"], roots["root_slh"],
                            audience="https://api.example", freshness="F2")
```

`from_directory` checks the directory against both root keys. From it the verifier learns each registrar's **status key** and
**status URI**, so it can tell a real status list from a forged one (D-020). It also learns from which **point in its log** a
registrar is no longer trusted (D-044).

The plain `Verifier(anchors, …)` constructor is for anchors you pin yourself. Since 0.5.0 it **fails closed**
(D-075): give each registrar's anchor its `status_ed25519`, `status_mldsa65` and `status_uri` and revocations are
authenticated as above; leave them out and every passport is `stale_status`. Through 0.4.x it silently believed the
bundle's status list in that case. In a conformance vector the status isn't signed, so
to replay one you write `Verifier(vec["anchors"], unauthenticated_status=True)`. Never use that to decide who gets in.

## Verify a running copy (ADR-019)

Same call; supply **your** audience when you build the verifier:

```python
v = Verifier.from_directory(directory, roots["root_ed25519"], roots["root_slh"],
                            audience="https://api.example")   # never taken from the bundle
v.verify(bundle, now)     # the instance layer is checked automatically when present
```

If you leave the audience empty, every instance credential is refused.

The operator makes these credentials and passes in a function that signs, so this package never sees a key:
`mint_instance_credential`, `prove_instance_possession` (see "Be the agent" below).

## Signed requests and send-once (D-062, D-065)

`AinraGate` matches `@ainra/middleware`. Every option is off by default, so existing integrations behave as before:

```python
from ainra import AinraGate, PresentationStore
app = AinraGate(app, verifier, require_signature=True, seen_nonce=cache.seen, store=PresentationStore())
```

- `require_signature=True`: the request must be signed by the running copy's instance key (RFC 9421). Otherwise it
  is refused as `presentation_unsigned`, `presentation_sig_invalid`, `presentation_stale` or
  `presentation_replayed`. What is signed is the method, the host, the path with its query, the passport header, the
  time and the body. Other headers are not, so do not decide by a cookie that came with the request.
- `max_body=` (1 MiB): the longest body the gate reads, to look for a passport that is not in the header and for a
  signed request. A longer one is refused with 413. `max_prime=` (256 KiB) is the same for a bundle sent once.
- `store=`: a running copy `POST`s its bundle once to `/.well-known/ainra-presentation` (`201 {"ref"}`) and names it
  by digest after that. A digest the gate doesn't hold is `428 presentation_unknown`.
- The request-signature profile is the one `ainra-core` generates `vectors/v1-presentation` from, and this package
  agrees with it on every vector (`make diff`).

## Answers that stay open (D-128)

A gate decides when a request arrives. With `streams`, an answer still being sent is cut when its agent is switched off:

```python
from ainra import AinraGate, Streams

def newest(uri):                       # a plain function runs in a thread, so it may block; async works too
    return json.load(urllib.request.urlopen("https://registrar.example/status-list", timeout=5))

app = AinraGate(app, verifier, streams=Streams(newest, every=10))
```

- Your app is cancelled and `StreamCut` leaves the gate, so the server drops the connection. Half an answer can't pass
  for a whole one. Checked with uvicorn and hypercorn. An answer that had not begun gets a normal 403.
- It is cut within about `every`, plus a second and the time your source takes. If the source is down, silent or lying,
  the answer goes on only until the last list the registrar really signed is too old for the verifier's `freshness`.
- Each look is a full check, about 3 ms.
- `AinraLinkGate` takes `streams=Streams(every=10)` and asks its own `source` again.

**A WebSocket handshake is a request** (D-129). Both gates check it like any other, refuse it before your app sees it,
and with `streams` close an open socket with code 1008. Releases up to 0.10.2 passed WebSockets on without a check.
Send the bundle ahead (send-once, above) and name it in the handshake. With the whole passport in the header, uvicorn
0.54 timed out before the app was asked.

**Settings are read once, when the verifier or the gate is made.** `require_signature` is `True` or `False`, a limit is
a whole number, and a deny entry is a registrar id, a lineage or an exact name. A wrong one raises a `ValueError` that
names it, what was given and what is taken. So does a name in `policy` that it does not know. `verify` takes the time in
seconds, as a number, and refuses `nan`.

## Be the agent (D-071)

An agent written in Python can make the whole journey with this package. Keys stay with you: every function that
signs takes a callback, `bytes -> {"ed25519": <b64url>, "mldsa65": <b64url>}`.

```python
from ainra import mint_instance_credential, prove_instance_possession, sign_presentation, presentation_ref

# where the passport key lives (never in the container): a credential for one running copy
ic = mint_instance_credential(passport_claims_b64=bundle["claims"], instance_public=instance_public,
                              capabilities=["read:invoices"], audience="https://api.example",
                              now=now, iid="i-0f3a2b71", control_sign=passport_key_sign)

# inside the running copy: send the bundle once, then sign each request
pop = prove_instance_possession(audience="https://api.example", credential=ic, nonce=fresh(), now=now,
                                instance_sign=instance_key_sign)
full = {**bundle, "instance": {**ic, "pop": pop}}        # POST once to /.well-known/ainra-presentation
headers = [("x-ainra-passport", presentation_ref(full)), ("x-ainra-pop", b64url_json(pop))]
headers += sign_presentation(method="POST", authority="api.example", path="/orders", headers=headers, body=body,
                             keyid=ic["iid"], nonce=fresh(), created=now, instance_sign=instance_key_sign)
```

- `sign_presentation` returns the headers to set: `content-digest` when there is a body, `signature-input`,
  `signature`. It appends to another signer's fields (a signature agent's, D-070) and never overwrites them.
- A runnable agent, start to finish: [`examples/agent.py`](examples/agent.py). `make python-agent-e2e` runs it
  against the Node gate and the edge gate on the live network.
- `make sign-diff` tests that `ainra-core` and `@ainra/sdk` accept what this package signs.

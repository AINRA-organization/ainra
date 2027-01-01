<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Security Policy

AINRA is security-critical infrastructure: it is a **root of trust**. We treat it that way.

## Our posture
- **Fail closed, everywhere.** Any ambiguity, any error, any missing signature → reject. A verifier that returns
  `valid` on error, or crashes instead of rejecting, is a critical bug.
- **Both signatures or invalid · logged-before-valid** are load-bearing invariants, not options.
- **Adversarial review at every milestone.** Each milestone is put through a multi-agent attack→verify→synthesize
  review that tries to break its invariants; confirmed findings are fixed before the milestone is called done, and
  recorded in `docs/DECISIONS.md` (e.g. the M5 status-list revocation-bypass, the M6 threshold-downgrade, the M7
  reproducibility orphan-laundering, the M8 identical-registrar-keys). If you can defeat an invariant, we want it.

## Supported versions

The two newest minor lines receive security fixes, as patch releases of each: today **0.11.x** and **0.10.x**. Older
lines get none, and a fix that cannot be made without a rule change ships in the newest line only. A security fix is
released together with its post-mortem below and its entry in the [incident log](site/incidents.json), never ahead of
a fixed release. Every release, and how a change becomes one, is described in
[docs/CHANGE-PROPOSALS.md](docs/CHANGE-PROPOSALS.md) (D-114).

## What is in scope (high value)
- Making a **revoked** or **forged** passport verify `VALID` (a revocation bypass).
- Defeating **both-signatures-or-invalid** (an algorithm downgrade that verifies).
- Making an **unlogged** credential verify (breaking logged-before-valid).
- Getting an equivocating **fork** past the witness quorum, or lowering the relying party's threshold `k`.
- A **directory / mirror** that verifies while serving tampered or non-reproducible bytes.
- A **DoS** in the verify path (unbounded allocation, an uncatchable crash) reachable pre-authentication.
- Any **telemetry / phone-home** in `ainra-core` or a shipped SDK (that is a privacy defect, N7).

## What is out of scope (known, documented)
- The **local-by-default dev daemons** (`registrar-box`, `witnessd`, …) bind `127.0.0.1`, carry no auth, and use
  permissive CORS. Transport security (TLS), authn/z, and rate-limiting are **deployment** concerns (reverse proxy),
  documented as such in the kit READMEs and `docs/STATUS.md`. A "no auth on the local daemon" report is not a finding.
- The **external DoD events** (recorded ceremony, ≥3 external verifiers, 14-day/3-region soak) are pending real-world
  events, honestly tracked in `docs/DOD.md` — not vulnerabilities.

## Reporting a vulnerability

**Do not open a public issue.** Use the repository's **private security advisory** channel — it needs no email
address on either side, which matches our no-PII stance (D-036: the root collects no personal data, and that
includes yours):

> **[Report a vulnerability privately](https://github.com/AINRA-organization/ainra/security/advisories/new)**
> (repository → Security → Advisories → *Report a vulnerability*)

If you cannot use GitHub, write to **info@ainra.org** with "security" in the subject and nothing sensitive in the
first message. We will reply and move the report somewhere private.

Include:
- a description and the impact,
- a concrete reproduction — the exact bundle / directory / input, or a failing `make` invocation. **A failing
  conformance vector is the ideal report**: we can add it to the corpus verbatim and it becomes a permanent test,
- your assessment of severity.

### What we promise, honestly

We are **pre-institution**: an operator-run project, not yet a staffed foundation. So the commitment is what one
maintainer can actually keep, not a corporate SLA:

| | Commitment |
|---|---|
| Acknowledgement | within **5 business days** — if you hear nothing by then, the channel failed; open a *non-exploit* public issue saying only "unacknowledged advisory, please check" |
| Triage verdict | within **14 days** of acknowledgement (confirmed / not-a-finding / needs-more-info) |
| Fix + disclosure | coordinated with you; we do not sit on confirmed exploitable findings |
| Credit | you are credited unless you prefer anonymity |

After the genesis ceremony this becomes a custodian/board responsibility with a real response body; this table is
updated then, not before (see `GOVERNANCE.md`).

### What a fix looks like here (the promise that matters)

Every fixed security bug in this project has received the same treatment, and yours will too:

1. **A pinning vector.** The bug becomes a permanent entry in the CC0 conformance corpus, so all four
   implementations are tested against it forever and no future refactor can silently reintroduce it.
2. **A public post-mortem.** The finding, the root cause, and the fix are written into `docs/DECISIONS.md` as a
   numbered decision, and into `CHANGELOG.md` under the release that fixed it — by name, in the open.
3. **No quiet patches.** We publicly own fixed security bugs; hiding them would be the opposite of a trust root.
4. **An entry in the public incident log.** [`site/incidents.json`](site/incidents.json), served at
   `/incidents.json`, lists every incident with its class and dates, under the deadlines in
   [`deploy/runbooks/root-incident.md`](deploy/runbooks/root-incident.md). `make incident-check` refuses a
   post-mortem in this file that has no entry there.

The historical examples in "Our posture" above are exactly that record: each one is a vector in the corpus and a
decision in the log. That is the standard your report will be held to — and the reason a good report here is
permanent, not just patched.

## Post-mortem: the Python gates did not check WebSockets (INC-2026-016, D-129, fixed in 0.11.0 and 0.10.3)

**What was wrong.** `AinraGate` and `AinraLinkGate` in the PyPI package `ainra` looked only at HTTP requests. A server
hands an app its WebSocket connections separately, and the gates passed those on without looking for a passport. Every
release up to 0.10.2 does this.

**What it allowed.** Where an app serves WebSockets behind one of these gates, anybody could open one: no passport, a
revoked one or a forged one. HTTP routes in the same app were always checked. The Node middleware never sees WebSocket
upgrades, and its README now says to check them in the `upgrade` handler. The edge gate always checked them.

**How it was found.** By us, on 21 December 2026, while teaching the gates to cut an answer that is still open when its
agent is switched off. The gate checked `scope["type"] != "http"` and passed the rest on, which is right for a server's
start and stop messages and wrong for a connection. Nothing in our tests opened a WebSocket.

**The fix.** A WebSocket handshake is checked as a request is, and refused before the app sees it (D-129). A kind of
connection the gate does not know raises an error instead of passing. Eight tests hold it, and each failed before.

**What you should do.** Upgrade the Python package `ainra` to 0.11.0, or to 0.10.3 if you stay on the 0.10 line
(advisory [GHSA-gm4f-6wr8-6m9x](https://github.com/AINRA-organization/ainra/security/advisories/GHSA-gm4f-6wr8-6m9x)).
Until you have, check a passport yourself on every WebSocket route, or do not serve WebSockets behind these gates. After
you upgrade, a WebSocket client that sends no passport will be refused.

## Post-mortem: a Python gate accepted a delegation chain without its passports (INC-2026-017, D-131, fixed in 0.11.0 and 0.10.3)

**What was wrong.** When one agent acts for another, a registrar can bind its chains: the directory then says that each
delegator must show its own passport (D-113). The Python package `ainra`, from 0.10.0 to 0.10.2, dropped that field
while reading the signed directory, so a gate built from one never applied the rule.

**What it allowed.** Such a gate accepted a chain that arrived without its delegators' passports, so it could not see
that a delegator had expired or did not match. It also refused honest chains that did carry them. Nobody could forge a
passport this way: the passport shown was still checked in full. The one published directory with the field is our test
network's, where `registrar-07` binds its chains from leaf 7 on. The Rust core, `@ainra/sdk` and `@ainra/edge` read the
field correctly.

**How it was found.** By us, on 21 December 2026, reading the same function for another change. The rule had test
vectors and Python passed them, but those vectors write the trust list out by hand. None reached the rule through a
signed directory, which is how a gate gets it.

**The fix.** The field is carried, and three new vectors put the question to every gate through a signed directory
(D-131). Another test reads the core's own list of directory fields and fails if Python drops one.

**What you should do.** Upgrade the Python package `ainra` to 0.11.0, or to 0.10.3 if you stay on the 0.10 line
(advisory [GHSA-578x-wjmp-pcg9](https://github.com/AINRA-organization/ainra/security/advisories/GHSA-578x-wjmp-pcg9)).
Until you have, know that a Python gate does not ask a delegation chain for its delegators' passports; the Node and edge
gates do.

## Post-mortem: the gates did not agree about malformed records (INC-2026-018, D-133, fixed in 0.11.0 and 0.10.3)

**What was wrong.** A passport and what travels with it are records with named members. When a member was written in the
wrong form, our three gates did not always give one answer. The Rust engine, in `@ainra/edge`, read an object written as
a plain list of its values as if it were the object, and took a switch-off list cut short before its end for a whole
one. `@ainra/sdk` read a checkpoint signature of an unknown kind as one it knew. The Python package `ainra` accepted
mandates it could not read, or whose parents did not line up. Both SDKs let a running copy's name be longer than the
limit, because they counted letters where the engine counts bytes, and read claims nested deeper than the engine reads.
`@ainra/sdk` took half of a two-part character for text. This holds for every release up to 0.10.2.

The copy of `@ainra/sdk` that our site and the example `verify-in-browser` hand to a browser was worse off. It was built
on 17 November and never again, so it lacked the fix for INC-2026-014, and it unpacked switch-off lists with a library
that neither stopped at the length a list declares nor looked at its checksum.

**What it allowed.** One gate could say yes to a record another refuses. It did not let anybody in who should not be:
the signatures, the log proof, the dates and the switch-off list were still checked in full. Only a registrar can sign a
passport or a list written that way, and only the holder of a passport a running copy's credential, which can do no more
than the passport does. We count it as serious because a published gate accepted what the standard says to refuse.

**How it was found.** By us, on 22 December 2026. Our own review found the first case, and we then wrote a tool that
puts every part of a signed passport in every wrong form and asks the three gates. Our vectors had not shown it, because
they hold only the forms their author thought of.

**The fix.** Each gate now reads the outside world through one table of what every member must be (D-133). The tool runs
with our other checks (`make shapes`): about 11,300 questions to the three gates and to the browser's copy, which is now
built and tested, as a browser runs it, with every change. They get one answer, but for the 39 we list with their
reasons: how a number may be spelled, how deep a list may nest, and one way to pack a list that no packer uses.
Seventeen new vectors carry the cases for other implementations.

**What you should do.** Upgrade every AINRA package you run to 0.11.0, or to 0.10.3 if you stay on the 0.10 line
(advisory [GHSA-7228-mhjc-p87j](https://github.com/AINRA-organization/ainra/security/advisories/GHSA-7228-mhjc-p87j)).
Nobody needs to be switched off for this. If you run two kinds of gate and compare their answers, a difference on a
malformed passport is this. If you serve a copy of `examples/verify-in-browser` yourself, take its new `ainra-sdk.js`
too.

## Post-mortem: one request header could stop a Node server (INC-2026-019, D-133, fixed in 0.11.0 and 0.10.3)

**What was wrong.** The Node gate, `@ainra/middleware`, reads the passport from a request header, as JSON in base64url.
The word `null` is correct JSON and no passport. The gate decoded such a header, refused it, and then wrote the event
that describes every decision; that code expected an object, and raised an exception. Anybody can send such a header,
without a passport. `ainraGate` and `checkRequest` do this in every release on npm up to 0.10.2. In `@ainra/sdk`,
`verifyWimseRequest` did the same for a WIMSE token whose header is `null`, or whose payload is `null` and signed by the
passport's own key, when a valid passport came with it. The edge and Python gates are not affected.

**What it allowed.** Nobody got in: the request was never passed on. A framework that catches exceptions, as Express
does, answered 500 where it should have answered 403. A plain Node server that does not catch them stopped, and one
request was enough.

**How it was found.** By us, on 22 December 2026, when we first sent badly written presentations to the gates' own doors
and not only to the verifiers behind them. We had fixed a fault of the same kind in the same place on 12 November
(INC-2026-011) and tested only for that one: names no header can hold.

**The fix.** What is not an object is refused by name before anything reads it, and the event can be written for what is
no presentation at all. `packages/middleware/test/doors.test.mjs` sends every kind of JSON to every door of the Node
gate. `make shapes` sends more than 400 badly written presentations to the gates' doors and expects one status and one
reason, but for the ones it lists.

**What you should do.** Upgrade `@ainra/middleware` and `@ainra/sdk` to 0.11.0, or to 0.10.3 if you stay on the 0.10
line (advisory
[GHSA-9c94-74hg-wpv6](https://github.com/AINRA-organization/ainra/security/advisories/GHSA-9c94-74hg-wpv6)). Until you
have, if your server is not built on a framework that catches exceptions, put a `try` around the gate and answer 403
when it raises.

## Post-mortem: a signed request was accepted with a body nobody signed (INC-2026-020, D-134, fixed in 0.11.0 and 0.10.3)

**What was wrong.** A running copy of an agent signs each request it sends. The signature covers a digest of the body,
or no digest when there is no body. So whoever checks it has to know whether a body came. Three of our packages could be
wrong about that:

- **`@ainra/middleware` 0.5.0 to 0.10.2**, `ainraGate` with `requireSignature`. Up to 0.7.0 the gate did not ask whether
  a request had a body it was not shown. From 0.8.0 on it looked for the headers that announce one, and a body can come
  without them. HTTP/2 does not demand them, whether Node serves it or a package such as `spdy`. And a Node from before
  the fix of CVE-2026-58044 drops every header field past the thousandth, so that many empty ones hide the announcement
  over HTTP/1.1 (Node 20, 22 before 22.23.2, 24 before 24.18.1 and 26 before 26.5.1).
- **`@ainra/edge` 0.7.0 to 0.10.2**, where the runtime hands an app the body of a `GET` or `HEAD`, as `workerd` does,
  the runtime of many edge workers. The gate did not look at the body of those two methods. Deno and Bun drop such a
  body before anybody can read it.
- **`@ainra/sdk` 0.5.0 to 0.10.2.** `verifyPresentation`, and `checkRequest` in the middleware that calls it, believed a
  caller who passed no body, also when the headers announced one. They took a body in the form `fetch` gives it, an
  `ArrayBuffer`, for no body, and so did `signPresentation`. `verifyWimseRequest`, for requests signed in the form of
  the IETF's WIMSE drafts, compared the digest with the body only when it was given a body that was not empty.

**What it allowed.** Somebody who can change a request between the agent and the service, at a proxy for example, could
add a body to a request the agent had signed without one, and it passed as signed. With `verifyWimseRequest` they could
cut a signed body out. Where both sides held the body as an `ArrayBuffer`, it was not signed at all and could be
anything. Otherwise a body that was changed was refused. The passport, the method, the address and the time could not be
changed. Other headers, a cookie for one, are not part of the signature, with this fault or without it, so do not decide
by them.

**What was not affected.** The Node gate since 0.8.0 over HTTP/1.1 on a current Node: there a request always says that
it has a body, and the gate refuses one it was not shown. The Python gate, which reads the body itself: we asked it on
uvicorn, with both of its parsers, and on hypercorn over HTTP/2.

**How it was found.** By us, on 22 December 2026: `verifyWimseRequest` by reading it beside the newest version of the
draft it follows, and the rest when we asked the same of real servers, the last of it by a second reader whose task was
to break the first fix. Our tests had not shown it. They gave the gates requests made by hand, and such a request says
what its author believes a server says. The test for the WIMSE function changed the body and never took it away.

**The fix.** Nobody guesses any more (D-134). The Node gate refuses a signed request when it can tell that there is a
body it was not shown. Any other it holds to what was signed: the first byte of a body nobody announced ends the
request, before the service can read it. The edge gate looks at every body, whatever the method. The functions in
`@ainra/sdk` read a body in any form that is still its bytes, on both sides, and refuse a request that says it has one
when they were given none. `make shapes` asks the three gates about six methods with a body added, changed, cut short
and taken away, and the tests ask Node's own servers and `workerd`. `verifyWimseRequest` also took some tokens that an
ordinary JOSE library refuses: one with a critical parameter it does not know, one that is not valid yet, one that is no
UTF-8. Only the passport's own key could have signed those. `make wimse-check` now puts 281 odd requests to our verifier
and to an independent one. What theirs refuses, ours must refuse; 0.10.2 fails 22 of them.

**What you should do.** Upgrade `@ainra/middleware`, `@ainra/edge` and `@ainra/sdk` to 0.11.0, or to 0.10.3 if you stay
on the 0.10 line (advisory
[GHSA-25qq-rwpx-c86c](https://github.com/AINRA-organization/ainra/security/advisories/GHSA-25qq-rwpx-c86c)). Until you
have:

- On a Node server with `requireSignature`, read the whole body yourself before the gate and put its bytes in
  `req.rawBody`. A body parser is not enough: it trusts the same headers.
- At an edge gate on `workerd`, refuse a `GET` or `HEAD` that has a body before the gate sees it, or never read one.
- If you call `checkRequest` or `verifyPresentation`, pass the raw body on as a `Uint8Array`, and refuse a request that
  announces a body you do not have. If you call `signPresentation`, give it a `Uint8Array` too.
- If you call `verifyWimseRequest`, pass the raw body on as `req.body`. Compare it with `Content-Digest` yourself, also
  when there is no body, and refuse a request that has a body and no `Content-Digest`.

## Post-mortem: one request could hold up a server (INC-2026-021, D-139, fixed in 0.11.0 and 0.10.3)

**What was wrong.** Three of our packages did work for a request without a limit.

- **`@ainra/sdk` 0.5.0 to 0.10.2** trimmed the parts of the two signature headers with a pattern whose time grows with
  the square of a run of blanks. 180,000 blanks held a Node server for 22 seconds, and everybody else waited. The Node
  gate with `requireSignature` and `verifyWimseRequest` use it. It takes a valid passport, or a request signed by
  somebody who has one, and a server that accepts headers far longer than Node's default of 16 KB.
- **The Python package `ainra`, 0.4.0 to 0.10.2,** read the whole body of a request into memory before it had checked
  anybody: to look for a passport that was not in the header, for a signed request, and for a bundle sent once. 150 MB
  from a stranger took about 300 MB.
- **`@ainra/edge` 0.8.0 to 0.10.2 on Node:** a body over the limit that did not say its length got no answer at all,
  where the gate promises 413. Deno, Bun and `workerd` answered. Version 0.7.0 had no limit yet, on any of them.

**What it allowed.** Nobody got in. A server could be kept busy, or filled, by one client.

**How it was found.** By us, on 22 December 2026, in a review in which five readers had different tasks, and one of them
was to stop or fill a server.

**The fix.** The blanks are trimmed in one pass. The Python gate refuses a body longer than `max_body` (1 MiB) or, for a
bundle sent once, `max_prime` (256 KiB) with 413, by its announced length or as soon as it is too long. The edge gate no
longer waits for a stream that nobody ends. Each has a test that fails on 0.10.2 (D-139).

**What you should do.** Upgrade `@ainra/sdk`, `@ainra/middleware`, `@ainra/edge` and the Python package `ainra` to
0.11.0, or to 0.10.3 if you stay on the 0.10 line (advisory
[GHSA-7xvp-3g24-32rj](https://github.com/AINRA-organization/ainra/security/advisories/GHSA-7xvp-3g24-32rj)). Until you
have, leave Node's header limit as it is, or set it only as high as you need, and put a limit on the size of a body in
front of a Python gate, in the proxy for example.

## Post-mortem: our registrar tools made passport keys that anybody could compute (INC-2026-022, D-142, fixed in 0.11.0 and 0.10.3)

**What was wrong.** A passport names a key, and an agent shows that a request is its own by signing it with that key.
When an agent brings no key, our tools make one. Two of them made it from a generator started with public facts:

- **`ainra issue`**, in the command we offer on each release page, started it with the lineage's name. Every passport
  for a lineage called `assistant` got the same key, at every registrar.
- **`ainra renew`** started it with the passport's name and the time of the renewal, and both stand in the new passport.
  It did so also for an agent that had brought a key of its own.
- **`registrar-box`**, our registrar service, started it with the registrar's id whenever its clock was pinned, also for
  a registrar with keys of its own. A pinned clock is meant for drills, but our public TEST network ran on one until
  23 November 2026.

The command does this in every version from 0.2.0 to 0.10.2. `registrar-box` did it on every clock up to 0.4.1, and on a
pinned one up to 0.10.2.

**What it allowed.** Whoever had seen such a passport could compute its secret key and sign requests as that agent, also
at a gate that asks for signed requests. We tried it on a registrar with keys of its own: the published command made the
key we had computed, and a request signed with it passed the check. A passport is no secret, because the agent shows it
to every service. A gate that does not ask for signatures takes the passport alone, before and after this fix. The key
does not move a passport to another registrar: that takes the operator's signature too.

**Who is affected.**

- **Our own TEST network:** on 23 December 2026, 12 of the 16 passports in its published record had such a key. They
  were test passports under a test root and gave nobody access to anything.

  *Replaced that evening.* None of the 12 is valid any more. Six had been revoked before; the other six were revoked
  then, and `support-bot@1.1.0` with them, because a revocation takes every version of a lineage. Its own key was not
  affected. Each of the five lineages got one new passport, and two more were made for the delegation chain that
  `support-bot` acts under. All seven have keys from the operating system's randomness. The record has 23 passports
  now, 14 of them revoked.
- **Whoever runs a registrar with keys of its own** and issued or renewed with the command, or ran `registrar-box` on a
  pinned clock. We know of nobody but ourselves.
- **Whoever ran a registrar made by `ainra init` as a real one.** That command is for trying things out: the registrar's
  own keys follow from its id, or from the number given with `--seed`. Since 0.8.0 `registrar-box` was meant to refuse
  such keys on a real clock. It knew one form of the seed and `ainra init` writes another, so about every second id
  passed, `registrar-07` among them, and so did every number given with `--seed`. Everything such a registrar signed can
  be forged. We know of nobody who did this.
- **Not affected:** on a registrar with keys of its own, passports from `registrar-box` 0.5.0 or later on a real clock,
  and every key an agent brought, until the command, or `registrar-box` on a pinned clock, renewed its passport.

A registrar made by a `registrar-box` before 0.8.0 had keys that follow from its id as well, as we wrote in November
(D-104).

**How it was found.** By us, on 22 December 2026: the command while we repaired renewals, and `registrar-box`, with its
refusal, when a second reader checked that fix. In September we had taken this generator out of `registrar-box` for real
clocks, and had looked neither at the command nor at the pinned clock.

**The fix.** The commands take their randomness from the operating system, and stop if they cannot. `registrar-box`
repeats itself only in a drill whose registrar has keys that follow from its id as well, and on a real clock it runs
only on 32 bytes from the operating system. Four tests hold this and fail without the fix (D-142). By our runbook the
class is MEDIUM: a weakness on the secret side while no production key exists.

**What you should do.** Upgrade the `ainra` command and `registrar-box` to 0.11.0, or to 0.10.3 if you stay on the 0.10
line (advisory
[GHSA-cppm-63m7-mj4m](https://github.com/AINRA-organization/ainra/security/advisories/GHSA-cppm-63m7-mj4m)). Until you
have, issue with `registrar-box` on a real clock and not with the command. If passports of yours are affected, revoke
them and issue new ones. If you ran a registrar made by `ainra init` as a real one, make a new one: let `registrar-box`
make it in a new data directory. `ainra init` would give it the same keys again. Then have it accredited anew. For an
agent that signs its requests, always issue for the key it made itself, through `registrar-box`: a key that the
registrar makes, at issue or at a renewal, never reaches the agent. Keeping an agent's own key through a renewal comes
in a later release.

## Post-mortem: a passport from a log nobody watches was let in (INC-2026-023, D-145, fixed in 0.11.1 and 0.10.4)

**What was wrong.** A passport is valid only with a proof that it is in its registrar's log. The proof ends in a
checkpoint, a short statement the registrar signs: the name of the log, how many entries it has, and a digest over all
of them. Our verifiers checked the signature and the proof. They did not read the name. Every release before 0.11.1
does this, and on the 0.10 line every release before 0.10.4: the SDK, the Node, edge and Python gates, the `ainra`
command and `registrar-box`. Links, the receipts for a gate's decision log and a passport that moves to another
registrar were checked in the same way.

**What it allowed.** An accredited registrar could keep a second log beside its real one, under any name, and put
passports only there. Every gate let them in. The monitor, the witnesses and anybody else who watches a registrar's log
look for it by its name, so they had no way to see them. Where a registrar has signed two histories of one log at one
size, its own two signatures are a proof, and the root can stop it the same day. Under two names they were none, and the
root would have had to go through weeks of notices.

It allowed nobody else anything. The name is part of what the registrar signs, and a checkpoint whose name is changed
afterwards is refused. The one exception is a log head the root has pinned, where nobody asks for the signature, and
there it gained nothing, because the passport has to be in the pinned log. A registrar got no passport from this that it
could not have issued in the open. It got cover.

**Who is affected.** The services and the holders of a registrar whose log has another name than `ainra-log/` and the
registrar's id.

- **Services** that accept passports of such a registrar let in passports that nobody watching its log could see. A
  service cannot tell from outside whether a registrar it does not run keeps such a log.
- **Holders** of a passport that such a registrar kept there are refused from now on, whether the registrar meant to
  hide the passport or only called its one log something else.

Today there are two accredited registrars. We run both, on a test network, under a test root and with test keys, and
each keeps its one log under the right name. We know of no passport this refuses: all those in our published record are
in logs of the right name. A passport in its registrar's own log was never in question and keeps its answer.

**If you hold a passport.** You can look: `checkpoint.origin` in the bundle you present (`log_origin` in a registrar's
own record of it) must be `ainra-log/` and your registrar's id, which stands between `ainra:` and the next colon in
your passport's name. A passport in a log of any other name cannot be moved to another registrar, whose door asks the
same question first. It has to be issued again.

**How it was found.** By us, on 24 December 2026, when a second reader attacked another change, one that compares what
two gates wrote down about a registrar's log. That change put the entries together by the name the log gives itself,
and the reader asked who checks that name. No verifier did. The monitor and the root's own door compare it, both since
November, and a witness keeps what it has seen of a log under that name. All three verifiers left it out alike, and
none of our 1,489 test vectors asked, so they agreed.

**The fix.** A checkpoint proves something about a registrar only when it is of that registrar's own log,
`ainra-log/<registrar>`, compared to the byte. Anything else is `checkpoint_invalid` (D-145). The same holds for links
and receipts, and under a log head the root has pinned. 44 new vectors ask every implementation, among them a name that
differs by a capital, a blank or a path in front, and the honest passports that could be mistaken for a wrong one. The
verify path of the specification says it in one new sentence (`docs/AMENDMENTS.md`, 25 December 2026). By our runbook
the class is HIGH: a published verifier or gate accepted something it should refuse.

**What it does not fix.** A registrar can still sign a second history under its log's right name, and every gate still
lets a passport from it in. If it signed both histories at one size, the two signatures are a proof the root acts on the
same day. A registrar that keeps the sizes apart leaves no such proof, and the ordinary notices apply. Nothing in this
fix finds such a history. Only outside witnesses would, whose signatures a gate asks for, and those do not exist yet
(D-121).

**What you should do.** Upgrade every AINRA package you run, the `ainra` command and `registrar-box` to 0.11.1, or to
0.10.4 if you stay on the 0.10 line (advisory
[GHSA-v7mj-vv95-3vq9](https://github.com/AINRA-organization/ainra/security/advisories/GHSA-v7mj-vv95-3vq9)). Nothing in
your setup changes. If you wrote a verifier of your own, run the test vectors again. If you run a registrar with
software of your own, see that it signs its checkpoints as `ainra-log/` and your registrar id.

## Post-mortem: a gate's setting written as text switched a check off (INC-2026-024, D-148, fixed in 0.11.2 and 0.10.5)

**What was wrong.** `ainraGate` in `@ainra/middleware` has a setting, `requireSignature`. With it the gate asks that
each request is signed by the running copy of the agent, and it refuses a signed request whose body it was not shown,
because a signature made without a body says nothing about one (INC-2026-020). The gate asked about the setting in more
than one place. Where it asks for the signature, any value that counts as yes was enough. Where it refuses the body it
was not shown, the value had to be exactly `true`. Written as the text `"true"`, which is what a settings file or an
environment variable gives, or as `1`, the setting did the first and not the second.

The gates took their other settings as they came, too. A deny entry that can match no passport (`REGISTRAR-07`,
`ainra:registrar-07:acme`, one that ends in `*`) denied nobody. A limit that is no number (`maxBodyBytes: "1mb"` in
`@ainra/edge`, a store with `max: NaN`) limited nothing, and `createStore({ max: -1 })` in `@ainra/edge` never came back
from its first `put`. In the Python package `unauthenticated_status="false"`, a setting for test files, switched the
check of the status list off for a registrar whose status key the verifier did not have. The command `ainra
verify-request` passed over `--max-directory-age 3600s`, `--now tomorrow`, a deny entry of that kind and any flag it did
not know.

**What it allowed.** A request that an agent had signed without a body could be let in with a body that somebody else
sent behind it. We put such a request to the published packages over real HTTP:

| Version | `requireSignature: true` | `"true"` or `1` |
|---|---|---|
| 0.11.1 and 0.10.4 | refused | let in over HTTP/2, when a body parser stands in front of the gate and keeps no original of the body. Refused over HTTP/1.1 |
| 0.10.2 and 0.9.1 | refused over HTTP/1.1. Over HTTP/2 a body could pass with `true` as well (INC-2026-020, fixed in 0.11.0 and 0.10.3) | let in over HTTP/1.1 as well, with a body parser in front and without one |

**Who is affected.** A service that runs the Node gate with `requireSignature` written as anything else than `true`.
To use it, somebody has to hold a request that the agent signed without a body, while it is still fresh, and send it on
with a body of their own. Our documentation, our examples and the TypeScript types say `true`. Plain JavaScript takes
anything, and so does a value that is read from a file or from the environment and passed on as it is. We know nobody
who writes it so.

**How it was found.** By us, on 26 December 2026, when a second reader went through the next version and saw the two
questions side by side. Our tests and examples gave the gate `true` or left the setting out, and never anything else.

**The fix.** Every setting of a gate, a verifier and a store is read once, when it is made, and every later line reads
that copy (D-148). A yes or a no is exactly `true` or `false`. A limit is a whole number in its range. The freshness
class is `F1`, `F2` or `F3`. A deny entry is a registrar id, a lineage or an exact name, in lower case. Anything else
stops the start with a sentence that names the setting, what was given and what is taken: `ainraGate: requireSignature
must be true or false. "true" (text) was given.` A name the gate does not know stops the start too, in 0.11.2 and not in
the packages of 0.10.5. `ainra verify-request` reads its flags before any file, and a wrong one or one it does not know
stops it with exit 2. The tests ask real servers over HTTP/1.1 and HTTP/2. By our runbook the class is HIGH: a published
gate accepted something it should refuse.

**What it does not fix.** It checks what kind of thing a setting is. It cannot know what you meant, and
`requireSignature: false` is taken as written. A name that is not known still passes in the places we know:
`createDecisionLog`, `createDirectoryHolder`, `verifyPresentation`, `verifyWimseRequest`, the MCP tool `ainra_verify`,
the pilot's flags and the other commands of `ainra`. The packages of 0.10.5 check no names, apart from what Python
itself refuses.

**What you should do.** Upgrade `@ainra/middleware`, `@ainra/edge`, `@ainra/sdk` and the Python package `ainra` to
0.11.2, or to 0.10.5 if you stay on the 0.10 line (advisory
[GHSA-x545-m3c3-v9wq](https://github.com/AINRA-organization/ainra/security/advisories/GHSA-x545-m3c3-v9wq)). Before you
upgrade a service, install that version in a test and make your gate there with the settings you run. If it is made,
nothing changes for you. If it is not, the sentence says which setting to put right, and the change log has the table.
Until you have upgraded, write `requireSignature` as `true`, and turn a value from a file or from the environment into a
yes or a no before you pass it on. Up to 0.10.2 that is not enough over HTTP/2 (INC-2026-020), so upgrade.

## Post-mortem: a check without a time said yes to a passport that had ended (INC-2026-025, D-149, fixed in 0.11.2 and 0.10.5)

**What was wrong.** `verifier.verify(bundle, now)` in `@ainra/sdk` takes the time as its second argument. Every question
about time is a comparison with it: has the passport ended, is the status list fresh enough, is a signed request too
old. When the time is no number, each comparison answers "no", so nothing had ended and nothing was stale. That is the
case when the time is left out, when it is `NaN` or text that is no number, and when it is a promise, which is what a
gate got from a clock written as `now: async () => ...`.

**What it allowed.** We put one passport to the published packages:

| Version | the right time | ten years later | the time left out, or `NaN` | a gate whose clock answers with a promise |
|---|---|---|---|---|
| 0.11.1, 0.10.4, 0.10.2, 0.9.1, 0.7.0 | valid | refused: `expired` | **valid** | **let in** |

The releases before 0.7.0 have the same comparisons in their source, back to 0.2.0. An old status list counted in the
same way, so a revoked agent could go on with the list from before it was revoked.

**Who is affected.** A service whose own code calls `verify` and leaves the time out, or gives `ainraGate` a clock that
answers with a promise. Plain JavaScript allows the first, and TypeScript does not. A service that follows our pages is
not affected: every example of these packages passes the time, and a gate that is given no clock reads the machine's,
which is right. `@ainra/mcp` passes the time. The Python package did it for `nan` only, and `@ainra/edge` refused.

**How it was found.** By us, on 26 December 2026, about 22:05, by the reader whose task was to break the fix of
INC-2026-024. Our tests always passed a time.

**The fix.** A time is a finite number of seconds, 0 or more (D-149). With anything else `verify` answers `invalid` with
the reason `schema_violation`, and so do the other checks of the SDK that take a time; a signed request is
`presentation_stale`. The verifier says once, on the error stream, that the refusal is about its own clock. `verify`
still never throws. A gate asks the clock it was given once at its start, and is not made if that gives no number. It
asks again at each request and refuses the request if the clock gives none then. The Python package refuses `nan` in the
same way. Two things beside the packages had the same mistake and are mended with them: `provePersonhood` in
`kits/personhood` took a binding of any age without a clock, and the command `ainra verify` checked a trial registrar
for 21 April 2026 when it was given no time, and did not say so. By our runbook the class is HIGH: a published verifier
accepted something it should refuse.

**What it does not fix.** A wrong time that is a number is taken as it is. A clock that runs an hour behind can let a
passport in for an hour after it ended. And the reason does not say whose fault a refusal is: `schema_violation` is
also what a malformed passport gets, and only the line on the error stream tells the two apart.

**What you should do.** Upgrade `@ainra/sdk`, `@ainra/middleware`, `@ainra/edge`, `@ainra/mcp` and the Python package
`ainra` to 0.11.2, or to 0.10.5 if you stay on the 0.10 line (advisory
[GHSA-84j4-vp24-gppg](https://github.com/AINRA-organization/ainra/security/advisories/GHSA-84j4-vp24-gppg)). Look at
every place where your own code calls `verify`: the second argument is the time in seconds, a number, as
`Math.floor(Date.now() / 1000)` is. If you give a gate a clock, it must answer with that number and not with a promise.
After the upgrade a call without a time is refused, so a service that had the mistake refuses every passport until the
time is passed.

## Post-mortem: the reference CLI said VALID for a switched-off agent (INC-2026-026, D-150, fixed in reference CLI 0.4.1)

**What was wrong.** The Node reference CLI, the small tool you can download on ainra.org, has a command for a service
that wants to check one running copy of an agent: `ainra instance verify`. The copy shows two files, its credential and
a proof that it holds the key named there, and whoever presents the copy writes both. The tool keeps them in one folder
with the passports. It then took every `.json` file in that folder for a passport, picked the first with the right
name, and checked no signature on it. If the name was a path, it read the file at that path. So **a switched-off agent
could still get a yes from this command by writing its own files.**

The command also compared the times in the two files as it found them. Text that is no number answers "no" to every
comparison. A credential with `"exp": "never"` had not ended, and a proof with `"ts": "now"` was not too old.

**What it allowed.** We put such files to the zip that ainra.org served on 27 December 2026, shortly after midnight
(0.4.0), and to the new one:

| What was shown | 0.4.0 | 0.4.1 |
|---|---|---|
| a copy of an agent that was switched off | refused: `revoked` | refused: `revoked` |
| the same agent, with its old passport under another serial in a second copy's file | **VALID** | refused: `revoked` |
| keys made on the spot, under a name that never had a passport | **VALID** | refused: `instance_sig_invalid` |
| a path to a file of the presenter's own where the passport's name belongs | **VALID** | refused: `schema_violation` |
| a credential from a year ago with `exp` written as `"never"` | **VALID** | refused: `schema_violation` |
| a proof with `ts` written as `"now"` | **VALID** | refused: `schema_violation` |
| a good copy under a passport whose end is the word `tomorrow` | **VALID** | refused: `expired` |

The other commands of the tool read more out of a file than it was, too:

- `ainra revoke <name>` could take its passport from such a file. It then revoked a serial that nobody has, said that
  the passport was revoked, and the real one stayed valid.
- `ainra migrate`, which gives old passports a second signature, made a new passport from what such a file said, and
  the registrar signed it. It also gave a successor to a passport that had been revoked, and a new passport for 366
  days to whoever took the second signature off one that had ended. `ainra verify` calls all three VALID.
- `ainra revoke` found nothing to revoke when the passport's file was gone or spoiled, and with the file back the
  passport was valid again.
- `ainra verify` accepted a passport that one accredited registrar had signed in another registrar's name. That takes
  the key of an accredited registrar. It also accepted one that points at another passport's entry in the log. That
  takes no key, because the registrar's signature does not cover where in the log a passport stands. Somebody gains by
  it only with a passport that was never logged.

And the text of a file could reach the screen as it stood. A line break in it could write a line `✓ VALID` under a
refusal, or into the error for a file that is no JSON. The exit code said "refused" each time.

**Who is affected.** A service that lets a copy in because `ainra instance verify` of this tool said VALID. The second,
third and fourth row take no key but the presenter's own. The two rows about times take the passport's own key or the
copy's. `revoke` and `migrate` are affected where they ran in a folder that also held files somebody else wrote. The
command has been in the tool since 19 August 2026. The tool says of itself that it is for testing against other
software and not for production, and we know nobody who met this.

The packages on npm and PyPI and the command `ainra` on the release pages are not affected. They get the passport
together with the copy's files and check all of it. We gave all three, as published in 0.11.1, a copy whose passport
had another name in it and copies with such times: the first is `sig_invalid` and the others are `schema_violation`.

**How it was found.** By us. On the evening of 26 December 2026 we asked our other programs the question behind
INC-2026-025: what do you do with a time that is no number? Around midnight the reader whose task was to break our
repair asked where the passport under a copy comes from, and that was the larger fault. We could have known both. The
answer of `instance verify` said since November that it did not check the passport's signatures. We had written that
down as a limit and had not asked what it lets in. The mistake about times was found and mended in our TypeScript SDK
on 23 August 2026, before a release could check a running copy, and nobody asked the same of this tool.

**The fix.** In 0.4.1 (D-150):

- The passport under a copy goes through the same checks as in `ainra verify`, in the same lines of code: the
  registrar's certificate under the root in the folder, the registrar's signature, the end of the passport, its entry
  in the log, the log itself, and the list of revoked passports with the root's signature on it. Only then do the
  credential and the proof count. The answer VALID says what was checked and what was not.
- A passport is what lies in a file named after its own serial. A copy's credential and its proof are never taken for
  one, and no name out of a file is used as a path. `verify <file>` reads the path its caller typed and no other.
- `revoke` goes by the log and asks no file, so a passport whose file is gone or spoiled is switched off all the same.
  By a name it reaches every passport of that name. `migrate` takes only passports that a registrar of the folder
  signed, reads from the signed part which kind they are, and gives no successor to one that is revoked or has ended. A
  registrar signs in its own name alone, and an entry in the log counts for the passport whose serial it holds.
- A time is a whole number of seconds. A file that is no JSON, or in which something is missing or is not what it must
  be, is `schema_violation`. So is a named pipe, a link or a file of more than 1 MiB where a passport or a copy's file
  belongs. What the tool prints out of a file, the log and the suite policy included, it prints with escapes.

`make cli-check` asks 63 new questions, and 56 of them fail on the zip of 0.4.0. By our runbook the class is HIGH: a
published verifier accepted something it should refuse.

**What it does not fix.** The tool keeps no memory. It does not know whether a proof was shown before, and it believes
a list of revoked passports that the root signed, also an old one. It does not check whether a passport has begun. The
conformance vectors do not ask it anything about running copies, because its files have a form of their own. And it
trusts what lies in its folder: a service that lets a presenter write the root there has given its trust away, whatever
the tool checks.

**What you should do.** If you use the reference CLI, download 0.4.1 from ainra.org. The link is at the foot of every
page, and 0.4.0 is no longer there. `instance verify` now needs what `verify` needs in the folder: the root, the log
and the passport. The files count under these names only: a passport is `passports/<serial>.json`, and a copy's files
are `<iid>.instance.json` and `<iid>.pop.json`. The [quickstart](docs/quickstarts/cli.md) says what a presenter may
write in that folder and what never. If you let copies in by the answer of 0.4.0, that answer does not tell you who
they were. If you revoked by name or ran `migrate` in a folder with files from others, ask 0.4.1 about each passport by
its serial, with `ainra verify`. No passport has to be issued again, unless its serial ends in `.instance` or `.pop`. A
credential and a proof read as before when their times are whole numbers and nothing is missing in them. For a service
of yours, use one of the packages or `ainra verify-request` from the release pages.

## Post-mortem: a registrar forgot a passport it had given out (INC-2026-027, D-151, fixed in 0.11.3 and 0.10.6)

**What was wrong.** A registrar writes a new passport into its public log first and then saves its own records, in
which it looks up what it has issued. When that save failed, `registrar-box` wrote a warning into its own output and
answered the request with 200 and the passport all the same. The next time it started it read the old records. The
passport was in the log, and its registrar did not know it.

The comment above that line said that a failed save is "logged, never fatal". We had written down that a restart then
loses everything since the last save, and had not asked what that means for a passport somebody already holds.

**What it allowed.** An agent has the passport 1.0.0. It gets 1.0.1 while the disk refuses, and the registrar is
started again. We played the first and the last line of the table through on a real registrar. The second one is read
from the code.

| Then | What happened |
|---|---|
| The agent is withdrawn | The registrar withdrew 1.0.0. **1.0.1 stayed valid at every gate** until it ends by itself, after up to 366 days |
| Somebody withdraws 1.0.1 by its name | "unknown subject" |
| The next agent gets a passport | It got the same place in the status list as 1.0.1. One bit now stood for two agents |

A withdrawal that could not be saved was answered with 200 too, and after the next start the agent was valid again.
The same held for a renewal, a linked key, a gate's logged decision head, an operator's key, a move and a change of
owner. No gate was wrong: each one read the list that the registrar signed.

**Who can use it.** Nobody can by a request alone. It takes a disk that is full, read-only or broken, and then a
restart, before a save has worked again. Whoever happens to ask for a passport in between holds one that its registrar
can't withdraw. A stranger can make a registrar's log grow through its open doors, by 30 entries a minute at each group
of doors, so a small disk could be filled on purpose, slowly.

**Who is affected.** Whoever runs a registrar with `registrar-box` 0.4.0 to 0.11.2, or up to 0.10.5 on the 0.10 line,
and the services that accept its passports. We ran it on the code of 0.11.2 and read it in the older ones. There are
two accredited registrars. We run both, on the test network, with test keys. We held what they publish against each
other: all 23 entries in the log of the one and all 6 of the other belong to passports in their records, no place in a
status list is given twice, and each set bit belongs to a passport that is marked as withdrawn. We know nobody else
who runs one. The packages on npm and PyPI don't contain this code. The `ainra` command on the release pages said
"save failed" and gave out nothing, but it left the entry in the log.

**How it was found.** By us, on 31 December 2026. We had written the rule that a withdrawn agent stays withdrawn
(D-146, not in force yet) as a small model in which the registrar may stop between any two steps, and let a program
try every order of steps. It found the forgotten passport, and we repeated it on the real registrar within the hour.
Our tests stopped registrars and started them again, and never on a disk that refuses.

**The fix.** What a registrar can't save, it doesn't answer as done (D-151).

- The answer is 503 with `"saved": false`, and the passport is in no answer: not in this one, and not in `/record`,
  `/present`, `/records`, `/export` or `/links` before it is saved. Until a save works again the registrar takes
  nothing new. It goes on serving its status list and tries to save again every few seconds.
- `/revoke` still withdraws. The withdrawal is in the list that gates read at once, and the answer is 503 with
  `"withdrawn": true` until it is saved. A request that withdraws nobody, for example one with a mistyped name, is
  refused as before. One door is an exception: the old registrar's side of a move between two registrars
  (`/transfer-out`) can be refused while the disk refuses. Its 503 then says that it was not done, and `/revoke` works
  meanwhile.
- Every file is written beside the old one, synced, and put in its place in one step. A stop in the middle of a save
  used to leave half a `registrar.json`, and then the registrar could not start at all. A full disk leaves no half
  entry in the log either.
- At each start the registrar holds its log against its records. A passport or link that only the log knows is
  withdrawn before anything is served, and the registrar says which. Where the place of such a passport was given to
  somebody else already, one bit stands for both. The registrar then doesn't start, and names both.
- `ainra log-check <folder>` compares the two in an existing registrar and changes nothing. It finds a forgotten
  passport or link. It can't see a withdrawal that was lost, because the withdrawal of a passport stood in the records
  alone.

18 tests run the real registrar, 15 of them on a disk or a log that refuses. They cover every door that makes, changes
or withdraws something: passports, renewals, links, the demo doors, decision heads, operator keys, the bound position,
a move between two registrars and a change of owner. All of them fail on 0.11.2. By our runbook the class is HIGH.
None of its lines describes this one: no gate was wrong, and no key was lost. But a withdrawn agent could be let in,
with a released version, and where we are unsure between two classes the higher one applies.

**What it does not fix.** A withdrawal that could not be saved is lost if the registrar stops before a save works.
That is what the 503 says, and why the request has to be sent again. Whoever puts a whole folder back from an old
backup takes its log back too, and nothing in the folder can show that. A passport that the start withdraws may
already be in somebody's hands, if an older version gave it out. Its agent has to ask for a new one.

**What you should do.** If you run a registrar, upgrade `registrar-box` and the `ainra` command to 0.11.3, or to 0.10.6
if you stay on the 0.10 line (advisory
[GHSA-fcv9-xrj7-wppm](https://github.com/AINRA-organization/ainra/security/advisories/GHSA-fcv9-xrj7-wppm)). You build
both from the source at the tag, and the command is on the release page as well. Then:

1. Stop the service and run `ainra log-check <its folder>`. "LOG CHECK OK" means that every passport and link in the
   log is known to the records, withdrawn or ended.
2. "UNKNOWN TO THE RECORDS, not withdrawn" is withdrawn by the next start. Tell the agent that it needs a new
   passport.
3. "its index was given out again" needs you. `ainra log-check <its folder> --withdraw` withdraws both, the forgotten
   passport and the known agent that has its place now. Issue that agent its next version.
4. Look for a withdrawal that was lost, also after "LOG CHECK OK", because `log-check` can't see one. Search the
   output of your old service for "state not persisted": each of these lines is a save that failed. Start the new one
   and compare your own list of withdrawals with `GET /records`, where a withdrawn passport has `"revoked": true`, and
   with `GET /links`, where a withdrawn link has an entry under `revocations`. Withdraw again what is missing.
5. Watch `GET /health`: `"unsaved": true` means that the disk refuses. Give the service its folder and not the single
   files in it, because a file is replaced by a new one now.

If you use passports, or our packages from npm and PyPI, you don't have to do anything. No package changed, so npm and
PyPI stay at 0.11.2 and 0.10.5.

## Post-mortem: an old list brought a revoked passport back in the reference CLI (INC-2026-028, D-152, fixed in reference CLI 0.4.2)

**What was wrong.** The reference CLI, the small tool you can download on ainra.org, keeps two records of a withdrawal
in its folder. `log/log.jsonl` gets an entry, and the serial goes onto the list of revoked passports in
`log/revocations.json`, which the root signs. `ainra verify` asked the list and not the log. The root signed every
earlier list as well, and nothing in a list says that a newer one exists. With an older list in its place, the answer
for a revoked passport was VALID and the exit code 0, while the log in the same folder had the entry of its
withdrawal.

`ainra instance verify` said the same about a running copy under that passport, and `ainra migrate` had the registrar
sign a successor for it.

A second fault made it harder to see. A JSON file can name a member twice. Our tool kept the last one, as JavaScript
does, and a person who opens the file reads the first. A list could begin with the serial of a passport that the tool
then called VALID. A passport's file could begin with a higher tier and another operator than the ones the registrar
had signed. The answer was always about the signed ones.

**What it allowed.** We tried it on the zip of 0.4.1 that ainra.org served, and on 0.4.2:

| What lay in the folder | 0.4.1 | 0.4.2 |
|---|---|---|
| A revoked passport, with the list from before its withdrawal | VALID | refused: `revoked` |
| A running copy under it | VALID | refused: `revoked` |
| `migrate` in that folder | a new passport for it | none |
| A list that names `revoked` twice, first with the passport and then without it | VALID | refused, and the answer says why |
| The older list, the older log and its checkpoint, all three | VALID | VALID |

**Who is affected.** Whoever lets the reference CLI decide about a passport, in a folder in which somebody else can
write or whose files can be out of date. Our quickstart says that nobody who presents a passport may write in `log/`,
and that whoever can write there decides what is VALID. It also happened without an attacker: with a restored backup,
or with a list that was fetched before the log was. The list has been read like this since the tool's first version of
16 July 2026. We know of nobody it happened to. The packages on npm and PyPI and the `ainra` command on the release
pages read no such folder, and they hold a status list to its age.

**How it was found.** By us, on 31 December 2026, while we compared our code with the new standard for status lists
(RFC 10100). Our tests revoked a passport and asked again, always with the list that the revocation had just written.

**The fix.** `verify`, `instance verify` and `migrate` go by the log as well (D-152). A withdrawal in either place
counts, and nothing in this tool takes one back. When only the log has it, `verify` says so, and that the list is an
older one. `ainra revoke` puts the passport onto the list again. A file that names a member twice is refused, with the
name of the member. `make cli-check` asks 9 more questions, and 0.4.1 fails 8 of them. By our runbook the class is
HIGH: a published verifier accepted something it should refuse. In practice it is small, because it takes write access
to a folder that has to be kept, or old files.

**What it does not fix.** The last line of the table. A folder on its own can't show that all of it is old. This tool
has no freshness check, and the packages do.

**What you should do.** If you use the reference CLI, download 0.4.2 from ainra.org. The link is at the foot of every
page. Fetch the log and the list together from the operator of the network, and often. If you let somebody in by the
answer of an older version, ask 0.4.2 about that passport again, with a fresh log. If you ran `migrate` in a folder
that came from a backup, check that no passport was made for one that is revoked: its serial is the old one with `-h`
at the end. If you use only the packages or the `ainra` command, you don't have to do anything.

## Post-mortem: a crafted passport could crash the Rust engine (INC-2026-015, fixed on main 10 December 2026)

**What was wrong.** `serde_json` before 1.0.157 enforced its nesting limit of 128 everywhere except inside a key
named `$serde_json::private::RawValue`; text there could nest without limit and overflow the stack while a `Value`
was built (RUSTSEC-2026-0650). The Rust engine parses a presented passport into a `Value` before any check
(`Passport::parse_checked`), and every build that links `ainra-adapter` has the feature the trick needs. How much
input it takes depends on the build and the stack: on a thread with a 2 MB stack, about 48 KB crashed a release
build and about 4.6 KB a debug build. A stack overflow aborts the whole process. Affected: every published
`@ainra/edge` (its engine is this build), the browser verifier on the site, and the CLI, in every version up to
0.10.1. Not affected: `@ainra/sdk`, `@ainra/middleware` and `@ainra/mcp` (TypeScript), and the Python package
`ainra`, which use their own JSON readers.

**Registrars and witnesses.** `registrar-box` and `witnessd` read request bodies into a `Value`; built in one command
with the CLI, they have the same feature. The registrar kit (`kits/registrar/README.md`) and the managed hand-over
(`tools/managed-registrar.sh`) build `registrar-box` that way. Several of a registrar's doors take a body without a
token in every mode, and are only rate limited: `POST /decision-head`, the transfer doors (`/transfer-in`,
`/transfer-consent`, `/transfer-contest`, `/transfer-out`) and the ownership doors (`/ownership-open`,
`/ownership-contest`); staging adds the demo door. A registrar run from the kit behind a public address could have
been crashed by anyone; no registrar outside the project runs one yet. `witnessd` has the feature only in our own
builds for the home node and local staging; the witness kit builds it alone, without the feature, so a witness built
from the kit is not affected. Ours listen only on `127.0.0.1`; the home node runs binaries built on 23 November,
before the fix, until it is rebuilt. (It has run 0.11.0 since 23 December 2026.) The services image
(`deploy/Dockerfile.services`) builds `ainra-services` alone, without the feature, so its `registrar-box`, `logd`,
`statusd` and `witnessd` are not affected.

**What was not wrong.** Nothing was ever wrongly accepted: the crash happens before any verdict is reached. Two
related advisories, RUSTSEC-2026-0649 and -0659, do not reach our code paths; the scoping is in
[SECURITY-ADVISORIES.md](SECURITY-ADVISORIES.md).

**How it was found.** By the scheduled `cargo-audit` job, which turned red on 9 December, three days after the
advisories were published; we saw it on 10 December. On that day we first scoped the exposure by reading the code
and wrote that we had not tried a crash input. We then ran the advisory's payload through our own parser: on
1.0.150 it aborts, on 1.0.157 it is refused.

**The fix.** `serde_json` 1.0.157 (lockfile only), and a test that pins it:
`crates/ainra-adapter/tests/inc_2026_015.rs` sends the advisory's payload through `Passport::parse_checked` and
requires `schema_violation`; on 1.0.150 the test process aborts. The site's browser verifier is rebuilt on the fixed
crates. A yanked `ecdsa` 0.17.0 was moved to 0.17.1 at the same time.

**What you should do.** If you run `@ainra/edge`, upgrade to 0.10.2 (published 15 December 2026). If you run the CLI
or a registrar built from the registrar kit, rebuild it from the tag `v0.10.2`. A request-size limit is not a fix:
how much input crashes the program depends on the build and on the size of the stack it runs on. Run it where a
crashed process is restarted.

**The order, again.** D-106's and D-118's post-mortems both said a fix and its release belong in one step. This fix
is on main before any package carries it, because the release is cut by hand and was not cut the same day. The
incident log keeps the clock: the runbook gives a MEDIUM incident 30 days for a published fix.

## Post-mortem: a passport that repeated a key could be read two ways (D-118, fixed in 0.10.1 and 0.9.1)

**What was wrong.** A passport is checked from the bytes its registrar signed. A link's and a decision record's bytes
must already be canonical, so each has one spelling; a passport's did not have to be. JSON readers disagree about a
key written twice in one object: JavaScript's and Python's keep the last copy, others keep the first, some refuse.
So a passport whose signed claims said `"tier":"L3"` and then `"tier":"L1"` was VALID with tier L1 in `@ainra/sdk`
and the Python package `ainra`, and with tier L3 in a verifier written with a first-copy reader. The Rust core
refused a repeated key in its typed fields, but kept the last copy inside the free-form objects (`cnf`,
`transfer_history`), so `@ainra/edge` and the hosted verifier accepted those. Every published version of every
package is affected: `@ainra/sdk`, `@ainra/middleware` and `@ainra/mcp` (through the SDK), `@ainra/edge`, and PyPI
`ainra`.

**What was not wrong.** No one outside a registrar could do this: the bytes are signed by an accredited registrar's
key, and any change to them breaks that signature. Nothing revoked became valid, and no status, log or freshness
check was skipped. The log holds the canonical body, which is the last-copy reading, so a monitor saw what the
TypeScript and Python verifiers saw. The harm is two verifiers shown two passports under one signature, by a
registrar willing to do it.

**How it was found.** By us, on 17 November, while checking an outside list of attacks one by one against the code.
Its line on "parser differentials" asked whether two verifiers could read one passport differently. We built three
signed passports that repeat a key (at the top, inside a typed object, inside a free-form one): the TypeScript and
Python verifiers returned VALID for all three.

**The fix.** All three verifiers require a passport's signed bytes to equal the canonical encoding of what was
parsed, else `schema_violation`; a repeated key cannot pass, because the canonical form holds each key once. Every
honest issuer already signs canonical bytes: the 1184 earlier conformance vectors are byte-identical and keep their
verdicts. Three new vectors (`duplicate-key-0000` to `-0002`) pin the rule in every implementation; with the check
removed, they verify again. Decision: [D-118](docs/DECISIONS.md).

**What you should do.** Upgrade every AINRA package to **0.10.1**, or **0.9.1** if you stay on the 0.9 line
(advisory [GHSA-mjqm-fr4p-r3cr](https://github.com/AINRA-organization/ainra/security/advisories/GHSA-mjqm-fr4p-r3cr)).
If you verify with your own code, require the signed claim bytes to be canonical before you read a field.

**The order we did it in, and what we would do again.** The fix went to main a few hours before the packages: for
those hours the public source described a fault the published packages still had. D-106's post-mortem said a fix and
its release belong in one step, and this time they were not. The fix was first, then this release; next time the
release goes out with the fix.

---

## Advisory: RUSTSEC-2026-0385 — non-constant-time masks in `ctutils` (fixed in v0.5.0)

**What it was.** `ctutils` 0.4.2, a constant-time helper crate that `ml-dsa` reaches through `hybrid-array`,
generated some masks and compared `u128` values in ways whose timing depends on the operands. Upstream fix:
[RustCrypto/utils#1569](https://github.com/RustCrypto/utils/pull/1569), advisory published 2026-10-23.

**Blast radius, stated honestly.** As with RUSTSEC-2025-0144, the exposure is on the **signing** side, where ML-DSA
handles a secret key: registrar issuance, ceremony delegates and the CLI. Verification, including the browser
verifier on the site, consumes only public inputs. Every released tag from v0.3.3 to v0.4.1 locked 0.4.2. No
production key exists yet; the keys that signed with it are TEST-ROOT staging keys. The npm and PyPI packages do
not contain this crate.

**How it was found.** The `cargo-audit` job turned red on the first push after the advisory was published. That is
the gate working as the post-mortem below intended: it now stops on vulnerabilities, not on lesser notices.

**What changed.** `ctutils` is at 0.4.6 (on main 28 October 2026, released in v0.5.0), the site's WebAssembly
verifier is rebuilt, and the corpus is unchanged. Scoping: `SECURITY-ADVISORIES.md`.

## Post-mortem: RUSTSEC-2025-0144 — timing side-channel in `ml-dsa` (fixed in v0.3.1)

The first finding to arrive through the process above, written up to the standard that section promises.

**What it was.** `ml-dsa` ≤ 0.1.0-rc.2 computed `r1.0 / TwoGamma2::U32` in `decompose()` with a hardware division
instruction. Division timing is operand-dependent, and `decompose()` is reached through `high_bits()` /
`low_bits()` on values derived from the secret key components **s2** and **t0**. Upstream advisory:
[GHSA-hcp2-x6j4-29j7](https://github.com/RustCrypto/signatures/security/advisories/GHSA-hcp2-x6j4-29j7),
6.4 medium, published 2025-12-12.

**Blast radius, stated honestly.** This is a **signing-side** leak. Verification consumes only public inputs — the
public key, the signature, the message — so a relying party running the verifier has no secret for the timing to
expose. The signing side is ours and is real: registrar issuance, ceremony delegates, and the CLI all sign. The
scoping did not soften the fix; `ml-dsa` was taken to 0.1.1, where Barrett reduction replaces the division.

**Why our CI did not catch it, which is the more useful half.** `cargo-audit` ran on every push and was *red* —
but `--deny warnings` stops at the first denied finding, and that was an **unmaintained** notice on
`atomic-polyfill`, a transitive crate of the signing-side FROST dependency. The real vulnerability sat behind it,
unreported, in a **direct dependency of the verify path**. A gate that stops at the first problem can hide a worse
one behind a lesser one.

Two neighbouring checks turned out never to have run at all: `scorecard` referenced an action tag that does not
exist (`ossf/scorecard-action@v2`), and `clusterfuzzlite` — "continuous fuzzing on the parsers" — failed at
*build* on every run and had never fuzzed a single input. Both read as ordinary red jobs.

**What changed.**

* `ml-dsa` 0.0.4 → 0.1.1. `getrandom` dropped from the verify path entirely along the way (it was a default
  feature, unreachable in our use, and it broke the WebAssembly build).
* **The pinning vector is the FIPS 204 KAT suite** — NIST's own ML-DSA-65 keyGen / sigGen / sigVer answers
  ([`vectors/nist/ml-dsa-65-fips204-kat.json`](vectors/nist/ml-dsa-65-fips204-kat.json), 15 sigVer cases of which
  12 are negative). Our own vectors could not adjudicate this: they were generated *by* the vulnerable crate.
  The KATs are independent of it in both directions, and they now run on every board.
* `cargo-audit` reports **every** advisory before it gates, so one notice can never hide another again.
* All **56** GitHub Actions references pinned to commit SHAs.
* `CONTRIBUTING.md` gained the rule these three failures taught: **a check that has never passed does not exist**,
  with a worked example of a negative control that passed while testing nothing.

**Not fixed by us:** nothing here was reported by an outside researcher — this was found by reading our own red
CI honestly. Full workings: [`docs/_archive/plans/PLAN-M26.md`](docs/_archive/plans/PLAN-M26.md) and
[`SECURITY-ADVISORIES.md`](SECURITY-ADVISORIES.md).

## Post-mortem: the Rust gate path believed any status it was handed (D-072, fixed before first release)

The second finding written up to this standard, and the first we found in our own code rather than a dependency's.

**What it was.** A presentation carries the registrar's status list — the revocation bitmap — and when it was
issued. Both come from the presenter, and they mean nothing until the registrar's signature over exactly those
values verifies under the status key the signed directory publishes (D-020). `@ainra/sdk` and the Python package
have checked that signature since they had a verifier. The Rust gate path — `credential_json` / `gate_json` in
`ainra-adapter`, which is what `@ainra/edge` and `ainra verify-request` run — did not check it at all. Its wire struct
did not declare the signature fields, so they were silently dropped on the way in.

**What it allowed.** Measured on the live test network: an agent whose passport had just been revoked presented
the bundle from before its revocation with `status_issued_at` set to the current second. The Node gate and the
Python gate answered `403 stale_status`. The edge gate answered `201`, stored the bundle, and allowed the signed
requests that followed. At that gate a revoked party could switch its own revocation off, for as long as it liked,
by editing one integer; an all-clear list of its own making worked too.

**Blast radius, stated honestly.** `@ainra/edge` has never been published to a registry, and `verify-request` is in
no released binary; nothing on npm or PyPI and no release artifact was affected. The repository is public, so anyone
running the edge gate from a checkout between 2026-09-29 (D-068, when that gate landed) and the fix was exposed. The
browser "Try it" panel uses fixture semantics on specimen records and is not a gate.

**Why nothing caught it, which is the more useful half.**

* Every check that compared the Rust path with the others used *honest* bundles — valid, revoked, an hour later.
  A verifier that ignores a signature agrees with one that checks it on everything an honest party sends.
* The edge tests did contain one "forged" bundle, and it was refused — because the edit happened to break the
  list's compression. The test asserted `403` and never asked the reason. A refusal for the wrong reason is a pass
  that proves nothing.
* `docs/POLICY-PARITY.md` explained why the Rust core needed no column in the policy harness: its `Presentation` is
  a struct literal, so no field can be defaulted. True of the core, and beside the point: the code that *fills* that
  struct for a gate decides where each value comes from.
* The conformance corpus could not see it by construction. A vector's status is a fixture input with no signature.
* The five drills that exercise real gates against a real registrar ran only when someone had started two daemons
  by hand, and none of them sent the same request to more than one gate.

**How it was found.** By building the check that was missing: the three gates behind real sockets, one battery of
requests, the same status and reason required from each (`make gate-parity`). It went red on its first run.

**What changed.**

* Rust gates call `verify_gate`, which authenticates the status against the directory's status key before anything
  is decompressed, in the order `@ainra/sdk` applies; the trust object carries the status authorities and one
  without them is refused whole. One definition of the signed bytes now lives in the core.
* **The pinning vectors are a new corpus family, [`vectors/v1-gate`](vectors/v1-gate)**: each vector is a
  dual-root-signed directory, a bundle as a presenter sends it, and the gate's own clock, audience and freshness
  class. Every edit a presenter can make to the status material is one of them, and so is the attack itself (`g03`).
  The Rust core, the TypeScript SDK, the Python package and the edge WebAssembly build must agree on all of them in
  `make diff` and their own tests. With the fix removed, twelve read differently. On its first run this corpus found
  a further disagreement (a directory entry with no status key: Python rejected the whole directory).
* `make policy-parity` has a column for the Rust gate path.
* `make live-drills` brings up a network and runs every live drill (`tools/live-drills.sh` is the list); CI runs it on
  every push.
* What authentication does not close is written into the corpus rather than left to be assumed: a genuine earlier
  publication of the same passport is accepted until it is older than the verifier's freshness class (`g18`, `g19`).

## Post-mortem: a revocation the registrar daemon forgot on restart (D-080, fixed in 0.5.0)

**What it was.** `registrar-box` answered `200` to an authenticated `POST /revoke` and kept the revocation in memory
only. Its snapshot on disk was written after issuance and after the demo door, never after `/revoke` or `/renew`.

**What it allowed.** Restart the daemon and every passport revoked that way verified `valid` again. Nothing on disk
looked wrong: the snapshot's delta log and its recorded status sequence agreed with each other, so the integrity check
that refuses a truncated delta log had nothing to refuse. A revocation that a restart undoes is not a revocation.

**Blast radius, stated honestly.** Releases 0.4.0 and 0.4.1, and main until 27 October 2026. The daemon reads its saved
state at a start since 2026-08-17 (752697e), and that commit is in both tags. Exposed: anyone who ran the daemon from
one of them, or from main since then, revoked through `/revoke` and restarted it. `tools/stage.sh` revokes its staged
passports exactly that way. Verifiers were never wrong: they checked the list they were served, and after a restart the
daemon served an older one. 0.5.0 is the first release with the fix.

**Corrected on 1 January 2027.** Until then this page, D-080 and the incident log said that no release was affected,
because the daemon up to v0.4.1 never read its state again. The commit that made it read its state is in v0.4.0, and we
had not looked. We ran the daemon of v0.4.0: a passport that was revoked through `/revoke` was valid again after a
restart. The source of the daemon in v0.4.1 is the same. The class stays MEDIUM, as it was given on that day. By the
runbook that came ten days later we would call it HIGH.

**Why nothing caught it.** Every drill revokes and checks inside one process lifetime. The reload tests call `save()`
themselves, so they prove the snapshot round-trips, not that the daemon writes one.

**What changed.** Both routes persist on success (D-080). `services/ainra-services/tests/registrar_restart.rs` runs the
real binary through write, kill, start, read for a revocation and a renewal; with the fix removed, both fail.

## Post-mortem: a presenter's name could make the gate throw (D-106, fixed in 0.8.1)

**What was wrong.** `@ainra/middleware` writes its verdict into the response header `x-ainra-verdict`, for refused
requests too, and the verdict names the passport that was presented. The name is the presenter's own text. It was
written as plain JSON, and Node refuses a header value with a character outside printable Latin-1, so a name with
`€` or U+007F in it made `setHeader` throw. In a framework that catches errors the refusal became a 500. In a server
whose handler is asynchronous and does not catch, the process stopped. `ainraGate` has written that header since
v0.2.0 and `ainraPrime` since v0.5.0; every version published to npm (0.4.0 to 0.8.0) is affected.

**What was not wrong.** Nothing was let in. The request was refused in every case; what failed was the answer, and
with it, in the worst case, the server. `@ainra/edge` puts no event in a header, the Python gate's JSON is already
ASCII, and `@ainra/mcp` writes no response headers: none of them is affected.

**How it was found.** By our own review on 12 November, while reading the pilot's new watch mode, which had been
given its own guard for exactly this. The question that found it was why the guard was needed there and nowhere else.

**The fix.** `verdictHeaderValue(event)` writes every character outside 0x20–0x7E as its JSON `\uXXXX` escape. It
parses to the same event, and `serializeVerdictEvent` is unchanged, so the event's own bytes still match the Rust
emitter. Both header writes use it, and so does `examples/gate-http-service.mjs`.
`packages/middleware/test/header-escape.test.mjs` runs the gate and the prime handler against a real
`http.ServerResponse`; it fails 2 of 3 on the previous code. Decision: [D-106](docs/DECISIONS.md).

**What you should do.** Upgrade to `@ainra/middleware` 0.8.1 (advisory
[GHSA-mqg2-c2cv-g8fx](https://github.com/AINRA-organization/ainra/security/advisories/GHSA-mqg2-c2cv-g8fx)).
If you write `serializeVerdictEvent` into a header yourself, use `verdictHeaderValue` instead.

**The order we did it in, and what we would do again.** The fix was on main on 12 November and the patched package
on 13 November: for a day the public source described a fault the published package still had. A fix and its
release belong in one step. What is still open: `kits/pilot` without `--watch` can be stopped by certain malformed
requests (with `--watch` it cannot); it is a kit run from a checkout, not a published package, and a change is drafted.

---

## Post-mortem: the pilot could be stopped by a request it could not read (fixed 15 November 2026)

**What was wrong.** `kits/pilot` without `--watch` sits in front of a service. Its handler waited for the body, the
signature and the gate with nothing around them, so anything that threw there ended the process, and the service
behind it went dark for everyone. One request was enough: a `Host` no URL can hold beside a `Signature-Agent`
header, a `Signature-Agent` value that does not parse, or a body its sender abandoned half-way. An error while the
service was answering had no listener either. The body was also held whole with no limit. In every tag from v0.5.0.

**What was not wrong.** Nothing was let through that should have been refused. `--watch` mode, added in 0.8.1, was
built with these cases in mind and was not affected. The pilot is a kit run from a checkout; no published package
contains it.

**How it was found.** By the project's own review on 12 November 2026, while the same fault was being fixed in the
gate's header (D-106). D-106 named it on 13 November as not yet fixed.

**The fix.** What cannot be read is refused and never passed on: an unreadable signature is no signature, and the
gate says so by its own named reason; anything else is answered 400. A body is held up to `--max-body` (8 MiB by
default) and a larger one is answered 413. A failure in the service's answer ends that one connection.
`make pilot-hostile` sends each of these to a real pilot in both modes and is a row on the board; against the
earlier code it reports the process gone at the first case. The live drill cuts a service's answer half-way and
checks the next request is served.

**What we changed in how we work.** A program that stands in front of something else is tested with requests no
well-behaved client can send, before it ships, and the test checks two things: that it is still there, and that it
passed nothing on.

---

## Post-mortem: the site showed four test passports as VALID that their registrar refused (D-107, fixed 13 November 2026)

**What was wrong.** The record on `ainra.org` is a copy of what the TEST staging network serves. For four passports
at registrar-07, the registrar itself answered `INVALID · not_logged`: its log had stopped being an extension of the
log they were issued into. The published record stored that verdict beside each of them. The record page does not
show the stored verdict; it verifies each stored passport again in your browser, from the checkpoint the passport was
issued under, and that checkpoint and its proof were still in the file. So the page showed all four as VALID. The
copy published on 4 November 2026 already had this; we do not know how much earlier it began.

Behind it sat the thing D-104 had named on 7 November and not yet fixed: both staging registrars ran on keys derived
from their public ids, so anyone could recompute them and sign as either registrar.

**What was not wrong.** No verifier accepted bytes it should have refused: each of the four verifies as VALID from
what the record held, and as `not_logged` from what the registrar presented, and both answers are correct for their
input. This is a TEST network under a TEST root, with placeholder operators. No released package is involved and no
production key exists.

**How it was found.** Not by a gate. A review of the site on 12 November compared what the page showed with what the
registrar answered. Our two checks of the published record were green that day: one compared files with the server
that serves them, and the other asked one registrar about one passport.

**The fix.** The staging network was re-keyed with keys from the OS and reseeded on 13 November: eight passports,
two revoked. The directory that names the new keys is epoch 2 under the same TEST root, and epoch 1 stays in the
published history. `tools/record-agrees.mjs` now compares the record with the registrars passport by passport; it is
part of `make site-net-check`, it runs every morning against the record a visitor is reading, and its witness (nine
planted disagreements) is a row on the board. Run against the old record and the old registrar state, it reports the
four passports and one more the registrar held that the record did not list. Details and limits are in D-107.

**What we changed in how we work.** A published copy is checked against the thing it is a copy of, item by item,
not against the server that hands out the copy. And a network whose record we publish does not run on keys that
anyone can recompute, test network or not: a page that says VALID is read as a claim, whatever the label beside it.

**What is still true.** The TEST root is a fixed seed, so anyone can sign a TEST directory. A TEST root carries no
trust by design, and D-107 says so in its limits.

**Since then (15 November 2026).** The published test network's root was replaced by one from a private seed
(D-109), and `make published-root-check` runs the forgery against ourselves on every board.

---

## Post-mortem: both command-line tools printed a stranger's text as written (fixed 13 November 2026)

**What was wrong.** A passport names itself, and a refused one is named too. `ainra verify-request` (the Rust tool,
in every tag that has the command) printed that name, and the request's nonce, on its human-readable line exactly as
sent. The reference CLI offered on the site (`ainra verify some.json`, up to 0.3.4) did the same with a passport
file's name, operator, jurisdiction, tier and dates. A name with a newline in it could write a line of its own under
the checks, reading `ALLOW …` or `✓ VALID`; a terminal escape could recolour or clear the screen, or land in a log.

**What was not wrong.** The verdict, the exit code and the JSON line. Every forged line appeared beside a correct
`DENY` or `✗ INVALID` and a non-zero exit. Nothing that reads the machine output was misled; a person reading the
screen, or a log that keeps the first word of a line, could be.

**How it was found.** Not by a gate. On 12 November the gate's own header was fixed for the same cause (a
presenter's name reaching a place that takes text literally), and no one then asked where else that name goes. The
next day, reading another project's public report of this same fault in its own verifier, we tried ours: one crafted
bundle, and the forged line was on the screen.

**The fix.** One rule, the one the header fix already used: text a presenter wrote is shown with every character
outside printable ASCII as its `\uXXXX` escape. `shown()` in `crates/ainra-cli-rs/src/main.rs` (the name and the
nonce in `verify-request`; the operator, passport and registrar in `verify-link`) and in
`apps/cli-node/bin/ainra.js` (0.3.5). Two unit tests hold the Rust side. `make cli-check` now verifies a hostile
passport file and fails if a forged line or a raw escape reaches the output; with the fix taken out it fails 2 of 3.

**What we changed in how we work.** A fix for "this text reached a place that obeys it" is not finished until every
place that text reaches has been listed. The list for a passport's own words is now: the verdict header, the two
tools' screens, and the JSON event (always escaped). Other projects' bug reports are read as a list of tests to run
against our own code.

---

## Post-mortem: the published MCP tool believed the bundle (D-074, fixed in 0.5.0)

**What it was.** `ainra_verify` in `@ainra/mcp` 0.4.1 ran the conformance corpus's runner (`runVector`) over
the bundle it was handed. A conformance vector is self-contained on purpose: it carries its own clock, freshness
class, status list and revoked-delegate list, and the runner believes them. The tool overrode only the audience.

**What it allowed.** An agent asking the tool whether to trust a counterparty got the counterparty's own answer. On
the signed sample bundles: the revoked one carrying an all-clear status list with no signature read `valid`; a
status an hour old advertising the laxest freshness class read `valid`; and the tool had no clock of its own, so a
bundle stayed "fresh" — and unexpired — for as long as it said so.

**Blast radius, stated honestly.** This one is published: npm `@ainra/mcp` 0.4.1, the only version there, since
2026-09-19. Anyone who used
`ainra_verify` on a presentation received from another party, to decide anything, was exposed for the whole of that
time. `@ainra/sdk`'s `Verifier`, `@ainra/middleware` and the Python package were not affected. We have no telemetry
(by design), so we cannot say whether anyone was.

**Why nothing caught it.** `make mcp-test` proved the tool byte-identical to the SDK on the corpus — and it was. The
test held the tool to the wrong function. "The wrapper agrees with the thing it wraps" says nothing when the thing
wrapped is a test runner. It was found the same day as D-072, by asking of every published surface the question D-072
had just taught: who supplies the clock, the class and the status?

**What changed.** The tool takes a signed directory and roots and decides as a gate does, with the caller's clock,
class and audience, and returns a `decision`. Replaying a vector is a separate mode that must be asked for by name
and decides nothing; the old calling convention is refused with an explanation rather than answered. **The pinning
vectors are `vectors/v1-gate`** — the tool is held to every gate vector in `make mcp-test`.

**The same class, once more (D-075).** The Python package's plain constructor, `ainra.Verifier(anchors)`, skipped
status authentication whenever the anchors carried no status key — on PyPI through 0.4.x. It was documented as a
"trusted-input mode"; it was also the constructor the quickstart opened with. `Verifier.from_directory`, the
documented production path, was not affected. The plain constructor now fails closed, and believing the bundle has to
be asked for by name. If you build a Python verifier from raw anchors, move to `from_directory` or add the status key
to the anchors.

**What you should do.** If you run `@ainra/mcp` 0.4.1 and rely on `ainra_verify` for a trust decision: upgrade to
0.6.0, which depends on `@ainra/sdk` `^0.6.0`. (0.5.0 also carries the fix, but accepts any SDK version, so an older
SDK already in your project would stay.)

## Verifying what you run
You do not have to trust us: the SDK is byte-differential-tested against the Rust core over the public CC0 vectors
(`make diff`), every published artifact is byte-reproducible from source (`make repro`), and any mirror is
byte-verifiable root-dark (`make verify-mirror`). If your build disagrees with the vectors, that itself is a report.

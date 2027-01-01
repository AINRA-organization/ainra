<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Changelog

All notable changes to the AINRA reference implementation. Format follows [Keep a Changelog](https://keepachangelog.com/);
this project versions the **reference implementation + conformance vectors** (the normative spec is versioned in
`docs/AINRA_Master_Technical_Specification_v1.md`). The engineering milestone ladder is MTS §27, summarised in
[`docs/HISTORY.md`](docs/HISTORY.md); design decisions are `docs/DECISIONS.md` (D-001…). Cut a release with `make release`; verify one per `RELEASING.md`.

We **publicly own fixed security bugs** — hiding them would be the opposite of a trust root.

## [Unreleased]

### Corrected: what we say about ourselves

We read our own pages as a stranger would and checked 54 claims. These were wrong or said too much:

- **The Verify page said that a passport "still counts".** It had checked for the moment the record was made. Verify,
  Network and World name that day beside the verdict now and have a second button that checks with today's clock. It
  refuses once the list in the record is more than 24 hours old. `node tools/check-day.mjs` holds it, and
  `make site-check` runs it.
- **"Nobody learns that they checked"** left out the list. The check calls nobody, but whoever serves the fresh list
  sees your address and which registrar's list you asked for.
- **Registrars are not independent companies yet.** There are two, and both are ours.
- **The review of 7 November 2026 (D-104) was not independent.** We called it "the first independent adversarial
  review" and "an outside review", here, in the news, in the roadmap and on two release boards. Six AI agents and an
  AI skeptic did it, started by our own assistant. No person from outside the project took part. Each place says so
  now, with a dated note where the text is a record. The news also said that 0.8.0 fixed every fault they found. Three
  came later that month (D-107, D-111, D-113).
- **The release key is not "offline".** It has never been in the repository or in CI. The Foundation page,
  the docs, `RELEASE-VERIFY.md`, `MAINTAINERS.md`, `GOVERNANCE.md`, `docs/SUCCESSION.md` and D-042 say that now.
- **The comparison page counted zero non-profits** without saying "for AI agents", and left out the foundation behind
  the company identifier LEI. `docs/LANDSCAPE.md` has the sources.
- **The comparison page said that agent identity on WIMSE has no revocation.** Since November the group's draft
  describes a signal for it. The docs page, `docs/WIMSE.md` and `docs/LANDSCAPE.md` say so too.
- **The root is not a non-profit yet.** It is going to be one and is not registered yet, and we have applied for
  grants and not received one.
- `npm audit signatures` says whether a package's signed statements are good. It does not print the workflow; the SDK
  quickstart has a line that does.
- `make repro` rebuilds the test vectors and samples. The README, `SECURITY.md` and nine other documents said it of
  "every published artifact" or of a whole release. For the program on the releases page we can't promise the same
  bytes yet.
- `SECURITY.md` promised a vector for every fixed fault and said that four implementations run it. A fault gets a test
  that failed before the fix, and a vector for three verifiers where it is about a verdict.
- **Signature agents.** The comparison page says now that a switched-off passport also works until the next list
  arrives. The difference is the limit.
- Smaller ones: not every version has signed files to download; some servers stop at 8 KB of headers; a registrar, and
  not the root, could show two histories of its log; the IETF draft is written and not sent; the names you type to get
  a passport go to the registrar and its public log; the record begins on 13 November 2026; a chain can be followed to
  its start where the registrar binds it; the news covers everything since 29 October 2026.
- The "Updated" dates on the Foundation and Network pages are set by the build when the words change
  (`tools/page-dates.mjs`).
- `apps/landing`, an older page that is not part of the published site, is corrected in the same places.
- `SECURITY-ADVISORIES.md` called two fixes unreleased that had gone out long before: `serde_json` 1.0.157 in v0.10.2
  and `rustix` 1.1.6 in v0.8.1.

## [0.11.3] — 2027-01-01

The release commit; its board is `docs/releases/v0.11.3-board.md`. A security release for whoever runs a registrar
(INC-2026-027, HIGH). **No package on npm or PyPI changes. They stay at 0.11.2, and if you use only them you don't have
to do anything.**
- **a registrar forgot a passport it had given out** (D-151): when the disk refused a save, `registrar-box` answered
  200 all the same. After its next start no withdrawal reached that passport. What it cannot save it does not answer as
  done now, and at every start it holds its log against its records.
- You build `registrar-box` and `ainra` from the source at the tag. `ainra` is on the release page as well.
- With it, reference CLI 0.4.2, the download on ainra.org (INC-2026-028, HIGH, D-152): an older list of revoked
  passports brought a revoked one back.
- It is a patch and not a minor release: no reason is new, no test vector changes, and a registrar whose disk works
  answers as before.
- Main gathered more since 0.11.2, and it is listed below: reference CLI 0.4.1, the verifier kit's new challenge,
  ACP-0008, and corrected sentences.

The post-mortems are in `SECURITY.md`. The 0.10 line gets the fix of the registrar as 0.10.6.

### Security: a registrar forgot a passport it had given out

- **When its disk refused a save, `registrar-box` still answered 200 with the passport** (INC-2026-027, HIGH, D-151).
  After the next start it did not know that passport: a withdrawal of the agent left it valid, and the next agent got
  its place in the status list. It answers 503 now, hands out nothing that is not saved, and takes nothing new until a
  save works. `/revoke` still works, and the withdrawal is in the served list at once. The old registrar's side of a
  move (`/transfer-out`) can be refused meanwhile, and its 503 says that it was not done.
- `registrar.json` and the other state files are written beside the old one and put in its place in one step. A stop
  inside a save left half a file, and the registrar could not start.
- A full disk or a power cut leaves no half entry in the log.
- At its start a registrar holds its log against its records. What only the log knows is withdrawn and said by name.
  Where its place in the status list was given out again, the registrar does not start and names both.
- New: `ainra log-check <dir>` compares the two in an existing registrar and changes nothing. `--withdraw` withdraws
  what it finds. It can't see a withdrawal that was lost.
- `ainra ctl status` said "Memory moved forward" also when it could not write its memory, and took a memory it could not
  read for a first look. It ends with 2 now.
- `GET /health` has a new member, `unsaved`. A refusal because the log or the disk fails is 503 and no longer 400.
- **What you should do:** if you run a registrar, upgrade `registrar-box` and `ainra`, run `ainra log-check` on its
  folder, compare your own list of withdrawals with `GET /records`, and give the service the folder and not the single
  files in it. The packages on npm and PyPI do not contain this code. They stay at 0.11.2 and 0.10.5.

### Security: an old list brought a revoked passport back in the reference CLI (reference CLI 0.4.2)

- **`ainra verify` said VALID for a revoked passport when `log/` held an older list of revoked passports**
  (INC-2026-028, HIGH, D-152). `instance verify` said it for a running copy, and `migrate` made a successor. The log
  in the same folder had the withdrawal. All three go by the log as well now.
- A file that names a member twice is refused. The tool took the last one, and a person reads the first.
- The packages on npm and PyPI and the Rust command `ainra` are not affected and get no new version for it. **What you
  should do:** download reference CLI 0.4.2 from ainra.org, and fetch the log and the list together.
- `make cli-check` asks 9 more questions. 8 of them fail on the zip of 0.4.1.

### Corrected: a fault of October was in two releases (INC-2026-005)

- `SECURITY.md`, D-080, the incident log and the section of 0.5.0 below said that no release had the registrar that
  forgot a withdrawal at its next start. 0.4.0 and 0.4.1 had it, and 0.5.0 is the first release without it. We ran the
  registrar of 0.4.0 to be sure: a withdrawn passport was valid again after a restart. If you still run one of the two,
  upgrade.

### Security: the reference CLI said VALID for a switched-off agent (reference CLI 0.4.1)

- **A switched-off agent could still get a yes from `ainra instance verify` by writing its own files** (INC-2026-026,
  HIGH, D-150). The command is in the Node reference CLI (`apps/cli-node`, the download on the site). It took any
  `.json` file in the folder for the agent's passport, a copy's own among them, and checked no signature on it. Keys
  made on the spot got VALID under a name that never had a passport. The passport under a copy now goes through every
  check of `ainra verify` before the copy is looked at, and the answer says what was checked.
- The same command let in a credential whose signed `exp` or `nbf` is text and no number, and a proof of possession
  with such a `ts`: the credential never ended, and the proof was never too old. That is `schema_violation` now. A copy
  under a passport whose own end is no date reads `expired`.
- `ainra revoke <name>` could take its passport from a copy's file, revoke a serial that nobody has and leave the
  passport valid. With the passport's file gone or spoiled it revoked nothing. It goes by the log now and asks no file,
  and a name reaches every passport by it.
- `ainra migrate` had the registrar sign a new passport from what such a file said. It gave a valid successor to a
  passport that was revoked, and to one that had ended when somebody took its second signature off. It does none of
  these now: `fmt`, which the registrar signed, says which suite a passport is of.
- `ainra verify` refuses a passport that one accredited registrar signed in another's name (`name_malformed`), and one
  that points at another passport's entry in the log (`not_logged`).
- What stands in a file, the log and the suite policy included, is printed with escapes, and nothing at all of a file
  that is no JSON. A line break could write a line `✓ VALID` of its own under a refusal; the exit code was right.
- A named pipe, a link, a folder or a file of more than 1 MiB is refused where a passport or a copy's file belongs. A
  pipe made the tool wait for ever.
- **What changes for you:** a file counts under its own name only. A passport is `passports/<serial>.json`, and a
  copy's files are `<iid>.instance.json` and `<iid>.pop.json`. Under another name it is refused, and the answer says
  what the file has to be called. `issue --serial` takes letters, digits, `.`, `_` and `-`; a passport from before with
  another serial is still found and can be revoked, but one whose serial ends in `.instance` or `.pop` can only be
  revoked, and has to be issued again.
- The [quickstart](docs/quickstarts/cli.md) says what a service must never let a presenter write in its folder: the
  root, the log, a key, another agent's file.
- `ainra instance issue --ttl` stops at anything that is no whole number of seconds. `--ttl 15m` used to give a
  credential of fifteen seconds.
- The packages on npm and PyPI and the Rust command `ainra` get the passport with the request and check all of it, so
  they get no new version. **What you should do:** download reference CLI 0.4.1 from ainra.org. `instance verify` needs
  the root, the log and the passport in the folder now, as `verify` does. No other passport has to be issued again. If
  you revoked by name or ran `migrate` in a folder with files that others wrote, ask 0.4.1 about each passport by its
  serial.
- `make cli-check` asks 63 new questions. 56 of them fail on the zip of 0.4.0.

### Fixed: one bit of the status list answered the verifier kit's whole challenge

- A challenge of the verifier kit held only valid and revoked passports. Reading the passport's bit in the status
  list gave every answer, and no signature, proof or date had to be looked at. The kit's pages said that the answers
  could only come from verifying ("execution-bound", "no way to fake having verified"). That was not true, and a
  reviewer showed it on two sample bundles. No result from outside had been counted (D-147).
- A challenge is now 117 cases, each a small network of its own with keys that exist only while it is minted. 40 are
  valid and 2 are revoked. 70 break one rule each, for 53 rules of 31 checks: a check with several rules has a case
  for each, a rule about a time has its case one second past the edge, and a wrong signature is a real one over other
  bytes. Five more are plain forgeries. `make verifier-kit-smoke` has `@ainra/sdk`, the Rust core and the Python
  package answer a fresh challenge with one reason for every case. It also shows that 68 verifiers which do less than
  that are refused: one for each of the 32 checks, 27 that leave out one rule or keep it a second or an entry too
  loosely, one each without ML-DSA, SLH-DSA or Ed25519, one that takes either half of a hybrid signature, one each
  without the issuer's or the status list's signature, a reader of the status bit, one that lets everything in and
  one that refuses everything.
- What a guess is worth is measured. The shape of every case is drawn with the same odds, forged or valid, and
  `make verifier-challenge-odds` plays the best guess of each of those verifiers against 200,000 plans of the case
  minter. The whole check that hides worst keeps 1 chance in 216 on average, and the single rule that hides worst 1
  in 21.
- An answer is judged on whether it lets the passport in. Reasons are compared and every difference is listed, and
  another reason does not fail a result. So a verifier of somebody's own can answer:
  `verify-kit.mjs --impl "<command>" --impl-name "<name>"` puts the cases to it through the conformance contract. The
  signed result carries the name and never the command.
- The genesis board and the founding declaration count by one rule: a result that is signed, of no practice
  challenge, and one verifier for each pair of a key and a challenge. `mint-challenge.mjs` refuses an answer key
  inside the folder that is sent.
- Challenges, answer keys, results and evidence of the first kind are counted nowhere any more. The kinds are
  `ainra/verifier-challenge/v2`, `ainra/verifier-challenge-secret/v2`, `ainra/verifier-attestation/v2` and
  `ainra/verifier-evidence/v2`. The founding declaration read a member of the evidence that nothing ever wrote, so it
  would have counted no verifier; it reads the evidence as it is written now.
- A result still does not show which program answered, who ran it, or that two results are two people.
- No package changes. The kit wants `@ainra/sdk` 0.11.1 or later, or 0.10.4 on the 0.10 line.

### Proposed: a withdrawn agent stays withdrawn, and the passports it delegated stop with it (ACP-0008)

- Open for comment for 14 days. Today a registrar can issue a new passport to an agent it has switched off, and an
  agent that was sent by another goes on when that one is switched off. [ACP-0008](docs/proposals/ACP-0008-stays-withdrawn.md)
  proposes five rules that close both, and says what they change for a verifier and for an agent that was sent by
  another, what they cost and what they do not do. Nothing changes in any release until it is decided (D-146).

### Corrected: what a passport says about spending

- The Verify page said that a person signs a mandate which states how much the agent may spend. No passport holds that.
  It lists what the agent may do (`capabilities`, inside `scope_ceiling`) and when it ends (`exp`), and the registrar
  signs it. A limit is one more word in that list, and the service that reads the passport has to hold the agent to it.
  A mandate in a passport is an id and the id of the mandate above it, and it cannot be withdrawn by itself yet. The
  page says so now. `apps/landing`, an older page that is not part of the published site, is corrected as well.

### Corrected: three records that had not followed the facts

- The incident list said that the fix of INC-2026-008 (the compliance probe kit) ships in the next release. It shipped
  in 0.8.0 on 7 November 2026, and the entry says so.
- `docs/LANDSCAPE.md` cited the OAuth actor profile as an individual draft. Since 18 December 2026 it is a document of
  the IETF's OAuth working group, `draft-ietf-oauth-actor-profile-00`.
- The description of `@ainra/mcp` called the server "zero-dependency". It needs `@ainra/sdk`, and the description says
  that. npm shows the new words with the next release of the package.

### Corrected: what we say about our cryptography, and who wrote the four implementations

- `README.md` said three things that aren't so. "We wrote no cryptography of our own": the RSA check in the TypeScript
  SDK is ours (D-112). "We use only audited cryptographic libraries": the libraries for ML-DSA-65 and SLH-DSA in the
  Rust core and in the TypeScript SDK say themselves that they have had no independent audit. "Four independent
  implementations exist", and the TypeScript SDK as "the second independent verifier": one project wrote all four,
  separately.
- The same words are corrected in `CONTRIBUTING.md`, `GOVERNANCE.md`, `ROADMAP.md`, `TOOLCHAIN.md`, the READMEs of the
  packages, the reference CLI, the services and the browser example, the Python quickstart, the campaign texts, the
  site's documentation page, the Internet-Draft and other pages under `docs/`. Records of past releases stay as they
  were written.
- `docs/STATUS.md` called ZF FROST "audited". NCC Group audited version 0.6.0 in 2023, key generation and signing. We
  use 3.0, and its share refresh came after that audit.
- The descriptions of `@ainra/sdk` on npm and `ainra` on PyPI no longer say "independent". Both registries show the new
  words with the next release of the packages.
- `make claims-check` also refuses a sentence in which four implementations agree on the whole corpus when other words
  stand in between. Three verifiers do. The reference CLI matches their canonical encoding.

### Changed: the Token Status List is cited as RFC 10100

- The IETF's Token Status List came out as RFC 10100 on 30 December 2026. The Internet-Draft in `docs/ietf/`, the
  landscape page, the study on zero knowledge and `kits/tsl` cite it in place of the drafts. The frozen specification
  and Standard still name draft-21. The landscape page also says what we compared and tested, and reads DNSid at version
  -02.

## [0.11.2] — 2026-12-27

The release commit; its board is `docs/releases/v0.11.2-board.md`. A security release, published to npm and
PyPI from the tag on the operator's instruction. It fixes two faults. Each is an incident of class HIGH, and each
needs a mistake in a service's own code before anybody can use it:
- **a gate's setting written as text switched a check off** (INC-2026-024, D-148): with `requireSignature: "true"`
  or `1` the Node gate asked for a signature and skipped the look at the body. Our documentation says `true`, and we
  know nobody who writes it otherwise. A gate now reads every setting once at its start, and a wrong one stops the
  start. The command `ainra verify-request` does the same with its flags.
- **a check without a time said yes to a passport that had ended** (INC-2026-025, D-149): `verify` with the time
  left out, and a gate whose clock answers with a promise. Every example of these packages passes the time. A time
  that is no number is refused now.
- **what they do not do:** a setting of the right kind is taken as written, and so is a time that is a number and
  wrong. A name that is not known still passes in a few places, and the entry below names the ones we know.
- It is a patch and not a minor release: no reason is new, no test vector changes, and a gate whose settings were
  right answers as before. A service whose settings were wrong does not start after the upgrade until they are put
  right.
- With it, what main gathered since 0.11.1 and is listed below: the README, the package pages and the kits are
  written again in plain sentences, three sentences that were not so are corrected, and AINRA Neural has its pages
  at `/ainra-n`.

The post-mortems are in `SECURITY.md`. The 0.10 line gets the same two fixes as 0.10.5.

Versions 0.11.1 → 0.11.2 in the five packages.

### Security: a gate's setting written as text switched a check off

- In the Node gate (`@ainra/middleware`) `requireSignature: "true"`, which is what a text file or an environment
  variable gives, or `1`, asked for a signature and skipped the look at the body. A request that an agent had signed
  without a body was let in with a body somebody else sent behind it (INC-2026-024, HIGH, D-148). In 0.11.1 and 0.10.4
  that also takes HTTP/2 and a body parser in front of the gate that keeps no original of the body; over HTTP/1.1 they
  refuse it. 0.10.2 and 0.9.1 let it in over HTTP/1.1 too. With `true` 0.11.1 and 0.10.4 refuse it; up to 0.10.2 a body
  could pass over HTTP/2 with `true` as well (INC-2026-020). Whoever uses it has to hold a request that the agent signed
  without a body, while it is fresh. The documentation, our examples and the TypeScript types say `true`; plain
  JavaScript takes anything. We know nobody who writes it so.
- Other settings were taken without a word as well. A deny entry that can match nothing (`REGISTRAR-07`,
  `ainra:registrar-07:acme`, one ending in `*`) denied nobody. A limit that is no number (the edge's `maxBodyBytes:
  "1mb"`, a store with `max: NaN`) limited nothing, and the edge's `createStore({ max: -1 })` never came back from its
  first `put`. In Python `unauthenticated_status="false"`, a setting for test files, switched the check of the status
  list off for a registrar whose status key the verifier did not have. The command `ainra verify-request` passed over
  `--max-directory-age 3600s`, `--now tomorrow`, a `--deny` entry of that kind and any flag it did not know.
- Every setting of a gate, a verifier and a store is now read from your object one time, when it is made, and every
  later line reads that copy. A yes or a no is exactly `true` or `false`. A limit is a whole number in its range. The
  freshness class is `F1`, `F2` or `F3`. A deny entry is a registrar id, a lineage or an exact name, in lower case, as
  the gate compares them. A policy is a plain object. Anything else stops the start with a sentence that names the
  setting, what was given and what is taken. `ainra verify-request` does the same with its flags, with exit 2, before it
  reads a file.
- In 0.11.2 a name the gate does not know stops the start too, and the sentence lists the names it knows. The packages
  of 0.10.5 do not have this.
- **What it does not do.** It checks what kind of thing a setting is, and cannot know what you meant: `requireSignature:
  false` is taken as written. A name that is not known still passes in the places we know: `createDecisionLog`,
  `createDirectoryHolder`, `verifyPresentation`, `verifyWimseRequest`, the MCP tool `ainra_verify`, the pilot's flags
  and the other commands of `ainra`. The packages of 0.10.5 check no names, apart from what Python itself refuses.

**What changes for you.** Nothing, if your settings were written as the documentation has them. If one was wrong, the
gate or the verifier is not made, and the error says which setting, what it was given and what it takes:

| You wrote | It used to | Now it stops, and says |
|---|---|---|
| `requireSignature: "true"` or `1` (Node) | ask for a signature and skip the look at the body | `ainraGate: requireSignature must be true or false. "true" (text) was given.` |
| `requireSignature: 0`, `""` or `null`; Python `require_signature=0` or `None` | run without signatures | the same sentence |
| Python `require_signature="false"` | ask for signatures | `AinraGate: require_signature must be True or False.` |
| Python `unauthenticated_status="false"` | switch the check of the status list off where the status key was missing | `Verifier: unauthenticated_status must be True or False.` |
| `currency: "false"` | switch currency on | `currency must be true or false.` |
| a deny entry such as `REGISTRAR-07`, `ainra:registrar-07:acme`, `acme:billing`, one ending in `*`, an empty one, a hole in the list | deny nobody | `policy.deny[0] is "REGISTRAR-07" (text), and that can match no passport`, with the three forms an entry has |
| a policy that is a `Map`; in the SDK, one that is `null` | be no policy at all; refuse every passport | `policy must be a plain object` |
| a limit as text or `NaN`: the edge's `maxBodyBytes: "1mb"` and `maxPrimeBytes`, `maxDirectoryAgeS: "3600"`, a store's `max: "2"`, Python `max_body="1mb"` | limit nothing, work by accident, or fail at the first request | for a store: `max must be a whole number of bundles, 1 or more.` |
| `everyMs: "10s"` | fail at the first request | `streams.everyMs must be a number of milliseconds, more than 0.` |
| a store with `max: 0` | keep one bundle, or none at the edge | `max must be a whole number of bundles, 1 or more.` |
| the edge's `createStore({ max: -1 })` | never come back from its first `put` | the same sentence |
| the edge's `maxBodyBytes: null` | refuse every body | `maxBodyBytes must be a whole number of bytes, 0 or more.` |
| freshness `"f1"` or `"F9"` in the SDK and in Python, `null` in the SDK (the edge gate stopped already) | refuse every passport as stale | `freshness must be "F1", "F2" or "F3".` |
| the policy where the audience stands, `fromDirectoryB64(d, ed, slh, "F2", false, { deny })` | run with no policy | `audience must be text` |
| `seenNonce` without `requireSignature: true` | never be asked | `seenNonce is given and requireSignature is not true` |
| a gate given no verifier (`Verifier.fromDirectory` answered `null`), or a promise of one | fail at the first request | `the verifier must be a Verifier` |
| `ainraPrime` without a store | fail at the first request | `store must be an object with get() and put()` |
| the Node gate's `streams` without a `source` | let requests through and never hear of a switch-off while an answer was open | `streams.source must be a function` |
| Python: a link gate whose `Streams` brings a `source` | never ask that source | `streams must have no source of its own` |
| Python `ainra_gate(...)` with a wrong setting | take it without a word, or fail when the app was built if the name was unknown | stops where the gate is described |
| `ainra verify-request --max-directory-age 3600s` | leave the directory's age without a limit | exit 2: `--max-directory-age must be a whole number of seconds.` |
| `ainra verify-request --now tomorrow` | read the machine's clock | exit 2: `--now must be a whole number of seconds.` |
| `ainra verify-request --deny REGISTRAR-07`, or a flag it does not know | deny nobody; not look at the flag | exit 2, and names it |
| a name the gate does not know, such as `requireSignatur` | be passed over | `"requireSignatur" is no option it knows. It knows: ...` |

What still works as it did: a setting that is left out or `undefined`; `null` for something a gate holds or calls, such
as a store, a log or a function, and for the `max` of a store or a nonce cache; Python's `None`, except for a yes or a
no and for `prime_path`; the edge's `maxBodyBytes: 0`, which takes no body at all; and a bare label such as `acme` as a
deny entry, because by the grammar it is a registrar id.

`checkRequest` has no start of its own. It reads its settings at each call and throws on a wrong one. No passport makes
it throw.

To find out before you upgrade a service, install 0.11.2 in a test, make your verifier and your gate there with your
real settings, and call `verify` once with your real clock. If the gate is made and a good passport verifies, nothing
changes for you. The version you run now makes nearly every wrong gate without a word, so a test of it shows nothing.

### Security: a check without a time said yes to a passport that had ended

- `verifier.verify(bundle, now)` in `@ainra/sdk` holds every window to the time it is given. When that time was no
  number, each comparison answered "no", so nothing had ended and nothing was stale (INC-2026-025, HIGH, D-149). With
  the time left out, `NaN`, text that is no number or a promise, a passport that ended ten years ago was valid. A status
  list from before a revocation counted, so a revoked agent could go on with it. `ainraGate` did the same when it was
  given a clock that answers with a promise (`now: async () => ...`). 0.11.1, 0.10.4, 0.10.2, 0.9.1 and 0.7.0 all do it,
  and the source of the releases before them has the same comparisons, back to 0.2.0. Told the right time, each of them
  refuses.
- It touches a service whose own code calls `verify` and leaves the time out, or gives a gate such a clock. Plain
  JavaScript allows the first and TypeScript does not. A service that follows our pages is not touched: every example of
  these packages passes the time, and a gate that is given no clock reads the machine's.
- A time is now a finite number of seconds, 0 or more. With anything else `verify`, `hold`, `recheck`, `verifyLink`,
  `verifyHeadReceipt` and `applyGatePolicy` answer `invalid` with the reason `schema_violation`, and
  `verifyPresentation` and `verifyWimseRequest` answer `presentation_stale`, also for a greatest age that is no number.
  The verifier says once on the error stream that the refusal is about its own clock. No reason is new, and `verify`
  still never throws. The Python package refuses `nan` in the same way.
- A gate asks its clock once when it is made, and is not made if that gives no number. If the clock gives none later,
  the gate refuses that request.
- Two things beside the packages had the same mistake. `provePersonhood` in `kits/personhood` took a binding of any age
  when its clock was left out, and answers `binding_stale` now. `ainra verify` and `ainra list` check a trial registrar,
  made with `ainra init`, for 21 April 2026 when no `--now` is given, and did not say so. They say it now, and a `--now`
  that is no whole number stops the command with exit 2.
- `renewalDue` said "there is time" to a clock that is no number, and says "due" now.
- **What it does not do.** A wrong time that is a number is taken as it is: a clock that runs an hour behind can let a
  passport in for an hour after it ended.

**What changes for you.** Nothing, if you pass the time as a number:

| You wrote | It used to | Now |
|---|---|---|
| `verify(bundle)` with no time, or with `NaN`, text that is no number or a promise | pass every question about time: an ended passport and an old status list counted | refuses: `schema_violation` |
| `verify(bundle, "1798300000")`, the time as text, or a `Date` | work by accident; refuse every passport as `expired` | refuses: `schema_violation` |
| a gate with `now: async () => ...` | let a passport in that had ended | no gate is made: `now() must give the time in seconds, a number` |
| `verifyPresentation` with `maxAgeSecs: "5m"` or `NaN` | have no limit | refuses: `presentation_stale` |
| Python `verify(bundle, float("nan"))` | say `valid` | refuses: `schema_violation` |

If a call of yours left the time out, it refuses every passport after the upgrade until you pass
`Math.floor(Date.now() / 1000)`.

### Added — AINRA Neural has its pages on the site (site, tools)

- `/ainra-n` shows AINRA Neural, research by the people who make AINRA and separate from the passports: a program that
  recognises an AI by how its neurons fire. The program is not public. The pages say what was measured, what is drawn
  and where it stops. The menu, the phone menu and the footer link to them.
- The pages and their recordings are not kept in this repository. `site/media/MEDIA.sha256` pins their bytes, and
  `tools/export-site.sh` stops when a file is missing or changed. `make site-check` accepts a link to a pinned page; it
  does not read the links inside those pages.

### Changed

- The README, `CONTRIBUTING.md`, the roadmap's text, the package pages on npm and PyPI and the openings of the kits are
  written again in plain sentences, as the site was in 0.11.1. The witness kit, the verifier kit and the package pages
  say what a quorum of witnesses and a verifier's result show, and what they do not.
- `tools/outreach-check.mjs` and `tools/status-consistency.mjs` know number words up to ninety-nine. The first one's
  table ended at twenty, and the twenty-first signed release stopped the job in CI at its negative controls.

### Corrected: three sentences that were not so

- The Verify page called the three freshness limits a proposal. They stand in the Standard, and every verifier applies
  the one it is given; the SDK uses F2 when none is set. The page no longer says that signed updates are applied: the
  SDKs check one and do not apply it.
- The README, `docs/STATUS.md`, `docs/PRESENTATION.md`, the Python package page and the Python quickstart called an
  AINRA Number permanent. It names the registrar and the operator, so it changes when an agent moves to another
  registrar or gets another owner (D-102, D-103).
- D-021 and `docs/STATUS.md` said that a fork needs k cheating witnesses. That holds only when every honest witness has
  signed the honest head already. Before that it takes 2k − N, and a dated note at both says so.

## [0.11.1] — 2026-12-26

The release commit; its board is `docs/releases/v0.11.1-board.md`. A security release, published to npm and PyPI from
the tag on the operator's instruction: one fault in every verifier we publish (incident INC-2026-023, HIGH).
- **a passport is proven to its registrar's own log** (D-145): up to 0.11.0, and on the 0.10 line up to 0.10.3, no
  verifier read the name of the log a checkpoint is of. An accredited registrar could keep passports in a second log
  that nobody watches, and every gate let them in. Upgrade every AINRA package you run, the `ainra` command and
  `registrar-box`. Only an accredited registrar could do this, and the two that exist are ours, on test keys.
- **what it does not do:** it finds no second history that a registrar signs under its log's right name. Only outside
  witnesses would, and no gate asks for their signatures yet (D-121).
- It is a patch and not a minor release: no directory gains a field, no reason is new, and every earlier vector keeps
  its answer. A passport that its registrar kept in a log of another name is refused from now on.
- With it, what main gathered since 0.11.0 and is listed below: the site's own words are written again in plain
  sentences, `make genesis-verify` and the verify page no longer depend on one test passport, the home page's film is
  smaller, and sentences that promised more than the code does are corrected.

The post-mortem is in `SECURITY.md`. The 0.10 line gets the same fix as 0.10.4.

Versions 0.11.0 → 0.11.1 in the five packages.

### Security: a passport from a log nobody watches was let in

- Every verifier we publish checked who signed the checkpoint a passport is proven under, and not which log it is of:
  `@ainra/sdk`, `@ainra/middleware`, `@ainra/edge`, `@ainra/mcp`, PyPI `ainra`, the `ainra` command and `registrar-box`,
  in every release up to 0.11.0 and, on the 0.10 line, up to 0.10.3 (INC-2026-023, HIGH). So an accredited registrar
  could put passports only into a second log under a name of its own. Every gate let them in, and nobody who watches
  that registrar's log could see them. The checkpoint must now be of the registrar's own log, `ainra-log/<registrar>`,
  or the answer is `checkpoint_invalid` (D-145). The same holds for links and for a registrar's receipt for a decision
  log's head. **Upgrade every AINRA package you run.** Only an accredited registrar could do this. The two that exist
  are ours, on test keys, and each keeps its log under the right name.
- **If you hold a passport, look which log it is in.** One that your registrar kept in a log of any other name is
  refused from now on, whether the registrar meant to hide it or only called its log something else. It cannot be moved
  to another registrar, whose door asks the same question first. It has to be issued again. To look: `checkpoint.origin`
  in the bundle you present (`log_origin` in a registrar's own record of it) must be `ainra-log/` and your registrar's
  id, which stands between `ainra:` and the next colon in your passport's name. A passport in that log keeps its answer.
- This does not end hidden passports. A registrar can still sign a second history under its log's right name, and a gate
  still lets a passport from it in (D-121). If it signed both at one size, the two signatures are a proof the root's
  door acts on the same day (D-098); under two names they were none. A registrar that keeps the sizes apart leaves no
  such proof, and the ordinary notices apply. Nothing here finds such a history. Only outside witnesses would, and no
  gate asks for their signatures yet.
- `ainra log-verify` holds a record to the registrar whose folder it is in. It took one that named another registrar.
- 44 new vectors ask every implementation which log a passport, a link and a receipt are proven to: `vectors/v1` 1187 →
  1221 (`log-name-*`), gate vectors 74 → 79, link vectors 94 → 97, decision vectors 33 → 35. Every earlier vector is
  byte-identical and keeps its answer.
- The verify path of the Master Technical Specification (§8) says the rule in one new sentence, approved on
  25 December 2026 (`docs/AMENDMENTS.md`).

### Fixed
- `make genesis-verify` asked for one named test passport and called the network broken when that passport was revoked. It
  takes the first one the published record calls valid, says when a registrar does not answer, and refuses another
  passport handed out under the name.
- The verify page could offer a revoked passport as its delegated example, and then listed it twice. It offers a valid one
  now, and each passport stands once.

### Changed
- The home page's film is 5 MB where it was 24 MB (AV1; 7.7 MB in H.264 for browsers without AV1; on phones 4.5 and 5.6
  MB). It is the same film, at the same length and resolution; fine texture in some of the filmed shots is a little
  softer.
- The site's own words are written again in plain sentences: every page, the menu and the footer, the share picture,
  `llms.txt`, `skills.md` and `RELEASE-VERIFY.md`, and the words the site's scripts write. `llms.txt` no longer names
  `window.ainra.selfTest()` and a machine door on the home page, which do not exist. The landscape page says that a
  second company, with a log of its own, has been on the Agent Name Service's list of registries since 16 December 2026.

### Corrected: sentences that promised more than the code does
- A passport's withdrawal is in the registrar's signed status list and is not written to the log yet; `docs/IDENTITY.md`
  and the page of five questions said that everything is logged.
- The verify page said a person can withdraw a mandate "at any moment, everywhere at once". That is not built: a mandate
  ends on its date or with its passport.
- `docs/TRADEOFFS.md` now says what is missing beside the *Death* rule: a way for others to ask for a withdrawal, a time
  to answer in, an appeal, and any tie between a withdrawn agent and the next passport of the same owner. The charter
  section of the docs page names two of them: no way for others to ask, and no appeal.
- The README gave one time for a refusal (60 seconds); it is that at the strict setting and five minutes by default.
- The foundation page said that a revoked passport is refused everywhere in under 60 seconds. What `make soak-smoke`
  measured is three verifiers on one machine, each fetching a fresh status list for every check. The foundation page
  and the home page now say that, and the landscape page says three verifiers on one machine. All three name five
  minutes as the default. The docs page said that a revocation is published in under a minute; it now says that a
  revoked passport is refused within five minutes by default.
- The foundation page said that the operator a passport carries had proved its identity to an accredited registrar.
  Under the Standard an operator has to prove its identity from level L2 on, and at L0 only the key is checked. The page
  now says that, and that the operators on today's test network are invented examples.

### The TEST network
- The 12 passports whose key anybody could compute (INC-2026-022) are replaced since 23 December 2026. `SECURITY.md` says
  how.

## [0.11.0] — 2026-12-23

The release commit; its board is `docs/releases/v0.11.0-board.md`. A security release, published to npm and PyPI from
the tag on the operator's instruction: two faults in the Python package (incidents INC-2026-016 and INC-2026-017, HIGH),
one in every package (INC-2026-018, HIGH), one in the Node gate (INC-2026-019, MEDIUM), and one in the Node gate, the edge
gate and the SDK (INC-2026-020, HIGH), one in the SDK, the Python package and the edge gate (INC-2026-021, MEDIUM), and
one in the `ainra` command and `registrar-box` (INC-2026-022, MEDIUM):
- **the Python gates check WebSockets** (D-129): `AinraGate` and `AinraLinkGate` passed WebSocket connections to the
  app unchecked, in every release up to 0.10.2. Upgrade `ainra` to 0.11.0. A WebSocket client that sends no
  passport is refused from now on.
- **a Python gate asks a delegation chain for its delegators' passports** (D-131): from 0.10.0 to 0.10.2 a gate
  built from a signed directory did not. Upgrade `ainra` to 0.11.0.
- **the gates give one answer about a malformed record** (D-133). Up to 0.10.2 each accepted some that another refused.
  Upgrade every AINRA package you run.
- **one request header can no longer stop a Node server** (D-133): up to 0.10.2 a passport header that decodes to
  the word `null` made `ainraGate` raise an exception. Upgrade `@ainra/middleware`.
- **a signed request is checked with its body, at every door** (D-134): up to 0.10.2 the Node gate, the edge gate on a
  `GET` and three functions could accept a body nobody signed, or miss one that was cut out. Upgrade
  `@ainra/middleware`, `@ainra/edge` and `@ainra/sdk`. If your Node server speaks HTTP/2, read the body before the gate.
- **one request can no longer hold up a server** (D-139): up to 0.10.2 a very long signature header kept a Node server busy,
  and a body of any size went into the memory of a Python gate. Upgrade `@ainra/sdk` with `@ainra/middleware`, `@ainra/edge`
  and `ainra`. A Python gate now refuses a body over 1 MiB where it reads one: set `max_body` if your clients send more.
- **a passport key is never made from public facts** (D-142): up to 0.10.2 `ainra issue`, `ainra renew` and, on a
  pinned clock, `registrar-box` did that, and anybody could compute the key. Upgrade both. If you issued that way on a
  registrar with keys of its own, revoke those passports and issue again. Our TEST network has twelve, which we replace
  after this release. `registrar-box` on a real clock no longer starts a registrar made by `ainra init`.
- **an answer streamed behind the Python gate** no longer stops after its first part when the gate read the body.
- **a presentation is written one way** (D-133): base64url without padding, as our packages always sent it. Up to 0.10.2
  the Node and edge gates also took padded base64 and the `+/` alphabet, and the Python gate never did.
- It is 0.11.0 and not a patch because the directory gains a field that every verifier must read: the root can
  pin a stolen registrar's last honest status list (D-130). No published directory carries the field. This release
  comes first, as the releases for D-111 and D-113 did.
- Also new: an open answer is cut when its agent is switched off (D-128), and the root's suite policy in reference
  CLI 0.4.0 (D-127).

The Node and edge gates were not affected by the two Python faults. The seven post-mortems are in `SECURITY.md`.

Versions 0.10.2 → 0.11.0 in the five packages.

### Security — the Python gates let WebSockets through unchecked

- `AinraGate` and `AinraLinkGate` (PyPI `ainra`, every release up to 0.10.2) passed WebSocket connections to the app
  without looking for a passport. HTTP requests were always checked. If your app serves WebSockets behind either gate,
  check those routes yourself until you upgrade. They are now checked like any request and refused before the app sees
  them (D-129). A WebSocket client that sends no passport will stop working.

### Security — Python gates did not ask for a delegation chain's passports

- `Verifier.from_directory` (PyPI `ainra`, every release up to 0.10.2 that knows the rule, so 0.10.0 on) dropped
  `chains_bound_from_leaf` from the signed directory. Where a registrar binds its chains (D-113), Node and edge gates
  ask each delegator for its own passport; a Python gate accepted a chain without them, and refused one that had them.
  Fixed, and three new gate vectors (g54 to g56) hold every gate to it (D-131).
- A directory entry whose log position is not one (`-1`, `"0"`) makes the whole directory refused in the TypeScript and
  Python SDKs, as it always did in the core. TypeScript read a malformed `distrust_from_leaf` as no cutoff. Only the
  root can sign such an entry, and it never has (g57, g58).
- The TypeScript and Python gates now give the core's reason where they gave another one. A status field of the wrong
  type is `schema_violation` before anything else is read. Python refuses a passport field nobody defined, as the core
  and TypeScript always did, and reads a status position past the end of the list as revoked, as the core does. A
  pinned list that is not readable base64 is `stale_status` in TypeScript too. Each of these was a refusal before as
  well; 149 such questions now get one answer from all three.
- A status list the TypeScript SDK remembered counts only for the registrar and keys that vouched for it, so two
  registrars that publish under one address cannot answer for each other in a held passport.
- `Verifier.verify` in Python raised on a passport whose `status` member has the wrong shape. It now answers
  `schema_violation`, as it promises never to raise.

### Security — one request header could stop a Node server

- A passport header that decodes to the JSON word `null` made `ainraGate` and `checkRequest` (`@ainra/middleware`, every
  release up to 0.10.2) raise an exception where they should have refused. Nobody got in; a framework that catches
  answered 500, and a plain Node server that does not catch stopped. Anything that is no presentation is now
  `schema_violation` (INC-2026-019). `verifyWimseRequest` in `@ainra/sdk` raised on a token whose header or payload is
  `null`, and now answers `instance_sig_invalid`.

### Security — a signed request is checked with its body, at every door

- Three packages could accept a signed request with a body its signature does not cover (INC-2026-020, D-134):
  - `ainraGate` with `requireSignature` (`@ainra/middleware` 0.5.0 to 0.10.2) could miss a body the request did not
    announce: over HTTP/2, where it need not; over HTTP/1.1 on a Node from before the fix of CVE-2026-58044, where many
    empty header fields hide the announcement; and up to 0.7.0 over any version. The gate now refuses a signed request
    when it can tell that there is a body it was not shown. Any other it holds to having none: the first byte of one
    ends the request before your service reads it. **Put the bytes of the body in `req.rawBody` before the gate, on
    every route that takes one. If your server speaks HTTP/2, read them from the request yourself:** a body parser that
    looks for a length passes by a request without one, and the gate then refuses it.
  - `@ainra/edge` 0.7.0 to 0.10.2 did not look at the body of a `GET` or `HEAD`, which `workerd` hands to the
    app. It now looks at every body, and refuses a request that announces one the runtime dropped.
  - `verifyPresentation` in `@ainra/sdk` 0.5.0 to 0.10.2, and `checkRequest` in the middleware that calls it, believed a
    caller who passed no body. They now refuse a request that says it has one. They also took an `ArrayBuffer`, the form
    `fetch` gives, for no body, and so did `signPresentation`. **A body is now bytes, an `ArrayBuffer` or text on both
    sides; a parsed one is refused, and `signPresentation` raises on it.** `bodyNotAtHand` is the rule, exported.
  - `verifyWimseRequest` in `@ainra/sdk` 0.5.0 to 0.10.2 compared `Content-Digest` with the body only when it was given
    one that was not empty, so a body could be cut out. **Pass the raw body on as `req.body`.**
- `verifyWimseRequest` also refuses what a JOSE library refuses: a critical parameter it does not know, an unencoded
  payload, a token that is not valid yet, bytes that are no UTF-8, a part of the request covered twice, one label for
  two signatures, and a workload name with a query, a fragment or a `..` in it. Only the passport's own holder could
  have signed those. A running copy can no longer be named `.` or `..`.
- An accepted WIMSE request says whether the client asked for a signed answer (`signResponse`). Nothing here signs one;
  the draft wants a service that does not to answer 501.
- `make shapes` puts bodies to the three gates, the tests ask Node's own servers and workerd, and `make wimse-check`
  puts 281 odd requests to our verifier and an independent one: what theirs refuses, ours refuses.

### Security — one request could hold up a server

- Three packages did work for a request without a limit (INC-2026-021, D-139). `@ainra/sdk` (0.5.0 to 0.10.2) took a
  time that grows with the square of a run of blanks in a signature header: 22 seconds for 180,000, on a server that
  accepts headers that long. The Python gate (`ainra` 0.4.0 to 0.10.2) read a body of any size into memory before it had
  checked anybody. `@ainra/edge` (0.8.0 to 0.10.2) on Node never answered a body over its limit that did not say its
  length.
- **The Python gate now refuses a body over 1 MiB with 413 where it reads one:** when no passport stands in the header,
  and with `require_signature`. Set `max_body` if your clients send more, and `max_prime` for bundles sent once (256
  KiB).

### Security — our registrar tools made passport keys that anybody could compute

- `ainra issue` made a passport's key from the lineage's name, and `ainra renew` from the passport's name and its first
  second, in every release from 0.2.0 to 0.10.2. `registrar-box` made it from the registrar's id: on every clock up to
  0.4.1, and on a pinned clock up to 0.10.2, as our TEST network ran until 23 November 2026 (INC-2026-022, D-142).
  Whoever had seen the passport could sign as the agent. The commands now draw from the operating system and stop if
  they cannot, and `registrar-box` repeats itself only in a drill whose registrar has keys from its id.
- If you issued or renewed with the command on a registrar with keys of its own, or ran one on a pinned clock, revoke
  those passports and issue new ones. Neither the command nor `registrar-box` keeps a copy of a key it makes: for an
  agent that signs its requests, issue for the agent's own key.
- `registrar-box` on a real clock no longer starts a registrar made by `ainra init`, whose own keys anybody can compute.
  It was meant to refuse them since 0.8.0 and let about every second id through, and every `--seed`. For a new
  registrar, let `registrar-box` make it in a new data directory. `ainra init` would give it the same keys again.

### Fixed — the Node gate refused signed requests of ordinary HTTP/2 clients

- They name the host in `:authority` and send no `host`. `ainraGate` read only `host`. It now takes `:authority`, and
  refuses a request in which the two differ (D-139).

### Fixed — answers streamed behind the Python gate stopped after their first part

- `AinraGate` (PyPI `ainra`, every release up to 0.10.2) told the app that the client had left as soon as the app had
  the body, when it had read that body itself: with `require_signature=True`, or with the passport in the body.
  Starlette and FastAPI listen for that while they stream an answer, and stopped after its first part. The app now
  hears the server itself. A request cut off in the middle is handed on as one that was cut off.

### Security — the gates give one answer about a malformed record

- Every release up to 0.10.2 accepted some malformed records that another of our gates refused. `@ainra/edge` read an
  object written as a list of its values as the object, and a status list cut short before its end as a whole one;
  `@ainra/sdk` read a checkpoint signature of an unknown mode as a delegate's and half a surrogate pair as text; the
  Python package accepted mandates it could not read or whose parents did not line up; both SDKs counted a running
  copy's name in letters and not in bytes, and read claims nested deeper than the core's 127 levels. Nobody could get in
  with this who should not: signatures, proofs, dates and revocation were still checked (D-133).
- Each implementation now reads through one table of what every member must be, asked before anything else. Members no
  reader knows are still ignored in the unsigned envelope and refused inside anything signed.
- A gate no longer looks at `now`, `audience`, `freshness`, `revoked_delegates` or `mandate_revocations` in a
  presentation at all, so a presentation that leaves them out, or fills them with anything, is judged on the rest.
- One unreadable status key in the directory made the edge gate refuse every registrar. It now costs only that one.
- **How a presentation is written:** every gate now reads the header, the proof of possession and a bundle sent once the
  same way: the JSON itself, or its UTF-8 bytes in base64url, canonical and unpadded. The Node prime door reads the raw
  bytes where it is given them (`req.rawBody`), not what a body parser made of them. A client that sends padded base64
  or the `+/` alphabet worked with the Node and edge gates and never with the Python one; it is now refused by all
  three. What our own packages send does not change. `readPresented` in `@ainra/sdk` is that one reader.
- **Where it stands:** in the Node and Python gates a passport header that is there is the presentation, whatever it
  says; the Python gate looked in the body after a header it could not read. Both read the body field `ainra_passport`
  as they read the header, a digest included. A list of passports is no passport, and a proof of possession nobody can
  read is refused even where none was needed. The Python gate takes off the spaces a server leaves after a value, as
  uvicorn does on httptools.
- `ainra_verify` in `@ainra/mcp` raised on a presentation that is `null`. It now answers `schema_violation`.
- `make shapes` writes every part of a signed passport, link, directory, status list and decision log in every wrong
  shape, and the presentation itself in every wrong spelling, and asks the three gates: about 11,300 questions, one
  answer each but for the 39 it lists with their reasons. New gate vectors g59 to g74, and decision vector d33. CI and
  the board now build the site's pages and the browser copy of the SDK again and check them.
- `verify_chain` in Python raised on a decision log line that holds half a surrogate pair. It now answers `schema`.
- `verifyInclusion` in TypeScript cut log positions to 32 bits while it walked a proof, so a true proof past leaf
  2,147,483,647 was refused. It walks any position JavaScript can count.
- **The browser copy of the SDK** (`site/vendor`, `examples/verify-in-browser`) was built on 17 November and lacked the
  fix for INC-2026-014. It is built again, unpacks status lists with a strict reader of our own in place of a library
  that checked neither length nor checksum, and `make site-check` now compares it with the source and runs the vectors
  through it without Node's `Buffer`, as a browser does.

### Security — a stolen registrar can no longer bring a revoked agent back once the root has acted

- The root could already distrust a registrar and pin its real log head (D-111), which stops passports a thief makes up.
  A thief with the status key could still sign a clean status list and bring back an agent the registrar had switched
  off. The directory can now also pin the last honest status list (`distrust_status`), and every gate then counts that
  registrar's passports only beside exactly that list (D-130). Agents passed honestly keep working.
- `ainra directory request DISTRUST_FROM_LEAF` takes `--status` and, to replace a pinned list, `--status-was`. A new pin
  can only add revocations.
- Releases up to 0.10.2 do not read the field: the Rust core refuses such a directory, the TypeScript and Python SDKs
  ignore the pin. No published directory carries one.
- `make registrar-theft` steals a registrar and shows each gap and what closes it, at the three gates
  (`docs/drills/REGISTRAR-KEY-THEFT.md`).

### Added — an open answer is cut when its agent is switched off

- With `streams`, the Node, edge and Python gates look again every ten seconds while an answer is still being sent, and
  drop the connection when the passport is revoked or nothing the registrar signed is fresh any more (D-128). Without it
  the gates behave as before: new requests are refused, and an open answer runs to its end.
  `workerd` stops the answer too, but tells the client of a normal end (D-139).
- `@ainra/sdk`: `Verifier.hold(bundle, now)` does the full check once and returns a `HeldPassport`, whose
  `recheck(status, now)` takes about a microsecond.
- `@ainra/middleware`: `ainraGate`, `ainraPrime` and `ainraLinkGate` also take a function that returns the current
  verifier, so a refreshed directory counts for new requests and for answers already open.
- `make stream-cut` shows it end to end, with a gate without `streams` beside it.

### Added — the root signs a suite policy, and retiring a suite is drilled (reference CLI 0.4.0)

- `ainra policy sign` has the root sign one suite policy (MTS §14, N12; D-127). It names each signature suite as
  current, successor, retiring with a date, or retired, and every policy is written to the log. The signer refuses:
  - a new window shorter than 366 days (a passport's life, so none is stranded; N12 asks for 180), or shortening one
    already announced;
  - retiring a suite before its window ends;
  - bringing a retired name back, or dropping it from a later policy.

  `--break-glass` retires at once and the log records it as such. `--as-of` signs a rehearsal dated in the past (never
  the future); it is marked in the policy and the log, and `verify` obeys it only with `--rehearsal`. Rehearsals and
  real policies never mix in one log, so a real policy can't take a rehearsal's dates and skip a window.
- `ainra verify` obeys the latest policy:
  - a credential on a retired suite, or past its window, is refused as `alg_downgrade`, and a verifier's own
    `--accept-legacy` cannot reopen it;
  - an edited, older or deleted policy stops `verify`.

  With no policy signed, nothing changes.
- SUITE-MIGRATION-02 (`tools/suite-retire-drill.mjs`, `docs/drills/SUITE-MIGRATION-02.md`, in CI) proves the removal
  direction `docs/CRYPTO-AGILITY.md` §5 called unproven. It retires the Ed25519-only suite by break-glass on a network
  in use (local, no network traffic), and by date on a rehearsal marked as one. 34 assertions, real hybrid signatures.
- Only the reference CLI reads the policy so far; the Rust core and both SDKs come next. The site's download and its
  pages now name reference CLI 0.4.0.

### Changed — footers close on one action; the home page says who authorized an agent (site)

- The footer of the home page, the ten content pages and the 404 page now opens with one line and one action:
  "Verify an agent. Then try to forge one." with the button "Try it, 20 seconds" to `verify.html#try`, the Verify
  page's own words. It ends on a large light-grey AINRA wordmark. The shared footer is `site/_includes/footer.html`;
  the home page and the 404 page carry the same block.
- The home page has a new question, "Who authorized an agent, what may it do, and until when?". It describes what a
  passport already does (Standard §6 A3, MTS F5, `chain.rs`): every hand-over of authority is signed by both sides,
  authority only narrows, and once an agent is switched off new requests are refused within the freshness window,
  while a stream or connection already open is not cut.
- "Is it ready for quantum computers?" adds: "When an algorithm weakens, a new one is added beside it and passports
  are reissued with their history intact." That is the procedure in `docs/CRYPTO-AGILITY.md`, drilled in
  SUITE-MIGRATION-01.

### Changed — the site says who pays and who earns, who founded AINRA, and that agents keep their keys (site)

- A reader took "non-profit" to mean that nobody earns. The home page now answers "Who pays, and who earns?":
  companies buy passports from registrars, registrars are companies that set their own prices and keep what they
  earn, registrars pay the root a flat accreditation fee and at most 10 cents per agent per year (a fee that can
  only stay or fall), grants cover the start, checking is free, and nothing is charged before the real root exists.
  This is the model the Standard and D-077 already set; the foundation page's economics section, the docs answers
  "Is AINRA a company?" and "What does it cost?" (a passport costs what its registrar sets), the five-questions
  page, `llms.txt` and the README say it in the same plain words.
- The home page's short descriptions say "registrars sell passports … anyone checks them offline for free" instead
  of ending on "non-profit".
- A second new card answers "Do I have to replace the keys my agents already use?": no, a passport ties the key an
  agent already has to an accountable owner and an off switch every checker reads.
- The home page and the foundation page name the founders.

### Added — `@ainra/mcp` is listed on the MCP registry (docs)

- `@ainra/mcp` is listed on the official MCP registry as `org.ainra/ainra` 0.10.2 (15 December 2026, UTC).
  `docs/MCP-REGISTRY.md` says so, how each later release is listed, and that its shell blocks, which now hold no
  comments, paste into sh, bash or zsh.
- The trusted publishers on npm and PyPI name the organisation since 15 December 2026; `docs/PUBLISHING.md`,
  `publish.yml` and `docs/ORG-MOVE.md` say so, and the dated records keep the owner of their day.

### Fixed — the site's count of releases is checked past nine (tools)

- `tools/status-consistency.mjs` compares every "N signed releases" on the site with the number of release boards.
  Its pattern knew the words one to nine only, so from the tenth release on the count was never compared, and
  "sixteen" stood unchecked. It now knows every word its number map has, which reaches twenty-five, and it reads a
  claim with inline markup inside it: the foundation page's sentence still said sixteen releases and v0.10.1.

### Added — switch an agent off, on your own machine (examples)

- `make switch-off` runs [`examples/switch-off.mjs`](examples/switch-off.mjs). A registrar starts on loopback under
  a test root made from 32 random bytes for this run only, and issues a passport. `@ainra/edge` accepts it, holding
  only the signed directory and the two root keys. The registrar revokes it, the gate refuses the next copy as
  `revoked`, and the time from the revoke to the refusal is measured and printed.
- It then shows what a copy kept from before the revoke still does, and checks each line instead of stating it: the
  same gate accepts it now, refuses it as `stale_status` once the five-minute freshness window has passed, and a
  gate with currency on refuses it at once. A printed control shows that a currency gate which never saw the
  revocation still accepts that copy, so the refusal comes from the newer head it remembered. If a run is slow
  enough for the copy's 30-second head to age out, the currency line says so instead of being judged.
- Nothing leaves the machine, and the registrar and its files are deleted at the end, Ctrl-C included. The run exits
  1, saying why, unless the passport was accepted before the revoke and refused as `revoked` after it. Nothing in the
  protocol changed.

### Added — a gate test for status from the wrong registrar (vectors)

- `vectors/v1-gate` 43 → 45; every earlier vector is byte-identical. `g44` gives a gate a directory with two
  accredited registrars. A presenter takes the first registrar's revoked passport and staples to it the second
  registrar's all-clear list: genuinely signed by the second registrar's own status key, under its own published
  URI. The answer is `stale_status`, because a status answer counts only when it comes from the registrar the
  passport names. `g45` is the control: the same two-registrar directory with the passport's own signed list says
  `revoked`.
- No verifier changed. The Rust gate, `@ainra/sdk`, `@ainra/edge` and the Python SDK already refused this; until
  now only its two halves were pinned (`g10`, another URI; `g12`, a key the directory does not publish). All
  implementations agree on all 45.

### Changed — pages change under a header that stays in place, and four details on the home page (site)

- **Between pages:** in a browser that supports view transitions between pages, the old page fades and the new one
  rises 8 px into place, with the header and the phone's tab bar carried across. The band that used to cover the
  screen no longer plays there. It still opens the first page of a visit, and it still makes the change in a browser
  without that support. Measured in headless Chromium from a click until the change is over and the new
  page is fully in view, at 1440 and 390 wide: about 1240 ms before, about 380 ms now (median of five). The new
  page's own entrance, its title and first blocks, ends later in both cases.
- **AINRA World:** opened from the round window on the home page, that window moves to the middle of World's loading
  screen and becomes its mark. World starts drawing when the movement ends, up to 0.36 s later than before.
- **Home page:** the blue band's top edge is eight rows of dots that rise with the scroll; a question card shows its
  blue edge on a press as well as under a pointer; the two drawings are uncovered as their row arrives, and come 2.5%
  nearer under a mouse.
- With Motion off, or a system set to reduce motion, none of this moves. No visible word changed.

### Changed — the home page's questions are its row of cards (site)

- The nine questions people ask are no longer a separate list further down the home page. They take the place of the
  row of six cards higher up the page, which is now headed "Questions people ask": one card a question, with its
  icon, the question and the same answer word for word. The six cards they replace (who the agent is, who stands
  behind it, what it may do, whether it is still trusted, whether it was logged, whether this request is its own)
  are gone from the home page.
- Each question is a heading, so the site's search finds it; a result for a card off to the side of the row brings
  that card into view before it takes focus. The row keeps its arrows and sideways scroll on every width.

### Fixed — a search result on the site lands on its heading (site)

- The site's search linked a heading that has no id of its own to the nearest id above it, often another part of
  the page: on the news page "November 2026" opened the December entry, on the verify page "The verdict" left its
  heading out of sight and "Or paste your own bundle" pointed at a hidden button. A result now links to the
  heading's own id, else to the part of the page that holds it.
- Opening a result by a plain click or Enter also scrolls to its heading and moves keyboard focus to it, opening a
  closed disclosure that holds it; a result on the same page is scrolled to at once. Which heading was asked for is
  kept in the tab's session storage and used only within ten seconds of the click: the next page that runs the site's
  script removes it, using it only if it is that page; the World view does not run that script, so the entry waits
  there until the next page that does. It never leaves the browser. A result opened in a new tab, and any page without
  scripts, follows the link alone.
- Measured at 1440x900 and 390x844: 145 of the 150 results that point into a page land with their heading on
  screen and focused; the other five are two steps of the get page's flow that are not shown yet, two headings of
  AINRA World's side panel, and one entry that is not a heading.
- Each month on the news page has its own anchor (`m-YYYY-MM`).

### Docs — the landscape, re-checked 11 December 2026

- `docs/LANDSCAPE.md` has a section for the weekly pass of 11 December 2026, each item read at its own source that
  day: a delegation profile that fails closed when its status is too old, a draft for a signed receipt of a
  revocation request, an agent identity SDK whose advisory says it accepted expired delegations, the agent passport
  draft at its fourth version, a third Internet-Draft that defines an "agent passport", one certificate authority's
  agent passport product page, and an outside question about the Agent Name Service's signature algorithm. The
  section on naming collisions counts three drafts and the product.
- Not a sweep: the counts stay the August floor.

## [0.10.6] — 2027-01-01

The release commit; its board is `docs/releases/v0.10.6-board.md`. A security release for whoever runs a registrar
on the 0.10 line (INC-2026-027, HIGH), beside 0.11.3. **No package on npm or PyPI changes. Those of this line stay at
0.10.5, and if you use only them you don't have to do anything.** It carries the fix of 0.11.3 and nothing else:
- **a registrar forgot a passport it had given out** (D-151): when the disk refused a save, `registrar-box` answered
  200 all the same. After its next start no withdrawal reached that passport. What it cannot save it does not answer as
  done now, and at every start it holds its log against its records.
- You build `registrar-box` and `ainra` from the source at the tag. `ainra` is on the release page as well.
- The Node reference CLI in this tree (`apps/cli-node`, 0.3.5) is an old one, and its faults INC-2026-026 and
  INC-2026-028 are not repaired here. Use the download on ainra.org, 0.4.2 or later.
- No reason is new, no test vector changes, and a registrar whose disk works answers as before.

The post-mortem is in `SECURITY.md`.

### Security: a registrar forgot a passport it had given out

- **When its disk refused a save, `registrar-box` still answered 200 with the passport** (INC-2026-027, HIGH, D-151).
  After the next start it did not know that passport: a withdrawal of the agent left it valid, and the next agent got
  its place in the status list. It answers 503 now, hands out nothing that is not saved, and takes nothing new until a
  save works. `/revoke` still works, and the withdrawal is in the served list at once. The old registrar's side of a
  move (`/transfer-out`) can be refused meanwhile, and its 503 says that it was not done.
- `registrar.json` and the other state files are written beside the old one and put in its place in one step. A stop
  inside a save left half a file, and the registrar could not start.
- A full disk or a power cut leaves no half entry in the log.
- At its start a registrar holds its log against its records. What only the log knows is withdrawn and said by name.
  Where its place in the status list was given out again, the registrar does not start and names both.
- New: `ainra log-check <dir>` compares the two in an existing registrar and changes nothing. `--withdraw` withdraws
  what it finds. It can't see a withdrawal that was lost.
- `ainra ctl status` said "Memory moved forward" also when it could not write its memory, and took a memory it could not
  read for a first look. It ends with 2 now.
- `GET /health` has a new member, `unsaved`. A refusal because the log or the disk fails is 503 and no longer 400.
- **What you should do:** if you run a registrar, upgrade `registrar-box` and `ainra`, run `ainra log-check` on its
  folder, compare your own list of withdrawals with `GET /records`, and give the service the folder and not the single
  files in it. The packages on npm and PyPI do not contain this code. They stay at 0.11.2 and 0.10.5.

### Corrected: a fault of October was in two releases (INC-2026-005)

- `SECURITY.md`, D-080, the incident log and the section of 0.5.0 below said that no release had the registrar that
  forgot a withdrawal at its next start. 0.4.0 and 0.4.1 had it, and 0.5.0 is the first release without it. We ran the
  registrar of 0.4.0 to be sure: a withdrawn passport was valid again after a restart. If you still run one of the two,
  upgrade.

## [0.10.5] — 2026-12-27

The release commit; its board is `docs/releases/v0.10.5-board.md`. A security release for the 0.10 line
(incidents INC-2026-024 and INC-2026-025, HIGH), beside 0.11.2, published to npm (under the tag `line-0.10`, so
`latest` stays on 0.11) and PyPI from the tag on the operator's instruction. It carries the two security fixes of
0.11.2 and nothing else. Each needs a mistake in a service's own code before anybody can use it:
- **a gate's setting written as text switched a check off** (D-148): with `requireSignature: "true"` or `1` the Node
  gate asked for a signature and skipped the look at the body. Our documentation says `true`, and we know nobody who
  writes it otherwise. A gate now reads every setting once at its start, and a wrong one stops the start. The
  command `ainra verify-request` does the same with its flags.
- **a check without a time said yes to a passport that had ended** (D-149): `verify` with the time left out, and a
  gate whose clock answers with a promise. Every example of these packages passes the time. A time that is no number
  is refused now.
- **what they do not do:** a setting of the right kind is taken as written, and so is a time that is a number and
  wrong. In the packages of this line a name that is not known still passes.
- No reason is new, no test vector changes, and a gate whose settings were right answers as before. A service whose
  settings were wrong does not start after the upgrade until they are put right.

The post-mortems are in `SECURITY.md`. Versions 0.10.4 → 0.10.5 in the five packages.

### Security: a gate's setting written as text switched a check off

- In the Node gate (`@ainra/middleware`) `requireSignature: "true"`, which is what a text file or an environment
  variable gives, or `1`, asked for a signature and skipped the look at the body. A request that an agent had signed
  without a body was let in with a body somebody else sent behind it (INC-2026-024, HIGH, D-148). In 0.11.1 and 0.10.4
  that also takes HTTP/2 and a body parser in front of the gate that keeps no original of the body; over HTTP/1.1 they
  refuse it. 0.10.2 and 0.9.1 let it in over HTTP/1.1 too. With `true` 0.11.1 and 0.10.4 refuse it; up to 0.10.2 a body
  could pass over HTTP/2 with `true` as well (INC-2026-020). Whoever uses it has to hold a request that the agent signed
  without a body, while it is fresh. The documentation, our examples and the TypeScript types say `true`; plain
  JavaScript takes anything. We know nobody who writes it so.
- Other settings were taken without a word as well. A deny entry that can match nothing (`REGISTRAR-07`,
  `ainra:registrar-07:acme`, one ending in `*`) denied nobody. A limit that is no number (the edge's `maxBodyBytes:
  "1mb"`, a store with `max: NaN`) limited nothing, and the edge's `createStore({ max: -1 })` never came back from its
  first `put`. In Python `unauthenticated_status="false"`, a setting for test files, switched the check of the status
  list off for a registrar whose status key the verifier did not have. The command `ainra verify-request` passed over
  `--max-directory-age 3600s`, `--now tomorrow`, a `--deny` entry of that kind and any flag it did not know.
- Every setting of a gate, a verifier and a store is now read from your object one time, when it is made, and every
  later line reads that copy. A yes or a no is exactly `true` or `false`. A limit is a whole number in its range. The
  freshness class is `F1`, `F2` or `F3`. A deny entry is a registrar id, a lineage or an exact name, in lower case, as
  the gate compares them. A policy is a plain object. Anything else stops the start with a sentence that names the
  setting, what was given and what is taken. `ainra verify-request` does the same with its flags, with exit 2, before it
  reads a file.
- In 0.11.2 a name the gate does not know stops the start too, and the sentence lists the names it knows. The packages
  of 0.10.5 do not have this.
- **What it does not do.** It checks what kind of thing a setting is, and cannot know what you meant: `requireSignature:
  false` is taken as written. A name that is not known still passes in the places we know: `createDecisionLog`,
  `createDirectoryHolder`, `verifyPresentation`, `verifyWimseRequest`, the MCP tool `ainra_verify`, the pilot's flags
  and the other commands of `ainra`. The packages of 0.10.5 check no names, apart from what Python itself refuses.

**What changes for you.** Nothing, if your settings were written as the documentation has them. If one was wrong, the
gate or the verifier is not made, and the error says which setting, what it was given and what it takes:

| You wrote | It used to | Now it stops, and says |
|---|---|---|
| `requireSignature: "true"` or `1` (Node) | ask for a signature and skip the look at the body | `ainraGate: requireSignature must be true or false. "true" (text) was given.` |
| `requireSignature: 0`, `""` or `null`; Python `require_signature=0` or `None` | run without signatures | the same sentence |
| Python `require_signature="false"` | ask for signatures | `AinraGate: require_signature must be True or False.` |
| Python `unauthenticated_status="false"` | switch the check of the status list off where the status key was missing | `Verifier: unauthenticated_status must be True or False.` |
| `currency: "false"` | switch currency on | `currency must be true or false.` |
| a deny entry such as `REGISTRAR-07`, `ainra:registrar-07:acme`, `acme:billing`, one ending in `*`, an empty one, a hole in the list | deny nobody | `policy.deny[0] is "REGISTRAR-07" (text), and that can match no passport`, with the three forms an entry has |
| a policy that is a `Map`; in the SDK, one that is `null` | be no policy at all; refuse every passport | `policy must be a plain object` |
| a limit as text or `NaN`: the edge's `maxBodyBytes: "1mb"` and `maxPrimeBytes`, `maxDirectoryAgeS: "3600"`, a store's `max: "2"`, Python `max_body="1mb"` | limit nothing, work by accident, or fail at the first request | for a store: `max must be a whole number of bundles, 1 or more.` |
| a store with `max: 0` | keep one bundle, or none at the edge | `max must be a whole number of bundles, 1 or more.` |
| the edge's `createStore({ max: -1 })` | never come back from its first `put` | the same sentence |
| the edge's `maxBodyBytes: null` | refuse every body | `maxBodyBytes must be a whole number of bytes, 0 or more.` |
| freshness `"f1"` or `"F9"` in the SDK and in Python, `null` in the SDK (the edge gate stopped already) | refuse every passport as stale | `freshness must be "F1", "F2" or "F3".` |
| the policy where the audience stands, `fromDirectoryB64(d, ed, slh, "F2", false, { deny })` | run with no policy | `audience must be text` |
| `seenNonce` without `requireSignature: true` | never be asked | `seenNonce is given and requireSignature is not true` |
| a gate given no verifier (`Verifier.fromDirectory` answered `null`), or a promise of one | fail at the first request | `the verifier must be a Verifier` |
| `ainraPrime` without a store | fail at the first request | `store must be an object with get() and put()` |
| Python `ainra_gate(...)` with a wrong setting | take it without a word, or fail when the app was built if the name was unknown | stops where the gate is described |
| `ainra verify-request --max-directory-age 3600s` | leave the directory's age without a limit | exit 2: `--max-directory-age must be a whole number of seconds.` |
| `ainra verify-request --now tomorrow` | read the machine's clock | exit 2: `--now must be a whole number of seconds.` |
| `ainra verify-request --deny REGISTRAR-07`, or a flag it does not know | deny nobody; not look at the flag | exit 2, and names it |

What still works as it did: a setting that is left out or `undefined`; `null` for something a gate holds or calls, such
as a store, a log or a function, and for the `max` of a store or a nonce cache; Python's `None`, except for a yes or a
no and for `prime_path`; the edge's `maxBodyBytes: 0`, which takes no body at all; and a bare label such as `acme` as a
deny entry, because by the grammar it is a registrar id.

`checkRequest` has no start of its own. It reads its settings at each call and throws on a wrong one. No passport makes
it throw.

To find out before you upgrade a service, install 0.10.5 in a test, make your verifier and your gate there with your
real settings, and call `verify` once with your real clock. If the gate is made and a good passport verifies, nothing
changes for you. The version you run now makes nearly every wrong gate without a word, so a test of it shows nothing.

### Security: a check without a time said yes to a passport that had ended

- `verifier.verify(bundle, now)` in `@ainra/sdk` holds every window to the time it is given. When that time was no
  number, each comparison answered "no", so nothing had ended and nothing was stale (INC-2026-025, HIGH, D-149). With
  the time left out, `NaN`, text that is no number or a promise, a passport that ended ten years ago was valid. A status
  list from before a revocation counted, so a revoked agent could go on with it. `ainraGate` did the same when it was
  given a clock that answers with a promise (`now: async () => ...`). 0.11.1, 0.10.4, 0.10.2, 0.9.1 and 0.7.0 all do it,
  and the source of the releases before them has the same comparisons, back to 0.2.0. Told the right time, each of them
  refuses.
- It touches a service whose own code calls `verify` and leaves the time out, or gives a gate such a clock. Plain
  JavaScript allows the first and TypeScript does not. A service that follows our pages is not touched: every example of
  these packages passes the time, and a gate that is given no clock reads the machine's.
- A time is now a finite number of seconds, 0 or more. With anything else `verify`, `verifyLink`, `verifyHeadReceipt`
  and `applyGatePolicy` answer `invalid` with the reason `schema_violation`, and `verifyPresentation` and
  `verifyWimseRequest` answer `presentation_stale`, also for a greatest age that is no number. The verifier says once on
  the error stream that the refusal is about its own clock. No reason is new, and `verify` still never throws. The
  Python package refuses `nan` in the same way.
- A gate asks its clock once when it is made, and is not made if that gives no number. If the clock gives none later,
  the gate refuses that request.
- Two things beside the packages had the same mistake. `provePersonhood` in `kits/personhood` took a binding of any age
  when its clock was left out, and answers `binding_stale` now. `ainra verify` and `ainra list` check a trial registrar,
  made with `ainra init`, for 21 April 2026 when no `--now` is given, and did not say so. They say it now, and a `--now`
  that is no whole number stops the command with exit 2.
- `renewalDue` said "there is time" to a clock that is no number, and says "due" now.
- **What it does not do.** A wrong time that is a number is taken as it is: a clock that runs an hour behind can let a
  passport in for an hour after it ended.

**What changes for you.** Nothing, if you pass the time as a number:

| You wrote | It used to | Now |
|---|---|---|
| `verify(bundle)` with no time, or with `NaN`, text that is no number or a promise | pass every question about time: an ended passport and an old status list counted | refuses: `schema_violation` |
| `verify(bundle, "1798300000")`, the time as text, or a `Date` | work by accident; refuse every passport as `expired` | refuses: `schema_violation` |
| a gate with `now: async () => ...` | let a passport in that had ended | no gate is made: `now() must give the time in seconds, a number` |
| `verifyPresentation` with `maxAgeSecs: "5m"` or `NaN` | have no limit | refuses: `presentation_stale` |
| Python `verify(bundle, float("nan"))` | say `valid` | refuses: `schema_violation` |

If a call of yours left the time out, it refuses every passport after the upgrade until you pass
`Math.floor(Date.now() / 1000)`.

## [0.10.4] — 2026-12-26

The release commit; its board is `docs/releases/v0.10.4-board.md`. A security release for the 0.10 line (incident
INC-2026-023, HIGH), beside 0.11.1, published to npm (under the tag `line-0.10`, so `latest` stays on 0.11) and PyPI
from the tag on the operator's instruction. It carries the security fix of 0.11.1 and nothing else:
- **a passport is proven to its registrar's own log** (D-145): up to 0.10.3 no verifier read the name of the log a
  checkpoint is of. An accredited registrar could keep passports in a second log that nobody watches, and every gate let
  them in. Upgrade every AINRA package you run, the `ainra` command and `registrar-box`. Only an accredited registrar
  could do this, and the two that exist are ours, on test keys.
- **what it does not do:** it finds no second history that a registrar signs under its log's right name. Only outside
  witnesses would, and no gate asks for their signatures yet (D-121).
- The Rust, TypeScript and Python code all change. A passport that its registrar kept in a log of another name is
  refused from now on.

The post-mortem is in `SECURITY.md`. Versions 0.10.3 → 0.10.4 in the five packages.

### Security: a passport from a log nobody watches was let in

- Every verifier we publish checked who signed the checkpoint a passport is proven under, and not which log it is of:
  `@ainra/sdk`, `@ainra/middleware`, `@ainra/edge`, `@ainra/mcp`, PyPI `ainra`, the `ainra` command and `registrar-box`,
  in every release up to 0.10.3 on this line and up to 0.11.0 on the newest (INC-2026-023, HIGH). So an accredited
  registrar could put passports only into a second log under a name of its own. Every gate let them in, and nobody who
  watches that registrar's log could see them. The checkpoint must now be of the registrar's own log,
  `ainra-log/<registrar>`, or the answer is `checkpoint_invalid` (D-145). The same holds for links and for a registrar's
  receipt for a decision log's head. **Upgrade every AINRA package you run.** Only an accredited registrar could do
  this. The two that exist are ours, on test keys, and each keeps its log under the right name.
- **If you hold a passport, look which log it is in.** One that your registrar kept in a log of any other name is
  refused from now on, whether the registrar meant to hide it or only called its log something else. It cannot be moved
  to another registrar, whose door asks the same question first. It has to be issued again. To look: `checkpoint.origin`
  in the bundle you present (`log_origin` in a registrar's own record of it) must be `ainra-log/` and your registrar's
  id, which stands between `ainra:` and the next colon in your passport's name. A passport in that log keeps its answer.
- This does not end hidden passports. A registrar can still sign a second history under its log's right name, and a gate
  still lets a passport from it in (D-121). If it signed both at one size, the two signatures are a proof the root's
  door acts on the same day (D-098); under two names they were none. A registrar that keeps the sizes apart leaves no
  such proof, and the ordinary notices apply. Nothing here finds such a history. Only outside witnesses would, and no
  gate asks for their signatures yet.
- `ainra log-verify` holds a record to the registrar whose folder it is in. It took one that named another registrar.
- The published corpus of this line stays as it was. Ten vectors that ask which log a passport, a link and a receipt
  are proven to stand beside the Python tests (g75 to g79, l95 to l97, d34 and d35); the corpus of the newest line has
  them with 34 passport vectors, `log-name-*`.
- The copy of the SDK and the browser engine that the pages and `examples/verify-in-browser` serve are built from this
  code. The verify page, the registrar explorer and `ainrascan` say what `checkpoint_invalid` now means, and
  `ainrascan` reads the name of the log itself.
- The verify path of the Master Technical Specification (§8) says the rule in one new sentence, approved on
  25 December 2026 (`docs/AMENDMENTS.md`).

## [0.10.3] — 2026-12-23

The release commit; its board is `docs/releases/v0.10.3-board.md`. A security release for the 0.10 line (incidents
INC-2026-016, INC-2026-017, INC-2026-018 and INC-2026-020, HIGH, and INC-2026-019, INC-2026-021 and INC-2026-022,
MEDIUM), beside 0.11.0, published to npm (under the tag `line-0.10`, so `latest` stays on 0.11) and PyPI from the tag on
the operator's instruction. It carries every security fix of 0.11.0 that needs no new rule, and none of its new
features. The Python, Node, edge and Rust code all change:
- **the Python gates check WebSockets** (D-129): `AinraGate` and `AinraLinkGate` passed WebSocket connections to the app
  unchecked, in every release up to 0.10.2. A handshake is now checked like any request and refused before the app sees
  it.
- **a Python gate asks a delegation chain for its delegators' passports** (D-131): from 0.10.0 to 0.10.2 a gate built
  from a signed directory dropped `chains_bound_from_leaf`. A directory entry whose cutoff is not a log position is now
  refused by the Python and TypeScript packages, as the core always did.
- **one request header can no longer stop a Node server** (INC-2026-019),
- **a signed request is checked with its body, at every door** (D-134, INC-2026-020),
- **one request can no longer hold up a server** (D-139, INC-2026-021),
- **a passport key is never made from public facts** (D-142, INC-2026-022), and
- **the gates give one answer about a malformed record** (D-133, INC-2026-018), all five below.

Two faults that were no security faults are fixed too: the Node gate refused the signed requests of ordinary HTTP/2
clients, and answers streamed behind the Python gate stopped after their first part.

All seven post-mortems are in `SECURITY.md`. Versions 0.10.2 → 0.10.3 in the five packages.

### Security — one request header could stop a Node server

- A passport header that decodes to the JSON word `null` made `ainraGate` and `checkRequest` (`@ainra/middleware`, every
  release up to 0.10.2) raise an exception where they should have refused. Nobody got in; a framework that catches
  answered 500, and a plain Node server that does not catch stopped. Anything that is no presentation is now
  `schema_violation` (INC-2026-019). `verifyWimseRequest` in `@ainra/sdk` raised on a token whose header or payload is
  `null`, and now answers `instance_sig_invalid`.

### Security — a signed request is checked with its body, at every door

- Three packages could accept a signed request with a body its signature does not cover (INC-2026-020, D-134):
  - `ainraGate` with `requireSignature` (`@ainra/middleware` 0.5.0 to 0.10.2) could miss a body the request did not
    announce: over HTTP/2, where it need not; over HTTP/1.1 on a Node from before the fix of CVE-2026-58044, where many
    empty header fields hide the announcement; and up to 0.7.0 over any version. The gate now refuses a signed request
    when it can tell that there is a body it was not shown. Any other it holds to having none: the first byte of one
    ends the request before your service reads it. **Put the bytes of the body in `req.rawBody` before the gate, on
    every route that takes one. If your server speaks HTTP/2, read them from the request yourself:** a body parser that
    looks for a length passes by a request without one, and the gate then refuses it.
  - `@ainra/edge` 0.7.0 to 0.10.2 did not look at the body of a `GET` or `HEAD`, which `workerd` hands to the
    app. It now looks at every body, and refuses a request that announces one the runtime dropped.
  - `verifyPresentation` in `@ainra/sdk` 0.5.0 to 0.10.2, and `checkRequest` in the middleware that calls it, believed a
    caller who passed no body. They now refuse a request that says it has one. They also took an `ArrayBuffer`, the form
    `fetch` gives, for no body, and so did `signPresentation`. **A body is now bytes, an `ArrayBuffer` or text on both
    sides; a parsed one is refused, and `signPresentation` raises on it.** `bodyNotAtHand` is the rule, exported.
  - `verifyWimseRequest` in `@ainra/sdk` 0.5.0 to 0.10.2 compared `Content-Digest` with the body only when it was given
    one that was not empty, so a body could be cut out. **Pass the raw body on as `req.body`.**
- `verifyWimseRequest` also refuses what a JOSE library refuses: a critical parameter it does not know, an unencoded
  payload, a token that is not valid yet, bytes that are no UTF-8, a part of the request covered twice, one label for
  two signatures, and a workload name with a query, a fragment or a `..` in it. Only the passport's own holder could
  have signed those. A running copy can no longer be named `.` or `..`.
- An accepted WIMSE request says whether the client asked for a signed answer (`signResponse`). Nothing here signs one;
  the draft wants a service that does not to answer 501.
- `make shapes` puts bodies to the three gates, the tests ask Node's own servers and workerd, and `make wimse-check`
  puts 281 odd requests to our verifier and an independent one: what theirs refuses, ours refuses.

### Security — one request could hold up a server

- Three packages did work for a request without a limit (INC-2026-021, D-139). `@ainra/sdk` (0.5.0 to 0.10.2) took a
  time that grows with the square of a run of blanks in a signature header: 22 seconds for 180,000, on a server that
  accepts headers that long. The Python gate (`ainra` 0.4.0 to 0.10.2) read a body of any size into memory before it had
  checked anybody. `@ainra/edge` (0.8.0 to 0.10.2) on Node never answered a body over its limit that did not say its
  length.
- **The Python gate now refuses a body over 1 MiB with 413 where it reads one:** when no passport stands in the header,
  and with `require_signature`. Set `max_body` if your clients send more, and `max_prime` for bundles sent once (256
  KiB).

### Security — our registrar tools made passport keys that anybody could compute

- `ainra issue` made a passport's key from the lineage's name, and `ainra renew` from the passport's name and its first
  second, in every release from 0.2.0 to 0.10.2. `registrar-box` made it from the registrar's id: on every clock up to
  0.4.1, and on a pinned clock up to 0.10.2, as our TEST network ran until 23 November 2026 (INC-2026-022, D-142).
  Whoever had seen the passport could sign as the agent. The commands now draw from the operating system and stop if
  they cannot, and `registrar-box` repeats itself only in a drill whose registrar has keys from its id.
- If you issued or renewed with the command on a registrar with keys of its own, or ran one on a pinned clock, revoke
  those passports and issue new ones. Neither the command nor `registrar-box` keeps a copy of a key it makes: for an
  agent that signs its requests, issue for the agent's own key.
- `registrar-box` on a real clock no longer starts a registrar made by `ainra init`, whose own keys anybody can compute.
  It was meant to refuse them since 0.8.0 and let about every second id through, and every `--seed`. For a new
  registrar, let `registrar-box` make it in a new data directory. `ainra init` would give it the same keys again.

### Fixed — the Node gate refused signed requests of ordinary HTTP/2 clients

- They name the host in `:authority` and send no `host`. `ainraGate` read only `host`. It now takes `:authority`, and
  refuses a request in which the two differ (D-139).

### Fixed — answers streamed behind the Python gate stopped after their first part

- `AinraGate` (PyPI `ainra`, every release up to 0.10.2) told the app that the client had left as soon as the app had
  the body, when it had read that body itself: with `require_signature=True`, or with the passport in the body.
  Starlette and FastAPI listen for that while they stream an answer, and stopped after its first part. The app now
  hears the server itself. A request cut off in the middle is handed on as one that was cut off.

### Security — the gates give one answer about a malformed record

- Every release up to 0.10.2 accepted some malformed records that another of our gates refused. `@ainra/edge` read an
  object written as a list of its values as the object, and a status list cut short before its end as a whole one;
  `@ainra/sdk` read a checkpoint signature of an unknown mode as a delegate's and half a surrogate pair as text; the
  Python package accepted mandates it could not read or whose parents did not line up; both SDKs counted a running
  copy's name in letters and not in bytes, and read claims nested deeper than the core's 127 levels. Nobody could get in
  with this who should not: signatures, proofs, dates and revocation were still checked (D-133).
- Each implementation now reads through one table of what every member must be, asked before anything else. Members no
  reader knows are still ignored in the unsigned envelope and refused inside anything signed.
- A gate no longer looks at `now`, `audience`, `freshness`, `revoked_delegates` or `mandate_revocations` in a
  presentation at all, so a presentation that leaves them out, or fills them with anything, is judged on the rest.
- One unreadable status key in the directory made the edge gate refuse every registrar. It now costs only that one.
- **How a presentation is written:** every gate now reads the header, the proof of possession and a bundle sent once the
  same way: the JSON itself, or its UTF-8 bytes in base64url, canonical and unpadded. The Node prime door reads the raw
  bytes where it is given them (`req.rawBody`), not what a body parser made of them. `readPresented` in `@ainra/sdk` is
  that one reader.
- **Where it stands:** in the Node and Python gates a passport header that is there is the presentation, whatever it
  says; the Python gate looked in the body after a header it could not read. Both read the body field `ainra_passport`
  as they read the header, a digest included. A list of passports is no passport, and a proof of possession nobody can
  read is refused even where none was needed. The Python gate takes off the spaces a server leaves after a value, as
  uvicorn does on httptools.
- **A directory that pins a status list** (`distrust_status`) is refused whole on this line, by all three gates. The pin
  is a new rule (D-130), so it ships in the newest line only, from 0.11.0 on (`SECURITY.md`, "Supported versions"). The
  core always refused a directory with a member it does not know; the TypeScript and Python packages skipped the member
  up to 0.10.2 and would have believed the very list the root had ruled out. No published directory carries one. The day
  one does, a gate on this line cannot load it, and has to move to 0.11.
- `ainra_verify` in `@ainra/mcp` raised on a presentation that is `null`. It now answers `schema_violation`.
- `make shapes` writes every part of a signed passport, link, directory, status list and decision log in every wrong
  shape, and the presentation itself in every wrong spelling, and asks the three gates: about 11,300 questions, one
  answer each but for the 39 it lists with their reasons. The main line's gate vectors g59 to g74 and decision vector
  d33 stand beside the Python tests, and all three implementations are held to them. The published corpus is the one of
  0.10.2, unchanged. CI and the board now build the site's pages and the browser copy of the SDK again and check them.
- `verify_chain` in Python raised on a decision log line that holds half a surrogate pair. It now answers `schema`.
- `verifyInclusion` in TypeScript cut log positions to 32 bits while it walked a proof, so a true proof past leaf
  2,147,483,647 was refused. It walks any position JavaScript can count.
- **The browser copy of the SDK** (`site/vendor`, `examples/verify-in-browser`) was built on 17 November and lacked the
  fix for INC-2026-014. It is built again, unpacks status lists with a strict reader of our own in place of a library
  that checked neither length nor checksum, and `make site-check` now compares it with the source and runs the vectors
  through it without Node's `Buffer`, as a browser does.

### Changed — what a client or a service that did nothing wrong may notice

- At a Python gate, a WebSocket client that sends no passport is refused (D-129), and a delegation chain without its
  delegators' passports too, where the registrar binds its chains (D-131).
- A client that sends padded base64 or the `+/` alphabet, in `x-ainra-passport` or `x-ainra-pop`, worked with the Node
  and edge gates and never with the Python one; it is now refused by all three. What our own packages send does not
  change.
- A client that leaves out `chain_keys` or `hop_proofs` when there is no chain worked with the Python gate and never
  with the other two; it is now refused by all three. Send them as empty lists, as our registrars do.
- A client that sends an empty or unreadable passport header beside a good `ainra_passport` in the body worked with the
  Python gate and never with the Node one; it is now refused by both.
- A client that leaves out `now`, `freshness` or `mandate_revocations` was refused by the edge gate, and is no longer.
- On a Node server that speaks HTTP/2, a signed request that has no body is refused when it ends with an empty frame and
  gives no length: the gate decides before it can see that nothing comes. Read the body before the gate and put the
  bytes in `req.rawBody`, as the README shows, and it passes.
- A service that calls `checkRequest`, `verifyPresentation` or `verifyWimseRequest` itself must pass the raw body on, an
  empty one too when the request came in chunks. A parsed body was taken for none, and is now refused.
- `signPresentation` raises when it is given a parsed body. It used to sign the request as one without a body. Give it
  the bytes you send, or their text.
- An honest `GET` or `HEAD` that brings a signed body was refused by the edge gate, and is no longer.
- A Python gate refuses a body over 1 MiB with 413 when it has to read it: when no passport stands in the header, and
  with `require_signature`. A bundle sent once may have 256 KiB. `max_body` and `max_prime` set other limits.
- `ainra issue` and `ainra renew` make another passport key each time. A script that counted on the same one has to
  read it from the passport. `registrar-box` on a real clock no longer starts a registrar made by `ainra init`.
- An ordinary HTTP/2 client that signs its requests was refused by the Node gate, and is no longer. One that sends a
  `host` other than its `:authority` is refused.

## [0.10.2] — 2026-12-14

The release commit; its board is `docs/releases/v0.10.2-board.md`. A security release (incident INC-2026-015,
MEDIUM), published to npm and PyPI from the tag on the operator's instruction:
- **a crafted passport can no longer crash the Rust engine**: `serde_json` 1.0.150 → 1.0.157 (RUSTSEC-2026-0650).
  It reaches `@ainra/edge`, the CLI and a registrar built from the registrar kit. Upgrade `@ainra/edge` to 0.10.2
  and rebuild the CLI or the registrar from this tag. The TypeScript and Python packages never parsed with this
  library; they move to 0.10.2 only to keep the five versions together. The post-mortem is in `SECURITY.md`.
- Everything else here changes no verify rule, and the TypeScript and Python verifiers are the same code as in
  0.10.1: a registrar the network does not run (D-120), logs any public witness can cosign (D-121, a CLI command),
  the test network keeps real time (D-122, D-123, D-125), a registrar handed over to its organisation (D-124), the
  repository's home in the organisation (D-126), the counterfeit drill, and AINRA World and the questions on the site.

Versions 0.10.1 → 0.10.2 in the five packages.

### Changed — the MCP registry name is AINRA's own

- `@ainra/mcp` now names itself `org.ainra/ainra` (`mcpName`), in place of a name under a personal account. The
  registry proves this one with a DNS record on `ainra.org`. The package was never listed under the earlier name.
- `packages/mcp/server.json` is written to the registry's current schema. Before, it named version 0.3.0 and its
  description was longer than the registry accepts; a new test holds its name, version and lengths to the package.
- `docs/MCP-REGISTRY.md` gives the DNS record and the publishing commands, from the registry's own documentation.

### Security — three `serde_json` advisories on the verify path (RUSTSEC-2026-0649, -0650, -0659)

- **`serde_json` 1.0.150 → 1.0.157** (lockfile only). Unlike the earlier test-only bump, this crate is on the
  verify path: `ainra-core` parses a presented passport into a `Value`, the shape RUSTSEC-2026-0650 (a stack
  overflow on untrusted input) describes. Every release up to v0.10.1 locked 1.0.150. The scheduled `cargo-audit`
  job went red on 9 December and was seen on 10 December. RUSTSEC-2026-0650 reaches us, shown by a test: the
  advisory's payload aborts a 2 MB-stack thread on 1.0.150 and is refused on 1.0.157 (a release build first
  crashes at about 48 KB). It also reaches `registrar-box` as the registrar kit builds it (with the CLI), and our
  own home-node and staging builds of `witnessd`; ours listen only on loopback, and no outside registrar runs one
  yet. A witness built from the witness kit is not affected.
  Incident INC-2026-015 (MEDIUM); post-mortem in [SECURITY.md](SECURITY.md). The other two advisories do not reach
  our code paths; scoping in [SECURITY-ADVISORIES.md](SECURITY-ADVISORIES.md).
- **A pinning test**, `crates/ainra-adapter/tests/inc_2026_015.rs`: sends that payload through
  `Passport::parse_checked` and requires `schema_violation`. The site's browser verifier is rebuilt on the fixed
  crates; `@ainra/edge` carries the fix from its next release.
- **`ecdsa` 0.17.0 → 0.17.1** (lockfile only): 0.17.0 was yanked, which the CI gate's `cargo audit --deny warnings`
  also refuses.

### Added — questions people ask, on the home page (site)

- Nine short questions on the home page, just before the "today" section: who issues a passport, where passports are
  kept, whether a check costs anything or is seen, why "offline", how an agent is switched off and how fast (under
  60 seconds at the strict class F1, by `make soak-smoke`), what others can see, why no blockchain or token, the
  post-quantum signatures, and what is not done yet, which links to the live record. Each answer says only what
  the code and the Standard say today; the witness answer says no outside witness cosigns the log yet.

### Docs — the landscape, re-checked 4 December 2026

- `docs/LANDSCAPE.md` has a section for the weekly pass of 4 December 2026, each item read at its own source that
  day: the Agent Name Service's log measured again, the first decisions of the OpenID Foundation's Agent Auth
  working group, one AI lab's signature directory (three keys listed at once), one identity provider's lifecycle
  policies for agent identities, one vendor's index of its own agents, and the Token Status List's new state in the
  RFC Editor queue.
- The pass searched the IETF datatracker by document name, which the passes of 20 and 27 November had not done
  (the 12 November count covered only drafts revised between 28 October and 2 November). It returned 28
  Internet-Drafts with `agent-id` in the name. The file already described four; two more are now described from
  the parts read, one of which defines an "agent passport"; the other 22 are counted and not described. A draft
  the file has carried since 12 November was re-read at its second version. The section on naming collisions
  notes the two drafts that define an "agent passport".
- Not a sweep: the counts stay the August floor.

### Changed — two small effects on the home page, one sentence less, and the Network page no longer ends in a wall (site)

- The home page's film now arrives, once, as a grid of small dots that grow into large pixels and give way to the
  film (about a second and a half, after the page's intro). Behind the statement above the two ways in there is a
  fine wire grid bent toward one point, breathing slowly; the point follows the pointer where there is one.
- Both run on the page's one motion loop. With the Motion switch off or under reduced motion the first does not run
  and the second is one still picture; turning the switch off part-way fades to the film at once (0.6 s).
- Measured many times with the processor slowed four times, at 390, 1440, 1920 and 3440 px wide: the script a frame
  averaged between 0.4 and 1.3 ms in every run (budget 1.5). Its 95th percentile was between 1.1 and 3.1 ms (budget
  4), except one run at 1920 px that read 4.1 ms. The figures move with what else the machine is doing.
- The lead under the home page's film no longer ends with "An open standard, non-profit." The same sentence stays
  further down the page, under "What every check asks of an agent".
- The Network page, where no registrar can be reached (the published site), now says so in plain words and links
  to what does work there: checking any passport in the record, the replayed switch-off in AINRA World, the
  reference to run at home, and a demo. It used to give a developer's command and stop.
- The menu's "Browse the record" goes straight to the record on the Network page; it used to pass through an old
  address that redirects there.

### Added — AINRA World, a page that draws the test network from its record (site)

- `site/world.html`: the root, the directory's orbit, each registrar as a globe of dots (its signed status list, one
  dot per bit) with its log as a ring of entries around it, the witness, and every passport. Each check runs in the
  tab with the verifier the site ships; its proof is drawn as the runs of entries its hashes stand for.
- It has a replay with the record's dates, a table of every passport checked for real (also what a browser without
  WebGL2 gets), a seven-stop walk-through that ends on a real switch-off, and three character views.
- No library is added: `site/js/world-gl.mjs` is the page's own WebGL2 drawing code. Reduced motion stops all travel.
- What is drawn rather than read from the record (positions, light, motion) is named on the page.
- The walk-through's fifth and seventh stops aim at the globe, so the whole globe and the whole ring of entries
  stand inside the free part of the screen (measured from 320x568 to 1920x1080, low windows such as 1000x530
  included). On a wide screen each stop is now fitted and centred between the top bar and the timeline. Up to
  900 px wide the registrar filter steps aside for the walk, as it did on a phone, and a registrar chosen in the
  filter is set back to all when the walk starts. Ending the walk during a replay stops the replay.

### Changed — the home page's way in to AINRA World is alive (site)

- The round window pinned on the home page showed a still picture under its name. It now holds a small drawing in
  World's own vocabulary (`site/js/world-dot.mjs`): a globe of dots turning, a ring of entries circling it, and the
  reader's point checking an entry now and then. It is a drawing, not the record: no number is read from it.
- Its name moved from the middle of the window to a tab at its foot, so the picture is not covered.
- While the page is scrolled fast the window steps out of the way; it returns when the reader slows down (one
  wheel notch or an arrow-key press does not count as fast). While the Details panel is open in the same corner, the
  window stands beside it and no longer on its links. Keyboard focus always shows it. On a phone it still waits
  until the hero is scrolled past.
- It runs on the page's one motion loop: about half a millisecond a frame, one still frame with motion off, asleep
  while the tab is hidden. Without scripts the still picture remains.

### Added — the home page says what the work is for, above its two ways in (site)

- One new block on the home page, above "Join the founding table" and "Try it live": a small line, "Turning the
  future into a working present", and under it, in the page's large statement style, "The future is something you
  build. Not tomorrow. Today." The words are the maintainer's. Nothing else on the page changes.

### Added — a halftone band on the home page that opens AINRA World, and one article (site)

- The home page has a new band above its footer: a sky of dots in one ink over the top of a globe, drawn by the page
  itself, and a framed window with the words "The whole network, in one window." and a link that opens AINRA World.
  The sky is drawn once. Only the globe of points in the window turns, on the page's one motion loop; with the Motion
  switch off or under reduced motion it is one still picture. While the band is on screen the floating World button
  steps aside, because both open the same page; a keyboard focus on it still shows it. Without scripts the band is
  solid ink above and paper below, so its words can be read.
- Measured with the band on screen: 0.41 ms of script a frame on average and 1.2 ms at the 95th percentile at
  1440 px; with the processor slowed four times, 1.0 and 3.2 ms at 1440 px and 1.15 and 3.3 ms at 390 px. The budget
  is 1.5 and 4 ms.
- A new page, `five-questions.html`: "Five questions to ask before you let another company's agent in". It names the
  problem (an agent whose key is stolen cannot be switched off outside its owner's walls), five questions to ask of
  any answer, how AINRA answers them, and its limits today (among them: no outside witness yet). It shares the header
  and footer of the other pages and is in the sitemap and the site's search.
- Both load nothing from outside.

### Docs — numbers that had gone stale are corrected

- `README.md`: the preflight board has 66 rows (it said 26), the compliance probe catches five dishonest registrars
  (the sample board said 4), and `make repro` rebuilds 1,232 files (it said 838).
- `docs/STATUS.md`: `ml-dsa` is 0.1.1 (it said 0.0.4) and CI runs Node 22; the verifier has 21 verify reasons and a
  22nd from a gate's own policy (it said 20 and a 21st); the middleware suite is 46 tests (it said 18); the published
  artifacts are 1,232 files; "the rest of PLAN-M50" is gone from what is next, because that plan was finished on
  3 November.
- `ROADMAP.md`: the "Unreleased" row listed work that shipped in 0.7.0; it now lists what is on main since 0.10.1.
- Two dates on the site say when what they date last changed: the foundation page's register and the production
  record's figure on the Network page (both 25 November, when a link in each moved; both said 4 November).
- The README's sample board gives the browser-verifier row as the board prints it.
- Found by reading each document against the repository on 3 December 2026. No rule, vector or program changed.

### Changed — the demo page offers a 30-minute booking (site)

- `request-demo.html` now leads with "Book 30 minutes", a plain link to the project's booking page, beside "Email
  us". Both the card and the contact list say, before the click, that booking opens a separate site with its own
  cookies.
- The page still loads nothing from outside (measured in a browser). The link check, which reads pages as text,
  allows exactly that one booking address where it reads it as the target of an `<a>` link, a third named exception
  beside the source repository and the one video. It reads only double-quoted, lower-case `src=` and `href=`, and
  deliberately malformed markup can pass it: for the booking address it catches mistakes in ordinary edits, not a
  page written to fool it.

### Security — one advisory recorded with its reason (RUSTSEC-2026-0620)

- An advisory of 29 November 2026 names `curve25519-dalek` up to 5.0.0, which is under our signature check at 4.1.3.
  Its fault is in the AVX-512 code, and 4.1.3 compiles that code only on a nightly compiler. Everything we ship is
  built on the pinned stable one, so it is not in anything we ship; our fuzz and miri test builds use nightly and do
  contain it, and nobody relies on their verdicts. `SECURITY-ADVISORIES.md` has the scoping and `.cargo/audit.toml`
  the exception, with who else could be affected and what reopens it.
- Nothing is upgraded yet. The ceremony's FROST library requires exactly 4.1.3, so no lockfile without it exists
  today. The verify path alone can move, with `ed25519-dalek` 3; that is separate work.
- The preflight's "advisories" row now says what it checks: no advisory that is not recorded.

### Changed — the loading mark of AINRA World is liquid chrome (site)

- While World loads, its mark is drawn as polished metal that moves slowly, in place of ink bands. It is still our
  own shader with nothing fetched, about sixty lines in `site/js/world-mark.mjs`.
- It still falls back to the plain mark under reduced motion, without WebGL2, and where a canvas cannot be blurred,
  and it stops drawing once the loading screen has gone.

### Fixed — keyboard and reduced-motion faults on the home page (site)

- Under reduced motion, opening the Details panel from its tab by keyboard left focus on the page, so Escape did not
  close it. Focus now reaches the panel's close button: it is tried at once and then on each of the next sixty
  frames until it holds, while the panel is open and the reader has not put focus elsewhere. Escape then closes the
  panel and returns focus to the tab.
- Twelve observers in seven scripts, each watching one element, read only the oldest entry of a batch. They read
  the newest now, so a jump away and straight back cannot leave the hero film paused, or the Details panel, the
  World window, a ticker or a drawing in the state of a moment ago.
- The Details tab is no longer offered between 701 and 800 px, where its panel is not shown.

### Docs — the landscape, re-checked 27 November 2026

- `docs/LANDSCAPE.md` has a section for the weekly pass of 27 November 2026, each item read at its own source that
  day: the Agent Name Service's log measured again, five Internet-Drafts on revocation and delegation, one identity
  provider's beta for personal agents, and four entries not in the file before (the OpenID Foundation's Agent Auth
  working group, ARIA at aria.bar, the UK Financial Conduct Authority's page on agentic AI, and one vendor's index
  of its own agents). Not a sweep: the counts stay the August floor.

### Changed — two drill reports no longer change when nothing was found to have changed

- `docs/drills/STALENESS-DRILL.md` is regenerated from the record published on 23 November 2026.
- `tools/legibility-drill.mjs` keeps its report, time of run included, when a run finds exactly what the last one
  found. Before, every run rewrote the time and left the working tree changed.

### Changed — the repository's home is the AINRA-organization GitHub organisation (D-126)

- The repositories move from a personal account to the `AINRA-organization` organisation. The old URLs redirect.
- Every current link points there: the site, `security.txt`, `SECURITY.md` (including the private advisory form),
  the issue templates, the deploy units, the docs, and the `repository` field of every package (at the next release).
- The trusted-publisher settings at npm and PyPI change when the maintainer re-points them, before the next release.
- `tools/org-rename.sh` moves the repository links for any later move and regenerates the site and the month's
  operator report; the link check keeps accepting every earlier owner. The organisation named in `MAINTAINERS.md`
  is edited by hand.
- Historical records keep the links they were written with.
- `MAINTAINERS.md` names the maintainer and the organisation the maintainer owns.

### Added — what a revocation does to work already under way (docs)

- A new section of `docs/IDENTITY.md` explains it. A verifier's answer is about one request, and a revocation reaches
  every verifier within the freshness class that verifier chose. Nothing reaches back into work already accepted:
  that is for the business that accepted it to unwind. The signed, dated status list and `suspect_since` say from
  when. The section advises a check at every step that matters, and ends with `make outage-drill`, which shows each
  class's window and that a revoked passport never passes.

### Added — the counterfeit drill: forged, lookalike, self-certified, unlogged and replayed passports, all refused

- `make counterfeit-drill` takes every passport in the published record and the verifier that ships, and tries on
  each one the ways a counterfeit passes for the real thing:
  - **the real name from another issuer:** forged signatures (both halves, either half), the post-quantum half
    dropped, the whole passport issued in the name of a registrar nobody accredited;
  - **lookalike names:** a Cyrillic letter, capitals, a zero-width space or a trailing hyphen in the operator's
    name;
  - **a verdict the presenter writes itself:** `"verified": true` or a wider capability in the claims, `"verdict":
    "valid"` beside a revoked passport;
  - **not in the log:** no inclusion proof, a leaf past the signed checkpoint, a checkpoint the registrar never
    signed, another passport's genuine log entry presented as its own;
  - **outside its time:** after expiry, before validity, a status list replayed past its window, an old list
    re-dated to look fresh, either half of a status list's signature forged, another registrar's genuine status list
    presented as its own, a revoked passport's bit cleared inside the list;
  - **a counterfeit root:** the directory checked against another root (either half, or both), or with a registrar
    renamed in an order the directory accepts.
- Each trick that ends in a reason is pinned to the one reason its own defence gives, and each root trick must be
  refused by the root's signature alone. Where a trick meets one defence, a removed check cannot hide behind
  another.
- **Measured on 24 Nov:** all 15 published passports gave their published verdicts (9 valid, 6 revoked), and 214 of
  214 tricks were refused with their own reason.
- **Its witness:** a verifier that accepts everything is caught on all 214 tricks, and one that refuses with the
  wrong reason on all 210 that end in a reason.
- **Mutants caught:** copies of the SDK with one defence removed each fail the drill. These cover the status-list
  signature (and each half), the name rule, the checkpoint signature, the expiry and not-before checks, the root
  signature (and each half), and an inclusion check that skips the root comparison.
- **Some tricks meet two checks, each on its own.** Examples are a key forged in both halves, or another registrar's
  genuine status list, which is refused by the list's signature and by the check that a status list sits under this
  registrar's own status URI. For these two, each check is also met alone: the signature halves by the one-half
  tricks, the status-URI check by the conformance vector `l18`.
- **Another passport's genuine log entry** is refused by the inclusion proof, because the passport's own claims still
  name its own entry. Testing the separate check that a logged entry is this passport's own needs a passport whose
  signed claims name another entry in the log, and no published passport has one. The 24 `not-logged-binding`
  conformance vectors, built with test keys, test it.
- It runs in `make preflight` and in CI.
- **What it cannot test:** a verifier given the wrong root by whoever runs it.
  - Today `ainra ctl status` prints the root's fingerprint, the control room computes it from the roots it reads,
    and D-125 records it (`6677b9d45a0990ae`), for comparison out of band.
  - After the root ceremony, the SDK carries the production root itself (ADR-012).

### Changed — the published test network keeps real time (D-125)

- Moved on 23 November 2026. The directory was signed again as epoch 3, dated that day. The root, the registrars'
  keys, their logs and the fifteen passports are the same, and so are the verdicts: 9 valid, 6 switched off.
- The site's copy of the record was taken again and says `"clock": "wall"`. The control room reads it at today's date
  with no alarm.
- The directory must now be signed again at least every 92 days (next by 23 February 2027). Every passport on the
  network still expires on 12 April 2027 (D-122).

### Changed — the site meets touch, type and press rules

- Measured with a browser audit of eleven pages at 1440 and 390 px:
  - every control is at least 44 px on a phone and 28 px on a desk;
  - no text is under 11 px on a phone or 10 px anywhere;
  - a press shows the moment a finger lands.
- The menu enters from the control that opened it and leaves the same way. It respects reduced motion and the site's
  Motion switch.
- `control.html`'s status link had been drawn ink on ink (1.00:1) and is now legible.
- Copy buttons carry an outline copy icon while waiting and keep the Life glyph once copied. The icon is third-party,
  Apache-2.0: see THIRD-PARTY.md.

### Fixed — the site's verifiers check a bound delegation chain (D-113), and no longer refuse one

- Seven places in the site built a registrar's anchor from its two keys only, so `chains_bound_from_leaf` (D-113) and
  the distrust cutoff never reached the engine:
  - `verify.html`, twice: the list check, and the fallback for a pasted presentation;
  - `js/scan.mjs`, `js/home.mjs`, `js/calm.mjs`;
  - `js/get.mjs` and `js/demo-live.mjs`.
- **Effect on pages that build their own presentation:** they never checked a bound chain's parties, and still showed
  the right verdict for the record.
- **Effect on pages fed by a registrar's `/present`, which carries `chain_parties`:** they refused the valid bound
  passport (`support-bot@1.1.0`) as `schema_violation`.
- **The fix:** every site verifier now passes the whole accreditation (`anchorOf`) and each passport's
  `chain_parties`.
- **Measured with the shipped engines:**
  - all 15 test-network passports give the published verdicts (9 valid, 6 switched off), in Node and on `verify.html`
    with the WebAssembly core;
  - a bound chain with one party's log position moved is refused as `chain_party_unbound`.
- **Held by a new step in `make site-check`,** `tools/site-anchors.mjs`. It refuses an anchor written by hand, and its
  `--drill` proves it catches both mistakes.

### Added — the test network can keep real time (D-122)

- `AINRA_STAGE_CLOCK=wall` brings a network up at the real clock, and `make stage-wallclock-drill` rehearses both a
  network born that way and one moved from the pinned clock: no alarm from `ainra ctl status` at the real clock, the
  stale-directory alarm 100 days ahead, a pinned run over it refused. `accredit` takes the directory's date from
  `AINRA_DIRECTORY_ISSUED_AT`. The published network is unchanged and still pinned.

### Added — a registrar started for an organisation and handed over to it (D-124)

- `tools/managed-registrar.sh`: `create` starts a registrar for a named organisation and prints what the root's holder
  needs to sign it in; `handover` seals its whole state into one file under a passphrase; `receive` starts the same
  registrar elsewhere with the same keys and log; `confirm` destroys the copy here once the new home serves the same
  log. `make managed-registrar-drill`. The keys have existed on the first machine: `kits/registrar` says so.

### Fixed — a new registrar keeps its keys from its first start

- A registrar with keys from the operating system saved them only with its first write; restarted before that, it
  came back with other keys under the same id. They are now saved before anything is served.

### Changed — the network states its clock, and its surroundings read it there (D-123)

- A network's folder says which clock it keeps (`CLOCK`: `wall`, or nothing for pinned) and its published record says
  so too. The installer, the watchdog, the home watch, the quarterly signing, four drills, the site's live scripts and
  the control room follow that statement, so none of them has to be told. On a record that keeps real time the control
  room applies the 92-day cadence, and `make site-net-check` compares what must stay identical and what may only move
  forward. A pinned network, including the published one, is unchanged byte for byte.

### Fixed — an export from a registrar that keeps real time

- `/export` handed out each record with the checkpoint of its issuance day, so a re-verifier read a good passport as
  `checkpoint_invalid` once that day's delegate had lapsed. It now carries the current checkpoint, as `/present` does.
  A pinned registrar's export is unchanged.

### Added — logs any public witness can cosign (D-121, ACP-0005 draft)

- A registrar keeps a permanent Ed25519 note key and serves its checkpoint as a C2SP signed note (`GET /checkpoint`,
  `GET /note-key`); `ainra witness-submit` takes it to any c2sp.org/tlog-witness witness and checks the cosignature.
  `make witness-c2sp-drill` runs it against `litewitness`, an independent witness: cosigned, refused a bad proof and an
  untrusted key. A scheduled round for home nodes (`tools/witness-round.sh`, `ainra-home-witness.timer`) submits
  only a grown log, or once a day, and idles until a witness is configured. ACP-0005 (Draft) proposes the note key in
  the directory and an optional witness policy for verifiers.

### Added — a registrar the network does not run (D-120)

- `kits/registrar`: how an organisation runs a registrar and joins the test network, and how the root's holder signs it
  in. `tools/registrar-fingerprint.mjs`; outside registrars listed with a fingerprint given by a second channel, refused
  on a mismatch with nothing signed; publishing keeps an unreachable outside registrar's last copy.
  `make registrar-join-drill`. `tools/onboard-registrar.sh` retired.

### Changed — the agent-key-status Internet-Draft brought up to date

- `docs/ietf`: RSA keys, issuer links, keys in certificates, canonical bytes, actions in flight, the Web Bot Auth drafts;
  converted and checked with kramdown-rfc and xml2rfc, ready for its author to submit.

## [0.10.1] — 2026-11-17

The release commit; its board is `docs/releases/v0.10.1-board.md`. A security release (incident INC-2026-014, HIGH),
published to npm and PyPI from the tag on the operator's instruction, beside 0.9.1 for the 0.9 line:
- **a passport whose signed claims repeat a key is refused** (D-118): the TypeScript and Python verifiers accepted
  one, keeping the last copy, and the core accepted one inside a free-form object. All three now require the signed
  bytes to be canonical. Upgrade every package to 0.10.1 (or 0.9.1). The post-mortem is in `SECURITY.md`.
- Everything else here changes no rule: tools for watching the network (D-116), the root seed sealed and a home node
  (D-117), a node light enough for a small board (D-119), change proposals and Web4 (D-114, D-115), a kit for agents
  named by a certificate.

Versions 0.10.0 → 0.10.1 in the five packages.

### Security — a passport's signed bytes must be canonical (D-118)

- A passport whose signed claims repeated a key was accepted by the TypeScript and Python verifiers (the last copy
  counted), and inside a free-form object by the core too. All three now require the signed bytes to equal the
  canonical encoding, as links and decision records already did. Honest passports are unaffected.
- `vectors/v1` 1184 → 1187 (`duplicate-key-0000..0002`); every earlier vector is byte-identical and keeps its verdict.

### Added — a node light enough for a small board (D-119)

- `deploy/home-node/build-for-node.sh` builds the node's programs on the operator's machine for 64-bit ARM (static) and
  copies them over; the node's install scripts then compile nothing. `ainra monitor` keeps the log's compact range
  (at most 64 hashes) between runs and reads only new entries, a page at a time; `--full` reads everything.

### Added — the root seed sealed, and a home node for the test network (D-117)

- `tools/root-seal.sh` keeps the test root's seed encrypted at rest under the operator's passphrase; `tools/stage.sh`
  opens it in memory for a signing and shreds it after. `make root-seal-drill` (in `make ci`).
- `deploy/home-node/`: move the test network to an always-on node (`move-to-node.sh`), watch it every five minutes
  (`tools/home-watch.sh`, `ainra-home-watch.timer`, alerts once per alarm), and sign its directory from the machine
  that keeps the seed (`sign-for-node.sh`). `make home-watch-drill`.
- `tools/stage.sh` no longer makes a fresh root seed for a network that has published a root, and neither it nor
  `make stage-install` starts a second copy of a network that has moved to a node.

### Added — anyone can watch a registrar's log (D-116, PLAN-M53 step 11)

- `GET /log/entries` serves every log entry, a page at a time. `ainra monitor` checks the checkpoint under the
  directory's log key, that the log only grew, that every entry rebuilds the signed root, and names every passport
  under a watched operator that is not on its list. `kits/monitor`; `make monitor-e2e` in the live drills.

### Added — Web4, change proposals (D-114, D-115)

- `docs/CHANGE-PROPOSALS.md` and `docs/proposals/` (ACP-0001 active; ACP-0002 and ACP-0003 open); `docs/WEB4.md`;
  supported versions in SECURITY.md; a map of every document in `docs/README.md`.

### Added — a kit for agents named by a certificate (PLAN-M55 step 4)

- `kits/cert-link`: bring the certificate an agent already has; the kit reads its key (P-256, secp256k1, Ed25519, or
  RSA as RS256 or PS256), has the agent's private key sign the consent locally, and links it. It reads certificates
  and issues none. `make cert-link-e2e` runs it against certificates made by openssl, in `make live-drills`.

## [0.10.0] — 2026-11-17

The release commit; its board is `docs/releases/v0.10.0-board.md`. Published to npm and PyPI from the tag, by the
release workflow, on the operator's instruction. One change, from our own AI review of 7 November (D-104; called "the
first independent review" here until 1 January 2027):
- **a delegation chain names parties that hold passports** (D-113, PLAN-M53 R2): where the directory says a
  registrar binds its chains, every delegator presents its own passport and the keys that signed the hops must be
  theirs (`chain_party_unbound`, the 22nd reason). Every earlier vector keeps its verdict.
- The 0.9.0 version change also renamed a test dependency's version in `@ainra/edge`'s lock file (0.8.1 written as
  0.9.0, beside its 0.8.1 tarball). Lock files are not published; corrected here.

Versions 0.9.0 → 0.10.0 in the five packages.

### Security — a delegation chain names parties that hold passports (D-113, PLAN-M53 R2)

- A delegation hop's two signatures were checked under keys the presentation supplied, so a chain proved no more than
  the registrar's word (found by our own AI review, D-104). Where the directory says a registrar binds its
  chains (`chains_bound_from_leaf`, keyed on the log position), each delegator must now present its own passport
  (`chain_parties`): same registrar, same checkpoint, in its window, and carrying the key that signed its hop; the last
  hop must be signed by the subject's own key. Otherwise `chain_party_unbound`, a new reason (21 → 22).
- The registrar holds no party's key: it issues a bound chain only from hops both parties signed, and refuses an
  unsigned one once it binds chains (`POST /bind-chains`). The directory workbench gains `BIND_CHAINS`; a binding is
  never dropped or moved.
- `vectors/v1` 1169 → 1184; every earlier vector is byte-identical and keeps its verdict.

## [0.9.1] — 2026-11-17

The release commit; its board is `docs/releases/v0.9.1-board.md`. A security release for the 0.9 line (incident
INC-2026-014, HIGH), beside 0.10.1, published to npm (under the tag `line-0.9`, so `latest` stays on 0.10) and PyPI
from the tag on the operator's instruction. One change:
- **a passport whose signed claims repeat a key is refused** (D-118): the TypeScript and Python verifiers accepted
  one, keeping the last copy, and the core accepted one inside a free-form object. All three now require the signed
  bytes to be canonical. `vectors/v1` 1169 → 1172 (`duplicate-key-0000..0002`); every earlier vector keeps its
  verdict. The post-mortem is in `SECURITY.md`.
- `publish.yml` publishes a version older than npm's `latest` under its own line's tag.

Versions 0.9.0 → 0.9.1 in the five packages; `@ainra/edge`'s lock gets back the 0.8.1 version of a test dependency
the 0.9.0 bump had renamed.

## [0.9.0] — 2026-11-17

The release commit; its board is `docs/releases/v0.9.0-board.md`. Published to npm and PyPI from the tag, by the
release workflow, on the operator's instruction. The release in which AINRA reaches beneath other identity systems
(PLAN-M55 steps 1 to 3), with one security change to how a registrar is distrusted:
- **links for P-256 keys** (D-108), **issuer links** (D-110) and **RSA keys** (D-112): a key another system already
  issued, or the key an identity system issues tokens with, can be given an accountable owner and an off-switch;
- **a distrust cutoff pins the registrar's log head** (D-111): work a registrar logged after its cutoff cannot be
  slipped under it;
- the published test network has keys and a root nobody else can recompute or sign under (D-107, D-109);
- the pilot outlives requests it cannot read (INC-2026-013); the hosted verifier takes every key type.

Versions 0.8.1 → 0.9.0 in the five packages. Every earlier vector is byte-identical; the link corpus grows 43 → 92.

### Added — RSA keys for links: RS256 and PS256 (D-112, PLAN-M55 step 3)

- The large identity providers sign their tokens with RSA. A link, and so an issuer link, can now be for an RSA key
  of 2048 to 4096 bits with exponent 65537, as `RS256` or `PS256` (salt of exactly 32 bytes). The key is presented as
  its DER SubjectPublicKeyInfo in its one canonical encoding; nothing changes in how a gate passes a key.
- Rust core (RustCrypto `rsa` 0.10, verify only), Python (`cryptography`), and the TypeScript SDK (a small
  verify-only implementation; D-112 records why it is the one exception to "audited libraries only"). The registrar,
  CLI, MCP tool, gates and hosted verifier take RSA keys.
- `vectors/v1-link` 77 → 92; every earlier vector is byte-identical. The issuer-link kit gains an RS256 issuer.
- The edge engine's size ceiling moves from 832 to 896 KiB (it is 862 KiB).

### Security — a distrusted registrar can no longer slip work under its own cutoff (D-111, PLAN-M53 R1)

- Found by our own AI review of 7 November 2026 (D-104; "independent" here until 1 January 2027) and published there: a
  registrar the root distrusts still holds its log key, so it could fork its log, place a new passport below its cutoff
  and present it against a checkpoint it signed itself. Every verifier accepted it.
- A distrust cutoff can now carry the log head at the cutoff (`distrust_root` in the signed directory). When it does,
  that registrar's passports, delegation hops, links and transfer receipts are proven against that head and no
  other (`registrar_distrusted` otherwise). The pinned head stands in for the registrar's checkpoint signature, so
  an emergency that also revokes its delegate does not take honest earlier work with it.
- The ceremony tools require the head on an adverse distrust (`change.head`, new check `cutoff-head`), keep it pinned
  across epochs, and write it into the proposed directory; the CLI takes `--head`, and the steward's desk names it.
- `vectors/v1-gate` 37 → 43 and `vectors/v1-link` 75 → 77; every earlier vector is byte-identical.
- Upgrade before any directory carries a pin: older Rust-based verifiers refuse such a directory, older TypeScript
  and Python ones ignore the pin.

### Changed — the site says less, and says it plainly

- The home page no longer carries the block of four record numbers under its lead. The record is on the Network
  page, where it can be looked up.
- The corner marks around figures and dark buttons are gone from every page.
- The Network page's heading says what the page is ("The test network's public record"), and the sentences that
  repeated "real" on the Network and Verify pages, and the test-network banner, now say what a reader can do there.

### Added — issuer links: one link for the key an identity system issues with (D-110, PLAN-M55 step 2)

- Most agents do not sign their own requests; they carry a token signed by an identity system's key. A link can now
  be for that key: `subject.kind` is `issuer`, with the one issuer name (`iss`) the key signs as. A gate checks the
  token the way it always has, then asks who answers for the issuer. Revoking the link refuses every token the key
  signs as that issuer.
- The key consents with a statement of its own (`ainra-issuer-link-pop-1`, naming the issuer), so neither kind of
  link can be made from the other's consent. Every link check takes one more input, `issuer`: absent when the key
  verified the request, the token's issuer name when it verified a token. Presented for the other use, a link is
  refused (`sig_invalid`). An absent `issuer` is the behaviour there has always been.
- What it means and does not mean is in D-110. In short: the operator answers for the issuer; the link does not say
  the key belongs to that issuer, and does not vouch for any agent a token names. A gate takes the key from the
  issuer and finds the link by the key.
- In the Rust core, `@ainra/sdk` (`verifyLink(…, issuer)`, `issuerLinkPopSigningBytes`), the Python package
  (`verify_link(…, issuer)`, `issuer_link_pop_signing_bytes`), the three gates (`verifiedToken` /
  `verified_token` / a fourth argument at the edge), the registrar (`POST /link` takes `issuer`; the open demo door
  refuses issuer links), the CLI (`--issuer`), the MCP tool and the hosted verifier.
- `vectors/v1-link` grows from 53 to 75; the 53 earlier vectors are byte-identical. `make issuer-link-e2e`
  ([`kits/issuer-link`](kits/issuer-link)) runs the whole path live with a token issuer that has no AINRA code.
- Limits: no outside system has linked a key; one issuer name per key; RSA keys cannot be linked yet.

### Fixed — the hosted verifier refused every link that was not for an Ed25519 key

- `services/verify` took 32-byte keys only, so since ES256K links (D-082) it answered `schema_violation` for every
  secp256k1 and P-256 link. It now takes a key of any link algorithm. It refused; it did not accept anything wrongly.

### Added — a drill for the question platforms ask first: two issuers, one verifier, no network

- `make crossed-withdrawal`: two registrars under one TEST root, one agent from each, and a verifier started in a
  network namespace with no interface. One issuer revokes its agent; from status a courier left as plain files the
  verifier refuses that agent and still allows the other issuer's. It then measures what offline costs (a withdrawn
  agent lasts at most the verifier's own class: 30 seconds, 5 minutes or a day), shows that a mirror cannot change
  or swap a list, and checks the signed decision record of every answer. Hermetic; the witness runs first.
  [docs/drills/CROSSED-WITHDRAWAL.md](docs/drills/CROSSED-WITHDRAWAL.md).

### Added — a security.txt on the site

- `https://ainra.org/.well-known/security.txt` (RFC 9116) answered 404. It now gives the two ways to report a
  problem that `SECURITY.md` already names, in the same order: the repository's private advisory form, then the
  public mailbox. `make site-check` fails sixty days before the file's `Expires` date, so it is renewed before it
  goes stale and not found stale after (`tools/security-txt.mjs`, with a drill).

### Fixed — the test network's keys, and a record that disagreed with its registrar (D-107, INC-2026-012)

- **The TEST staging registrars ran on keys derived from their public ids** (D-104 named it on 7 November), and the
  record they sign is the one the site publishes. They were re-keyed with keys from the OS and reseeded on
  13 November 2026. `AINRA_FRESH_KEYS=1` asks a new registrar data directory for OS keys even on a pinned clock.
- **The site showed four test passports as VALID that their registrar refused** (`not_logged`). The record is
  republished: eight passports, two revoked. The directory that names the new keys is **epoch 2**; epoch 1 stays in
  the published history. Post-mortem in `SECURITY.md`.
- The seed in `tools/stage.sh` now reads every answer. One seeded passport had been silently refused since D-089, and
  a failed accreditation used to leave the previous directory in place to be published.

### Changed — the published test network has a root nobody else can sign under (D-109)

- **The staging network's root no longer comes from the seed written in the source.** With that seed anyone could
  sign a directory that verified under the roots `ainra.org` publishes. `accredit` takes a private seed file
  (`AINRA_ROOT_SEED_FILE`); the staging network makes one and keeps it. **If you saved the test network's roots
  before 15 November 2026, fetch them again**: the old ones are retired and their history is at
  `site/net/previous-root/`.
- A change of root is refused by `tools/stage.sh` and `tools/site-net.sh` unless asked for by name.
- `make published-root-check`, a row on the board: the public seed must not be able to sign for the published
  network. Hermetic drills, the sample artifacts and the vectors keep the public seed and publish no network.

### Fixed — the pilot outlives requests it cannot read (INC-2026-013)

- **`kits/pilot` without `--watch` could be stopped by one request**: a `Host` no URL can hold beside a
  `Signature-Agent` header, a `Signature-Agent` value that does not parse, a body abandoned half-way, or a service
  that failed mid-answer. In every tag from v0.5.0. Such a request is now refused and never passed on; a body is held
  up to `--max-body` (8 MiB by default, 413 beyond); a failing service ends one connection. `make pilot-hostile`
  holds it, as a row on the board. Post-mortem in `SECURITY.md`.

### Added — links for P-256 keys (D-108, PLAN-M55 step 1)

- **A link can attach a NIST P-256 key** (`alg: "ES256"`, RFC 7518): the kind of key certificates, signed agent
  cards, token issuers and platform keystores hold. The key is the 65-byte uncompressed point; the consent is 64-byte
  `r || s`, low-S (a signer that returns the high twin sends `n - s`). Rust core, `@ainra/sdk`, the Python package,
  the three gates, the registrar's `/link` and `/demo/link`, `ainra link --alg ES256`, the MCP tool, OpenAPI.
- `vectors/v1-link` grows from 43 to 53 (l44–l53); the 43 are byte-identical. `make diff` and `make link-parity` hold
  all 53 in three implementations and three gates.
- New dependency: RustCrypto `p256` 0.14. The edge engine's ceiling moves from 768 to 832 KiB for it.
- [PLAN-M55](docs/PLAN-M55.md): the order in which AINRA becomes the root beneath other identity systems.

### Added

- **`make record-agrees`** (`tools/record-agrees.mjs`): the published record and every registrar, compared passport
  by passport. Part of `make site-net-check`; run every morning against the record a visitor reads; its witness,
  `make record-agrees-drill`, is a row on the board.
- **`accredit` signs a stated epoch** (`AINRA_DIRECTORY_EPOCH`), and `tools/stage.sh` reads the next epoch from the
  network's own history, so a re-key adds an epoch and never puts a second directory at one already published.
  `tools/stage.sh accredit` signs and publishes again without restarting anything.

### Changed

- **`make live-up` brings its own directory** (port 8093) and `make live-drills` no longer needs the staging network.
  The wall-clock registrar no longer runs on id-derived keys.

## [0.8.1] — 2026-11-13

The release commit; its board is `docs/releases/v0.8.1-board.md`. Published to npm and PyPI from the tag, by the
release workflow, on the operator's instruction. A security release first, with what had gathered on main since 0.8.0:
- **`@ainra/middleware`: a presenter's name could make the gate throw** while writing the verdict header (D-106,
  INC-2026-011). Every published version before this one is affected. Upgrade.
- both command-line tools print a stranger's text escaped (INC-2026-010);
- a test-only dependency moves off an advisory (INC-2026-009);
- the pilot can watch before it enforces (D-105); the registrar quickstart; what three first-time users ran into.

The other packages carry no change of behaviour and move with the version: `@ainra/sdk`, `@ainra/mcp`, `@ainra/edge`
and the Python `ainra`.

### Added — the pilot can watch before it enforces (D-105)

- **`kits/pilot/pilot.mjs --watch`**, in link or passport mode, puts the gate beside a route instead of in front of
  it. The check never refuses a request and never holds one up. With `--upstream`, every request goes on at once
  with its header lines as sent; only Host's value changes, as without `--watch`. Without `--upstream`, the pilot is
  a mirror target and answers 204 at once. The check runs on a copy, on a second thread. Node's HTTP limits are
  raised to headers of 256 KiB and no deadline for a body; the README names what remains.
- Each request appends one line to `--observations` (default `watch.jsonl`, mode 0600): time, method, path without
  its query, which signatures it carried, and what the gate would have decided and why, with the operator and
  passport when admitted and `check_ms`, or `unchecked` and why not. Never an address, a query string, a body or
  another header, and the file is sent nowhere.
- `GET /.well-known/ainra-watch` returns the running summary, to loopback clients only.
- **`kits/pilot/watch-report.mjs FILE`** prints the share of requests that carried any signature, a Signature-Agent
  header, an RFC 9421 signature or an AINRA presentation; how many were checked, and what the gate would admit and
  refuse, by reason; how many were not checked, and why; and the check time on this machine (p50, p95, p99).
- `--watch` with `--decisions` exits 2: a watch signs no decision records. Without `--watch` the pilot is unchanged.
- `make pilot-e2e` covers it (steps W1–W6).

### Added — becoming a registrar, one page

- **`docs/quickstarts/registrar.md`**, for an organisation that already vets companies and issues credentials. Run a
  local registrar (no root is involved) and issue, renew and revoke; run the root's accreditation checks against the
  published test directory; the fees as they stand (at most USD 0.10 per lineage a year, which may only stay flat or
  fall, D-077; a flat accreditation fee, identical for every registrar, whose amount is not set); what is true today;
  and how to say you are interested. Linked from the cookbook.

### Fixed — untrue lines, each confirmed before it was changed
- **The reference CLI's `verify` claimed checks it never ran** (`apps/cli-node`, now 0.3.4). It printed:
  - a green check, "(zk-commitment)" and "PII: none" on the authority line, though `issue` writes random bytes as the A1 proof;
  - "KYB verified" and "version ✓";
  - the suite as hybrid, taken from the cert's declared algorithm;
  - a forged tier in green;
  - a green "ACTIVE ✓" when the status list's signature had failed.

  Each line now says only what was checked. When the chain fails, the operator, authority and tier lines are marked
  not authenticated. Revocation reads unknown without a validly signed list. `instance verify` names what it read and
  what it did not check. Verdicts, exit codes and `--json` are unchanged. The CLI README states what `suite` and
  `checks.dates` do not mean, and what 0.3.3 and earlier printed.
- **The CLI lifecycle on the site's Docs and Verify pages failed as written.** With the committed Rust CLI,
  `ainra issue` without `--cap read:data` made a passport that verified `INVALID (ceiling_exceeded)`. Both pages now:
  - pass `--cap read:data`;
  - drop a `--reason` flag the Rust `revoke` does not take;
  - show the real `INVALID (revoked)`;
  - say the commands are for the Rust `ainra` (`cargo build --release -p ainra-cli-rs`), not the Node zip.
- **The Verify page called the downloadable CLI "the same verifier".** It is a separate, simpler implementation, and
  its no-script and load-error notes now say so.
- **Seven checks, not nine.** ainra-core's verify runs nine steps (`crates/ainra-core/src/verify.rs`), and
  `make verify` prints "All nine checks passed". The Verify and request-demo pages counted the seven rows the page
  draws instead. They now say nine. The page prints "9 checks in 7 rows" and names step 10 when a running copy's
  credential is presented, instead of drawing an instance refusal on the log row.
- **The Verify page claimed "witness-cosigned log inclusion".** Core checks inclusion to a checkpoint signed by the
  registrar's log key and checks no witness cosignature. The page now says "inclusion in the registrar's signed log".
- **Stale counts in the SDK READMEs and the Python quickstart.** `@ainra/sdk` said `reason` is "one of fifteen frozen
  strings"; there are 21. The READMEs now point to `docs/reasons.json` and `make reasons-check` instead of a number.
  They no longer say four implementations agree on the corpus. Three do (`make diff`); the Node CLI is held to them on
  canonical encoding only.
- **Quickstarts pinned v0.4.0 in their install comments.** The current release is v0.8.0. The pins are gone; the
  provenance wording stays.
- **`ainra issue` without `--cap` made a passport that could never verify** (`crates/ainra-cli-rs`). The ceiling was
  copied from the empty `--cap` list before the grant defaulted to `read:data`, so the passport verified
  `INVALID (ceiling_exceeded)` while `issue` exited 0. The default grant is now decided first; with `--cap` or
  `--ceiling` given, nothing changes.
- **Smaller untrue lines:** `docs/BEST-PRACTICES.md` and `docs/SETTLERS.md` said the corpus runs "across four
  implementations" (three agree on verdict and reason, `make diff`), and so did the claims registry's own description
  of that count (`tools/claims.mjs`; `docs/CLAIMS.md` regenerated); `docs/GOVERNANCE-PATH.md` still called D-077
  proposed (accepted 2026-11-06); a Makefile comment said the console's write path is open locally (D-064 closed it).
- **S7:** `tools/onboard-registrar.sh` named two domain-registrar brands as its foil, and neither denylist knew them.
  The script now says "a domain-name registrar", and both names are on both lists (`make s7`, `--negative`).

### Security — a presenter's name could make the gate throw (D-106, INC-2026-011)

- **`@ainra/middleware` wrote the verdict event into the `x-ainra-verdict` header as plain JSON.** The event names the
  passport the presenter sent, refused ones included, so a name with a character outside printable ASCII (for example
  `€` or U+007F) made Node's `setHeader` throw: in a framework that catches errors a refusal became a 500, and in an
  async server that does not, the process stopped. The header is now written with every character outside 0x20–0x7E as
  its JSON `\uXXXX` escape (`verdictHeaderValue`, exported). It parses to the same event, and the event's own bytes
  still match the Rust emitter. Affected: `ainraGate` in v0.2.0–v0.8.0 and `ainraPrime` in v0.5.0–v0.8.0;
  `examples/gate-http-service.mjs` is fixed the same way. Not affected: `@ainra/edge`, the Python gate (its JSON is
  already ASCII-escaped) and `@ainra/mcp`. `packages/middleware/test/header-escape.test.mjs` fails on the previous
  code and passes now (44/44).
- **Not yet fixed:** `kits/pilot` without `--watch` can still be stopped by certain malformed requests; with `--watch`
  it cannot. A change is drafted and waits on the owner's decision.

### Security — both command-line tools printed a stranger's text as written

- **`ainra verify-request` and the reference CLI's `verify some.json` printed a passport's name (and, in the
  reference CLI, its operator, jurisdiction, tier and dates) exactly as sent.** A newline in a name could write a line
  of its own under the checks (`ALLOW …`, `✓ VALID`), and a terminal escape could recolour or clear the screen. The
  verdict, the exit code and the JSON line were always right. Both tools now print every character outside printable
  ASCII as its `\uXXXX` escape, the rule the verdict header already follows. Reference CLI **0.3.5**; two unit tests
  in the Rust tool; `make cli-check` verifies a hostile file and fails without the fix. Post-mortem in
  [SECURITY.md](SECURITY.md); INC-2026-010 in the incident log.

### Security — RUSTSEC-2026-0486 in a test-only dependency

- **`rustix` 1.1.4 → 1.1.6** (lockfile only). The advisory is an unsoundness in its xattr functions. AINRA reaches
  the crate only through `ainra-core`'s property tests (`proptest` → `tempfile`); nothing a relying party runs
  links it, and no published artifact changes. Every tag from v0.3.0 to v0.8.0 locked 1.1.4. The weekly
  `cargo-audit` run went red on 11 November and was seen a day later, on the next push; the scoping and what that
  says about the gates are in [SECURITY-ADVISORIES.md](SECURITY-ADVISORIES.md).

### Fixed — what three first-time users ran into (12 November 2026)

Three newcomers, each starting from a fresh clone or an empty folder with only the README, timed themselves and wrote
down every place they stuck. What changed because of it:

- **`make verify` read a network it was not asked to.** It tried `127.0.0.1:8091` on its own, so a newcomer's run could
  read whatever answered there, and crashed with a stack trace on anything that was not a published record. It is now
  offline unless `AINRA_NET` names a network, falls back to the bundled samples with a named message on a bad answer,
  and says when its two lines are the same passport before and after revocation (`make verify`; its `--negative`
  still catches all 8 planted faults).
- **The npm example could never show VALID.** `@ainra/sdk`'s README verified with today's clock against samples signed
  for one day in April, so both answered `stale_status`, and it never said where the sample files come from. It now
  fetches the five sample files, uses their own moment from `meta.json`, explains the clock, and runs as pasted from
  an empty folder after `npm i` (checked against the published 0.8.0). The SDK quickstart's "Real output" now matches
  what its snippet prints.
- **Watch mode did not start from a fresh clone.** `make watch UPSTREAM=…` now builds what the kit needs and starts it
  against the test network's published directory; the kit README says what `--directory`, `--roots` and
  `--registrar` are and where they come from, and that plain traffic never reaches a registrar. The report now says
  how many `sig_invalid` refusals carried no signature at all, so unsigned traffic does not read as forgeries.
- **`make issue-first`** says the first build of the Rust tools takes about a minute, shows the exact revoke-then-verify
  commands for your own passport, and on a re-run after a revocation says how to carry on (a new lineage or a fresh
  registrar). The README now says the first build takes about a minute and points at `make doctor`.
- **README:** the watch command sits in "Start here" as `make watch`, a sentence starts with a capital, and the core
  is "the nine-step verify (a tenth for a running copy's credential)".

### Docs — the landscape, re-checked 12 November 2026

- `docs/LANDSCAPE.md` was checked again on 12 November 2026, for items dated 28 October to 12 November. The Agent
  Name Service launched as a Linux Foundation project on 10 November 2026. The project runs no registry, log or
  status service; the production ones its software points to are run by a commercial company. So the count of
  non-profits operating cross-vendor verification and revocation stays at zero. Also recorded: a draft
  personal-agent protocol announced by a commercial company, a commercial personal-agent sign-in product, commercial
  know-your-agent launches, a nonbinding US bank-supervision bulletin, a Chilean Senate bill at its first stage,
  IETF working-group adoptions, a new IETF working group, individual drafts, and corrections to the August table
  (130 rows, at most 120 distinct efforts). The figures measured on the live ANS log and in the IETF draft index sit
  beside the commands that reproduce them.
- The site's landscape page dates its claim to 12 November 2026, adds a row for registry standards, and says the
  AINRA root is pre-ceremony today.

### Site

- The home film opens on the real-life dish array, then the drawing of the root it explains; the other ten pairs keep
  their order. Its poster is the same dish-array frame. The film always starts by itself, also with reduced motion, a
  remembered "Motion: off" or a data-saving connection; the Pause button stays, and switching Motion off during a visit
  still pauses it.
- Words no longer jump when the web fonts arrive: each font has a size-matched local fallback (measured from the
  shipped files against the site's own text) and both text fonts are preloaded. Headings balance their lines, so none
  ends on one lone word; footer links no longer cut a word between letters.
- The download is the honest CLI 0.3.4; the 0.3.0–0.3.3 zips, which printed checks they never ran, are no longer in
  `site/`.

## [0.8.0] — 2026-11-07

The release commit; its board is `docs/releases/v0.8.0-board.md`. Published to npm and PyPI from the tag, by the
release workflow, on the operator's instruction. What it carries:
- the fixes from a review by six AI agents that we started ourselves (D-104), in all three verifiers, the gates and the
  registrar;
- a lineage can move between registrars (D-102) and change owner (D-103);
- a gate's own policy, `denied_by_policy` (D-100);
- the remote emergency ceremony (D-101);
- the steward's desk (D-099), distrust on proof (D-098), and a witnessed epoch log (D-097).

**Stricter, on purpose.** A passport whose subject names another registrar's namespace than its issuer's, or whose
first delegation grant exceeds its scope ceiling, is now refused everywhere. No registrar issues either. A signed
request whose body `@ainra/middleware` was not given is refused, so capture the raw body with body-parser's
`verify` hook. `@ainra/edge` refuses bodies over `maxBodyBytes` (1 MiB by default).

### Security — a review by six AI agents (D-104)

*Corrected on 1 January 2027:* this section and the line above called it "the first independent adversarial review". The
reviewers were AI agents, started by our own assistant, and no person from outside the project took part.

- **Registrar:**
  - The public demo door can no longer revoke, renew or mint under a real passport's name.
  - The service image no longer opens that door.
  - Read endpoints sign at the registrar's own clock, not at a caller's `?now=`.
  - The HTTP server serves connections concurrently with timeouts: one idle socket no longer stops it.
  - New registrars take 32 random bytes for their keys instead of a hash of their public id.
  - A registrar on a real clock refuses id-derived keys unless `AINRA_TEST_DERIVED_KEYS=1` (TEST only).
- **Transfer door:**
  - A distrusted registrar's status no longer strands a move.
  - Another registrar's status list cannot stand in for the passport's own.
- **Verifiers (Rust, TypeScript, Python):**
  - A passport's subject must name the registrar, operator and lineage of its issuer.
  - The first delegation grant must fit the scope ceiling.
  - TypeScript now refuses negative log positions, unknown tiers and classes, a missing `cnf` and non-integer times.
  - Python now refuses unlinked chains, loose names, a missing `cnf` and a negative `nbf`, and accepts bundles
    presented against a newer checkpoint.
  - Thirteen new vectors hold all three to it (1,156 → 1,169).
- **Gates:**
  - `@ainra/edge` caps request bodies (`maxBodyBytes`) and its nonce cache fails closed when full.
  - `@ainra/middleware` refuses a signed request whose raw body it was not given.

### Added — a lineage can change owner (D-103)

- **`POST /ownership-open`, `/ownership-contest`, `/ownership-complete`, `GET /ownership-changes`** at the reference
  registrar. The old owner gives a lineage away with the operator key its registrar logged, and an agent key cannot.
  The change is public for five days and the old operator key may stop it. Assurance starts again: the registrar sets
  the new owner's tier, class and scope, and nothing is copied. The new passport's signed history names the old one
  (`kind: "ownership"`, `assurance_reset: true`), the old lineage is revoked, and the sixty-day lock covers any change.

### Added — a lineage can move to another registrar (D-102)

- **The transfer door** at the reference registrar: `POST /transfer-in`, `/transfer-consent`, `/transfer-contest`,
  `/transfer-complete`, `/transfer-out`, `GET /transfers`, `GET|POST /operator-key`. The operator signs a move with a
  key its registrar logged beside the lineage, and an agent key alone never moves one. A move is public and open to
  contest for five days, and a moved lineage is locked for sixty. The new passport's signed `transfer_history` names
  the old passport's log position. A distrusted registrar cannot keep its customers. The doors read only a directory
  that verifies under the pinned roots (`AINRA_ROOTS_FILE`) and refuse an older epoch.

### Fixed — the Python verifier disagreed with Rust about forbidden keys

- **The Python verifier refused only 10 of the 39 forbidden keys**, and only in lower case: a passport carrying `fee`,
  `wallet` or `karma` verified in Python and was refused everywhere else. It now matches Rust: the same 39 keys, ASCII
  case-insensitive. Three new passport vectors hold all three implementations to it.

### Added — the fastest stop: a gate's own policy (D-100)

- **`denied_by_policy`**, the 21st frozen reason, and a gate policy in every implementation: `deny` (a registrar, a
  lineage, or an exact name) and `max_directory_age_s` (refuse a directory older than you allow — the freeze defence,
  off unless set so offline gates keep working). The policy only ever turns `valid` into `denied_by_policy`; a passport
  that already fails keeps its own reason. In `@ainra/sdk` (`Verifier.fromDirectory*(…, policy)`), the Python package
  (`Verifier.from_directory(…, policy=…)`), `@ainra/edge` (`policy`), the MCP tool `ainra_verify` (`policy`) and
  `ainra verify-request` (`--deny`, `--max-directory-age`). Seven new gate vectors (g31–g37) hold all of them to one answer.
- **Distrust on proof** (D-098): an adverse DISTRUST_FROM_LEAF carrying two signed checkpoints of one registrar log at
  one size with two roots skips the compliance ladder — the root's emergency stop against a forked log.
- **The steward's desk** (D-099, `make desk`): one local screen, emergency playbooks drafted in one action, no key.
- **A witnessed log of directory epochs** (D-097): `ainra directory witness`, `ainra directory log`, and `ctl` checks.

### Fixed — the published record told two stories, and the texts claimed privacy the code does not have

- **The record on ainra.org disagreed with itself**: `registry.json` and registrar-07's own `status/current.json` marked
  different passports revoked. `make site-net` now refreshes and checks every registrar's whole tree; `stage.sh
  publish` fails closed instead of writing a down registrar's empty answers; the watchdog reads what the record says,
  not only whether the server answers.
- **The Standard, the MTS, the site and the landing page said the passport was an SD-JWT with selective disclosure,
  that human backing was proven in zero-knowledge, and that delegation depth was capped.** None is true of any
  implementation. Corrected everywhere (D-090; amendment recorded in `docs/AMENDMENTS.md`), and `make doctrine` now
  fails if those claims come back. `docs/ZK-STUDY.md` is the study that found them.

### Added — privacy, measured

- **`make leak-ledger`** (D-090): what each party learns from one verification, measured with the real verifier and
  every network entry point recording — 0 requests for a carried bundle, every claim shown, nothing withheld. Held to
  `evidence/leak-ledger.expected.json`; `docs/LEAK-LEDGER.md` is generated.
- **`network-status.json`** (D-091): every registrar's signed status list and fresh head in one file, so a verifier
  that fetches status no longer tells the host whose agents it checks.

### Added — the workbench that only proposes and the ceremony that only signs (PLAN-M52 steps 5–8)

- **Directory change requests, v1** (`ainra directory request | check-request`): ACCREDIT, WITHDRAW,
  DISTRUST_FROM_LEAF, REVOKE_DELEGATE, REGISTRAR_KEY_ROLL and ROOT_KEY_ROLL, filed by the party they concern and
  signed with a registrar's own keys. Every refusal names its check: a new key without proof of possession; a
  self-request not signed by the registrar's current issuer key; a revocation of a delegate its log root never signed;
  any change that moves trust (no offline approver set exists yet); an adverse request without a notice chain, an
  expired cure window and two vantage points on distinct networks; an ACCREDIT without the Standard §3 prerequisites or,
  until a legal entity exists, without `test_root: true`; ROOT_KEY_ROLL. The checks are decided in the adapter, the one
  decode path; `make one-decode-path` now refuses a directory, request or proposal decoded anywhere else.
- **`docs/ACCREDITATION-CHECKS.md`**, generated by `check-request --list-checks` from the code's own list; `make
  accreditation-checks` fails when the two disagree, and its `--negative` plants six disagreements.
- **The workbench** (`ainra directory propose | check-proposal | sign-request`): an UNSIGNED epoch N+1 with its diff,
  each line citing its request, the digest of every request and the SHA-256 of the exact signing bytes; anyone
  re-derives it from epoch N and the requests alone, and a skipped epoch, an entry dropped without a WITHDRAW, a field
  outside the frozen schema, a cutoff lifted or moved later, a revocation removed, or a diff or digest that does not
  match is refused.
- **Signing and publishing an existing proposal**: `slh-root`, an offline TEST-ROOT SLH-DSA signer (0600 key file);
  `ainra directory assemble`, refused unless both root signatures verify; `ainra directory publish`, refused unless both
  roots signed it, it is the archive's last epoch + 1, it is the approved proposal and the transcript names it. No
  network: another host or mirror copies the result.
- **`make sign-epoch-rehearsal`**: one change from request to published epoch across nine custodian processes; each
  signing custodian derives the digest from its own copy fetched from two mirrors, and refuses a coordinator who hands
  it a different, self-consistent proposal. Four shares cannot aggregate; one root's signature is refused at assembly
  and at publication; one changed transcript byte fails its hash; `ainra ctl status` then reads a two-epoch history with
  no alarm. In CI and on the preflight board. Epoch-ceremony abort playbooks: `docs/genesis-day/EPOCH-ABORTS.md`.

### Added — the control room that only reads (PLAN-M52 steps 1–3)

- **`ainra ctl status | diff | watch`**: the directory against both roots (and against pinned ones, with
  `--roots`), the whole epoch history, each registrar's log head and status sequence, mirrors byte for byte, and a
  memory of what was seen, which only moves forward on a run with no alarm. Exit 1 on a rollback, an equivocating
  epoch, an index that skips or lies, a shrinking or forked log, a rewound status sequence, a disagreeing mirror, or a
  directory older than the cadence. It signs nothing and sends nothing. `make ctl-drill`.
- **`ainra directory digest` and `ainra directory archive`**: every published directory is kept as
  `epochs/<N>.json` with an `epochs.json` index; the archive refuses an unsigned directory, an older epoch and a second
  directory at an archived epoch.
- **`site/control.html`**: the same checks in a browser, from the published record, with the bundled SDK; it remembers
  only in that browser. `make control-page-drill` holds it to planted lies in a real browser.

## [0.7.0] — 2026-11-04

The release commit; its board is `docs/releases/v0.7.0-board.md`. Tagging and publishing to npm and PyPI are the
maintainer's steps — until they happen, the registries serve 0.6.0. What it carries: the corpus runners out of the
package roots (breaking, as 0.6.0 announced), currency mode in every gate, a witness a stranger can run, A1 only on a
checked principal proof, a negative control for every gate, five new fuzz targets, the Genesis Day runbook's count
corrected, and `@ainra/edge` ready for its first publish.

### Removed — the corpus runners leave the package roots, as 0.6.0 announced

- **`@ainra/sdk`**: `runVector`, `expectedVerdict` and the other `run*Vector` functions are no longer exported from
  the package root. Import them from `@ainra/sdk/conformance`. **Breaking** for anyone still on the deprecated path.
  The root's exports are listed by hand in `src/index.ts` (the implementation moved to `src/engine.ts`), and
  `test/root-exports.test.mjs` fails if the list drifts from the engine.
- **`ainra` (PyPI)**: the root no longer exports the fixture-semantics `verify`; use `ainra.conformance.run_vector`.
  **Breaking** for anyone still on it.

### Changed — replaying a vector goes through a conformance import everywhere (PLAN-M51 step 2)

- **Every caller in the repository now replays vectors through `@ainra/sdk/conformance`, `ainra.conformance` or
  `@ainra/edge/conformance`**, and the browser bundle the site and the explorer load carries the runners as one
  `conformance` namespace. `make replay-imports` refuses any caller that reaches a runner through a package root, and
  its `--negative` mode proves it catches each form (named, namespace, dynamic, a loader function, Python).
- **`@ainra/edge`** (not yet published) moves its corpus runners to `@ainra/edge/conformance` before its first
  publish, so it never ships them from its root.
- **`make stage-smoke` and `make genesis-rehearsal` verified with a hand-built browser bundle from July** that no
  target rebuilt and a clean clone does not have; they now use the SDK the checkout builds.

### Fixed — A1 means a checked principal proof (D-089, PLAN-M51 step 3)

- **The reference registrar issues `auth_class: A1` only on evidence a principal checker accepts**, and writes the
  checker's proof into the passport, never the request's. With no checker configured (`AINRA_PRINCIPAL_CHECKER`), A1 is
  refused by name rather than issued under another class. `kits/personhood` gains `check-stdin`, the first checker.
- The doc comment on `AuthClass` read the scale backwards; it now follows the Standard (A1 human-delegated … A4
  autonomous).

### Added — every gate shows it can fail (PLAN-M51 step 4)

- **Fifteen gates that could exit 1 but never showed they would** each have a `--negative` mode that plants the defect
  the gate exists for and requires the gate's own code path to catch it; `tools/negative-control-baseline.json` is
  empty, and `make negative-controls` runs them in `make ci`, `make preflight` and CI. Two rounds of adversarial review
  hardened them; what a third round still gets past is recorded in `docs/drills/NEGATIVE-CONTROLS.md`.
- **The S7 scan covers everything a registry ships**: `packages/middleware/src`, `packages/mcp/src`,
  `packages/edge/src` and its WASM glue, every package manifest and every shipped README.

### Added — `@ainra/edge` is ready for its first publish

- `private` is gone, the tarball is exactly `src/`, the two WASM files and the README (a pack check refuses one
  without the engine), and `publish.yml` has an `npm-edge` target that builds the engine from the tagged source with
  the pinned toolchain and runs the package's tests against it before publishing. `make publish-preflight` holds its
  version and hygiene to the other packages'.

### Added — fuzzing the newer parsers (PLAN-M51 step 5)

- **Five coverage-guided targets** — link (incl. ES256K keys), decision records and logged heads, RFC 9421
  presentations, directories and gates, status deltas — enter through the adapter, the one decode path, and are seeded
  from the published corpus. `make fuzz-smoke` runs all eight. A recorded 600-second run of each is in
  `docs/drills/FUZZ.md`.
- **Fixed, found by those targets:** two vector runners in the adapter (`directory_result`, `delta_verify`) panicked on
  a malformed vector instead of refusing it. Only the vector generator reaches them, so no untrusted input could; both
  now refuse, and the crash inputs are regression tests.

### Fixed — a witness a stranger can actually run (D-087)

- **`witnessd`** keeps its own random key (`key_file`, 0600; a read error never replaces it) and its memory across
  restarts (`state_file`, fsynced before a cosignature is returned); takes log keys and revoked delegates from the
  root-signed directory (`directory` + `roots`, published at ainra.org/net/); requires both off loopback, so a public
  witness never runs on a computable key or a first-come log key; judges certs at its own clock; accepts the
  registrars' delegate-mode signatures; and says where it left each log (`GET /seen`). The compose witnesses, which
  all ran on one computable key, now get the same setup.
- **`GET /witness-feed?from=N`** on the registrar: the signed checkpoint and the consistency proof from size N.
- **`kits/witness/submit.mjs`** writes the cosignature file the genesis board counts; `be-a-witness.sh` sets the
  witness up in `~/.ainra-witness`. `make witness-feed-drill` proves the path and the ways it must fail safe.
- The site says "WITNESSES: 0 — SPLIT-VIEW GUARANTEE NOT IN FORCE · RECRUITING" everywhere; the landing had dropped
  the zero, and `make doctrine` now requires it there.

### Fixed — currency mode in every gate (D-086, PLAN-M51 step 1)

- **A revoked snapshot stops working once the revocation has been seen — in Rust, at the edge and in Python, not only
  in TypeScript.** `verify_gate_currency` in the adapter, `currency: true` on `createAinraEdgeGate` (WASM
  `gate_currency`, and on the send-once prime path), `Verifier(currency=True)` in Python, `ainra verify-request
  --currency`. A fresh head under a delegate the directory revokes is refused everywhere now, and the head must name
  the presented list's text, not a re-encoding of its bits.
- **`vectors/v1-currency`** (18): one gate's life per vector, held in `make diff`, the edge tests, conformance `full`.
- **The Python package now enforces ADR-002's 92-day delegate-cert ceiling** on checkpoints (and so on links and
  decision-head receipts) and on fresh heads, as Rust and TypeScript always did. New gate vector `g30`.

### Fixed — a verifier never goes back to an older directory (D-083)

- **Directory rollback is refused.** Both roots signed every old directory too, so a replayed one passed every check
  while still accrediting a withdrawn registrar or missing a revoked delegate. `createDirectoryHolder` /
  `verifyDirectoryAtLeast` (TypeScript), `DirectoryHolder` / `verify_directory_at_least` (Python), `minEpoch` on
  `createAinraEdgeGate` and `createAinraLinkCheck`, `--min-epoch` on the hosted verifier. Optional: no existing call
  changes. `vectors/v1-directory-epoch` (9) holds every implementation to it.

### Fixed — a signed status list that disagrees with its own length is a vector (PLAN-M50 step 2)

- **`g28` and `g29` in `vectors/v1-gate`:** a list the registrar signed that declares 16 entries and carries 8, and one
  that inflates to 1,024. Only the length guard stood between either and an accept, and only one Python unit test
  pinned it. Every implementation refuses both; the Rust gate path (`@ainra/edge`, `ainra verify-request`) said
  `schema_violation` where the SDKs said `stale_status`, and now says `stale_status` too: the passport is well
  formed, its status cannot be read.

### Changed — the conformance contract covers what a gate decides (D-084, PLAN-M50 step 3)

- **Contract v2.** `tools/conformance/run.mjs` adds the `presentation`, `gate`, `link`, `decision` and
  `directory-epoch` corpora as kinds, under `--profile full` (the default). `--profile core` is v1's three kinds and a
  v1 adapter passes it unchanged. Reports are `report_version` "2" and name their profile; attestations carry it.
- **Why `core` is not enough, kept as a test:** `adapters/broken_status.py`, the Python verifier with status
  authentication switched off, passes `core` and fails `full`. `make conformance` fails if either ever changes.
- `--adapter` in the docs page and the divergence issue template was never a runner flag; it is `--impl`.

### Added — the probe follows a lineage through its renewals (D-055, PLAN-M50 step 4)

- **P6 in `kits/probe`:** the probe brings its own key, renews one lineage twice, mints a running copy under the
  oldest generation, revokes the newest, and requires every generation and the copy to read `revoked`. A registrar
  that revokes only the generation it is asked about passes every earlier check and fails P6b.
- **`POST /demo/renew`** on the reference registrar: renewal through the public demo door, staging only, demo
  specimens only, a new version required.
- **`make probe-drill` catches a fifth dishonest registrar:** the real daemon built with the `drill-sabotage` feature
  (fault injection, in no published build), restarted on its own state. A proxy could not fake it: the list is signed.

### Added — the genesis board counts witnesses and outside rebuilds from evidence (PLAN-M50 step 5)

- **The witness row moves on evidence.** It was a literal ⏳ nothing could turn. It now counts distinct witness keys
  cosigning one checkpoint the registrar's log signed (`evidence/cosignatures/`, checked against the root-signed
  directory in `evidence/anchors/`), never a key in the new `witnesses/project-keys.json`. It says "independent
  cosignatures observed", never "quorum constituted".
- **A new row: an outsider rebuilds a release.** `tools/genesis-board/rebuild-statement.mjs` signs what a rebuild at
  a tag produced; the board counts a statement whose manifest digest matches the tag's (lines sorted bytewise, so a
  locale cannot change it). The board has 12 rows; `docs/DOD.md` says so.
- **`verifyLogCheckpoint`** in `@ainra/sdk`: which accredited registrar's log signed a checkpoint, or `null`.
- `make genesis-board-demo` proves both rows refuse: one key three times, a project key, a checkpoint the log never
  signed, an unreadable key list, a rebuild under a project key, a rebuild that produced something else. The demo had
  been red since M35 closed tokenless writes; it sets the loopback-drill flag now.

### Fixed — the honesty sweep, and a gate so the drift cannot return (PLAN-M50 step 6)

- **What was stale, corrected:** ROADMAP still called 0.5.0 unreleased and had no 0.6.0 row; RELEASING called v0.6.0
  "READY" and described gpg signing (releases are SSH-signed: `release/allowed_signers`, `release/tag_signers`);
  PUBLISHING and SECURITY gave 0.4/0.5-era status and advice; `SECURITY-ADVISORIES.md` had no entry for
  RUSTSEC-2026-0385 (and now records RUSTSEC-2026-0387, which never reached a release); STATUS carried counts from
  M9 and "five of seven" settlers arrows where SETTLERS shows six; LINKS said 36 link vectors; CI and SECURITY
  disagreed on the live-drill count; the README and site docs described a Pages deploy that is not how ainra.org is
  served; two READMEs called shipped code "not yet implemented"; `@ainra/mcp`'s README said "not published" (the npm
  page shows that until the next `@ainra/mcp` release — the maintainer's step); v0.1.0 was "pending tag" and never
  was tagged. Decisions D-007, D-065, D-072 and D-073 carry dated amendments rather than silent edits; D-085 records
  that capabilities match as exact strings, by design, where `chain.rs` pointed at a deferral that never existed.
- **The site mirror lost a heading:** `tools/site-mirrors.mjs` decoded `&lt;` inside a heading, and the page-wide tag
  strip then deleted "<60s [MEASURED]" up to the next real tag. Entities are decoded once, at the end. The live site
  carries the fix after the next export (the maintainer's step).
- **`ainra_core::Error::NotImplemented` is gone:** nothing returned it since M3, and `ainra-core` is not published.
- **`make release-state-check`** (CI's audit job, preflight, `make ci`): the newest tag is recorded in CHANGELOG,
  ROADMAP and RELEASING; no tagged version is called unreleased; a stated drill count equals what
  `tools/live-drills.sh` runs; every site mirror keeps every heading. Its four negative controls run on every
  invocation; the `&lt;` one was shown to catch the old mirror code.

### Changed — Deno and Bun run in CI, with no SKIP (PLAN-M50 step 7)

- CI's edge job installs Deno 2.9.7 and Bun 1.3.2 (setup actions pinned by commit) and runs `make edge-runtimes` with
  `REQUIRE_ALL_RUNTIMES=1`: the gate's checks in Node, Deno, Bun and workerd, and a missing runtime is red. Locally,
  without the flag, an absent runtime is still reported SKIPPED.
- `make edge-runtimes` printed "SKIPPED" for a runtime that was installed and **failed** (`a && b || echo SKIPPED`);
  `tools/edge-runtimes.sh` runs an installed runtime as a check, and only an absent one can be skipped.

## [0.6.0] — 2026-11-02

The release commit; its board is `docs/releases/v0.6.0-board.md`. Tagged (signed) at `ed4cfde` on 2026-11-03 and
published from the tag the same day: `@ainra/sdk`, `@ainra/middleware`, `@ainra/mcp` and `ainra` (PyPI) are at 0.6.0,
and `@ainra/mcp` depends on `@ainra/sdk` `^0.6.0`. What it carries: Link for secp256k1 keys (ES256K),
a decision log whose cut tail is visible once its head is logged at a registrar, a public demo door for links,
`@ainra/mcp` depending on the SDK it was released with, and test replay moved out of the paths that decide.

### Fixed — `@ainra/mcp` depends on the SDK it was released with

- `@ainra/mcp` 0.4.1 and 0.5.0 reached npm depending on `@ainra/sdk` `*`: the package declared the SDK as a `*` peer,
  which overrode the `^x.y.z` the publish workflow writes. The peer entry is gone, and `publish-preflight` blocks a
  package whose SDK peer would override the published range (witnessed with the entry put back).

### Added — Link for secp256k1 keys, as ES256K (D-082)

- **Link takes ES256K keys** (RFC 8812: ECDSA over secp256k1 with SHA-256) beside Ed25519, for agents that sign on
  ledgers. The key is the 33-byte compressed point; consent is `r || s`, low-S only. `LinkSpec.alg` (registrar
  `/link`, `/demo/link`, `ainra link --alg ES256K`) defaults to `Ed25519`; every verifier tells the two apart by the
  key it holds (32 or 33 bytes), so no existing call changes. `vectors/v1-link` grows from 36 to 43 (l37–l43).
- The link gates (`ainraLinkGate`, Python `AinraLinkGate`, `@ainra/edge`) take either key: a key is found in the
  index by `presentedKeyThumbprint` (Python `presented_key_thumbprint`), by its length. `make link-parity` holds on all
  43 vectors across the three gates.
- `@ainra/sdk` requires `@noble/curves` ^1.9.0 (was ^1.6.0) for its compact ECDSA signature format.
- Rust uses RustCrypto `k256` 0.14, not the NCC-reviewed 0.13: 0.13's `crypto-bigint` 0.5 carries RUSTSEC-2026-0387,
  fixed only in 0.7.6+. `ainra_verify_link` (`@ainra/mcp`) takes either key and refuses any other length by name.

### Added — a cut tail is visible once a decision head is logged (D-081)

- **Gates sign head statements, and registrars log them.** `createDecisionLog(...).statement()` (Python:
  `DecisionLog.statement()`) signs where the log stands; a registrar's `POST /decision-head` appends it to its
  transparency log and answers a receipt; `GET /decision-heads` lists them all. A gate's head never goes backwards at
  a registrar.
- **Checking a log against a receipt:** `Verifier.verifyHeadReceipt` + `verifyDecisionChainToHead` (Python:
  `Verifier.verify_head_receipt` + `verify_chain_to_head`), and `ainra verify-decisions --receipt`. Records cut from
  the end now read `truncated`; a replaced record at the head reads `forked`. `vectors/v1-decision` grows from 21 to 32
  (d22–d32), and d17's invisible cut shows as `truncated` in d24.
- **The pilot logs its head on a schedule:** `--publish-head URL` (every `--head-every` decisions or `--head-seconds`,
  whichever first), keeping the latest receipt beside the log. `make pilot-e2e` cuts the last record of a real log and
  the logged head reads it as `truncated`.

### Added — a public demo door for links

- **`POST /demo/link` and `POST /demo/link/revoke`** on the registrar: try AINRA Link without a token, as
  `/demo/issue` lets you try a passport. Staging only, on the demo door's own rate limit, and only for demo specimens;
  the key's proof of control is checked exactly as on `/link`. Tested against the real binary, with each refusal
  witnessed (`tests/demo_link_door.rs`); in the published OpenAPI description of the registrar's public door.
- **The site's passport flow links a key too** (get.html): the browser makes an Ed25519 key, signs its consent,
  links it through the door, and the SDK's own link verifier says who stands behind it — then the link is revoked
  and the same check refuses it. Like minting, it runs wherever a registrar is reachable. The site's browser bundle
  of the SDK is rebuilt from the current source (it was from July and had no Link at all).

### Tested — the pilot's passport mode, live

- **`make pilot-e2e` now drills both modes.** Passport mode was wired but had no live test: an agent with its own key
  sends its bundle once, a signed request reaches the upstream with the operator named and no presentation headers,
  and unsigned, replayed and revoked requests are refused by name and never forwarded. Witnessed: a pilot that
  forwards the presentation header fails the drill.

### Changed — replaying a test vector is no longer something you can do by accident

- **`@ainra/mcp`: `ainra_verify` has no fixture mode.** Passing `anchors` (with or without `fixture: true`) is refused
  with an explanation; every answer is a decision against a signed directory. The fidelity gate now holds the tool to
  the SDK's gate over every `vectors/v1-gate` entry. **Breaking** for anyone who replayed vectors through the tool.
- **`@ainra/sdk/conformance`** (new entry point, via `exports`) and **`ainra.conformance`** hold the corpus runners.
  The root exports (`runVector` and the other `run*Vector`; Python's `ainra.verify`) still work, are marked
  deprecated, and go in 0.7.0. The Python differential runner now reads every family through `ainra.conformance`.
- **`PresentedBundle`**: `Verifier.verify` takes the untrusted bundle as its own type, in which the clock, audience,
  freshness class, revoked delegates and mandate revocations are typed as *ignored* — the verifier's policy is never
  the bundle's.

## [0.5.0] — 2026-10-29

The release commit; its board is `docs/releases/v0.5.0-board.md`. Tagged (signed) at `e6870bc` on 2026-10-31 and
published from the tag the same day: `@ainra/sdk`, `@ainra/middleware` and `ainra` (PyPI) are at 0.5.0 with
provenance. `@ainra/mcp` 0.5.0 followed on 2026-11-01, by trusted publishing, with provenance (its first upload was
refused; see `docs/PUBLISHING.md`). Like 0.4.1, it reached npm depending on `@ainra/sdk` `*` rather than `^0.5.0`: a
fresh install gets SDK 0.5.0, but an older SDK already in a project would satisfy it. Fixed for 0.6.0.

### Security — fixed, and owned

- **RUSTSEC-2026-0385: non-constant-time masks in `ctutils`**, reached through `ml-dsa`. Signing-side exposure only
  (registrar, ceremony, CLI); verification handles no secrets. Released tags v0.3.3–v0.4.1 locked the affected 0.4.2;
  no production key exists, and the npm and PyPI packages do not contain the crate. Upgraded to 0.4.6; the site's
  WebAssembly verifier is rebuilt. Found by the `cargo-audit` gate on the first push after the advisory.
- **The registrar daemon forgot authenticated revocations on restart** (D-080). `POST /revoke` and `POST /renew`
  answered `200` without saving, so after a restart a revoked passport verified `valid` again and a renewal was gone.
  Affected are 0.4.0 and 0.4.1 (corrected on 1 January 2027: this line said that no release was, INC-2026-005), and
  checkouts of main since 2026-08-17. Both routes now persist, and a test runs the real binary through write, kill,
  start, read.
- **`ainra_verify` in `@ainra/mcp` believed the bundle — published, in 0.4.1** (D-074). The MCP tool ran
  the conformance corpus's runner over whatever it was handed: the bundle's own clock, freshness class and status
  list. A revoked presenter carrying an all-clear status list of its own was reported `valid`; so was a stale status
  advertising `F3`. It now verifies as a gate does — signed directory and roots, status authenticated, the caller's
  clock, class and audience — and returns a `decision`. Replaying a vector needs `anchors` with `fixture: true` and
  decides nothing; the old calling convention is refused with an explanation. **If you call `ainra_verify` from
  0.4.1 to decide whether to trust another party, upgrade.**
- **`ainra.Verifier(anchors)` in the Python package skipped status authentication — published, through 0.4.x**
  (D-075). The plain constructor believed the bundle's status list whenever the anchors carried no status key, which
  is how anchors are normally written; `from_directory` was not affected. It now fails closed (`stale_status`).
  **Breaking:** pass each registrar's status key in the anchors, or use `from_directory`; to replay a conformance
  vector pass `unauthenticated_status=True`.
- **The Rust gate path believed any status list a presenter handed it** (D-072). `@ainra/edge` and `ainra
  verify-request` never checked the registrar's signature over the status list, so a revoked agent could present its
  pre-revocation list re-dated to "now" — or an all-clear list of its own — and be let in, for as long as it liked.
  The TypeScript and Python verifiers have always refused that. Neither affected surface has been published; anyone
  running the edge gate from a checkout since 2026-09-29 was exposed. Gates now authenticate status against the
  directory's status key before reading it. Found by sending the same requests to all three gates.
- **The Rust wire path let a presenter choose its own freshness class and bring its own revoked-delegate list**
  (D-068). A self-contained conformance vector needs that; a gate must not: a presenter could declare F3 (24 h)
  and an empty revocation list. Gates now use `verify_wire_policy` — the verifier's class (default F2) and the
  trusted directory's revocations. The browser demo keeps fixture semantics and says so.
- **The TypeScript SDK accepted a request signature in a non-canonical base64 encoding** (D-067) — the same bytes,
  several accepted spellings, which D-029 forbids for every other field. Found by the new corpus on its first run.
- **A delegated passport was presented with stale hop proofs** (D-064): after any later issuance it came back
  `not_logged`. No unit test had a hop; `make presentation-diff` caught it.
- **A registrar started without a write token accepted unauthenticated issuance and revocation** (D-064). Writes
  now fail closed; open writes need an explicit loopback-only switch.
- **The Python package's dependency floor was wrong** (D-071): it declared `cryptography>=44`. With 46, `import
  ainra` fails; with 47, ML-DSA-65 is refused by the wheels' backend and the fail-closed verifier answers
  `sig_invalid` for every valid passport. The floor is now 48, measured. Fail-closed throughout, so no passport was
  ever wrongly accepted.

### Added

- **AINRA Link at the registrar** (D-078). `POST /link` links an Ed25519 key an agent already has to one of the
  registrar's passports, refused unless the key itself signed its consent; `GET /links` serves the whole index, each
  entry registrar-signed and proven under one checkpoint; `POST /link/revoke` revokes as `link`, `operator` or
  `compromise` (with `suspect_since`), and every revocation is logged. The core verifier (`ainra_core::link`) answers
  accept with the operator, or the first failing reason from the frozen set.
- **Link verification in every implementation, held to one corpus** (D-078). `Verifier.verifyLink` in `@ainra/sdk`,
  `Verifier.verify_link` in the Python package, and `verify_link_gate` in `ainra-adapter` decide as a gate decides:
  signed directory, status authenticated before it is read, the gate's own clock, class and capability. 36 vectors in
  `vectors/v1-link`; all three agree on every one in `make diff`. See `docs/LINKS.md`.
- **`kits/pilot`: an AINRA gate in front of any service, in one command.** Link mode verifies signature-agent requests
  with an independent implementation and asks Link who stands behind the key; passport mode uses the standard gate.
  Every decision goes to a signed, chained log whose head it publishes. `make pilot-e2e` (in `make live-drills`) drills
  link mode live.
- **Online verification, static first** (D-079). `tools/publish-static.mjs` writes each registrar's signed artefacts
  as content-addressed files any mirror can serve; `services/verify` answers `POST /v1/verify` with a signed decision
  receipt bound to the request, and has no lookup, no search and aggregate-only metrics; a Dockerfile builds it at a
  named commit. Nothing is deployed. See `docs/ONLINE-VERIFICATION.md`.
- **Revocations in the IETF Token Status List form** (D-078 step 4). Each registrar also serves its status list as a
  `statuslist+jwt` at `GET /status-list.jwt` (`ainra status-jwt`), signed with the Ed25519 half of its status key; the
  hybrid publication stays authoritative. `make tsl-check`: independent Token Status List and JOSE implementations
  verify the token and read the bits (CI).
- **Link mode in every gate, and in the tools** (D-078). `ainraLinkGate` in `@ainra/middleware`, `AinraLinkGate` in
  Python, `createAinraLinkCheck` in `@ainra/edge` (the Rust core in WebAssembly); `ainra link`, `link-revoke`, `links`
  and `verify-link` on the command line; `ainra_verify_link` in the MCP server. `make link-parity`: all three gates
  give the same status, reason and operator on every link vector (CI). Decision logs are now on the edge and Python
  gates too, with one request digest defined in the core.
- **Signed decision records** (D-079). A gate can keep one signed, hash-chained record per decision: who decided,
  when, about which passport or key, the verdict and reason, digests of the request's signed components and of the
  status and checkpoint it relied on. The field set is closed, so it holds no personal data. `createDecisionLog` and
  `verifyDecisionChain` in `@ainra/sdk`, `ainra.decision` in Python, `ainra_core::decision`, a `decisions` option on
  `@ainra/middleware`, and `ainra verify-decisions` with `--head`. 21 vectors in `vectors/v1-decision`, including
  the honest limit that records cut from the end of a log are invisible without a published head. See
  `docs/DECISION-RECORDS.md`.
- **`make link-e2e`, in `make live-drills`** (D-078). A signature agent's existing Ed25519 keys are linked to its
  operator's passport, attributed by an origin that reads each request with an independent signature-agent verifier
  and with AINRA Link, then revoked as `link`, `compromise` and `operator`. The signature-agent reader keeps accepting;
  AINRA refuses at the F1 gate. `linkFromIndex` / `link_from_index` assemble a link from the two published documents.
- **The network keeps time** (D-064): delegates renew at the wall clock, presentations prove inclusion against the
  current checkpoint, the write path refuses to sign outside its delegate window; `make live-up` / `live-status`.
- **Send the bundle once, name it by digest** (D-065): a signed request fits in ~11 KB of headers, no line over
  8 KB, where the full bundle (~62 KB) was refused 431 by a server on default limits. `ainraPrime`,
  `createPresentationStore`, `presentationRef`; an unknown digest is `428 presentation_unknown`.
- **A corpus for request signatures** (D-067): `vectors/v1-presentation`, generated by `ainra-core`; the TypeScript
  and Python SDKs agree on all of them in `make diff`. Python gains `ainra.presentation`.
- **Beside a signature agent** (D-070): one request can carry an operator's signature-agent signature (the Web Bot
  Auth profile) and a running copy's AINRA signature; each verifier reads its own label. 13 new vectors (46 in
  all), six carrying a real signature-agent signature that an independent open-source verifier checks in CI
  (`make signature-agent-check`); the live drill runs through both gates (`make signature-agent-e2e`).
- **A running copy as a WIMSE workload** (D-076). `mintWit`, `signWimseRequest` and `verifyWimseRequest` follow
  `draft-ietf-wimse-workload-creds` and `draft-ietf-wimse-http-signature`, the drafts the IETF's agent-identity work
  builds on.
  - A passport's lineage is the trust domain, and its key is the issuer key.
  - Independent JOSE and RFC 9421 libraries read AINRA's tokens and signatures, and AINRA reads theirs
    (`make wimse-check`, CI).
  - Live, a revoked passport's workload is refused within F1 while a WIMSE-only verifier keeps accepting it
    (`make wimse-e2e`). See `docs/WIMSE.md`.
- **`@ainra/edge`** (D-068): the gate for the edge — `ainra-core` in WebAssembly behind a web-standard `Request`
  → decision function; trust from a directory verified against both roots at start-up. Proven under Deno, Bun,
  Node and inside the workerd runtime (`make edge-runtimes`), and on the live journey (`make edge-e2e`).
- **An agent written in Python** (D-071): `ainra.sign_presentation` signs requests with the running copy's key;
  `mint_instance_credential` derives the passport leaf itself. `examples/agent.py` makes the whole journey against the
  Node gate and the edge gate (`make python-agent-e2e`); `make sign-diff` holds the Python and TypeScript signers to
  all three verifiers.
- **A corpus for what a gate decides** (D-073): `vectors/v1-gate`, 27 gate vectors — a signed directory, a bundle as
  a presenter sends it, and the gate's own clock, audience and freshness class. It is the pinning corpus for D-072:
  every edit a presenter can make to the status material is a vector. Core, TypeScript, Python and the edge build
  agree on all of them (`make diff`, phase H).
- **`make live-drills`** (D-073): brings up a network and runs the live drills (six, with D-076); CI runs it on every push.
- **One answer from every gate** (D-072): `make gate-parity` runs a TypeScript agent and a Python agent against the
  Node, edge and Python gates, then sends 42 requests to all three and requires the same status and reason from
  each. `tools/gate-origin.py` puts the Python gate behind a socket; `examples/agent.mjs` is the TypeScript agent.
- **`ainra verify-request`** (D-069): why did a gate refuse this request — the edge gate's check, on files.
- **`kits/personhood`** (D-066): a registrar-side principal proof from an on-chain proof-of-personhood registry,
  with the evidence kept at the registrar.

### Changed

- CI runs every `make preflight` row — 18 had never run in CI, which is how a wrong public claim sat green on main.
- The Python package's unit tests run in CI and preflight (`make py-test`); until D-071 they ran nowhere.
- The Python gate treats a header sent on several lines as one field, as the Node and edge gates do (D-072): a
  request with `x-ainra-passport` twice is `schema_violation` everywhere, where the Python gate used the last line.
- `make policy-parity` compares three implementations: the Rust gate path is a column (D-072).
- The Python package accepts a directory on the fields the core accepts it on (D-073): an entry that publishes no
  status key no longer rejects the whole directory; that registrar's passports are refused as `stale_status`.
- **A request signed by someone else as well is no longer refused** (D-070). Every AINRA gate parsed `signature-input`
  and `signature` as if they held only AINRA's member, and refused a request carrying a second signature as
  `presentation_sig_invalid`; the signers set those fields and erased another signer's. Gates now read the `ainra`
  member only (a field on several lines is one field), and signers append.

## [0.4.1] — 2026-09-18

A correctness release: three version strings that could disagree with the artifacts they describe, and the MCP
server made installable. No wire-format change; credentials minted under 0.4.0 keep verifying.

### Fixed — version strings that could disagree with the artifact they describe

- **`ainra` (PyPI) reported the wrong version of itself.** The 0.4.0 wheel carried `__version__ == "0.3.0"`: its
  metadata and its module disagreed, and a published artifact cannot be edited afterwards, only superseded. The
  Python package is now **0.4.1**, and `packages/sdk-py/tests/test_version.py` fails whenever the module string and
  `pyproject.toml` drift apart — proven by making them drift.
- **`make conformance` stamped one hardcoded `0.3.0` onto all four implementations.** Each now reports its own
  version, read from its own manifest, so a report says what was actually certified.
- **The CLI banner restated its version as a literal** and had fallen three patches behind its own package. It
  reads `package.json`.

### Changed — `@ainra/mcp` can be installed, not only cloned

- The MCP server resolved its sibling SDK build, `docs/reasons.json` and the `ainra` CLI through repo-relative
  paths; outside a checkout it did not start at all, because the reason glosses are read at import time. It now
  imports `@ainra/sdk` by name (`file:../sdk-ts` in the tree, rewritten to a range at publish, exactly as
  `middleware` does), ships `src/reasons.json` held byte-identical to the canonical file by `make reasons-check`,
  and **locates** the CLI rather than bundling it — `AINRA_CLI`, then `ainra` on PATH, then a checkout build —
  since a compiled binary cannot ride in an npm tarball. Without one, every read-only tool still works against a
  URL target and the write tools name all three ways to supply it. Verified by installing the packed tarball
  outside the repository and running the server. `publish.yml` gains an `npm-mcp` target; publishing remains a
  decision, not a blocker.

### Documentation

- **`docs/IDENTITY.md`** — what *identity* means here, in five parts, each with the command that shows it, plus
  where mesh workload identity ends and a cross-organization passport begins. Mirrored on the site.
- **`docs/STATUS.md`** separated the two proof-of-possession rungs: enforced at the instance rung
  (`instance_pop_invalid`), still unenforced at the passport rung. One sentence had implied neither shipped.
- **`campaign/TEMPLATES.md`** — the verifier ask is two messages. An unsolicited mail with an attachment asking you
  to run something is the shape of a phishing attempt, and the people worth asking are trained to delete it.

## [0.4.0] — 2026-09-12

**BREAKING — the proof-of-possession wire format changed (D-049).** The PoP body was `{aud, nonce, ts}`: it named
the audience, a nonce and a time, and nothing about the credential it travelled with. A proof captured from an
honest presentation could therefore be forwarded with a **different** credential minted to the same instance key at
the same audience — a wider one, or one from another lineage. The nonce cache the docs recommended did not help:
the forwarded proof is fresh and its nonce has never been seen. The signed body is now `{aud, cred, nonce, ts}`,
where `cred` is the SHA-256 of the credential's signing bytes. Any credential minted under 0.3.x must be re-minted.

### Added — the fourth validity rung, and the gates that hold it

- **D-047 (ADR-019) — instance credentials.** A running copy now carries a minutes-to-hours, audience-bound,
  narrowed credential instead of the lineage key and a 366-day bearer token. A stolen container is bounded in time,
  bounded in scope, and killable from outside.
- **D-048 — `make policy-parity`.** API shape and default policy, the class the corpus structurally cannot reach: a
  vector pins wire data and asserts a verdict, this pins *who decides*.
- **D-057 — `make doctrine`.** Ten rules that were enforced only by memory, each proven ungated by committing the
  violation and watching the board stay green. Specimen labelling, the one-way attribution mark, honest zeroes
  **including by omission**, DoD rows against evidence on disk, extrapolation tags, claim provenance.
- **D-056 — `make amendment-check`** + `GOVERNANCE-AMENDMENT.md`. Six unamendable prohibitions; a public diff, a
  rationale and a dated record required for any constitutional or normative change. It binds the author first.
- **D-058/D-059 — succession.** `docs/SUCCESSION.md`, a stated staleness horizon that makes an unmaintained site say
  `UNMAINTAINED SINCE <date>` from the data, and `make succession-drill` — which found five real inheritance gaps.
- **D-060/D-061 — durability drills.** Root-dark, mirror sufficiency, format legibility, crypto agility.

### Fixed — security

- **D-049** the PoP substitution above, **D-050** a 61-second presenter-positionable PoP window behind a constant
  that read as 30, **D-051** `verify_wire` reading the audience off the wire under a comment saying a presenter
  could not set it — and a browser page running two engines that disagreed on the same bytes.
- **D-052** the Python SDK's delegation-expiry rule ran **inverted** against Rust and TS, accepting a passport that
  outlived the grant authorising it. No vector could see it: the generator sets every hop's `exp` equal to the
  passport's, and at equality both rules agree.
- **D-053** `iid` was unbounded and reached the verifier's log before the verdict was known; capability arrays were
  an unbounded O(n×m) amplifier.
- **D-060** the published mirror carried **no trust anchors**, so "verification works offline" was true of the
  self-contained corpus and false of an issued credential. The anchor set is now part of what a mirror serves.
- **D-061** `WIRE-FORMAT-PRIMER.md` described the status bitmap as most-significant-bit-first when it is
  least-significant-bit-first. The independent parser drill caught it: **twenty revoked credentials read as valid**.

### Known — recorded, not closed

- **D-054** non-canonical integer syntax (`2.6e3` vs `2600`) gets VALID from `ainra-core` and the TS SDK and invalid
  from Python — a **verdict** divergence. Closing it requires both SDKs to consume bytes and lex numbers themselves.
  `make number-syntax` pins the measured behaviour so it cannot drift.
- **D-055** revocation is per lineage; sweeping every unexpired generation is a **registrar** requirement, proven for
  the reference registrar and not yet probed against a third party.

### Corpus

1009 → 1153 vectors. Six new families, each carrying an attack or a bound rather than a variation.

### The settlers pass — five documented industry failure modes, closed before we walked into them

`docs/SETTLERS.md` audited what comparable efforts were forced to admit publicly, and asked which of those arrows
this project was still walking toward.

- **D-044 — graduated distrust, keyed on transparency-log position.** Absent = trusted; present = refuse what a
  registrar logged at index ≥ n, with everything earlier still verifying. The web PKI keyed the equivalent on
  `notBefore` and a CA backdated certificates to evade it; a log index cannot be backdated. Enforced in all four
  implementations *after* inclusion is proven, for the credential and every hop. 48 new vectors in two families —
  `registrar-distrusted-*` and `distrust-below-cutoff-*`, the second being what makes the first mean anything.
- **D-045 — a log may never come back shorter than it has already been.** `log.highwater` records the largest tree
  size ever reached and a rebuilt tree below it refuses to start. A CT log once auto-restored from a stale backup
  during a cloud outage and published a tree head inconsistent with its own earlier ones; that is not recovery, it
  is equivocation with a sympathetic cause.
- **D-046 — compliance measured adversarially** (`kits/probe/`, `make probe-drill`). Nine checks run from outside by
  a probe holding nothing the registrar issued it, minting under an unmarked name, every verdict from a root-dark
  verifier at the strictest policy. Its load-bearing check is that the **write door is shut to the probe** — if an
  unauthenticated write succeeds the run is void rather than failing, because an operator measuring itself with its
  own token has produced a self-report. Negative-controlled against four dishonest registrars, each required to fail
  the *named* check.
- **`docs/DISCLOSURE.md`** — a 72-hour public incident report with no severity threshold and no waiting to establish
  scope. Two landmark CA removals turned on concealment rather than on the technical fault.
- **`docs/genesis-day/ROLLBACK.md`** — the thresholds that must carry a number and a name before any root roll. We
  can never measure how many verifiers hold a given root, because the charter forbids the telemetry that would say;
  so reversibility is over-engineered instead, and a root roll cannot be scheduled before witnesses exist.

### Fixed — checks that reported health they could not observe

- **The `security` workflow had never concluded success**, across 40 consecutive runs. `miri` was pointed at the
  whole `ainra-core` suite, which cannot complete under an interpreter (measured: >900 s for a 15-minute cap), and
  the job had no `timeout-minutes` — so every run was killed at GitHub's 6-hour ceiling and labelled `cancelled`,
  which reads like a person cancelled it rather than like a broken check. Now `tools/miri-parsers.sh` runs the
  byte-handling code and only that: 10 filters, 26 tests, ~100 s. **Every job in every workflow now has a timeout**
  (eleven were missing).
- **`docs/reasons.json` never got D-044's sixteenth reason.** Four implementations and 48 vectors agreed on
  `registrar_distrusted` while the published contract — the file `tools/verify-60s.mjs` loads at runtime and the
  quickstarts point readers at — listed fifteen, as did a dozen prose claims. The differential could not catch it:
  the implementations agreed, and only the prose was wrong. `make reasons-check` now fails the build if the
  documented reasons and `Reason::ALL` ever diverge again.
- **The same defect, ten times larger: the vector count.** D-044 added 48 vectors and updated the number in zero
  places, so forty-odd live surfaces went on claiming **745** — four pages of the deployed site, both SDK READMEs,
  CONTRIBUTING, RELEASING, the quickstarts, STATUS, and the preflight board's own label. The most checkable claim
  this project makes was wrong on the front page. `make corpus-check` now holds every stated count to the corpus on
  disk; where the number is not load-bearing the claim was rewritten so it cannot go stale at all ("the whole
  corpus"). Historical records — CHANGELOG, releases, DECISIONS, the archived plans — keep their numbers, because
  rewriting a record to match today falsifies it rather than fixing it.
- **`MANIFEST.sha256` had been 48 files short since D-044.** It *is* the published artifact set, so a mirror
  assembled from it would have silently omitted every graduated-distrust vector.

### Docs

- **`docs/HISTORY.md`** — the M1–M27 / L1–L5 ladder in one page; the 24 milestone plans moved to
  `docs/_archive/plans/` unedited, because a plan rewritten after the fact records nothing.
- **`docs/ARTIFACTS.md`** — the artifact contract, mirroring and reproducibility merged into the one topic they
  always were.
- README gains a *What to read* table and drops several stale numbers (745 → 793 vectors, 3 → 4 implementations,
  15 → 16 reasons, 790 → 838 artifacts).

## [0.3.3] — the release that could actually be published

`v0.3.2` is a real, signed, board-proven tag, and it **cannot be published**. Finding out why is this release.

With v0.3.2 tagged and `publish-preflight` printing READY locally, the publish workflow was dispatched — and its
own preflight job blocked:

```
[BLOCK] tag matches tree   packages differ from tag v0.3.2 — Drifted: packages/sdk-ts/package-lock.json
[SKIP]  clean tree         working tree is dirty — publish from a clean checkout of the tag, not from here
```

Nothing had drifted. The workflow provisions the SDK before running the release gate, and it did so with
`npm install`, which **writes** `package-lock.json`. That lockfile had said `0.1.0` since v0.1.0 — through
v0.2.0, v0.3.0, v0.3.1 and v0.3.2, because every version bump touched `package.json` and none touched the lock.
So `npm install` dutifully synced it, and the gate then diffed a tree that the step three lines above it had just
dirtied.

**The publish path had therefore never once got past its own preflight, on any version.** It could not have. It
never failed visibly either, because it had never been run to completion — the same family as the three
never-run checks M26 found, and the reason "the board is green" is not the same claim as "this works".

It never reproduced locally, and never would have: the lockfile is only rewritten when `npm install` runs, and a
developer machine already has `node_modules`.

### Fixed

- **The lockfiles state their real version.** `packages/sdk-ts` and `packages/middleware` were at `0.1.0`; both
  are regenerated at 0.3.3.
- **The provisioning step can no longer dirty the tree it is about to gate.** It uses `npm ci`, which reads the
  lockfile and never writes it, so a future drift fails loudly at install time instead of being rewritten
  silently underneath the release gate — and a new step asserts the tree is still pristine afterwards, so this
  specific betrayal cannot come back by another route.
- **The npm publish job no longer self-upgrades npm.** `npm install -g npm@latest` replaces npm's own global
  install while it is running and can die half-way with `MODULE_NOT_FOUND`. The dry-run job already refused to do
  this and said why in a comment; the publish job — the one actually holding the credential — still did it. Both
  now assert the version instead of mutating the toolchain.

### Added

- **`make lockfile-sync`** (board row + `make ci`): every committed lockfile must state the version its
  `package.json` states, in both places npm writes it. Negative-controlled — restoring `0.1.0` produces two named
  failures and a red board.

## [0.3.2] — the operations release

The published library source is **byte-identical to 0.3.1** — `git diff v0.3.1..v0.3.2 -- packages/*/src crates/`
is empty. Everything below is the surface around it: the network that serves the demo, and the deployed site that
describes it. The version moves because the packages needed a tag that *contains* their bump before they could be
published at all; `publish-preflight` compares bytes, not tag existence, and was correctly refusing.

Full workings: [`docs/_archive/plans/PLAN-M27.md`](docs/_archive/plans/PLAN-M27.md) · board at the release commit:
[`docs/releases/v0.3.2-board.md`](docs/releases/v0.3.2-board.md).

### Fixed — eleven things the public site told visitors that were not true

Found by walking production end to end as a stranger, with no context and no login. Not one was a failing test:
every one was a claim nothing checked.

- The **404's own escape links were relative**, so at any nested path they resolved into that directory and were
  themselves 404 — the one page a lost visitor lands on had no working way back.
- **Two pages published two different networks**, each denying the other's passports: `verify.html` read a 13-lineage
  dataset while the record browser read an 8-lineage one, the same registrar carrying a different root key in each.
- **`llms.txt` named the wrong release** — "two signed releases; current: v0.3.0" — the file that calls itself an
  AI agent's map.
- **The install step pointed at a download that does not contain what the sentence promised**: "runs with just node"
  against a release containing only a Linux x86_64 Rust binary.
- **The verifier kit documented an install route that cannot work** — `npm install @ainra/sdk`, unpublished, and the
  remedy its troubleshooting page offered for the failure was the cause of the failure.
- **A registrar that accepts and never answers hung the page forever.** A refused port always failed in
  milliseconds, which is why this was never caught; a host that drops never rejects, so the honest note never
  appeared and the mint button sat enabled with no listener attached.
- **A "110 days old" staleness warning over a current record** — read out of `generated_window.verified_at`, which
  is a pinned staging constant, not a publication time.
- **`foundation.html` declared one canonical URL and a different `og:url`**, so every share of the page resolved
  elsewhere; and it repeated the stale "two signed releases" claim in its description and share card.
- Plus `verify.html` claiming nine checks while rendering seven, and "live record" surviving in titles above a
  panel that had been corrected to say published.

### Added — the surface is now watched, not assumed

- **The staging network stands as a service** (`deploy/systemd/`, `make stage-install`). Two layers of recovery,
  both proven rather than assumed: `Restart=always` catches a process that exited, a watchdog catches one that is
  alive and useless by probing the same contract a consumer reads. The honest claim is unchanged and deliberately
  small: *runs whenever this machine is on; binds 127.0.0.1, not reachable from the internet.*
- **The stranger journeys run daily against the deployed site** (`make stranger`,
  `.github/workflows/stranger.yml`) with three verdicts kept apart — SITE BROKEN / NETWORK DOWN / ALL UP — and its
  own negative control in the same job, because a monitor that cannot fail is not a monitor.
- **`make site-net` stamps the published record when it is copied**, and `make site-net-check` proves the copy
  still matches the running network byte for byte.
- **One network gateway for the site** (`site/js/net.mjs`): no page fetch can be written without a deadline.

### Changed — the gates that let those claims through

Each fix is paired with a gate, and each gate is negative-controlled by restoring the defect and watching the board
go red.

- `tools/status-consistency.mjs` derives the release count and current version from git tags and checks **every**
  such claim across `site/`, not one file — the first version checked only `llms.txt` and walked straight past the
  identical stale sentence in `foundation.html`.
- `tools/link-check.mjs` compares `canonical` against `og:url` on every page.

## [0.3.1] — security

Fixes one advisory, end to end, and closes the class of CI failure that hid it. Full workings:
[`docs/_archive/plans/PLAN-M26.md`](docs/_archive/plans/PLAN-M26.md) · board at the release commit:
[`docs/releases/v0.3.1-board.md`](docs/releases/v0.3.1-board.md).

### Security

- **RUSTSEC-2025-0144 — timing side-channel in `ml-dsa` `decompose()`.** `ml-dsa` 0.0.4 → 0.1.1, where Barrett
  reduction replaces an operand-dependent hardware division on values derived from the secret components `s2` and
  `t0`. **Signing-side leak**: verification consumes only public inputs, so relying parties had no secret exposed
  — but registrar issuance, ceremony delegates and the CLI all sign, so the fix was taken in full. Publicly owned
  in [`SECURITY.md`](SECURITY.md) with the post-mortem, as promised there.
- **`getrandom` removed from the verify path.** A default feature of `ml-dsa` 0.1 that our seed-first key
  derivation never reaches, and which broke the WebAssembly build outright.
- **The pinning vector is NIST's own answers.** Our 745 vectors were generated *by* the vulnerable crate and could
  not adjudicate a change to it, so FIPS 204 ML-DSA-65 known-answer tests were wired in first — keyGen, byte-exact
  sigGen, and 15 sigVer cases of which 12 are negative. 0.0.4 passed them, so there was no second finding.

### Fixed — checks that had never once run

- **`scorecard` had never resolved.** It referenced `ossf/scorecard-action@v2`, which is not a tag on that action,
  so the OpenSSF score this project advertises had never been published.
- **`clusterfuzzlite` had never fuzzed anything.** It failed at *build* on every run (`rustc 1.91 is not
  supported` against `ainra-core`'s declared 1.96 floor). All three targets now build and run — proven with a
  short campaign: 2,819,057 / 2,365,037 / 589,127 executions, no crashes.
- **`cargo-audit` short-circuited.** `--deny warnings` stopped at an unmaintained notice on a transitive crate and
  never reached the real vulnerability in a direct dependency. It now reports every advisory before it gates.
- **56 GitHub Actions references pinned to commit SHAs**, 0 floating, across all 8 workflows.

### Added

- `make interop` — freshly-signed material verified by two independent ML-DSA implementations
  (`@noble/post-quantum` and OpenSSL), each required to refuse a flipped bit. Necessary because the regenerated
  corpus came out byte-identical, which makes "the vectors still pass" an easy test to pass.
- A **negative control for every security gate**, and the rule behind them in [`CONTRIBUTING.md`](CONTRIBUTING.md):
  *a check that has never passed does not exist* — with a worked example of a negative control that reported
  "3/3 refused" while testing nothing.

The three real-world genesis DoD rows remain the only open work: a recorded public ceremony with independent
custodians, ≥3 external verifiers, and a 14-day 3-region soak. The machinery for all three is built and rehearsed.

### L5 — one decode path in Rust, and a browser surface that uses it

- **`crates/ainra-adapter`** — there is now exactly **one** code path that turns external bytes into core verify
  types, and every consumer calls it. Mapping the boundary first (`docs/_archive/plans/PLAN-L5.md`) found that the second
  implementation **already existed**: `anchors_from_export` in the CLI's seed path was a partial trust-anchor
  decoder that **failed open**, substituting an all-zero issuer key for a malformed one, so a corrupt export
  produced a plausible verdict instead of `unknown_registrar`. It is deleted. Blast radius, checked and stated: it
  was reachable only from fixture generation, so no released verify path consumed it — latent, not exploited.
- **The one path now fails closed.** It was `.expect()` throughout, which is safe for a generator reading fixtures
  it just wrote and fatal for a browser taking pasted bytes. A malformed field now yields `schema_violation` for
  every caller instead of aborting. The differential is **byte-identical before and after**: 745/745 core↔sdk,
  10/10 canon 3-way, 4/4 canon-reject, 17/17 delta, 9/9 directory, core↔py 745/745 · 17/17 · 9/9.
- **Enforced mechanically, not by convention** — `make one-decode-path` scans every Rust file and fails if a moved
  signature reappears or if `TrustAnchors`/`Presentation` are built from parsed JSON outside the adapter. It is a
  CI gate and a board row. It earned its place on first run by catching the fail-open decoder.
- **`crates/ainra-wasm`** — the verify path compiled to WebAssembly: three exports, each one line, each handing
  straight to the adapter. No parsing of its own, no network, no telemetry, and no clock (`now` is an argument,
  because freshness is the verifier's policy, never the presenter's). **367 KiB** under a ceiling enforced at build
  time; a dedicated Cargo profile, so every existing artifact's bytes and the reproducibility manifest are
  unchanged.
- **The browser joins the differential as a verified surface** — `make wasm-diff` runs the full corpus through the
  compiled artifact in a headless browser and requires agreement with the core on verdict *and* named reason:
  **745/745**. The harness carries its own negative control (`NEGATIVE_CONTROL=1` flips one signature bit; the run
  must fail — proven at 744/745, exit 1), because a differential that cannot fail proves nothing.
- **The demo runs on our own ground, on the real core.** `/verify.html#try` verifies through the compiled Rust
  verifier, so "the same code that passes all 745 conformance vectors" is literal. Paste-or-pick; a malformed paste
  says *what it could not find*; and if WebAssembly will not load the page falls back to the JavaScript mirror and
  **says so** rather than quietly answering with a different implementation than it claims.

#### Fixed

- **The forge half of the live demo did nothing.** On `/verify.html#try`, the assurance-tier rail selected
  `[data-t]` globally, which also matched the four "try to forge one" buttons: clicking one flipped
  `aria-pressed` and then threw, and the demo's own listener read that as "already on" and switched the forgery
  back off. Every visitor who tried to forge a passport was shown **VALID**. The selector is scoped to its own
  rail; all four controls are verified to produce the reason their label promises, on both engines.

### L3 — the human half gets a sequence, and published counts get a gate

- **`campaign/`** — the fourteen ordered steps that move those three rows: one primary action per step, the six
  asks and the interview script, the jurisdiction decision, and two public kill-gates (**K1** demand evidence,
  **K4** three independent attestations). Gates are bars, not deadlines — no dates anywhere, since a deadline is a
  promise about a calendar that nothing in the repository can verify. `make campaign-status` prints the step, the
  action, and every count with the registry it came from.
- **Gates are read in the open or not at all.** `node tools/campaign.mjs record` refuses without a written
  reason, stamps the count as it stood, appends to `campaign/gates.json`'s history, and regenerates the public
  table (D-043).
- **Published counts are now enforced, not promised.** `node tools/campaign.mjs check` runs inside the board's
  status-honesty row and in CI: if `ROADMAP.md`'s verifier or witness numbers drift from the genesis board and
  `witnesses/candidates.json`, or a generated campaign table drifts from `gates.json`, the build goes red. Proven
  with a negative control (a false `2 / 3` turns the board red).
- **People never enter this repository (D-043, applying D-036 to ourselves).** The tracker and interview notes are
  gitignored; no command writes a person into a tracked file; `drop <id>` clears one on request. Counts are
  publishable, people are not. No campaign command can move a Definition-of-Done row.
- **`make publish-preflight`** — everything checkable before the maintainer pastes an npm/PyPI token, publishing
  nothing and holding no credentials: versions agree across all four packages, the version is tagged, each package
  packs with a README, a license, and no local `file:` dependency, and the packed npm tarball *and* the built wheel
  each install into a throwaway environment and reproduce all **745** recorded conformance verdicts. It found four
  real blockers on first run (three missing package READMEs — now written — and the middleware path dependency).

## [v0.3.0] — a fourth independent verifier · self-serve conformance · signed releases

**Released:** signed tag `v0.3.0` at the pinned commit, signed artifacts + provenance + SBOM on the
[releases page](https://github.com/JacobJandon/ainra/releases/tag/v0.3.0). Everything below is provable from a clean clone.

### M24 — independence, self-serve conformance, and supply-chain trust

- **A fourth, independent implementation.** `packages/sdk-py` is a Python verifier written from the Standard, the
  MTS, `docs/reasons.json` / `docs/PRESENTATION.md`, and the CC0 vectors — **not** transliterated from `ainra-core` or
  the TypeScript SDK. It joins the conformance differential as a fourth column: `make diff` is now
  **core ↔ sdk ↔ cli ↔ py**, and all four agree byte-for-byte on **745/745 passport + 17/17 delta + 9/9 directory**
  vectors, on verdict *and* reason. A fourth brain reaching the same verdict on every vector is independent
  confirmation the Standard is unambiguous; a disagreement would have been a finding.
- **The independence caveat, stated precisely (D-041).** The verification *logic* is independent; the cryptographic
  *primitives* are shared, audited libraries — reimplementing a signature scheme would be less safe, not more
  independent. Ed25519 + ML-DSA-65 come from pyca `cryptography` (OpenSSL 3.5+), SLH-DSA-SHA2-128s from the same
  OpenSSL `libcrypto` via `ctypes`, SHA-256 from the stdlib. The differential exercises the logic, not the primitives;
  every crypto wrapper fails **closed**. The package is `ainra` (checked unregistered on PyPI 2026-07-30, **not** published).
- **The self-serve conformance programme.** `tools/conformance/` + `docs/conformance/PROGRAMME.md`: a
  **language-agnostic runner** any third party points at their **own** implementation over a documented stdin/stdout
  contract (`tools/conformance/CONTRACT.md`) — the corpus streams in as JSON Lines, one `<name>\t<result-json>` line
  streams back, no files and no network. `make conformance` proves it **both ways**: the three in-repo verdict impls
  (Rust core, TS SDK, Python) each pass **clean** over the full corpus with the same corpus hash, and a deliberately
  **sabotaged** impl is caught with named divergences (a conformance tool that cannot fail is theatre). An implementer
  **self-attests** by signing their own result with their **own** SSH key; anyone re-runs the corpus and checks. The
  root certifies no one — the only truthful claim is "self-attested conformant, re-runnable", never "AINRA-certified".
- **Supply-chain trust for our own releases (D-042).** `make release` writes `dist/` — the reference CLI, the CC0
  corpus, a reproducibility `MANIFEST.sha256`, a **SLSA-style `provenance.json`** (source commit, toolchain, artifact
  digests) and a **CycloneDX `sbom.json`** (every locked crate + Node dep with its `purl`) — and signs `SHA256SUMS`
  with an **offline SSH Ed25519 key** (`ssh-keygen -Y`; corrected on 1 January
  2027: "offline" was wrong, see D-042): tiny keys, detached signatures, verified against one pinned
  public key, no keyserver and no web-of-trust. The private key never enters the repo or CI. **`RELEASE-VERIFY.md`** is
  the stranger's four-step verify guide — check the signature, check every artifact against the signed manifest, read
  the provenance + SBOM, and (the strong check) rebuild the corpus **byte-for-byte** from the tagged source, which
  needs no key at all. Signatures prove *who*; reproducibility proves *what*.
- **Versions bumped to 0.3.0** everywhere from one source each — the workspace `Cargo.toml` (every crate inherits),
  `@ainra/sdk` / `@ainra/middleware` / `@ainra/mcp`, the Python `ainra`, the downloadable reference CLI, and the site
  labels — with the `make site` drift-guard that fails the build if any page's CLI version ≠ `apps/cli-node/package.json`.
- The **DoD table is untouched.** The three real-world genesis rows — a recorded public ceremony with independent
  custodians, ≥3 external verifiers, and a 14-day 3-region soak — remain **honestly pending**; the machinery for all
  three is built and rehearsed. Decisions this milestone: **D-041** (the fourth Python column), **D-042** (SSH-signed releases).

## [v0.2.0] — hybrid CLI + suite-migration / ceremony / witness / push

**Released:** signed tag `v0.2.0` at the pinned commit, signed artifacts on the
[releases page](https://github.com/JacobJandon/ainra/releases/tag/v0.2.0). Everything below is provable from a clean clone.
The rebuilt hybrid CLI's own demo:

```
— AINRA reference lifecycle demo (hybrid Ed25519 + ML-DSA-65) —
  keys: hybrid Ed25519 + ML-DSA-65 (both mandatory) · single-key root, 3 local witness keys — labeled
→ suite      Ed25519 + ML-DSA-65 ✓
✓ VALID · verified in 16.9 ms
✓ revoked · ainra:registrar-07:acme-corp:invoicing@4.2.1 · reason: key-compromise · log #000003
→ suite      Ed25519 + ML-DSA-65 ✓
✗ INVALID · revoked · verified in 16.0 ms
done. every signature above is real hybrid Ed25519 + ML-DSA-65; strip the ML-DSA half and it fails closed.
```

### M23 — the downloadable CLI goes hybrid; the v0.2.0 milestone

- The **downloadable reference CLI is now hybrid Ed25519 + ML-DSA-65**, both-signatures-or-invalid, at parity with
  the Rust core and browser SDK — keygen, every issuance signature (issuer/root/cert/checkpoint/status), and
  verification. It stays **one self-contained file**: `make site` esbuild-bundles the canonical source with the
  audited `@noble/post-quantum` ML-DSA inlined, so the download runs with just `node` — no install, zero runtime
  deps (64 KB bundle, 18 KB zipped). Every external decode goes through the one strict canonical gateway (D-029).
- **Migration semantics, fail-closed:** a legacy Ed25519-only credential is recognized and named — `alg_downgrade`
  by default, verifying **only** under an opt-in `--accept-legacy` overlap; a credential whose ML-DSA half is
  present but broken or non-canonical is `sig_invalid`, rejected under **every** policy. Proven by `make cli-check`
  (4 downgrade vectors × 2 policies), wired into `ci` + `preflight`. The core↔SDK corpus already proved this at the
  protocol level (24 `alg-downgrade-*` + `noncanon-*` inside the 745; unchanged, still `make diff` green).
- Measured on the reference machine: hybrid sign ≈ 7 ms, verify ≈ 3 ms; CLI implementation **v0.1.0 → v0.2.0**.
- **Suite Migration Drill 01 (Task 2)** — a real Ed25519→hybrid migration over a running network: `ainra migrate`
  REISSUEs with `prev_leaf` continuity (nothing wiped), the overlap is an auto-expiring fail-closed policy epoch
  (`--accept-legacy-until`, D-037), and the staging audit confirms the live network is already hybrid (0 stragglers).
  `make suite-migration-drill`; transcript in `docs/drills/SUITE-MIGRATION-01.md`; AINRAscan shows the live suite mix.
- **Distributable genesis ceremony (Task 3)** — `make ceremony-rehearsal-multi` runs FROST 5-of-9 across NINE
  isolated OS processes (file-based rounds, air-gap shape): one group key emerges, 5 shares sign / 4 cannot,
  transcript reproducible. Changes no DoD row; runbook gains the multi-party appendix.
- **Witness kit v2 (Task 4)** — single-binary `witnessd` from a one-file config, self-declared `/info` (verified by
  no one), `/root` alias, bare-address back-compat; verifier quorum-k worked examples; `make witness-check` times the
  <10-min onboarding; AINRAscan shows witness diversity from live data.
- **Push status = ADR-018 (Task 5)** — push is advisory transport over a sovereign pull: an unsigned SSE/webhook may
  announce a new head/delta, but the verifier always pulls + validates. Suppression fails closed on freshness;
  forgery is ignored. `make push-advisory-check`, `tools/push-announce.mjs`; MTS ADR-018, D-038 (the Standard stays v5.1).
- **Release (Task 6)** — versions bumped to **0.2.0** everywhere from one source each (workspace `Cargo.toml` →
  every crate; `@ainra/sdk`, `@ainra/middleware`, `@ainra/mcp`; the site labels, with a `make site` drift-guard that
  fails the build if any page's CLI version ≠ `apps/cli-node/package.json`). Reproducibility re-proven byte-for-byte
  (`make repro`); the M23 checks are linked from the verification map (`docs/STATUS.md`), the drill transcript from
  there and the manual. Decisions this milestone: **D-037** (legacy-policy epoch), **D-038** (push advisory),
  **D-039** (ceremony file-transport). The **DoD table is untouched** — the three real-world genesis rows (recorded
  public ceremony with independent custodians, ≥3 external verifiers, 14-day 3-region soak) remain honestly pending.

### M19 — the network runs under a real genesis root; next-version roadmap

- `make stage-up` now runs the genesis ceremony over the live registrars: `accredit` DKGs a FROST 5-of-9 +
  SLH-DSA dual-root, dual-signs the directory, and publishes the signed directory + `roots.json`. The public
  contract serves `X-AINRA-Root: genesis:<fp>` (was `test-root`); **`make genesis-verify`** proves a live passport
  verifies ROOT-DARK against the published root, and a tampered root is rejected. This is an OPERATOR-RUN genesis
  (single-host DKG) — the distributed public ceremony (independent custodians), ≥3 external verifiers, and the
  14-day 3-region soak remain the real-world DoD events (not fabricated).
- The registrar public door accepts an optional `{operator, lineage}` so a visitor can NAME their agent
  (sanitized to the grammar, still a low-tier specimen stamped `demo:specimen`); the public revoke is gated on
  that marker (`is_demo_specimen`).
- CLI README: spec reference corrected v4.0 → **v5.1**; the Ed25519-only limit is stated with hybrid as v0.2.

### Next (v0.2.0) — planned

- ~~Downloadable reference CLI goes hybrid~~ — **done in M23** (above).
- Threshold root ceremony in the CLI (single-key today), independent-witness wiring, push-based status fabric.
- The three real-world genesis DoD events: a recorded public ceremony with independent custodians, ≥3 external
  verifiers, and a 14-day 3-region soak.

### M12.1 — canonical-encoding sweep (D-029)

- The base64 fail-open class (M9 dedup, M12 prev_leaf) is closed at every base64url ingestion point: core was already
  strict (base64ct); the SDK now routes EVERY external decode through one strict gateway (`strictB64u` + canonical
  round-trip, `dec(s, reason)` fails closed) — claims-internal fields keep core's reason (hop sigs → `alg_downgrade`,
  `log.leaf`/hop `log_leaf` → `not_logged`), boundary decodes → `schema_violation`.
- New differential vector class `noncanon-*` + extended `renewal-invalid-prevleaf-*` cover trailing-bits, padding,
  whitespace, and standard-alphabet swaps; both implementations reject identically. Corpus 737 → **745** (745/745).
- Locked by unit tests: core `b64::decoder_is_canonical_only`, SDK `test/canonical.test.mjs` (exhaustive last-char
  sweep = the 16 canonical values). The two M12 prev_leaf differentials were independently re-verified closed
  (202 + 151 adversarial inputs, zero divergences). D-029.

### M12 — validity & renewal (ADR-017): identity eternal, credentials bounded, renewal invisible

- **One duration ladder** in `ainra_core::consts` — `PASSPORT_VALIDITY_DEFAULT_SECS` (366 d), `RENEWAL_LEAD_SECS`
  (30 d), `DELEGATE_CERT_MAX_SECS` (92 d, moved; re-exported from `checkpoint`), `INSTANCE_CRED_DEFAULT_SECS`
  (reserved) — cited by every issuer path, demo seed, the P0 CLI, and mirrored in `@ainra/sdk` (+ `renewalDue`).
- **Exact window boundaries pinned** by new `boundary-*` conformance vectors: `nbf` inclusive, `exp` exclusive; the
  ADR-016 ±30 s skew is freshness-layer only — **no skew on the passport window, no grace period: expiry is expiry**.
- **REISSUE (renewal) as a first-class operation**, distinct from ROTATE: fresh `[now, now+366 d]` window, a new
  status index, and a signed+logged **`prev_leaf`** continuity claim (schema-gated to a strict 32-byte leaf hash in
  all implementations) so renewals walk back through the transparency log as one unbroken chain. ACME-style
  issuance-side validation against the lineage continuity head — wrong/missing/forked links are refused before
  anything is logged. Overlap semantics: both generations verify until the old `exp`, then the old fails closed.
  `ainra renew <dir> <sub> [--version V] [--dry-run]` performs it. Chained (delegated) passports are explicitly NOT
  auto-renewable (renewal of a delegation is a re-delegation).
- **Revocation is lineage-wide across generations** — revoking a renewed lineage flips every unexpired generation's
  bit, so renewal can never be a revocation bypass (test-proven).
- **L3+ audit cap**: issuance/renewal refuses a passport whose `exp` exceeds the registrar-side tier audit's own
  expiry (`AuditRequired`/`AuditStale`, with the reason spelled out) — "audited" means audited recently. The wire
  format is unchanged (evidence stays at the registrar per Standard §4).
- **Status-list GC deferred honestly** (D-028): measured math + the 2^24 index-burn threshold recorded; the status
  URI is already the cohort discriminator, so sharding needs a directory-side extension only, no credential change.
- Corpus 684 → **737** passport vectors (all three implementations agree 737/737; existing vectors byte-identical);
  release tests 104 → **117**. Decisions: D-027, D-028; spec: MTS ADR-017.

`v0.1.0` is the first tag (the human cuts it as step 3 of the pre-push checklist in `docs/_archive/PUBLISH-AUDIT.md`).

## [v0.1.0] — the first public release (never tagged; superseded by v0.2.0)

The first tag of the reference implementation: the full MTS §27 engineering ladder (M1–M8) plus the public-readiness
and stranger-runnable-DoD work (M9–M11). Everything below is provable from a clean clone with `make preflight`.

### Protocol & core (M1–M8)
- **M1** — `ainra-core` pure verify/issue library (N7: no I/O, no clock), canonical encoder, 15 frozen reasons, hybrid
  **Ed25519 + ML-DSA-65 (both-signatures-or-invalid)**; **684 CC0 conformance vectors** + a 3-way differential harness.
- **M2** — transparency pipeline (`logd`), RFC 6962 Merkle inclusion, **logged-before-valid**, dual-signed hops.
- **M3** — Token Status List deltas + fresh head, registrar-in-a-box, `ainra-cli-rs`, explorer.
- **M4** — **FROST 5-of-9 threshold Ed25519 + SLH-DSA-128s dual root** (D-001), delegate cert/rotation (D-002).
- **M5** — the verifier **wedge**: `@ainra/sdk` GA `Verifier` (~5-line, offline, fail-closed) + `@ainra/middleware`.
- **M6** — **witness quorum (k-of-N)** fork drill; fresh-head currency mode; k is the relying party's, never a cert's (D-021).
- **M7** — **reproducible builds** (`make repro`, byte-identical clean rebuild ×2) + mirror byte-verify (D-022).
- **M8** — **`make genesis-local`**: the whole stack on one laptop; two cryptographically distinct registrar classes;
  the §29 DoD table marked honestly (D-023).

### Public-ready & stranger-runnable (M9–M11)
- **M9** — own git repo, dual-license Apache-2.0 OR MIT + CC0 vectors, CI on every push, four **kits** (verifier /
  ceremony / soak / witness) so outsiders run the pending DoD events; the verifier attestation is **execution-bound**
  (D-024).
- **M10** — publish audit + history hygiene (D-025), cold-open onboarding per kit, the **genesis board**
  (`make genesis-status`, honest 7/11), `outreach/` recruitment, front door with a CI-enforced status line.
- **M11** — CI runs the full gate set on the host (+ a `make audit` PR gate + nightly), community-health files, this
  changelog + `make release`, the external-verifier **operator loop**, and a durability pass (D-026).

### Security (fixed before first release — owned publicly)
Each was found by adversarial review, reproduced against the real code, fixed, and regression-tested (see D-024):
- **CRITICAL — verifier collector fail-open.** An attestation with an empty artifact set passed vacuously. Fixed: a
  required, complete, byte-matching corpus; empty/partial fails closed.
- **HIGH — ceremony quorum forgeable by base64 aliasing.** The distinct-custodian check compared raw base64 strings, so
  padding-stripped aliases of one key posed as N "distinct" signers (3 keys forged a 5-of-5). Fixed: dedup on the
  canonical decoded key.
- **HIGH — attestation proved *agreement*, not *execution*** (and the docs over-claimed "execution"). Fixed: a fresh,
  secret coin-flip challenge corpus the party can only answer by actually verifying (forge prob 2⁻ᴷ); docs corrected to
  the exact honest scope.
- **HIGH — soak report trusted its own SLO threshold.** A re-signed PASS over a breaching log could pass. Fixed: the
  verifier pins the SLO + challenge itself and recomputes from the log.
- **MEDIUM** — canonical-JSON array-replacer dropped nested keys from signatures; soak trailing-drop; ceremony
  file-count without identity binding — all fixed with regression tests.

### Not done (by design — real-world events, not code)
A recorded 5-of-9 ceremony · ≥3 independent external verifiers · a 14-day/3-region revocation soak · independent
witnesses on separate infra. The machinery for all four is built and smoke-proven; `make genesis-status` shows the
honest count (**7/11** today). See `GENESIS-CHECKLIST.md` and `outreach/`.

[Unreleased]: https://github.com/AINRA-organization/ainra/compare/v0.10.2...HEAD
[0.10.2]: https://github.com/AINRA-organization/ainra/compare/v0.10.1...v0.10.2
[0.10.1]: https://github.com/JacobJandon/ainra/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/JacobJandon/ainra/compare/v0.9.0...v0.10.0
[0.9.1]: https://github.com/JacobJandon/ainra/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/JacobJandon/ainra/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/JacobJandon/ainra/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/JacobJandon/ainra/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/JacobJandon/ainra/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/JacobJandon/ainra/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/JacobJandon/ainra/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/JacobJandon/ainra/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/JacobJandon/ainra/compare/v0.3.3...v0.4.0
[0.3.3]: https://github.com/JacobJandon/ainra/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/JacobJandon/ainra/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/JacobJandon/ainra/compare/v0.3.0...v0.3.1
[v0.3.0]: https://github.com/JacobJandon/ainra/compare/v0.2.0...v0.3.0
[v0.2.0]: https://github.com/JacobJandon/ainra/releases/tag/v0.2.0
[v0.1.0]: the first release was never tagged; v0.2.0 is the first tag.

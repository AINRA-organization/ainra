# DECISIONS — conflicts, ambiguities, and resolutions
Rule (brief §8): where two docs conflict, the **Master Technical Specification (MTS) wins**; where the spec is ambiguous, choose the **safer/stricter** reading. Every entry is a decision the code depends on.

## D-001 — Passport field set: MTS/brief SD-JWT-VC set wins over the Standard's illustrative JSON
- **Conflict.** *Standard §5* shows an illustrative passport with fields `serial, ainra_name, lineage, version, operator{name,kyb,jurisdiction}, registrar, authority{class,proof,act_chain_ref}, tier, validity{issued,expires,renewable}, key{alg,pub,fp}, history{soulbound,reputation_pointers}, log{seq,hash}, registrar_sig, registrar_cert`. *MTS §15 + brief §2* specify the SD-JWT-VC claim set: `vct, iss, sub, nbf, exp, authority{class, principal_proof{type,attestor,ref,proof?}}, tier, capabilities[], scope_ceiling, keys[]{Ed25519, ML-DSA-65}, cnf, status{status_list{idx,uri}}, log{leaf,root,checkpoint}, act_chain[], mandates_root, transfer_history[]`.
- **Resolution.** MTS wins. `ainra-core` implements the **MTS/brief SD-JWT-VC field set** as normative. The Standard's JSON is treated as an earlier illustrative rendering; its `serial`/`registrar_sig`/`key.fp`/`history` fields are NOT core claims. `vct = "ainra/passport/v1"`.

## D-002 — `operator` is an org handle, never PII; the Standard's "Acme Corp" is non-conformant
- **Conflict/violation.** Standard §5's example uses `operator.name = "Acme Corp"` (a real-ish company name + `jurisdiction`), which violates Charter S7 (placeholder-only) and MTS §11 (operator MUST be an org identifier / registrar-assigned handle, no natural-person data).
- **Resolution (stricter).** `operator` is a single lowercase name-grammar label (e.g. `acme`, `globex`), part of `sub`. No `operator.name`/`kyb`/`jurisdiction` object in the core passport. Parser **rejects** any PII-shaped field (keys matching `email|phone|ssn|dob|address|full_name|given_name|family_name`) and the literal fields `score`/`price` anywhere → `schema_violation`. Fixtures use `acme`, `globex`, `initech`-style placeholders under registrars `registrar-01..99`.

## D-003 — Canonical encoder = deterministic sorted-key minimal JSON (matches the P0 CLI); frozen + golden-file tested
- **Ambiguity.** MTS §3/§14 says "JWS over the canonical UTF-8 serialization" and "one canonical encoder in core, golden-file tested; TS must byte-match" but does not pin a canonical-JSON scheme (JCS/RFC 8785 vs simple sorted-key).
- **Resolution.** Adopt the **sorted-key, no-whitespace JSON** scheme the P0 cli-node already uses (recursively sort object keys, `JSON.stringify` scalars, no spaces). Reasons: (a) it lets ainra-core, sdk-ts, and cli-node byte-match without editing P0 (brief forbids editing P0); (b) it is simple, total, and golden-file pinnable. Documented precisely in `ainra-core::canon`. If MTS later pins RFC 8785 JCS, migrate behind the `vct` version. This is the M1 canonical form.

## D-004 — Reason strings are FROZEN
- The 15 INVALID reasons (brief §2) are the exact machine strings the CC0 vectors reference. Frozen as a closed enum with `serde(rename)` to the exact strings: `sig_invalid, alg_downgrade, expired, not_yet_valid, revoked, mandate_revoked, chain_widening, chain_expired, not_logged, checkpoint_invalid, stale_status, name_malformed, ceiling_exceeded, unknown_registrar, schema_violation`.

## D-005 — M1 crypto: hybrid mandatory; SLH-DSA verify + labeled TEST-ROOT signer; NO FROST
- Ed25519 + ML-DSA-65 both mandatory at registrar/lineage (downgrade ⇒ `alg_downgrade`). SLH-DSA-SHA2-128s: **verify side + a test signer** clearly labeled `TEST-ROOT` for fixtures (brief §3). FROST 5-of-9 is **not** implemented in M1 — core only ever sees a standard Ed25519 signature; the root single-key stand-in is labeled `TEST-ROOT`. Exact FIPS sizes are asserted as conformance tests; any deviation = broken dependency (brief §3), not a code change.

## D-006 — Crypto crate versions pinned at first resolve; sizes are the real conformance gate
- MTS §3 names `RustCrypto ml-dsa` (FIPS 204) + `slh-dsa` (FIPS 205); both are `0.0.x` pre-releases with evolving APIs. We pin whatever resolves cleanly and lock `Cargo.lock`; the **size-conformance asserts** (32/64; 1952/4032/3309; 32/7856) are the load-bearing check that the dependency is a conformant FIPS impl.
- **Resolved (build succeeded, `crypto.rs` size asserts pass):** `ed25519-dalek 2.2.0`, `ml-dsa 0.0.4`, `slh-dsa 0.0.3`, `signature 2.2.0`, `sha2 0.10.9`, `base64ct 1.8.3`, `flate2 1.1.9`.
- **ml-dsa/slh-dsa feature note.** `ml-dsa 0.0.4` and `slh-dsa 0.0.3` gate a `pkcs8`-only import (`BitStringRef`) behind their `alloc` feature while the enclosing impl is gated on `alloc` alone — so `default-features=false, features=["alloc"]` fails to compile (`E0433`). We therefore take their **default feature set** (`alloc + pkcs8`), which compiles cleanly. This pulls in `pkcs8` DER encoding we do not use; it is dead weight, not a behavioral change, and does not add I/O or network. Revisit if a later release fixes the gate.

## D-007 — `did:web` mapping + FROST + Tessera + witnesses = M2+ (M1 does `did:ainra` parse only)
- M1 implements `did:ainra` parse/format round-trip only. `did:web` mapping (MTS ADR-014), Tessera/logd, witnessd, statusd, registrar-box are M2/M3 scaffolds that **compile and return a typed `NotImplemented`** — listed in STATUS.md. Nothing fake is presented as real (brief §0).
- *Amended 2026-11-03 (PLAN-M50 step 6):* logd, witnessd, statusd and registrar-box were built (M2/M3) and nothing
  returned `NotImplemented` any more; the unused variant is removed from `ainra_core::Error` (`ainra-core` is not
  published, so no caller outside this repository could match on it). Scope algebra was never in this entry: D-085.

## D-008 — Merkle = RFC 6962 exactly; in-crate test log is for fixtures only
- SHA-256 with domain-separation prefixes `0x00` (leaf) / `0x01` (interior). M1 ships a **minimal in-crate test log writer** so vectors can carry real inclusion proofs to a real signed checkpoint (logged-before-valid holds even though the production log is M2 Tessera). The checkpoint is signed by the labeled `TEST-ROOT` / delegate stand-in.

## D-009 — Delegatee counter-signature + dynamic post-issue mandates = M2; M1 authenticates what it evaluates
Arising from the M1 adversarial review (findings #2 spec-compliance, #3 delegation). Two deliberate, recorded scopings:
- **Delegation hop signatures.** MTS §15's delegation link is `{parent_sub, child_sub, granted, exp, sig_parent, sig_child, log_leaf}`; Standard §6 (A3) requires every hop *dual-signed* (delegator **and** delegatee). M1's `ActLink` carries the **delegator (parent) hybrid signature + monotone ∩-narrowing only**. The core safety invariant — *authority may only ever shrink* — is fully enforced by the parent signature + narrowing (`chain_widening`/`chain_expired`). The delegatee **counter-signature** (`sig_child`, proving the delegatee consented) and the per-hop **`log_leaf`** (hop-level transparency) are additive anti-laundering controls, deferred to M2 with the log/witness stack (D-007). Recorded, not silently omitted — see STATUS.md.
- **Mandate subtree revocation.** The review confirmed a bypass: a **presenter-supplied** mandate path let a caller drop a revoked ancestor. **Fixed in M1** by moving the operative mandate path INTO the issuer-signed passport (`Passport::mandates`) — the issuer signature (verify step 4) authenticates it, so the presenter cannot omit an ancestor. The presenter supplies only the **revocation set** (a trusted verifier input, exactly like the status list). Dynamic **post-issue** mandate graphs with per-node RFC 6962 inclusion proofs to `mandates_root` (AP2-style, where mandates are minted after the passport) are M2; `mandates_root` remains in the schema as that future commitment.

## D-010 — Canonical encoder rejects cross-language-divergent inputs (M1 review finding #1/#5)
The canonical JSON must byte-match across Rust (`serde_json` BTreeMap / UTF-8) and the P0 cli-node JS (`Object.keys().sort()` / UTF-16, `JSON.stringify`). Three input classes would diverge and are therefore **rejected** (`Error::Canon`, mapped to `schema_violation`), the stricter reading (brief §8): floats; **non-ASCII object keys** (JS sorts by UTF-16 code units, serde_json by UTF-8 bytes — they disagree for astral-plane keys); and **integers outside `±(2^53−1)`** (JS `Number` cannot represent them exactly). The AINRA schema uses only ASCII keys, JS-safe integers, strings, booleans, and null, so no conformant credential is rejected — this only removes an unenforced "keys are ASCII" premise and keeps P-5 total.

---
# M2 decisions

## D-011 — M2 delivered the D-009 deferrals + the checkpoint/witness pipeline; production storage stays Tessera
M2 closes the two D-009 scopings and stands up the transparency pipeline:
- **Dual-signed hops (D-009 → done).** `ActLink` now carries `sig_child_ed25519`/`sig_child_mldsa65` (the delegatee counter-signature) and `log_leaf`. `chain::verify_hop_sig` verifies BOTH parties over the same canonical hop bytes (both-signatures-or-invalid per party); `verify` step 9 additionally requires each hop's `log_leaf` to prove RFC 6962 inclusion under the checkpoint (logged-before-valid for delegation events). Party keys are supplied one per PARTY (hops + 1), and structural linkage (`from[i+1]==to[i]`, `last.to==sub`) is enforced at the schema gate.
- **Dynamic mandates (D-009 → done).** When a passport commits `mandates_root` (+ `mandates_size`), the presenter supplies the path plus one RFC 6962 inclusion proof per node; each node's `{id,parent}` is hashed into its leaf, so an ancestor cannot be silently re-rooted. Static (in-passport) and dynamic modes are mutually exclusive.
- **Delegate signer (ADR-002).** `checkpoint.rs` gains `DelegateCert` (root-SLH-signed, scope-limited, ≤ 92-day) + `CheckpointSig::{Root,Delegate}`; `verify_sig_mode` accepts either. Every delegate-path failure (bad cert sig, outside window, wrong scope, wrong delegate key) is fail-closed `checkpoint_invalid`.
- **Consistency proofs.** `merkle.rs` gains RFC 6962 §2.1.2 consistency-proof gen/verify — the witness's core primitive.
- **Services (`ainra-services`).** `logd` (persistent append-only log + delegate-signed checkpoints + inclusion/consistency proofs), `witnessd` (cosigns append-only growth, refuses forks), `statusd` (signed TSL publisher). **All security math is `ainra-core`'s** (MTS ADR-010 reuse-only). **Production `logd` swaps its fsync'd file store for Tessera's tiles** — proofs are byte-identical because the tree math is the same core code; Tessera changes *storage*, not *semantics*. FROST-threshold root/witness signing (M4) and witness-network onboarding are later; the single-key stand-ins are verification-identical (RFC 8032).

## D-012 — Dual-hop signing input is the SAME canonical bytes for both parties + the log leaf
A hop is signed over `canonical({from,to,granted,exp})` (signature fields excluded). The delegator and delegatee sign the **identical** bytes, and `log_leaf = hash_leaf(those bytes)`, so the transparency log anchors exactly what both parties agreed to — no third representation to diverge. Reason ordering on a hop is fixed (delegator downgrade→verify, then delegatee) so the failure reason is deterministic across implementations.

## D-013 — Dynamic (post-issue) mandates are M3; M2 supports the sound STATIC path only (revised after the M2 review)
The M2 review (finding #1/#4, CONFIRMED high) showed the first-cut dynamic-mandate design was **fail-open**: because a post-issue mandate is minted after the passport, the passport commits only `mandates_root`/`mandates_size` — there is no committed *operative* mandate id — so a presenter could supply an **empty or unrelated non-revoked path** and still pass the mandate step, dropping a revoked ancestor entirely. Committing `parent` in each leaf stops *re-rooting* a presented path but cannot force the operative path to be presented at all. Soundly binding the operative mandate to a specific credential/action needs the **AP2 mandate-object model** (a signed mandate naming the agent + the authorized action), which is genuinely M3. **Decision:** dynamic mandates are deferred to M3. The M2 verifier keeps the fully-sound STATIC in-passport path (D-009) and **fails closed on any `mandates_root`/`mandates_size`** (`schema_violation`) — reserved fields, explicitly rejected, never silently honoured. Better to reject a mode we cannot yet evaluate soundly than ship a revocation bypass.

## D-014 — did:web mapping keeps the registrar id in the path (ADR-014)
`did:ainra:{reg}:{op}:{lin}` ↔ `did:web:{domain}:ainra:{reg}:{op}:{lin}`. The registrar id stays in the DID path (not only in the domain), so the mapping inverts without consulting the registrar directory, and the `ainra` marker segment prevents a look-alike `did:web` from half-parsing as AINRA. Pure string transform; resolution (fetching the domain's DID document) stays caller-side — `ainra-core` still performs no I/O (N7).

## D-015 — Signed status delta = both-signatures + single-step monotonic; two failure planes, two reasons (M3)
The delta stream (spec §202, ADR-007) carries `{uri, from_seq, seq, ts, idx[], new_status, sig_registrar, countersig_delegate}`. **Decision:** a delta is authorized by BOTH the registrar's hybrid key AND a root-certified online delegate (scope `delta-countersign`, ADR-002) — both-or-invalid, fail closed — and advances the head by **exactly one** (`seq == from_seq + 1`, `seq != 0`, indices strictly ascending). The two failure planes surface **distinct** reasons so the verdict is deterministic across implementations: a delegate-chain failure (forged/expired/wrong-scope cert, bad countersig) → `checkpoint_invalid` (the same trust boundary as a checkpoint signature); a structural or registrar-signature failure (gap, wrong base, out-of-range index, bad hybrid sig) → `stale_status` (the head cannot be advanced from trusted material → status unavailable → fail closed to stale, never valid). `apply` bounds-checks every index **before** mutating (no half-apply) and re-verifies head linkage; it trusts the bytes only after `verify` has run (documented, so a caller can verify once + apply a batch). The codec stays a faithful *general* Token Status List delta (`new_status` either way); AINRA registrar **policy** is revoke-only (monotonic) and pushes `new_status = true`.

## D-016 — Fresh head binds the head identity, not the bits; F1 is the 30-second heartbeat (M3)
`FreshHead {uri, seq, ts, status_hash, sig_delegate}` (ADR-007) carries no status bits — only the **SHA-256 identity** of the head (`head_hash` = SHA-256 over the same canonical `{bit_len, status_list, uri}` a full publication commits to, so a fresh head and a full list name the *same* head). **Decision:** `verify` authenticates the head's *identity + recency* (delegate cert scope `fresh-head` → delegate signature → freshness, F1 ≤ 30 s), and the caller MUST separately confirm the list it holds hashes to `status_hash` (`binds()`). A valid fresh head for a list you don't have is **not** a pass for that list. Freshness fails closed on future-dated `ts` (a clock/forgery anomaly is stale, never trusted). This closes the withheld-list/stream window without putting the (large) bits on the hot 30-second path.

## D-017 — registrar-box deterministic reload = seed-regenerated keys + replayed deltas; the daemon is not a security oracle (M3)
The CLI's registrar-box persists a **master seed** + the record set + the emitted delta log; `load` regenerates **byte-identical** issuer/root/delegate keys from that seed (so stored records — signed by the original keys — still verify), rebuilds the log tree from the durable `entries.log`, and **replays** the stored deltas to restore the status bits + head sequence without re-signing. A snapshot with `seed = 0` (the HTTP daemon's externally-seeded, single-process instance) is explicitly **non-reloadable** — `load` refuses it rather than regenerate the wrong keys. **Decision + boundary:** the registrar-box and its daemon make **no** security decision of their own — every verdict is `ainra_core::verify::verify`'s, every delta is the core codec's; the services only sequence, persist, and serve. The checkpoint a credential anchors to is delegate-signed with a ≤ 92-day cert (ADR-002), so the prototype's demonstrated verification timeline sits **inside one delegate-cert window**; cert rotation + checkpoint re-anchoring across windows is M4 operational work (the credential's own 1-year validity is independent).

## D-018 — FROST 5-of-9 threshold Ed25519 root lives OUTSIDE the verify path; it is verification-identical to single-key Ed25519 (M4)
The root's Ed25519 component is a **FROST 5-of-9 threshold** key (audited ZF `frost-ed25519` 3.0, RFC 9591), DKG'd among 9 custodians so the group secret is never assembled in one place (`crates/ainra-ceremony/src/frost.rs`, real 3-round DKG + 2-round threshold signing). **Decision:** FROST is a *signing-side* concern only — a 5-of-9 aggregated signature is a **standard RFC 8032 Ed25519 signature**, so `ainra-core` verifies it with plain `crypto::ed25519_verify` and **never links against FROST** (N7 preserved; ainra-core has no threshold code). Proven by test: a 5-of-9 signature verifies through `ainra_core::crypto::ed25519_verify`, a 4-of-9 quorum cannot produce a valid signature, and a verifier cannot tell the key is thresholdized. This vindicates the M1–M3 stand-in note (D-005/D-011): the labeled single-key `TestRootSlh`/`TestDelegate` fixtures were always verification-identical to the real threshold path, and M4 wires the real path in the ceremony while the corpus/verifier are unchanged. **Boundary honestly stated:** real custodian entropy, a public recorded ceremony with ≥5 jurisdictions, and FROST *witness* thresholding remain M8/external — the rehearsal is deterministic (labeled TEST seed) and single-host.

## D-019 — The registrar directory is dual-root-signed (FROST-Ed25519 + SLH-DSA, both-or-invalid); delegate revocation is a fingerprint published in it (M4)
"Accredit registrars" becomes a concrete object: `directory::Directory` maps registrar id → its hybrid issuer key + its log-checkpoint SLH root, carries the epoch/issued_at and the **revoked-delegate fingerprint list**, and is signed by BOTH ceremony roots over one canonical body. **Decision:** `Directory::accredit(root_ed, root_slh)` requires **both** signatures to verify AND the entries to be **strictly sorted + unique** (no shadow/duplicate accreditation); any failure — a single bad signature, a malformed key, an unsorted/duplicate entry, a tampered field — yields `unknown_registrar` (with no authentic directory, no registrar is known; fail closed). It returns the `TrustAnchors` a verifier feeds to `verify::verify` PLUS the revoked-delegate set — so trust anchors are no longer hand-built; they are *derived from a signed artifact*. **Delegate revocation** (ADR-002 "delegate compromise → root-signed revocation published in the directory"): a delegate cert's identity is `fingerprint() = SHA-256(canonical signing bytes)` — it names exactly one cert (this delegate key + window + scopes), so **rotating** the same key mints a *different* fingerprint (revoking the old cert does not touch the rotation). `verify::verify` gains a `revoked_delegates` input (obtained from the accredited directory); after a checkpoint's delegate signature verifies, a revoked fingerprint makes it `checkpoint_invalid` — fail closed, even though the cert's own signature + window still verify (the online key is dead network-wide). This is the M4 answer to D-017's deferred "cert rotation across windows": revocation + rotation now have a real, tested mechanism (the `make ceremony` drill shows one minted passport go VALID → `checkpoint_invalid` on revocation → VALID again on rotation, all through the full 9-step verify). Both semantics are cross-checked core↔sdk-ts (24 delegate-revocation passport vectors + 8 directory vectors; diff phases A/E).

## D-020 — The verifier wedge lives OUTSIDE the verify path; the verifier owns the clock + revocation, never the presenter (M5)
The Execution Playbook makes verification the wedge (free, local, offline, ~5-line integration). **Decision:** M5 ships this as *packaging only* — the SDK GA `Verifier` and `@ainra/middleware` are pure over the unchanged `ainra-core::verify` (the verify path is static and never changes; Playbook §4). Two security hardenings distinguish the GA `Verifier` from the raw `verify`, both about **who supplies the trusted inputs**: (1) the verifier uses **its own clock** (`now` is a caller argument; the presentation's own `now` field is ignored), so a presenter cannot backdate/forward-date to dodge expiry or freshness; (2) the revoked-delegate set comes **only from the dual-root-signed directory** (`Verifier.fromDirectory` → anchors + revocations), so a presenter cannot un-revoke its own delegate by omitting it from the bundle. `fromDirectory` returns `null` (no verifier) unless the directory is authentic (both root sigs + sorted/unique/ASCII entries), and `.verify` **never throws** — any structurally-broken bundle is an `invalid` Verdict, never a crash and never a wrong `valid` (a gate that 500s is not fail-closed; a gate that allows-on-error is a breach). The middleware `ainraGate` denies (403 + `x-ainra-reason`) on the absence of a passport and on any deny path, never calling `next()`. The registrar's `/present` bundle is exactly the conformance corpus's `presentation` block, so the SDK and the vectors share one decode path and the differential is unchanged (684/684).

**Amended (post-review, pulled forward from M6): the presented status list is now AUTHENTICATED, closing a revocation bypass.** The M5 adversarial review found the original wedge trusted the bundle's status list verbatim — a presenter could forge an all-clear bitmap + a fresh `issued_at` and make a *revoked* passport verify VALID. A bypassable gate is "fake" by our own doctrine, so the M6-planned publisher signature was pulled into M5. The registrar now publishes its **Token Status List signing hybrid key in the dual-root-signed directory** (`DirectoryEntry.status_ed25519/status_mldsa65`, part of the signed body → tamper-proof), and the `/present` bundle carries the **signed publication** (`status_uri` + `status_sig_ed25519/mldsa65` over the canonical `{bit_len, issued_at, status_list, uri}`, mirroring the Rust `StatusSigning`). The GA `Verifier` authenticates the status list against that directory key — with a **triple URI binding** (the passport's claimed status URI = the bundle's signed URI = the directory's published URI, so no other registrar's list can be spliced in) — *before* core verify trusts a single revocation bit; any failure fails closed to `stale_status`. An accredited registrar with no status key cannot have its revocations authenticated, so its passports also fail closed. **This lives in the GA `Verifier` layer, NOT in the frozen 9-step `verify`** (which still receives status bits as an input, exactly like `now`/revocations) — so the verify path and the 684/684 + directory 9/9 differential are unchanged; the authentication scales by *addition*, as the standing rule requires. Three further review hardenings shipped with it: the `Verifier` ignores the bundle's `mandate_revocations` and its advertised freshness class (both verifier-sourced — a presenter can neither drop a revocation nor downgrade freshness); `unpackStatus`/`StatusList::decode` bound the declared length (`MAX_STATUS_BITS = 2^24`) and cap the inflate output in *both* implementations (no zlib-bomb OOM); and anchor/freshness lookups use null-prototype maps + `Object.hasOwn` (the grammar-valid label `constructor` can no longer masquerade as an anchor, and a `__proto__` freshness label can no longer defeat the freshness gate). The bypass is proven closed end-to-end by `tools/testbed.sh` step 4b (forge modes `clear`/`strip`/`swap-uri` → all INVALID).

**Second adversarial pass (workflow, 5 invariants × attack→verify→synthesize): forgery bypass CONFIRMED closed; two residual holes found and addressed.** (1) *HIGH — pre-auth memory-amplification DoS.* `unpackStatus` expanded the list to a JS `boolean[]` (~180× the packed bytes → ~360 MB from a 2 KB blob at the `2^24` cap, which slipped the strict `>` bound), and it ran *before* authentication — an unauthenticated 27 KB request could OOM-abort the verifier process on a small-heap deploy (uncatchable, past the `try/catch`). Fixed two ways: the list is now kept **packed** (`Uint8Array`, ≤ 2 MiB at the cap; bits read on demand via `statusBit`), and `Verifier.verify` **authenticates the status signature over the compressed bytes BEFORE decompressing** — an unauthenticated presenter fails the cheap signature check and the inflate never runs. Regression: `revocation-auth.test.mjs` rejects an at-cap inflating bundle in < 200 ms (17 ms measured), no OOM. (2) *LOW — genuine superseded-snapshot replay within the freshness window.* The status list is a stapled, registrar-signed *snapshot*; the verifier proves its signature + age but not its *currency*, so a holder can replay a genuine pre-revocation snapshot until it ages out of the class (F1 ≤30 s · F2 ≤5 min · F3 ≤24 h) — the same replay-within-validity OCSP stapling has. This is inherent to an offline stapled model and was mis-described; the `Verifier` docstring now says "forge" (not "replay"), states the latency honestly, and points hot paths at F1. Sub-window currency (binding the delegate-signed **fresh head** / monotonic head sequence — machinery already in the SDK, `verifyFreshHead`/`headHash`, wired only into the delta corpus today) is the **M6** hardening. Regression `revocation-auth.test.mjs` pins the window: a genuine snapshot is VALID within F1 and fails closed (`stale_status`) past it.

## D-021 — A witness QUORUM (k-of-N) certifies the log head; fresh-head currency mode closes genuine-snapshot replay (M6)
Two M6 additions, both OUTSIDE the frozen verify path (differential unchanged: 684/684 + directory 9/9).

**(A) The fork catch is a QUORUM's, not one operator's.** M2 gave one `Witness` that refuses an equivocating fork; trusting one witness is trusting one operator. M6 adds `WitnessQuorum` (N independently-keyed witnesses + a threshold k) and a verifiable `QuorumCertificate` (`(witness_pubkey, cosignature)` pairs). A relying party holding the witness roster counts only cosignatures that are **cryptographically valid, from roster keys, distinct, and over the exact checkpoint** (`valid_cosigns` is fail-closed — a certificate cannot be padded with junk/non-roster/duplicate cosigns); the head is certified iff ≥ k count. **k is the RELYING PARTY's policy, never the certificate's** — `certified(cp, roster, k)` takes the RP's threshold as an argument and the certificate carries no threshold field of its own. *(This is the fix for the M6 adversarial-review HIGH: the first cut stored `threshold` inside the certificate and compared against `self.threshold`; because a certificate is an attacker-authorable, third-party-transmittable artifact, an equivocating log could author one with `threshold = 0` and "certify" a fork with zero cosignatures, or `threshold = 1` to downgrade a configured k=3 to one traitor. Removing the field and taking k from the relying party closes it; `certified` also refuses a nonsensical k = 0. Regression `fork_drill.rs`: a zero-cosign fork and a one-traitor fork both fail to certify under the RP's k=3.)* **Security property:** once the quorum certifies the honest head at size N, an equivocating fork at size N is refused by every honest witness that already cosigned N, so the fork gathers cosignatures only from adversarial/partitioned witnesses — it can reach quorum only if ≥ k witnesses are adversarial. Stated as the trust boundary: **`f < k` ⇒ no fork can be certified while the honest head still can.** Proven in `tests/fork_drill.rs` (N=5, k=3: honest head certified with 5 cosigns; fork gets 0 → not certified; f=2<3 traitors still can't certify, f=3 is the boundary) and shown by `make drill`. Scope: the quorum is demonstrated in-process with real independent keys + real cosignatures; the witness-network *transport* (gossip/HTTP) is deployment work (M7+), not a security gap — the catch is real and tested.

*Later, 26 December 2026:* the property above holds only when every honest witness has signed the honest head already.
Before that, a registrar can show one version to some honest witnesses and another to the rest, and both reach k when
2k − N witnesses sign both. With N = 5 and k = 3 one cheating witness is enough; with k = 4 it takes three. No outside
witness exists yet. `kits/witness/README.md` has the table.

**(B) Fresh-head currency mode — closes the M5 review's replay LOW, honestly.** The default verifier trusts a genuine registrar-signed status *snapshot* within its freshness window (replay-within-validity, D-020). M6 adds an **opt-in `currency` mode** to the GA `Verifier`: the `/present` bundle now carries the registrar's delegate-signed **fresh head** + its cert; a currency verifier **requires** it (an absent one can't downgrade), **verifies** it (cert → the registrar's log root, delegate signature, F1 recency), **binds** it to the presented list by **head-hash** (the fresh head must name the exact list), and enforces a **monotonic `seq`** — once this verifier has observed a newer head (from any presentation, or an out-of-band poll), a replayed superseded snapshot (lower seq) is rejected (`stale_status`). **Honest limit (documented, not oversold):** the monotonic-seq check closes replay only for a verifier that *observes* the head advance; a purely passive verifier only ever shown the stale head still relies on the F1 (≤30 s) window. This is the inherent limit of offline stapled verification. Currency mode is stateful (a per-uri max seq) and strictly opt-in — the default stateless wedge is unchanged. Lives in the GA `Verifier` layer, not the frozen verify (parity preserved). Regressions in `revocation-auth.test.mjs`: a genuine current bundle → VALID; a replayed pre-revocation snapshot after the verifier observed the revocation → `stale_status`; a stripped fresh head → fail closed; a fresh head that doesn't name the presented list → fail closed; the default verifier ignores the fresh head.

## D-022 — Reproducibility is proven by a CLEAN rebuild into a fresh tree; mirrors byte-verify against the manifest, fail-closed (M7)
M7 makes the published spec artifacts (the CC0 vectors + the sample book) verifiable by anyone, with the **source** as the trust root — not our word, not a mirror.

**`make repro` proves byte-for-byte reproducibility by a CLEAN rebuild.** It builds the whole artifact set from source into a fresh empty temp tree **twice** (non-destructively — the committed tree is never touched) and asserts **committed == clean-rebuild-1 == clean-rebuild-2**, comparing *sets* (path + SHA-256), then writes `MANIFEST.sha256`. The generators are deterministic (seeded `ChaCha20Rng`; sample dates derive from fixed claim values, never wall-clock), and the toolchain is locked (Rust `1.96.1` via `rust-toolchain.toml`, `Cargo.lock`, Node built-ins only) — see `ARTIFACTS.md` § reproducibility. Deliberately **excluded** from byte-identity (documented, not faked): the `tsc` SDK `dist/` (verified for *behaviour* by the 793/17/9 differential, not byte-hash, so the corpus isn't coupled to a compiler release) and timing-derived `BENCHMARKS.md`.

**Mirrors byte-verify against the manifest, fail-closed.** A mirror is any host serving the set; `make verify-mirror MIRROR=<dir>` recomputes every listed file's hash and exits 0 iff **byte-identical, none missing, none extra**. A relying party verifies any mirror using a manifest it trusts (reproducible from source via `make repro`), so a mirror's honesty is checkable **without trusting the mirror or us**. The normative docs (The Standard, the MTS, DESIGN) are frozen (`make check-freeze` fails on drift).

**M7 adversarial review (5-invariant workflow) found the machinery could report success while the property was false — 4 distinct real defects, all fixed:**
- **HIGH — `repro.sh` laundered non-generated bytes.** The first cut regenerated *in place* and derived its file list from the committed tree, so a committed **orphan/planted** file (that no generator produces) survived all passes byte-identical → "repro OK" and got enshrined into `MANIFEST.sha256` and served by mirrors. **Fixed:** rebuild into a fresh empty temp tree and compare sets — an orphan (committed-only) or a missing file (rebuild-only) now fails the proof. (`render-samples.mjs` gained `AINRA_SAMPLES_OUT/DATA` overrides so the rebuild is non-destructive.)
- **HIGH — `mirror-verify` extra-file check excluded by BASENAME** (`! -name MANIFEST.sha256`), so a mirror could smuggle an unlisted file named `MANIFEST.sha256` in any subdirectory. **Fixed:** exclude only the top-level `./MANIFEST.sha256` by full path.
- **MEDIUM — the extras check ignored symlinks** (`find -type f`), so a mirror could serve unlisted content via symlinks. **Fixed:** extras now include symlinks (`-o -type l`), and a manifest-listed path served as a symlink is rejected.
- **MEDIUM — `mirror-verify` skipped the last manifest entry** when the manifest had no trailing newline (`while read` returns nonzero at EOF), a fail-open on the final artifact. **Fixed:** `while read … || [ -n "$want" ]`. Also hardened `mirror.sh`'s `rm -rf "$OUT"` to refuse empty/absolute/`..`/repo paths.

All four exploits (planted orphan, subdir-`MANIFEST.sha256`, symlink, newline-stripped manifest) are now caught; `freeze.sh` was reviewed sound.

## D-023 — `make genesis-local` boots the whole stack on one laptop; the DoD marks external items honestly (M8)
M8 is the capstone (MTS §29 / N9): **one command stands up the entire AINRA world on one machine**, all real, and writes a transcript. `tools/genesis-local.sh` composes every layer — a dual-root ceremony (FROST 5-of-9 + SLH-DSA) over **two registrar classes** → each issues a passport *logged-before-valid* → a stranger's **5-line SDK verifies with the root DARK** (only the directory + roots) → revoke → re-verify **INVALID** → a forged all-clear status **INVALID** → an injected log fork **caught by the witness quorum, not us** → `transcript.json` (roots, registrars, every verdict, a SHA-256 of every artifact). Every verdict is the real tool's exit code, never narration; any wrong outcome exits nonzero. `docs/DOD.md` is the §29 checklist marked **✓ laptop-provable** vs **external/pending** (the ≥3 independent operators, the p95 < 60 s ×3-region ×14-day soak, the recorded in-person ceremony — real-world items code cannot fake).

**M8 adversarial review (workflow, 3 lenses: no-false-success / verdicts-are-real / DoD-honesty) found 3 real issues, all fixed:**
- **HIGH — "two registrar classes" was one keypair under two names.** The `registrar-box` bin seeded its RNG from a *hardcoded constant* independent of the `id`, so both daemons derived byte-identical issuer/log/status keys — `directory.json` listed the same issuer key twice. **Fixed:** the seed is now **id-derived** (FNV-1a over the id), so distinct registrars are cryptographically distinct (verified: two different issuer keys in `directory.json`); the library `RegistrarBox` is unchanged, so all other tests hold.
- **MEDIUM — a stale daemon could silently serve the run.** Ports were hardcoded and the daemons launched with stderr swallowed, so a leftover daemon on those ports would answer while the freshly-built binary died on `EADDRINUSE` unseen — a false green masking a regression. **Fixed:** a **pre-flight** check refuses to run if the ports already answer, and a **post-launch liveness** check (`kill -0` on the fresh child, stderr kept) fails loudly if the just-built daemon did not start.
- **MEDIUM — the DoD overclaimed the in-process witnesses.** The "fork caught by witnesses ✓" row read as a flat ✓, but the 5 witnesses run in one process (real independent *keys*, not independent *operators*). **Fixed:** the row is now "✓ (in-process) / external (independent operators)", matching the M6 D-021 transport scoping.

Everything re-verified green after the fixes: `make genesis-local` boots (distinct registrars, revoke+forge fail closed, fork caught), `wedge-test` 18/18 (frozen fixtures unaffected), `testbed` OK.

## D-024 — M9: committed + CI-gated + executable by strangers; the external DoD events get machinery, never faked results
The engineering ladder (M1–M8) is complete; M9 makes it shippable and lets third parties run the pending real-world §29 events without us in the room.

**Git scoped to the project, secrets excluded.** The working tree's git root was `$HOME`; M9 initializes a **fresh repository rooted at `ainra/`** (confirmed via `git rev-parse --show-toplevel`) so the project is self-contained. A strict `.gitignore` (written and dry-run-verified BEFORE the first `git add`) excludes `target/`, `node_modules/`, all `dist/`, generated run-outputs (`genesis-out/`, `*-out/`, `build/`), and — importantly — **all key material**: the generated `apps/registrar-explorer/data/` (which holds TEST registrar reload-seeds), plus `*.secret`/`*.key`/`*.pem`/`.env*`. Committed in **milestone-mapped conventional commits**, dual-license Apache-2.0 OR MIT with **CC0** vectors (`LICENSE-CC0`). **Acceptance (the real Task-0 gate): a fresh `git clone` runs `make test && make diff && make genesis-local` green** — nothing depends on an uncommitted file.

**CI runs every gate on push** (`.github/workflows/ci.yml`, toolchains pinned to Rust 1.96): the existing fmt/clippy/test(release)/vectors + differential + wedge + neutrality/N7/license/fuzz, **plus** an `integration` job (`make drill`/`testbed`/`genesis-local`) and a `reproducibility` job (`make repro` + a `verify-mirror` tamper regression). The release-test trap is encoded in a comment (debug stack-overflows the crypto-heavy test).

**Kits make the three external events executable + self-verifying (nothing fake).** Each pending DoD item gets machinery a stranger runs on their own infra, producing evidence we collect **without trusting their word**: (a) **verifier kit** — verify root-dark + reject revoked/forged using ONLY the published `@ainra/sdk`, emitting a signed `verifier-attestation.json` whose signature + artifact hashes + verdicts we re-check; (b) **ceremony kit** — the real 5-of-9 air-gapped RUNBOOK (one clearly-marked real-secret step) + a `ceremony-dry-run` that rehearses the commit-reveal choreography with **TEST-ROOT** material and has an independent witness recompute the transcript hash, failing loud on a skipped step; (c) **soak harness** — measures real revocation-propagation p50/95/99 from ≥3 vantage points into an **append-only hash-chained** log + a **signed** report, with the SLO **computed from the data** (never a hardcoded latency) and **fail-closed** on a miss. **Deliberately NOT done (honest):** no real 14-day soak, no scheduled ceremony, no invented external-verifier results — only the machinery + smoke proofs.

**Witness transport closes D-021 to deployable.** `witnessd` already served `/consider`; M9 adds a minimal std::net HTTP **client** to `ainra-services::http` and a `witness-quorum-drill` relying party that fetches cosignatures from N separate `witnessd` over HTTP and refuses an injected fork (`make drill-networked`). **k stays the relying party's argument** — the certificate carries no threshold to lower (regression added). *Found + fixed while building (same class as the M8 registrar bug): `witnessd` seeded every instance from a constant → identical witness keys; the seed is now address-derived so a quorum has cryptographically distinct keys.*

**N7 preserved.** Any developer-demand/traction metric is **opt-in, count-only, documented, off by default, and lives only in the kit/tutorial layer** — never in `ainra-core` or a shipped SDK. The ordered "declare done" runbook is `GENESIS-CHECKLIST.md`; the honest ✓-vs-⏳ picture is `docs/DOD.md`.

**M9 adversarial review (kit lenses: fail-open / signature-coverage / evidence-forgeability) found the evidence-collection machinery could accept a fabricated result — 8 real defects across the verifier/soak/ceremony kits, all fixed and each with a negative test that now fails closed:**
- **CRITICAL — verifier `check-attestation.mjs` was fail-open on the corpus.** It iterated `body.artifacts_sha256` and passed if every *listed* hash matched — so an attestation with an **empty** map (attacker never ran the SDK) satisfied it vacuously. **Fixed:** a `REQUIRED` set (`directory/roots/bundle-valid/bundle-revoked`) must **all** be present and byte-matching, and any *extra* artifact is rejected. Negative test: an empty-corpus attestation signed with a fresh key is now REJECTED.
- **HIGH — the signature covered almost nothing (canonical-JSON footgun).** All four kit tools signed `JSON.stringify(obj, Object.keys(obj).sort())` — an **array replacer acts as a recursive allowlist** that drops every *nested* key, so the `slo{}`, `overall{}`, `per_vantage{}`, and `verdicts{}` objects were outside the signed preimage and could be edited freely. **Fixed:** a single recursive `canonicalJSON` in `verify-kit`, `check-attestation`, `soak`, `verify-log`, `operator`, `witness` — the signature now covers the whole body, nested objects included.
- **HIGH — self-signed attestations proved nothing (no freshness/binding).** Both the verifier and soak reports were signed with an **ephemeral** key the runner generates, so an attestation could be pre-manufactured or replayed and "3 verifiers" could be one person three times. **Fixed:** the collector issues a **single-use `--challenge` nonce out of band**; `verify-kit`/`soak` stamp it into the body *and* the log's `soak-start`, and `check-attestation`/`verify-log` **require** the exact pinned nonce (no default). Honest scope written into the kits: crypto proves **execution + freshness + tamper-evidence**, *not* Sybil-resistance — distinctness is the one-challenge-per-vetted-party issuance (SECURITY.md, GENESIS-CHECKLIST §3).
- **HIGH — soak `verify-log.mjs` trusted the report's own SLO threshold.** It recomputed the p95 but compared it to `body.slo.revocation_p95_sec` *from the report*, so a runner could re-sign a `PASS` over a breaching log by lowering its own threshold. **Fixed:** the verifier **pins `--slo-p95-sec` itself** and requires both that the recomputed p95 passes OUR pin **and** that the report's own claim matches. Negative test: a re-signed PASS report over a 999 s-latency log is now REJECTED.
- **MEDIUM — soak trailing-drop.** `log_head_hash == tip` alone didn't catch dropping the last measurement lines and re-signing (the chain stays valid up to the new tip). **Fixed:** `verify-log` also requires the log's `measure`-row count to equal `body.measurements`.
- **HIGH — ceremony `witness.mjs` counted files, not custodians.** Quorum was `readdir().filter(operator-\d+).length === required` with **no `operator_id`↔filename binding and no distinct-key check**, so a no-show could be papered over by `cp operator-1.json operator-5.json` (still N files). **Fixed:** each `operator-K.json` must claim `operator_id K`, all custodian public keys must be **distinct**, and the count of distinct verified keys must itself meet the threshold. Negative test: a copied part over a no-show is now REJECTED (slot-id + key collision).
- **MEDIUM — ceremony `operator.mjs`/`witness.mjs` shared the array-replacer footgun** (bodies are currently all-scalar, so no active break, but a latent one). **Fixed:** both use the recursive `canonicalJSON`.

All four kit smokes re-run green after the fixes, each now including the adversarial negative case: `verifier-kit-smoke` (genuine VALID + empty-corpus + wrong-challenge rejected), `soak-smoke` (genuine PASS + breaching-run re-sign rejected), `ceremony-dry-run` (genuine PASS + skipped-custodian + copied-part rejected), `drill-networked` (fork refused; unchanged this pass). **Meta-lesson, consistent with M7/M8: the machinery that *collects proof* is itself attack surface — an evidence checker that fails open is worse than none, because it manufactures false confidence. Every kit now fails closed and states plainly what it does and does not prove.**

**M9 review — ROUND 2 (adversarial re-verification of the round-1 fixes; ultracode workflow `wckqz2man`, 6 attack lenses → per-finding refute-or-confirm). Two of the round-1 fixes were themselves defeatable — 5 confirmed findings collapsing to 2 real root causes, both now fixed with reproduced end-to-end exploits and regression tests. This round found that round-1's own framing over-claimed, and corrects it:**
- **CRITICAL — the ceremony distinct-key check compared RAW base64 STRINGS.** Round 1 keyed the `seenKeys` dedup on `pubkey_spki_b64` verbatim. But `Buffer.from(s,"base64")` is lenient: dropping the `=` padding (or adding whitespace) yields a *different string* that decodes to the *identical* key. A verifier agent reproduced **3 physical keys certified as a full 5-of-5 quorum** by aliasing two of them — defeating the very "copied-part" defence round 1 added. **Fixed:** the distinct-key identity is now the **canonical key** (decode → re-export DER → hex), computed once and reused for the signature check, failing closed on an unparseable key. New negative test in `ceremony-dry-run.sh`: a base64-padding alias of an existing key is rejected.
- **HIGH (×4, one root cause) — the verifier attestation proved *agreement on public data*, not *execution*; and round-1's docs falsely claimed it proved execution.** Every field `check-attestation.mjs` inspected was public (SHA-256 of the *published* corpus), a documented constant (the three verdicts), the issued nonce, or the party's own free key. A verifier agent hand-authored a passing attestation with `sdk:"i-never-imported-it"` — **accepted, exit 0, "ran the real SDK"** — without ever loading the SDK. The round-1 challenge nonce only bought freshness/non-replay, never execution; claiming otherwise (`SECURITY.md` "the cryptography enforces execution") was an overclaim of the same kind this whole review exists to catch. **Fixed properly — execution is now actually bound:** `mint-challenge.mjs` (maintainer) issues a **fresh challenge corpus** of `K` bundles with a **secret coin-flip** revocation each, records ground-truth verdicts (via the real SDK) into a **private answer key**, and publishes only the bundles; `verify-kit.mjs --challenge-dir` verifies them root-dark and signs its per-bundle verdicts into the attestation; `check-attestation.mjs --secret` (now **required**) certifies only if those verdicts match the answer key over a byte-identical corpus. A party who did not verify must guess all `K` (2^-K; smoke uses K=8). Docs corrected to the **honest** scope: this proves *actual verification was performed on un-precomputable inputs* — **not** the exact binary (a conformant reimplementation would also pass; binding the binary needs TEE/ZK, out of scope), and **not** Sybil-resistance (distinctness stays the one-challenge-per-vetted-party issuance). New `verifier-kit-smoke.sh` regressions: the exact hand-authored/conformance-only forgery, a wrong-answer guesser, a replay, and an answer-key-less call all fail closed.
- One finding was correctly **REFUTED** by an independent verifier (another of our own AI agents)
  (a zero-padded `operator-0N.json` filename that the loop never reads — it fails *closed*, not open, so it is not a
  bypass; noted, no change).

Both root causes were reproduced against the real code before fixing and re-proven closed after. **Deeper meta-lesson: the round-1 hardening was itself over-confident — a "challenge nonce" that only proves freshness was documented as proving execution. Adversarially re-reviewing your own fixes (not just the original code) is what caught it. The kit now binds execution to inputs the party cannot precompute, and every doc states the exact, narrow thing a pass proves.**

## D-025 — M10: publish-ready (private material out of history, brand-clean, licensed) + the DoD kits made stranger-completable
M10 adds **no protocol**. It makes the repo safe to open to the world and turns the three "machinery ready" DoD kits into events a stranger can complete unattended (Tasks 2–5, tracked in `_archive/plans/PLAN-M10.md`). This decision records Task 1 (the publish gate), the one item that is genuinely one-way.

**The publish audit (`_archive/PUBLISH-AUDIT.md`) ran over the FULL 24-commit history, not just the tree** — a secret or private doc in an early commit is public even if deleted later. Findings:
- **Secrets: none.** `gitleaks` over all commits returned 672 hits, **all false positives** — high-entropy base64 of PUBLIC key fields (`log_root_key`, `issuer_key.{ed25519,mldsa65}`) in the CC0 vectors. No `*.secret`/`*.key`/`*.pem`/seed value was ever committed; private material is runtime-only and gitignored. `.gitleaks.toml` allowlists exactly the CC0-vector/sample public-artifact paths (so a real secret **anywhere else** still trips), and CI now runs gitleaks over full history.
- **Private strategy material WAS in history — the one-way call.** Three self-labeled-PRIVATE / strategy-GTM docs (`AINRA_Master_Plan_v1.md` — which itself says *"third-party names appear here but NEVER in public materials"* and named ~35 companies as targets/foils — plus `AINRA_Launch_Readiness_Plan.md` and the GTM-merge `PLAN.md`) and the 14 MB legacy `_archive/` (old Node prototype + research, 210 brand hits) were committed. **The owner chose Option A (surgical rewrite + relocate).** The four paths were copied to the sibling `../ainra-private/` (kept privately) and excised from ALL commits with `git filter-repo --invert-paths`; the milestone-mapped 24-commit history is otherwise intact (the `_archive`-only commit became empty and was pruned). Verified: zero references/objects remain, tree brand-clean, and a fresh clone still passes every gate.
- **The MTS is kept, not relocated** — the code cites `MTS §…` throughout and it names only technologies/standards (no commercial brands). Its internal framing was scrubbed: header "Internal engineering document" → "Engineering companion specification"; `Campaign §`/field-sweep provenance → "July-2026 field research"; two Risk-Register rows de-GTM'd. The public normative doc remains `AINRA_I_The_Standard.md`.

**Neutrality is now enforced on everything public, not just fixtures.** `tools/s7-lint.mjs` gained a second pass over docs / kit READMEs / `.github` / front-door files / **all commit messages**, using a *curated* `tools/s7-brand-denylist.txt` of unambiguous commercial/foil brands. A key subtlety, logged so it is not "simplified" away later: the existing fixture denylist lists common consumer words (`windows`, `chrome`, `apple`, `meta`, `oracle`) to catch product **impersonation in fixtures** — running *that* list over prose floods false positives (`deprecation windows`, `minimal chrome`, `-apple-system`, `meta.json`). So prose gets its own list restricted to tokens that only ever appear as a brand; standards bodies (IETF/NIST/FIDO/W3C/RFC) and this repo's own attribution trailers (Anthropic/Claude) are deliberately excluded. Both passes are green.

**Licensing is inventoried + honest.** `THIRD-PARTY.md` lists all 115 transitive Rust crates (from `cargo metadata`, authoritative) + the Node deps: every one is OSI-permissive; no copyleft is forced (the two `…OR LGPL` crates are `r-efi`, off the verify path, taken under MIT/Apache; `unicode-ident`'s `Unicode-3.0` is permissive). The verify-path direct deps are enumerated (dalek BSD-3, RustCrypto ML-DSA/SLH-DSA/SHA-2, noble MIT). SPDX headers now cover every source file (`license-check.mjs` green; the one missing `apps/cli-node/bin/ainra.js` fixed).

**`make preflight` is the "clone it and it works" promise** — one command runs build+test, differential, `genesis-local`, the verifier/ceremony/soak/witness smokes, S7, license, and repro from a cold clone and prints a green/red board (expected output in the README). `make audit` gates the publish checks (S7 + license + gitleaks). Where anything was ambiguous the stricter reading won (e.g. `PLAN.md` was *relocated*, not partially sanitized). Nothing was published — the repo is prepared to the point where the owner presses the button.

## D-026 — M11: public-operational (CI on host, release hygiene, operator loop, durability); no new protocol
M11 turns "green on my laptop" into "green on the host and operable by strangers." No protocol change. Key decisions:

**Reproducibility stays a PR gate, in its own parallel job (not moved to nightly-only).** `make repro` is ~6 min (331 s locally): rebuild the 729-file spec artifact set from source into a fresh temp tree twice and assert `committed == rebuild`. The tension is PR-CI speed vs. catching a reproducibility regression before merge. **Decision: keep it on every push/PR** in a dedicated `reproducibility` job with `timeout-minutes: 30`. Rationale: CI jobs run in **parallel**, so the fast gates (fmt/clippy/`test`) still report in ~2–3 min regardless; a repro job that only ran nightly would let a determinism-breaking change merge and be discovered hours later against an unrelated commit — reproducibility is a core N-property (N2/N11), too central to defer. GitHub Actions is free for public repos, so the minutes are not a constraint. A **nightly `schedule` run** of the whole workflow is added on top, to catch upstream/toolchain drift with no commits. (Stricter reading: never weaken a gate to save time — parallelize instead.)

**CI mirrors `make audit` exactly.** A dedicated `audit` job runs the *same* `make audit` a contributor runs locally (S7 fixtures+prose+every-commit-message, license headers, gitleaks over full history with `fetch-depth: 0`), so neutrality/secret/license parity is one command in both places and the redundant standalone gitleaks job was folded in. The `hygiene` job keeps the non-audit checks (status/DOD lockstep, docs-freeze, N7 no-network, npm-audit). Every job gained `timeout-minutes` (hang guard) and the workflow gained `concurrency` cancel-in-progress + least-privilege `permissions: contents: read`.

**Toolchains pinned explicitly:** Rust **1.96** (`rust-toolchain.toml` channel + `dtolnay/rust-toolchain@1.96` in every Rust job — they agree), Node **22** in CI; documented in `TOOLCHAIN.md` with `make doctor` to check a newcomer's environment before they waste an hour. The release-test trap (debug stack-overflow on the crypto-heavy test) is encoded inline in CI + Makefile + README.

**The CI badge is a single edit.** `<owner>` appears only in the README badge (a repo-wide find/replace resolves it); the exact pre-push checklist (set owner, enable Actions, tag `v0.1.0`, confirm first run green + badge resolves) is in `_archive/PUBLISH-AUDIT.md`.

**Release hygiene = reproducibility's public counterpart.** `make release` refuses a dirty tree or a red preflight, re-checks `MANIFEST.sha256`, builds the reference CLI artifact, and prints a signable checksum manifest; `CHANGELOG.md` maps releases to the milestone ladder + D-0xx and **publicly owns the fixed security bugs** (CRITICAL revocation-bypass fail-open, base64-alias quorum forgery, attestation-proves-execution overclaim) — owning fixed bugs is doctrine.

**Operator loop for real external verifiers** (the highest-leverage ⏳ row): `mint-challenge.mjs` writes each party's private answer key under a gitignored per-party path (asserted ignored); `check-attestation.mjs` emits a durable `evidence/verifier/<party>.json` the board reads and refuses hand-authored/wrong-key attestations; `kits/verifier/OPERATOR.md` is the cold onboarding runbook. Proven on 3 clearly-labelled dry-run parties (NOT counted as real) — the board reads 3 distinct evidence files, a forgery is rejected.

**Docs-vs-reality lockstep extended.** `status-consistency.mjs` already pinned the README/STATUS status line; it now also fails if the genesis board's ✅/⏳ counts drift from `docs/DOD.md` — one enforced source of truth for "what's done."

## D-027 — M12 (ADR-017): identity eternal, credentials bounded, renewal invisible

**The MTS gains ADR-017 and M12 implements it end-to-end.** Infinite passports are rejected for the ADR's four
reasons (status-list GC, crypto agility, ghost agents/claim staleness, verifier fragmentation); the lineage + AINRA
Number remain permanent; long validity is affordable **because revocation fails closed <60 s** — the opposite trade
from Web PKI's shrinking certificates. (The MTS is a frozen doc: `docs/FREEZE.sha256` re-recorded with the edit.)

**One duration ladder, one home.** `ainra_core::consts`: `PASSPORT_VALIDITY_DEFAULT_SECS` (366 d),
`RENEWAL_LEAD_SECS` (30 d), `DELEGATE_CERT_MAX_SECS` (92 d — moved here, `checkpoint` re-exports it),
`INSTANCE_CRED_DEFAULT_SECS` (1 h, explicitly RESERVED — instance-cred machinery is future work; the constant only
pins the ADR's ceiling so later code cannot invent its own number). Every magic 365-day epoch pair in the repo
(registrar-box bin, CLI seed, scale-proof, sample, ceremony bin, P0 `plusDays(365)`) now derives from the constant;
the registrar's and ceremony's 90-day delegate-cert choices gained compile-time asserts against the 92 d cap; the
TS SDK exports mirrored constants + a `renewalDue(exp, now)` scheduling hint.

**Window semantics pinned exactly — no skew, no grace.** The verifier's `nbf ≤ now < exp` comparison was already
strict and fail-closed in all implementations with `not_yet_valid`/`expired` vectors at ±50 s; what was missing was
the BOUNDARY. New `boundary-*` vector families pin `now == nbf → VALID` (inclusive), `now == exp → expired`
(exclusive), `now == exp−1 → VALID`, `now == nbf−1 → not_yet_valid`, and the ADR-016 scope note now says in the MTS
what the code always did: the ±30 s skew tolerance is a freshness-layer rule and NEVER applies to the passport
window (a skewed window would be a fail-open grace period, which ADR-017 forbids).

**REISSUE is a first-class operation, distinct from ROTATE (key rotation).** A renewal mints the same lineage with
a FRESH `[now, now+366 d]` window, a NEW status index, and a new top-level signed claim **`prev_leaf`** — the
RFC 6962 leaf hash of the predecessor's credential body. `prev_leaf` is deliberately NOT inside the `log` object:
the `log` back-reference is stripped from the pre-log body, and the continuity link must be part of what the log
commits, so renewals are walkable through the log as one unbroken chain (proven by test: three generations walk
back g3→g2→g1→∅). Schema, all implementations: present ⇒ must strictly decode to 32 bytes, else
`schema_violation` (an unwalkable link that LOOKS like a renewal is refused, never ignored —
`renewal-invalid-prevleaf-*` vectors). **Issuance-side consistency is ACME-style:** the caller claims which
credential it renews; the registrar validates the claim against its recorded lineage continuity head BEFORE
anything is logged — wrong, missing, or superseded-generation (fork) links are `ReissueContinuity`, fail closed,
and the log is untouched (asserted). **Overlap:** the displaced generation is kept (persisted `superseded` set) and
keeps verifying until its own `exp` — that IS the overlap; at `exp` it fails closed `expired` while the new one
continues (`renewal-*-overlap/-expired/-survives` vectors, differential-checked). **No grace period exists
anywhere.** Two deliberate exclusions, stated honestly: (1) a delegated (chained) passport is NOT auto-renewable —
the delegation parties' consent signatures are theirs to give, not the registrar's to re-mint; renewal of a
delegation is a re-delegation (explicit error); (2) the HTTP daemon exposes no reissue endpoint yet — the CLI
(`ainra renew <dir> <sub> [--version V] [--dry-run]`) is the M12 surface, and its help says the T−30 d lead is a
deployment cadence, not protocol.

**Revocation stays lineage-wide across generations — renewal must never be a revocation bypass.** The status list
is one bit per LINEAGE (MTS §16), so `revoke` now flips the named record's bit AND every other unexpired
generation of the same lineage (superseded or version-bumped). Without this, revoking a freshly-renewed lineage
would leave its predecessor verifying for up to 30 days. Test-proven: reissue → revoke → BOTH generations
`revoked`.

**The L3+ audit cap: "audited" means audited recently.** `IssueSpec` gains optional `AuditEvidence {reference,
expires}` — held REGISTRAR-side (Standard §4: evidence never at the root), so the wire format is unchanged and no
verifier change is needed. `issue`/`reissue` refuse L3/L4 without it (`AuditRequired`) or when the requested `exp`
exceeds the audit's own expiry (`AuditStale` — the error names both timestamps and says why). The same request at
L2 issues without evidence (tested); an L3 renewal under an aged audit is refused until the audit itself renews
(tested). Fixture lineages at L3+ carry deterministic placeholder evidence expiring exactly at the window's end.

Corpus: 684 → **735** passport vectors (24 boundary + 27 renewal), all three implementations agree 735/735; the
existing 684 are byte-identical (purely additive). `MANIFEST.sha256` re-derived via the sanctioned `make repro`
clean-rebuild. No existing test weakened; the DoD table is unchanged (no new real-world rows).

## D-028 — Status-list garbage collection: DEFERRED with the math on the table (ADR-017 trap i)

ADR-017 names expiry as the status list's garbage collector; the standard pattern is cohort/epoch-sharded lists
(issuances in an epoch share a status URI; once every credential in a cohort has expired the whole list retires).
**M12 decides: defer the sharding machinery, keep the wire forward-compatible, write the thresholds down.**

- **Size is not the constraint.** Measured (MTS §16/§21): 10 M lineages at 0.1 % revoked → **21.2 KB gzipped**
  (empty list 1 245 B). A single list at I1 scale is bytes, not megabytes.
- **Index burn is the real ceiling.** Indices are never reused; with 366 d renewal each live lineage burns ~1 index
  per year (renewal allocates a new index; the old one dies with its credential's expiry — that IS the GC working,
  it just reclaims *meaning*, not list positions yet). A `MAX_STATUS_BITS = 2^24` segment therefore supports
  ~16.7 M lineage-years; at I1 (10 M lineages) that is under two years of steady state. **Sharding becomes
  necessary when a registrar shard's cumulative issuance approaches 2^24.** The testbed default capacity is 4096 —
  three orders of magnitude of headroom before any of this binds.
- **The wire format already carries the cohort discriminator: the status list URI itself.** `StatusRef` is
  deliberately unchanged (`{idx, uri}`, deny-unknown in both implementations): a registrar rotates cohorts by
  issuing new epochs under a NEW `uri`; verifiers already fetch/verify per-credential URIs. The additive change
  lives in the **directory** (an entry must be able to list current + prior epoch status URIs so the GA verifier's
  triple URI binding accepts every live cohort) — that directory extension + the retire-a-dead-cohort test are the
  deferred work, and nothing about the credential format blocks them.
- **`StatusFull` stays a terminal, honest error** rather than silently rolling over — a rollover without the
  directory-side epoch machinery would break the triple binding and could be abused to shed revocation state.

Deferral is the honest choice at testbed scale; the trap is neither built speculatively nor silently ignored.

### M12 adversarial review — 6 attack-dimension reviewers, findings triaged + hardened (D-027 addendum)

M12 got the standard adversarial pass (continuity/forks, revocation completeness, schema differential, window
boundaries, the audit cap, vector soundness). The refute-verify phase was cut short by an account spend limit, so
the raw findings were triaged by hand against the code; the real ones were fixed and regression-tested, and the
corpus grew 735 → **737** to pin the two cross-implementation gaps:

- **Differential (HIGH) — non-canonical `prev_leaf` was fail-open in the SDK.** Rust decodes with base64ct
  (strict, unpadded), which rejects a 43-char base64url string with nonzero trailing bits; Node's `Buffer.from`
  silently accepted it as 32 bytes, so the SDK would VALID a credential Rust rejects. Fixed: the SDK now requires a
  canonical round-trip (`b64uEncode(decode(s)) === s`). Vector `renewal-invalid-prevleaf-0003` pins it; both now
  agree `schema_violation`.
- **Differential (MEDIUM) — `"prev_leaf": null`.** Rust's `Option<String>` maps null → None (a first issuance);
  the SDK rejected null at the schema gate. Fixed: the SDK treats null identically to a missing field. Vector
  `renewal-null-prevleaf-0000` (signed with null in the body) pins it VALID in both.
- **Revocation durability (HIGH/edge) — an expired generation could be reissued into a clean status index.**
  `revoke` already flips every *unexpired* generation of a lineage (so no live credential escapes), but a lapsed
  generation could still be reissued. Closed by the ADR-017 rule that **renewal is for a credential in good
  standing**: `reissue` now refuses an expired (`now ≥ old.exp`) or revoked generation — renewal happens at T−30 d,
  before expiry; a lapsed credential requires fresh issuance. Test `expired_credential_cannot_be_renewed`.
- **Overflow (MEDIUM) — `now + 366 d`.** A hostile `now` near `u64::MAX` would wrap to `exp < nbf`. `reissue` now
  uses `checked_add` (fail closed); the CLI uses `saturating_add`.
- **Name-key integrity (LOW) — composite `operator:lineage` key.** An operator/lineage carrying a `:`/`@` could
  desync the continuity/revocation key. `issue` now validates the constructed subject with `AinraName::parse`
  (test `tier_vocabulary_is_closed`… covers the sibling closed-vocabulary gate for tier/authority strings).
- **Honesty (LOW) — `ainra renew --dry-run`** now evaluates the real guards (revoked / expired / chained / L3+
  audit) and reports refusal instead of always printing "would reissue".

Refuted / by-design (documented, not changed): the reissue caller supplies `now` (consistent with the whole
system's no-clock N7 design — the GA verifier uses its OWN clock); `issue()` of a genuinely new version is the
deliberate re-accreditation path (distinct from mechanical reissue); `build_renewal_pair`'s shared post-append
checkpoint is a sound modeling choice (each generation's leaf is genuinely committed, inclusion proofs verify).

## D-029 — M12.1: canonical-encoding sweep — one strict base64url gateway, differential-locked

The base64 fail-open class appeared twice (M9 ceremony custodian dedup on raw wire strings; M12 non-canonical
`prev_leaf`). M12.1 closes the class at every base64url ingestion point and adds a differential vector class so a
regression is caught, not re-discovered.

**Core was already canonical-strict** — every decode routes through `b64::decode` = base64ct `Base64UrlUnpadded`,
which rejects non-canonical trailing bits, padding, whitespace, and standard-alphabet (`+`/`/`) swaps. Locked by a
new unit test (`b64::decoder_is_canonical_only`). No core change was needed; there is no hex ingestion.

**The SDK now routes EVERY external base64url decode through one strict gateway.** `strictB64u` gained the canonical
round-trip (`b64uEncode(decode(s)) === s`) that mirrors base64ct exactly — Node's `Buffer.from(_, "base64")` is
lenient (it silently drops nonzero trailing bits and non-alphabet chars), which was the fail-open. A new `dec(s,
reason)` wraps it and fails closed. All ~30 lenient `b64uDecode` call sites were replaced: the claims-internal
verify-path fields carry the reason core uses at that field's decode (hop signatures → `alg_downgrade`, `log.leaf`
and hop `log_leaf` → `not_logged`), and the presentation/boundary decodes (issuer sig, chain keys, status list,
checkpoint, inclusion proofs, anchors, directory, delegate certs, fresh heads) fail closed to `schema_violation`.
The raw `b64uDecode` now survives only INSIDE the gateway. Locked by a new SDK unit test (`test/canonical.test.mjs`)
whose exhaustive last-char sweep confirms the SDK accepts exactly the 16 canonical values (≡ 0 mod 4) — identical to
base64ct.

**Differential vector class.** For the claims-internal decoded fields (the ones the verify path itself decodes; the
reference `run()` decodes presentation fields out-of-band, so those are the trusted boundary, covered by the unit
tests), a non-canonical encoding is signed INTO the credential body (via `build_mut`, so the issuer signature is
valid and the field's OWN decode is what fails) and BOTH implementations must reject identically:
`noncanon-logleaf-{trailingbits,whitespace,padding}` (→ `not_logged`), `noncanon-hopsig-{whitespace,padding}` (→
`alg_downgrade`), and `renewal-invalid-prevleaf-*` now spanning trailing-bits, padding, whitespace, and
standard-alphabet swaps (→ `schema_violation`). Corpus 737 → **745**; the 3-way differential agrees **745/745**.

**P0** ingests base64 at exactly one point — a *standard, padded* signature in its own demo passport format (PEM
keys, calendar-date validity), a different wire format from the base64url conformance corpus. P0 participates in the
differential only for canonical-JSON (B) and canon-rejection (C), never verdict (A), so it is outside the base64url
canonicalization class; forcing base64url-strictness on a standard-base64 field would be incorrect. Documented, not
changed.

Independent re-verification of the two M12 differentials this milestone was asked to confirm (before the sweep): two
adversarial refuters built 202- and 151-input batteries through both real implementations and found **zero
divergences**; both accept exactly the 16 canonical last-chars. No frozen doc changed (freeze stays valid). DoD
table unchanged.

## D-030 — M14 (partial): AINRAscan is a real client-verifying app; the SDK runs in the browser

The AINRAscan landing was a polished shell with hardcoded specimen data. It is now a **real explorer** rendering
real pipeline data and recomputing every verdict in the browser — the "verify it yourself" promise made literal.

**The real `@ainra/sdk` bundled for the browser (no reimplementation).** `packages/sdk-ts/browser/` esbuild-bundles
`src/index.ts` into one self-contained ESM: `@noble/*` inlined, `Buffer` shimmed, and the single Node dependency
`node:zlib.inflateSync` aliased to a shim over **`fflate.unzlibSync`** (the matching ZLIB-wrapped decoder —
`fflate.inflateSync` is raw RFC-1951 and was the first-try bug). Zero external requests. **Proven equivalent:** the
browser bundle reproduces core's verdict on all **745** vectors and all **13** seeded records — the browser runs the
exact code that anchors the differential. esbuild + fflate are build-time devDeps; they don't affect the `tsc` build
or the differential. (Since D-133 the `inflateSync` is our own, and the file is tested without Node's `Buffer`.)

**Real data, every lifecycle state.** `seed.rs` gained an ADR-017 `renew` field; `make ainrascan` seeds a real
network (real hybrid signing / RFC 6962 inclusion / signed status deltas) including a renewal chain (`prev_leaf`),
self-checked by the core verifier. Data + bundle are derived (gitignored); `ainrascan/index.html` is committed.

**Two independent client-side checks, honest labels.** On click the app runs the full 9-step SDK verify AND an
independent RFC 6962 recompute in the page's own JS (SHA-256 leaf from the canonical body → walk the audit path →
equals the signed checkpoint root). Persistent `STAGING NETWORK · TEST-ROOT` banner (machine + human readable),
independence colophon + oath, mechanical ordering, zero telemetry, self-contained. Placeholder operators only.

**Scope discipline.** This is the client half: it does NOT deploy a network (no containers / multi-region / domain /
CDN), does not touch DoD rows, publishes nothing, and claims no usage. The deployment half remains a separate
milestone needing an operator's hosts. See PLAN-M14.

## D-031 — M14: the public artifact contract (the interface the world reads)

The only globally-distributed AINRA surface is static files; scale is a CDN configuration of them, not a protocol
problem (measured in `docs/SCALE.md`). `docs/ARTIFACTS.md § the contract` specifies the URL scheme + HTTP behaviour;
`tools/artifact-server.mjs` implements it (a production deploy fronts the same paths with a real CDN):

- **Immutable vs mutable is by PATH**, decided by the server from the URL (`…/checkpoints/`, `…/tiles/`,
  `.immutable.` → `Cache-Control: max-age=1y, immutable`; else `max-age=5, must-revalidate` + a strong ETag). Two
  cache rules keyed on path prefix — a CDN needs no per-object config.
- **CORS `*` on every response** (+ OPTIONS preflight, `Access-Control-Expose-Headers: ETag, X-AINRA-Network,
  X-AINRA-Root`). Browser client-verification dies without it, and the read path has nothing to protect (a
  transparency log is world-readable).
- **Every artifact + page carries the banner** `X-AINRA-Network: staging` / `X-AINRA-Root: test-root` (machine +
  human readable). Asserted live by `make stage-smoke`.
- Reference server measured at **~8000 req/s (immutable) / ~5000 req/s (mutable)** on one laptop Node process, 0
  failures — before any CDN.

## D-032 — M14: staging is a different trust domain from production (key separation)

What goes online now is a **staging network on a TEST-ROOT**, not production. The production root is born only at
the recorded 5-of-9 genesis ceremony (a pending DoD row). This is deliberate and load-bearing (`docs/SECURITY-STAGING.md`):

- **Different root, different keys, labeled everywhere.** No staging key, directory, or credential is trusted by a
  production verifier. Owning the entire staging network — even the write token — teaches an attacker nothing about
  the ceremony-born root, and tampered public data fails closed at every verifier by signature/inclusion. The
  staging `/directory.json` states in its own `note` field that the production directory is dual-root-**signed** at
  genesis; staging publishes real accreditations, unsigned-by-a-root, on purpose.
- **Write path guarded** (the only new attack surface): bearer-token auth (`AINRA_STAGE_ISSUE_TOKEN`, never in an
  image/repo — compose reads `deploy/.env`) + a coarse rate limit (30/60s) + the existing 1 MiB body cap. The read
  path stays open (public data). Proven: `make stage-smoke` step 4, unauth `POST /issue` → 401.
- This is standard infrastructure practice — staging before mainnet — and it is what lets real crypto go online
  *now* without faking the production root. `make stage-up|status|smoke|down` runs the whole network on one host;
  `deploy/` containers + the 3-host layout are the multi-region path (operator supplies hosts/domains).

**Honest scope (M14).** This milestone builds and runs the staging network + the artifact contract + the scale
measurements + AINRAscan-on-staging, all labeled TEST-ROOT. It advances the *machinery* for two pending DoD rows —
witness recruitment (deploy/witness-quickstart.md: an outsider witnesses staging in <10 min) and the 14-day/3-region
soak (the 3-host deployment IS the soak platform; docs/runbooks/soak.md is the human's start procedure). It does
NOT start the 14-day clock, run the ceremony, register a domain, publish a repo, or claim any usage — adoption is
earned by the humans running those rows. The DoD table is untouched and unfaked.

## D-033 — M15: production cutover is config, not a fork (staging↔production parity, data-driven banner)

Genesis brings production up as the **same reviewed staging deployment** with four axes changed — name, banner env,
volumes, and key source (the ceremony root chain vs staging's dev first-boot keys). A fifth difference is a fork,
and a fork is where a "production" deploy silently drifts from what was tested. So parity is **pinned by
`make config-diff`** (tools/config-diff.mjs): it masks the four allowed axes and asserts the two compose files are
otherwise byte-identical, failing closed (with the diverging lines) otherwise — proven by a negative test (a rogue
port change is caught). A divergence may be introduced only with a written D-0xx waiver.

The STAGING-vs-PRODUCTION display is **data-driven, not code-forked**: the artifact server emits
`X-AINRA-Network`/`X-AINRA-Root` from `AINRA_NETWORK`/`AINRA_ROOT` (set by the deploy profile from the real signing
root); AINRAscan and the services read them and label themselves accordingly. One codebase is honest as either
network — on genesis day AINRAscan flips to PRODUCTION by key-detection, showing honest near-zeros becoming real
entries (its empty-state design), never a hardcoded claim. **Nothing trusted migrates from staging** (different
root, keys, domains, volumes; the banner says which you are reading). docs/genesis-day/CUTOVER.md holds the DNS
checklist + the `v1.0.0-genesis` release/freeze/re-tag discipline.

## D-034 — M16: the open registrar console is neutral open-core (the reference never advantages anyone)

Registrar-in-a-box serves a minimal web console at `GET /console` (issue / renew / revoke / list with live verdicts,
the ADR-017 fleet expiry horizon, and delegation/mandate views). It is deliberately **unbranded and neutral**: no
company styling, no pricing, no accounts beyond the registrar's own operator write-token (kept in memory, never
stored). This is a **constitutional constraint, not a style choice** — the console is the open-core every registrar
inherits, so commercial registrars may skin it downstream while the reference advantages no one. The **root gains no
console and no self-serve surface** (M16's first constitutional constraint): issuance UI lives only in the registrar
layer, exactly as the ICANN model demands. The M14 write-path rate limits apply unchanged (the console drives the same
guarded API). The CLI remains the power surface; the console exists so a first-time operator sees the whole lifecycle
without reading anything. Baked into the binary (`include_str!`) so every registrar serves it with zero extra files;
self-contained, zero telemetry, talks only to its own registrar.

## D-035 — M17: staging republish is idempotent (the published contract equals the live board)

`tools/stage.sh publish` now `rm -rf`s `stage/public/registrars/` before re-fetching each **live** registrar's
artifacts. Previously it globbed every directory present, so a leftover dir from a prior onboarding (`registrar-22`,
from a one-off `onboard-registrar.sh` run) was folded into the combined `registry.json` — inflating it to 3 registrars
/ 9 issued while the live board (`make stage-status`) showed 2 / 8. **The public contract was advertising a registrar
with no live daemon.** This was a real bug in the deploy/resurrection story, not cosmetic: any consumer reading the
contract (AINRAscan, mirrors, the site's live-data adapter) would trust a dead registrar. Republish now reflects only
what is actually running; the board and the contract agree by construction.

## D-036 — M17: the access-request form is a structured `mailto:` (no PII on any server we run)

The founding-table form composes a `mailto:` (seat + reply-to email, prefilled subject/body) and hands off to the
visitor's own mail client. **No personal data is stored on any server we operate** — consistent with the zero-PII,
zero-telemetry charter — and there is **no fake success state**: the copy says the request completes only when they
actually send the email, and points at the intake address if nothing opened. The alternative (a serverless form
endpoint) would put us in the position of storing contact PII pre-genesis for no operational reason; `mailto:` is the
minimal honest mechanism. The intake address (`founding@ainra.org`) travels with the canonical-host find-replace at
deploy time. No accounts, no billing, no server — the root grows no product surface.

## D-037 — M23: the suite-migration overlap is an AUTO-EXPIRING policy epoch, default closed

When the CLI verifier meets a legacy credential (Ed25519-only, no ML-DSA half) after the registrar has gone hybrid,
the default is **fail closed** — reason `alg_downgrade`, exit 1. A relying party may grant a migration overlap, but
only through a **bounded** switch: `--accept-legacy-until <date>` accepts a legacy credential **only** while that
date is in the future; a past or malformed date parses to `NaN > now → false`, so the overlap **auto-expires to
closed even with the flag present**. (`--accept-legacy` without a date is the unbounded testing form — never a deploy
default.) Two properties make this safe by construction: **(a) fail-closed default** — forgetting to configure a
policy denies legacy credentials rather than admitting them; **(b) no standing exception** — a bounded epoch cannot
silently outlive its window, so "we'll migrate later" cannot decay into a permanent downgrade surface. A **tampered**
credential (ML-DSA half present but broken or non-canonical) is `sig_invalid` and is refused under **every** policy,
the flag included — the overlap forgives an *absent* PQC signature during migration, never an *invalid* one. This is
the exact posture ADR-017 trap (ii) requires of a suite migration over a running network; proven by
`make cli-check` and `make suite-migration-drill`.

## D-038 — M23: push status is advisory transport over a sovereign pull (ADR-018)

Revocation must fail closed in <60 s (ADR-017 depends on it), which tempts a *trusted* push channel — and a trusted
push channel is a new authority to attack. We refuse that: an optional SSE/webhook MAY **announce** that a new
head/delta exists, but the announcement is **unsigned and carries no trust**. The verifier reacts by running the
**normal signed pull + validation** (delegate signature → freshness), identically to a scheduled poll. There is **no
push-only code path**; the pushed bytes are never believed. Push becomes a pure latency optimization — it can make
the sovereign pull happen sooner, never replace it. Two threat cases fix the design and both fail closed:
**suppression** (withhold the push) changes nothing because the scheduled pull enforces freshness (`stale_status`
past the window — F1 ≤ 30 s), and **forgery** (fake the push) changes nothing because the announced bytes are
validated on pull (`checkpoint_invalid`). Alternatives rejected: trusting a pushed head (a forged/withheld push
becomes a revocation bypass) and pull-only on a fixed interval (revocation latency = the whole interval).
`tools/push-announce.mjs` is the reference advisory bridge (poll → SSE frames, unsigned, each frame naming the
pull-to-validate reaction); `make push-advisory-check` proves both threat cases against the real conformance
vectors. Spec: MTS ADR-018 (the only spec change in M23; the Standard stays v5.1).

## D-039 — M23: the genesis ceremony transport is file-based, not networked

The M4 `ceremony` binary runs all nine custodians in one process (a faithful simulation). A real genesis ceremony
must run each custodian's key material on their OWN machine, and the safest such machine is **air-gapped**. So the
distributable ceremony (`dkg-participant`, `make ceremony-rehearsal-multi`) exchanges every DKG + signing round
message through a shared **file "postbox"**, never a socket: a custodian reads the round's inputs from files, writes
its outputs to files, and can power down between rounds. This is deliberately the lowest-common-denominator transport
— a courier carrying a USB stick satisfies it — and it keeps the signing side free of any network dependency (matching
the root's "safe to be dark" posture, ADR-014). No custodian ever sees another's secret; the group secret is never
assembled anywhere; the emergent group key is a standard RFC 8032 Ed25519 key. Alternatives rejected: a networked DKG
coordinator (adds an online attack surface to the most sensitive ceremony and forbids true air-gap) and keeping the
one-process simulation (never exercises the real multi-party choreography). Nine isolated OS processes prove the
transport; the recorded ceremony with independent custodians remains the pending real-world DoD event (no DoD row
moved). `make ceremony-rehearsal-multi`; runbook appendix in `kits/ceremony/RUNBOOK.md`.

## D-040 — M23.1: a release exists only when its board is proven at its commit; the toolchain is pinned to a patch

Two failures in the v0.2.0 work made this rule necessary, so it is now enforced, not trusted. **(1) The board is the
release.** A version is not tag-ready or CHANGELOG-claimable until `make preflight` runs ALL GREEN from a **clean
clone at the exact release commit** and that board is committed to `docs/releases/<version>-board.md`.
`make changelog-board-check` (in `make ci`) fails if the CHANGELOG names a released version whose board evidence is
absent — the claim can never outrun the proof (RELEASING.md, "The one rule"). v0.1.0 is grandfathered (never tagged,
predates this). **(2) The formatter is pinned to a patch.** `rust-toolchain.toml` and every CI job pin
**`1.96.1`** exactly (was the floating `1.96`, which silently resolved to a newer rustfmt whose heuristics reflowed
three committed files — the fmt gate had drifted red without a commit). The whole workspace was re-baselined under
1.96.1 (`cargo fmt --all`; fmt + clippy clean), so a stranger's CI reproduces our fmt result deterministically.
Alternatives rejected: trusting `scripts/release.sh`'s in-process preflight (leaves no committed evidence a stranger
can audit) and a floating toolchain (drifts the fmt gate red between releases with no code change).

## D-041 — M24: an independent Python verifier is the fourth differential column; shared primitives, independent logic

`packages/sdk-py` adds a fourth, independently-written implementation of the verifier to the conformance
differential. It was written from the Standard, the MTS, `docs/reasons.json`, `docs/PRESENTATION.md`, and the CC0
vectors (their recorded verdicts are the ground truth) — **not** transliterated from `ainra-core` or `sdk-ts`. The
nine-step verify, the strict base64url gateway (D-029), the canonical-JSON rejection (D-010), the 15 frozen reasons
and their precedence, the hybrid-signature / window / ceiling / narrowing / freshness / logged-before-valid checks,
and the delta / fresh-head / directory classes are all re-derived. `make diff` is now **core ↔ sdk ↔ P0 ↔ py** and
agrees **745/745 passport + 17/17 delta + 9/9 directory** on verdict AND reason (phase F; `tools/diff-harness/run.mjs`
spawns `python -m ainra._vector_runner`). A fourth brain reaching the same verdict on every vector is independent
confirmation the standard is unambiguous; a disagreement would have been a finding.

**Package name.** `ainra` — checked on PyPI 2026-07-30 (`GET /pypi/ainra/json` → HTTP 404 → unregistered/available).
NOT published (no PyPI upload, no version bump, no tag); the name is used for local `pip install -e` only. Module
names are plain words (`verify`, `verifier`, `middleware`, `reasons`, `directory`, `delta`, `canon`, `merkle`,
`name`) that cannot collide with a brand; `s7-lint` and `license-check` were extended to scan `packages/sdk-py/ainra`
and `.../tests` (source only — the package root's `pyproject.toml` is excluded so the standard PyPA
`setuptools.build_meta` backend string is not mistaken for a foil brand), both green.

**Crypto — shared primitive, independent logic, stated precisely.** The differential exercises the *logic*, not the
primitives, so the primitives are audited libraries rather than reimplementations (reimplementing a signature scheme
would be less safe, not more independent): **Ed25519** (32 B / 64 B) and **ML-DSA-65 / FIPS 204** (1952 B / 3309 B)
from pyca `cryptography` (OpenSSL 3.5+); **SLH-DSA-SHA2-128s / FIPS 205** (32 B / 7856 B) from the same OpenSSL
`libcrypto` bound via `ctypes` EVP raw-public-key verify (that primitive only — `cryptography` 49 does not yet
surface SLH-DSA); **SHA-256** from stdlib `hashlib`. Every wrapper fails **closed** (returns `False`) on a wrong
size, an unavailable backend, or any exception. The caveat wording — *"shared cryptographic primitives (library X),
independent verification logic — the differential exercises the logic"* — is reproduced verbatim in the package
README.

**Scope discipline (what M24 Task 1 did NOT touch).** No version bump, no tag, no PyPI publish; the Rust/TS verify
logic is unchanged; the DoD table is untouched; the frozen normative docs are unchanged (this file is not frozen).
The landing gained a **Python** language tab in the `#integrate` "in your own code" surface (inline, matching the
TS/Middleware/Rust/CLI structure); nav stays 3/3/3, the hero / `#root` orbit / "Soon…" sections were not touched, and
the agent-onboarding mirrors (`skills.md`/`llms.txt`) were not changed because a language SDK is not an
agent self-onboarding method.

## D-042 — M24: releases are signed with an SSH Ed25519 key (ssh-keygen -Y), not PKI

*Corrected on 1 January 2027:* the title and the text called the key "offline". It has never been in the repository or
in CI.

A root's own release artifacts must be verifiable as artifacts. The signing mechanism is **SSH signatures** (`ssh-keygen
-Y sign` / `-Y verify`) over minisign-style or GPG/PKI: **(a)** the key is Ed25519 by default — the same primitive
AINRA's own passports use, so no new cryptographic surface; **(b)** keys are tiny, signatures are detached, and
verification needs only ONE pinned public key (`release/allowed_signers`) — no keyserver, no web-of-trust, no
certificate ceremony; **(c)** `ssh-keygen` is ubiquitous, whereas `minisign`/`cosign` are not present in the toolchain.
The private key is **kept out of the repository and CI**. `make release` signs only when it finds the key
(`AINRA_RELEASE_KEY` says where), otherwise it prints the exact signing command.
The public key + fingerprint (`SHA256:V1ZbCNdPDEe5plpYq07dGCsoensF4Q+MPPQQkcj5pi4`, principal `release@ainra.org`) are
pinned in-repo and shown on the site. Signing `SHA256SUMS` transitively covers every artifact (CLI, corpus,
`MANIFEST.sha256`, `provenance.json`, `sbom.json`). But signatures only prove *who*: the strong check stays
**reproducibility** — a stranger rebuilds `MANIFEST.sha256` byte-for-byte from the tagged source and needs no key
(`RELEASE-VERIFY.md`). GPG was rejected as heavyweight (keyrings, web-of-trust) for a project whose whole ethos is
"verify against a pinned key, not a trust hierarchy".

## D-043 — L3: the campaign publishes counts, never people; and every published count is registry-checked

The three real-world DoD rows move only when strangers act, so the asking got the same treatment the engineering
did — an ordered sequence, a tool, and public gates (`campaign/`). Two constraints shape it. **(a) People never enter this
repository.** Names, contacts, employers, and interview notes live in `campaign/tracker.local.json` and
`campaign/notes/`, both gitignored; `tools/campaign.mjs` has no command that writes a person into a tracked file,
and `drop <id>` clears one on request. This is D-036 applied to ourselves: the root holds no personal data, and that
includes the personal data of people who were kind enough to reply. What is publishable is a **count**. **(b) A
published count must be a read count.** `node tools/campaign.mjs check` — wired into `tools/status-consistency.mjs`,
so it runs in the board's status-honesty row and in CI — fails the build if `ROADMAP.md`'s verifier or witness
numbers disagree with the genesis board and `witnesses/candidates.json`, or if the generated tables in
`campaign/{PLAN,GATES}.md` drift from `campaign/gates.json`. The claim "counts here are read, not asserted" is now
enforced rather than promised; a negative control (publishing a false `2 / 3`) turns the board red.

Gates carry **bars, not deadlines** — a published date is a promise about a calendar, the one claim this repository
cannot verify — and a gate is read **in the open**: `record` refuses without a written reason, stamps the count as
it stood into `gates.json`'s history, and regenerates the public table — so a reading is a recorded decision, never
a quiet one. `campaign-status`
reads the genesis board, `evidence/verifier/`, and `witnesses/candidates.json`; it writes to none of them, so no
command in the campaign can move a Definition-of-Done row. An unreadable source prints `—`, never `0`.

## D-044 — L5: graduated distrust of a registrar, keyed on log position rather than on a date

*Problem:* an accreditation was binary. A registrar was in the dual-root-signed directory or removed from it, with
no state in between — no suspended, no conformance-failing, no "we no longer stand behind what it issued from
Tuesday onward". That is the mechanism by which a registry becomes decorative, and it has a well-documented
endgame: a participant grows large enough that removing it breaks more than it fixes. The EU agency post-mortem of
the 2011 root compromise named it outright — participants of that size are *"too large to fail"* — and unwinding
one large certificate authority took **nineteen months** of graduated, date-keyed distrust staged across browser
releases, precisely because instant removal was not executable.

*Alternatives considered.* **(a) Keep it binary** and rely on removal — rejected: it makes every distrust decision
maximally expensive, which in practice means it is deferred. **(b) Copy the `Recommended: Y/N` registry column**
proposed (and never adopted) during the identifier-spec objections — rejected: the charter says the root *records
facts, never judgment*, and a recommendation is a judgment. **(c) Key the cutoff on the credential's own `nbf`**,
the way the web PKI did — rejected, and this is the interesting one.

*Decision:* an optional `distrust_from_leaf` on the directory entry. Absent means fully trusted. Present means
**refuse any credential this registrar logged at transparency-log leaf index ≥ n, while everything it logged before
n keeps verifying.** New verdict reason `registrar_distrusted`, distinct from `unknown_registrar` because the
registrar *is* accredited — only its later work is repudiated.

*Why the log position and not a date.* The web PKI keyed its graduated distrusts on the certificate's own
`notBefore`, and a CA was caught **backdating certificates to slip under the cutoff**; the root program's only
remaining remedy was a published threat to remove it entirely if it happened again. A log index cannot be
backdated. The log is append-only and witness-cosigned, so a registrar cannot move an entry earlier than it was
written. This is the same control the web PKI needed, made unforgeable by machinery it did not have at the time.

*Where the check sits, and why the order is load-bearing.* The cutoff is tested **after** inclusion has been
proven, never before. `leaf_index` is only a fact once the inclusion proof shows the leaf really sits there;
testing the cutoff earlier would let a presenter claim a low index and hand the attacker the control. All three
implementations enforce it at that point, for the credential **and** for every delegation hop — otherwise a
distrusted registrar could keep minting delegations after the cutoff under a passport that predates it.

*Backward compatibility is mechanical, not asserted.* `signing_bytes()` canonicalises the directory struct, so a
field serialising as `null` when unset would have changed the signed bytes of every directory already in existence
and broken its dual-root signature. `skip_serializing_if` keeps absent absent, and `make genesis-verify` confirms
the published directory still verifies dual-root-signed byte-for-byte.

*The cutoff lives inside the signed body on purpose.* Only the root can set one, and it is published where anyone
can read it — which is what makes it appealable rather than silent, per the Death rule.

*Proven, not claimed.* Two conformance-vector families, 48 vectors, regenerated deterministically: 24 that must be
refused, and 24 with the cutoff one index **above** the credential that must still be **valid**. The second family
is what makes the first mean anything — without it, "graduated" would be indistinguishable from "removed". The
four-way differential agrees 793/793 (core ↔ sdk-ts ↔ node CLI ↔ py).

*And the differential earned its keep on the first run.* It caught sdk-ts returning `valid` where the core returned
`registrar_distrusted`, because the wire field is snake_case and the TypeScript surface is camelCase and the
conversion did not map it. A capability implemented in the reference and silently missing from an SDK is exactly the
class of gap this project keeps finding; here the gate found it within a minute of the vectors existing.

*Status:* NEW. Not yet exercised operationally — no registrar carries a cutoff today, and setting one is a root
decision under the charter's due-process and appeal requirements.

## D-045 — L5/R5: a transparency log may never come back shorter than it has already been

*Problem:* the persistence added alongside D-044 gave the staging registrar something it never had — state that
survives a restart. It also created the hazard that state implies. A log rebuilt from a restored `entries.log` can
come back **shorter** than it has already been, and a shorter tree cannot prove the checkpoints the world already
holds. That is not recovery; it is equivocation with a sympathetic cause.

*The arrow.* A Certificate Transparency log did exactly this: an instance auto-restored from a stale backup during
a cloud outage and published a Signed Tree Head inconsistent with its own earlier ones. Nine monitors saw the
inconsistent head, and disqualification was proposed. The lesson is that **the cause being disaster recovery does
not make the effect benign** — the ecosystem judged the split view, not the intent. A separate log was disqualified
for presenting "two conflicting views of the Merkle Tree" caused by nothing worse than reusing a key between
production and test.

*Decision:* the largest size the log has ever reached is recorded beside it in `log.highwater`, monotonically, on
every `save()`. On `load()`, a rebuilt tree smaller than that mark is **refused** — the registrar declines to start
rather than serve a tree that contradicts published checkpoints. `Restart=always` then retries, so the unit sits
visibly `activating` instead of quietly serving a split view; a human has to look, which is the intended outcome.

*Proven, not claimed.* Mint through the door → mark reaches 7 → truncate `entries.log` to 4 leaves → restart:

```
went BACKWARDS: rebuilt tree size 4 is below the recorded high-water mark 7 — this state is older than
checkpoints already published. Restore the newer log or start a new registrar; serving a shorter tree is
a split view, not a recovery.
```

The unit refused to come up. Restoring the newer log returned it to `RELOADED` and `active`.

*The honest limit, stated rather than implied.* The mark lives beside the log, so restoring the **whole directory**
from one old backup rolls the mark back with it and this guard will not fire. It catches the case that actually
happened to someone — the log file replaced or truncated while the rest of the state stands — and nothing more.
The only authority that cannot be rolled back locally is a checkpoint a **witness** has already cosigned;
comparing against that is the real defence, and it is witness work, not a file check. It is therefore blocked on
the same thing as the split-view guarantee itself: witnesses, of which there are currently zero.

*Status:* NEW. Local guard shipped; the witness-anchored version is the follow-on and is gated on R6.

## D-046 — L5/R7: a registrar's compliance is measured from outside, by something holding none of its credentials

*Problem:* the accreditation obligations in the standard — logged before valid, revocation inside the SLO, a status
history that only moves forward — were all things a registrar would **report**. That is the arrangement every
comparable regime started with and every one of them had to abandon. The CA controls were annual, point-in-time
audits; the mis-issuance that mattered was found by people reading transparency logs, which is why public logging
became mandatory and the audit stopped being the measurement. One level up, CT logs are themselves **disqualified** on
externally measured grounds — inconsistent tree heads, exceeded merge delay, uptime — measured by monitors the log
operator neither controls nor sees coming. The useful signal was never the report.

*Decision:* accreditation compliance is measured **adversarially**, by a probe that holds nothing the registrar issued
it, mints through the ordinary public door under an unmarked name, and reaches every verdict through a root-dark
verifier at the strictest policy (F1 freshness, currency mode on). Nine checks; latency wall-clock measured; failing
closed. The term is written in [PROBES.md](PROBES.md) and the instrument is `kits/probe/probe.mjs`, gated by
`make probe-drill`.

*The load-bearing check is P0.* Before measuring anything, the probe sends an **unauthenticated write** and requires a
refusal. If the write succeeds the run is **void, not failing** — an operator measuring itself with its own token has
produced a self-report, and scoring it would launder a self-report as an external measurement. This is the check that
makes the other eight mean something, and it caught a real open write door on its first run (the drill's token env var
was spelled wrong, so the registrar was in its writes-open local-dev default).

*Why this is possible here at all:* structure, not virtue. Issuance is logged before valid, revocation is a published
signed status list plus a fresh head, and the directory is root-signed — so an outsider can reach a verdict about a
registrar **without its cooperation**. Building the instrument now is the cheapest it will ever be: there is one
staging registrar and no incumbents to negotiate with.

*Negative control, and why it is the deliverable:* four dishonest registrars
(`kits/probe/dishonest-registrar.mjs`), each breaking exactly one invariant, each required to fail the **named**
check — `open-write-door` → INVALID-RUN via P0, `drop-log` → P2a, `suppress-revocation` → P3, `rewind-seq` → P5. The
hard case is `suppress-revocation`, which **forges nothing**: every byte it serves was signed by the real registrar,
it simply keeps serving a genuine older snapshot. There is no broken signature to notice — the same shape as soft-fail
revocation everywhere it has shipped — and it is caught only because the probe measures what an outsider can see
rather than what the registrar accepted.

*Two corrections the drill forced, recorded because both were ours:* the first `rewind-seq` sabotage subtracted a
constant from every answer, and the probe **passed** it — correctly, since a constant offset is a relabelling that
preserves monotonicity, which is the entire claim; the control was wrong, not the check, and it now rewinds relative
to what it has already served. And the "delete the inclusion proof" check asserted something that **cannot be false**
in a single-leaf tree, where a correct proof is legitimately empty; it now skips itself with a printed reason,
recorded as `pass: null` and excluded from the verdict, never as a pass.

*Honest scope:* one unmarked lineage, one moment, one vantage point. It proves the invariants held, not that they
always hold. A registrar that could identify the probe could special-case it, which is why indistinguishability and an
unannounced schedule are terms rather than implementation details. Nothing binds a registrar yet — there is no entity
to hold the agreement — so PROBES.md is a proposed term and says so.

*Status:* NEW. Instrument shipped and negative-controlled; the term awaits an entity and a second registrar.

## D-047 — M28 (ADR-019): the fourth rung, so a stolen container is bounded, narrowed and killable

*Problem:* ADR-017's ladder names five rungs and four were built. The fourth — the credential a **running copy**
carries — was declared in `consts.rs` and read by nothing. What a running copy actually held was the lineage's
long-lived hybrid private key, written to disk at **mode 644**, beside a passport valid for 366 days; and what it
presented was a **bearer token**, because no verify step ever asked the presenter to prove it held anything. The
`cnf` claim existed, was scanned for PII, and was otherwise unread. Full evidence with file:line in
[`PLAN-M28.md`](_archive/plans/PLAN-M28.md).

*Forbidden fix, and why it was forbidden:* shortening the passport. ADR-017 chose a long credential **because**
revocation fails closed in under 60 seconds — the deliberate inverse of Web PKI's shrinking-certificate answer to
soft-fail revocation. Shortening it to shrink a stolen key's blast radius would have quietly reversed a decision
whose reasoning still holds, to paper over a missing layer. The blast radius is this rung's job.

*Decision — ADR-019, eight parts, each with its rejected alternative recorded in `PLAN-M28.md`:* the passport's
**control key** mints instance credentials and never enters the container (not the registrar — that would put a
network round trip and instance-level topology the root has no business knowing in the hot path of every container
start). They are **not logged**, but each binds to the passport's already-logged `prelog_leaf`, so
logged-before-valid keeps deciding something — you cannot mint an instance credential for a passport that was never
logged — without turning a container start into a log append. **≤1 hour**, enforced at *verify*, not only at
issuance. Capabilities **narrow only** (⊆ the passport's). **Hybrid both-or-invalid**, no speed exception: a full
verify is 402 µs, and a post-quantum hole at the rung closest to the workload to save tens of microseconds would be
the cheapest possible way to lose what the rest of the system pays for. **Audience binding + proof-of-possession**
converts the presentation from bearer to holder-bound. Revocation is **expiry**, except that revoking the passport
kills every live instance — proven by a vector family, not asserted. **Four new reasons**, none reused.

*Why the reasons are new:* `expired` would read as "your passport ran out" when the passport is fine and the
container merely needs to renew; `sig_invalid` would read as "the registrar's signature is broken". A reason string
is a diagnostic contract — the same lesson `reasons-check` was built for one commit earlier.

*What it does NOT do, stated in the module doc so nobody has to infer it:* it does not make a compromised container
harmless. An attacker with live access holds the instance key and acts as the agent until the credential expires. It
makes that compromise **bounded in time, bounded in scope, and killable from outside** — three things it was not.
Single-use of the PoP nonce is **not** enforced in core, because a replay cache is state and `ainra-core` is N7; the
nonce is bound into the signed bytes so a caller can enforce it, and the docs say plainly that a caller who does not
is exposed to replay inside the timestamp window, against that audience, by someone who already has the bundle.

> **AMENDED by [D-049](#d-049--the-proof-of-possession-names-the-credential-it-accompanies-adr-019-amendment).**
> The PoP body described above — `{aud, nonce, ts}` — named nothing about the credential it travelled with, so a
> captured proof could be forwarded with a *different* credential minted to the same instance key at the same
> audience. The nonce cache recommended in this paragraph does **not** mitigate that: the forwarded proof is fresh
> and its nonce has never been seen. The signed body is now `{aud, cred, nonce, ts}`. The replay caveat above
> still stands on its own terms; it was never the whole story.

*Verified:* nine new vector families — 216 vectors — including the acceptance family without which the rejections
prove nothing, and `instance-passport-revoked-*`, which returns **`revoked`** rather than an instance reason because
step 10 runs after step 7 and the lineage, not the container, is what failed. Corpus **793 → 1009**; four-way
differential **1009/1009** (core ↔ sdk-ts ↔ P0 ↔ sdk-py) plus **1009/1009** for the same core compiled to WASM in a
headless browser.

*Two things the differential caught, both mine:* the Python SDK returned `instance_sig_invalid` where core and TS
return `schema_violation` for non-canonical base64url — 985/1009, 24 disagreements, all `instance-noncanon`. D-029
says a non-canonical field is a *decode* failure, so Python now decodes the whole instance layer strictly before
weighing any of it. And `registrar_distrusted` had been defined in the Python SDK since D-044 but never added to its
closed `ALL` set; `reasons-check` had compared core ↔ sdk-ts ↔ docs and never looked at Python, which is a gate with
a blind spot exactly where the next defect lives. It now checks all four.

*Status:* NEW. Verified across all five surfaces; the CLI/middleware/MCP ergonomics are M28 Task 3.

## D-048 — M30: policy parity is a gate, because the corpus structurally cannot reach it

*Problem:* the four-way differential proves every implementation reaches the same verdict, with the same named
reason, on the same bytes. It says nothing about **who supplies a value**, **what a default constructor trusts**,
or **what happens when a caller omits an argument** — and two implementations can agree on all 1009 vectors while
disagreeing completely about those. Five defects have now lived in that gap: the Python audience fail-open (M29),
a presenter-chosen freshness class, a required `act_chain`, a browser that read its audience off the wire, and a
Python GA layer that never authenticated the status list at all. Every one passed the differential.

*Decision:* `make policy-parity` enumerates each security-relevant policy decision an API exposes and runs it
against every implementation, called the way an integrator would **including the wrong ways** — omit the audience,
pass the bundle's own value, construct with defaults and verify. Every implementation must produce the same closed
outcome with the same named reason. The enumeration is [`POLICY-PARITY.md`](POLICY-PARITY.md).

*And `make diff` now states its own scope*, in its own output, because a green differential was being read as a
broader guarantee than it is.

*The asymmetries are recorded, not smoothed over:* `Verifier.fromDirectory` (TS) requires a root-signed directory
while Python's raw constructor accepts unauthenticated anchors; Python has no currency mode; and `ainra-core` has
no defaults to get wrong at all, because `Presentation` is a struct literal where omitting a field is a **compile
error** — the strongest fail-closed in the repository, and the reason Rust is not a row in the harness.

*One design question the fixes forced, answered explicitly.* Making status authentication unconditional broke seven
tests that build `Verifier(anchors)` over corpus anchors, which carry no status key because the corpus predates
D-020. Rather than weaken the check or edit tests into agreement, the constructors now differ deliberately:
`from_directory` marks its anchors authenticated and authentication is **mandatory** (a missing status key fails
closed, exactly as TS); the raw constructor is the caller supplying anchors it already trusts — the trusted-input
mode the frozen primitive documents, and which TS has no equivalent of.

*Negative controls:* restore the M29 audience fail-open → red; drop the TS freshness override → red; return a
different reason for one misuse → red. The second took three attempts, and each failure was a harness pointed at
something that could not show the defect — first the corpus path instead of the GA verifier, then an edit that
broke the status signature so the run never reached the freshness comparison.

*Status:* NEW. Two implementations covered; the CLI and MCP surfaces reach the same code through the SDKs.

---

## D-049 — The proof-of-possession names the credential it accompanies (ADR-019 amendment)

*Problem:* the PoP body was `{aud, nonce, ts}`. It named the audience, a nonce and a time — and nothing about the
credential it travelled with, not even the `iid`. So a PoP captured from an honest presentation could be forwarded
with a **different** credential minted to the same instance key at the same audience: a wider one, or one from
another lineage that key had served. The credential's own signature is genuine, the PoP's signature is genuine, and
the two were never required to be about each other.

*The mitigation that does not work:* ADR-019 recommended a single-use nonce cache. It does not help here. The
forwarded PoP is **fresh** — never presented, nonce never seen — so a replay cache has nothing to match against.
This attack is not a replay; it is a substitution.

*Decision:* the signed body becomes `{aud, cred, nonce, ts}`, where `cred` is base64url(SHA-256(credential signing
bytes)). One field, and it covers everything the operator authorised — subject, `iid`, instance key, window,
capabilities, audience, lineage leaf — because all of them are inside the bytes being hashed.

*Rejected:* adding `iid` alone (it names the container, not the grant — two credentials to one container still
substitute freely); hashing the credential *including* its signature (ML-DSA signing is randomised, so the digest
would depend on which of several valid signatures the operator produced); requiring the nonce cache and documenting
the risk (a mitigation that provably does not apply to the attack is not a mitigation).

*Breaking, deliberately, now.* It changes bytes on the wire. Nothing external depends on those bytes yet — the SDKs
are unpublished, the DoD external-evidence rows are still zero — and the cost of this change rises monotonically
from here. Waiting would have meant asking someone else to pay it.

*Negative controls:* delete the `cred` field from the core body → `a_captured_pop_cannot_be_forwarded_with_a_
different_credential` fails and is the ONLY failure, so the test reads the binding and not something incidental.
At corpus level, the `instance-pop-other-credential-*` family carries the attack as bytes, refused by all four
implementations; the `pop.unbound_refused` / `pop.audience_mismatch_refused` parity rows prove neither SDK will
*mint* an unbound proof, with `pop.wellformed_is_produced` as the positive control that keeps them meaningful.

*Also required, and easy to miss:* the minting APIs now take the credential, and `decodeInstance` is exported from
the TS SDK — a container receives its credential as JSON and must be able to reach the decoded form without
hand-rolling base64url, which D-029 says belongs in exactly one place.

*Status:* NEW. All four implementations, the CLI lifecycle, the corpus, and both SDK minting APIs.

## D-050 — A PoP's age and a PoP's clock skew are different quantities

*Problem:* the window was `abs_diff(pop.ts, now) > POP_MAX_SKEW_SECS`, a symmetric comparison against a constant
named and documented as thirty seconds. It is a **sixty-one** second window, and the presenter chooses where in it
to sit: dating a PoP thirty seconds into the future buys thirty more seconds of usable life.

*Decision:* two bounds, separately named. `POP_MAX_SKEW_SECS = 30` is the maximum **age**. `POP_MAX_FUTURE_SECS = 5`
is tolerance for two honest clocks disagreeing. Every second of the second constant is a second an attacker can add
to a captured proof, and it buys an honest party almost nothing — a verifier whose clock trails a presenter's by
more than five seconds has a clock problem, not a protocol problem.

*Status:* NEW. Core, both SDKs, and the CLI.

## D-051 — The audience is a parameter, not a field a presenter can fill in

*Problem:* M29 made the verifier supply its own audience, and M30 fixed the two entry points above `verify_wire`.
`verify_wire` itself stayed `pub` and kept reading `p.audience` off the wire struct, under a field comment that
read *"A presenter cannot set this"*. A third party calling the public function got presenter-chosen audience
binding and a doc comment assuring them otherwise.

*Decision:* `verify_wire` takes `audience: &str`. Nothing in the verify path reads `WirePresentation::audience`;
only `run`, the vector runner — where the fixture genuinely is the verifier's configuration — passes it in, and it
does so explicitly. A parameter cannot be forgotten. A field can.

*The same defect had a second home.* `site/verify.html` runs whichever of two engines the visitor's browser gives
it: `ainra-core` via WebAssembly, or the JS SDK as fallback. The WASM path called `verify()` (audience defaults to
`""`, now fail-closed) and the JS path called `runVector()` (audience read off the wire). On the same instance
bundle one engine refused and the other returned VALID — and the one that accepted let the presenter name the
verifier. `make wasm-diff` could not see it: it drives `run_vector` on both sides, so both read the wire audience
and agreed. `make engine-parity` is the missing witness, and it goes red on either half of the old wiring.

*Status:* NEW. Adapter, WASM surface, browser page, and a new preflight row.

## D-052 — The passport may not outlive the delegation that authorises it

*Problem:* `ainra-core` and the TS SDK compute the chain's effective expiry from the **first hop** and then require
`passport.exp ≤ effective`. The Python SDK seeded with the **passport's** expiry and required each hop to fall
before it. Those are inverted rules. Python accepted a passport whose window ran past the grant authorising it —
a credential claiming authority after the delegation ended.

*Why the corpus was silent:* the generator sets every hop's `exp` equal to the passport's, and at equality both
rules agree. A four-way differential over more than a thousand vectors reported total agreement, because agreement
on the bytes it was given says nothing about the bytes nobody generated.

*Decision:* Python adopts the Rust/TS rule exactly. The `now >= hop.exp` test the old rule needed is not dropped so
much as made unreachable: with `now < exp` enforced upstream and `exp ≤ eff_exp` here, an expired hop cannot occur.

*Negative control:* the new `chain-hop-outlived-by-passport-*` family. Restore the inverted rule and the
differential prints `core=invalid/chain_expired` against `py=valid` on all 24.

*Status:* NEW. Python SDK; corpus family added so no implementation can drift back.

## D-053 — Bound the attacker-chosen fields before spending anything on them

*Problem:* two unbounded fields at the instance rung. `iid` reached the **verdict event** — the operator's log —
for bundles that were about to be refused, so a presenter could write up to 200 KB of chosen text into a logging
pipeline; the doc comment authorising that emission called the field "opaque and random by construction", which is
what ADR-019 asks an *honest* minter to do and therefore a promise made by the party under suspicion. Separately,
the capability ∩ test is O(n×m) with neither side bounded.

*Decision:* `MAX_IID_LEN = 64` and `MAX_CAPABILITIES = 256`, checked **first**, before binding, window, scope or any
signature. An `iid` past the bound is not a malformed `iid`, it is not an `iid`: the event emits null rather than
passing the payload along.

*Negative control:* raise `MAX_IID_LEN` to 4096 and exactly 24 vectors fail — the `instance-iid-too-long-*` family
and nothing else — reporting `expected schema_violation, got Valid`. Without the bound that oversized field rides a
**valid** verdict straight into the log.

*Status:* NEW. All four implementations, two corpus families.

## D-054 — Non-canonical integer syntax: a real divergence, bounded and NOT closed

*Problem:* `"exp": 2.6e3` and `"exp": 2600` are the same JSON number. `ainra-core` and the TS SDK parse the
exponent form to exactly 2600 and return **VALID**; the Python SDK type-checks, gets a float, and refuses. The same
bytes therefore get a different **verdict**, not merely a different reason — larger than the M30b note that first
recorded it claimed, and in the opposite direction (it read as core being the strict one).

*Why it is not closed:* every implementation decodes a **parsed object**. By the time any of this code runs, `-0`
and `2.6e3` are gone — no post-parse check can distinguish them, because `Number.isInteger(2600)` is true however
2600 was spelled. Closing it means the SDKs must consume bytes and lex numbers themselves: an API change to both
SDKs, for a divergence that grants no privilege (mutating a signed field breaks its signature; the exponent form
that survives denotes the identical value).

*Decision:* record it, bound it, and refuse to let it drift. `make number-syntax` asserts the **measured** per
implementation behaviour rather than agreement, so any implementation becoming stricter or laxer flips a row and
fails the board. The one part that was cheap and strictly better is done: Python now answers `schema_violation`
rather than `instance_expired`, because a float where an integer belongs is a serializer fault and telling an
integrator to check their clock sends them to the wrong place.

*Status:* OPEN, deliberately. This is the one M30b finding this milestone did not close, and the gate exists so
that stays visible rather than becoming folklore.

## D-055 — Revocation is per LINEAGE; sweeping every generation is a registrar requirement, not a verifier check

*Problem:* ADR-017 renewal issues the new generation with a **new status index**, and both generations stay valid
through the overlap. Revocation is applied to an index. A registrar that revokes only the current index therefore
leaves the superseded generation — and every instance credential minted under it — alive until its own expiry:
renewal as a revocation bypass with a window the length of the overlap.

*Why the verifier cannot close this.* A passport carries `prev_leaf`, which is a Merkle **leaf hash**, not a status
index. There is nothing in a presented passport from which a verifier can derive the previous generation's index, so
no amount of care in the verify path reaches it. Closing it verifier-side would mean adding the previous index to
the signed claims — a passport format change, for a case the issuer is already able to handle correctly.

*Decision:* state it as a **registrar conformance requirement** rather than pretend the verifier is doing it. The
status list is one bit per LINEAGE (MTS §16); a registrar revoking a lineage MUST flip every unexpired generation's
index in the same signed delta.

*Reference implementation: verified, not assumed.* `revoke_kills_every_unexpired_generation`
(`services/ainra-services/src/registrar.rs`) issues, reissues, revokes at a clock inside the overlap, and asserts
both that the delta carries **both** indices and that the superseded record independently verifies as `revoked`.

*Honest scope, stated because it is the part that matters:* this is proven for the registrar in this repository. The
adversarial probe kit does **not** yet exercise it against a third party — `kits/probe/` has no renewal journey, so
a stranger's registrar can today fail this requirement without the probe noticing. That is a real gap in
[PROBES.md](PROBES.md)'s coverage, recorded here rather than left as an assumption about other people's software.

*Status:* NEW. Requirement stated and proven for the reference registrar; third-party probing is not built.

*Amended 2026-11-03 (PLAN-M50 step 4):* third-party probing is built. The probe renews one lineage twice through a
public door (`POST /demo/renew`, staging only, demo specimens only), mints a running copy under the oldest generation,
revokes the newest, and requires every generation and the copy to read `revoked` (P6). `make probe-drill` catches a
registrar built to revoke only the generation it is asked about, with every earlier check passing.

## D-056 — The amendment gate exists primarily against its own author

*Problem:* the charter, the four rules and the constitutional prohibitions change because one person changes them,
with no requirement to say why. Survivable at this size; disqualifying for an institution meant to outlive its
founders.

*Decision:* `GOVERNANCE-AMENDMENT.md` names six **unamendable** prohibitions (P1–P6), separates charter from
normative from operational change, states who approves in each era — operator today, custodians at genesis, four
constituencies after — and requires a public diff, a rationale, and a dated record for every amendment.
`make amendment-check` enforces it; `docs/AMENDMENTS.md` is the record.

*Written now, deliberately, while nothing is at stake.* A rule about amendment written during a dispute is written
by the winner of that dispute.

*Who it binds.* The most likely amender of these texts is whoever edits them most often, which today is one
person. So this is a gate the author built against the author — and it is honest about its limit: it cannot stop
someone with commit rights, it can only force the amendment and its justification into the same commit, so that a
reader inspecting that commit finds both, or finds a commit that never passed.

*A disagreement left visible rather than smoothed over:* `GOVERNANCE.md` calls the prohibitions "amendable only by
supermajority in every constituency after twelve months of public comment". `GOVERNANCE-AMENDMENT.md` §1 holds
that even that process should not reach them, and that a repeal is a fork under a different name. Both texts stand;
the reader should know the two disagree.

*Negative controls (`make amendment-check-negative`), all four rejected:* a prohibition deleted; a prohibition
**softened** rather than removed ("holds no personal data" → "minimises personal data where practical"); the
record file emptied; normative text changed with no record in the same commit. The softening case is the one that
matters — nobody deletes a constitutional line, they reword it.

*Also caught by its own control:* the first version compared prohibition text with a bare substring test and
reported "holds no personal data" missing because the sentence wraps across two lines. A false alarm about the
constitution is as corrosive as a missed one — a gate that cries wolf there gets routed around within a week.

*Status:* NEW. Gate + record + negative controls, in preflight.

## D-057 — Gate the joins and the omissions, not only the values (M32)

*Problem:* the M32 census asked one question of every stated rule — *if a stranger with commit rights ignored this
tomorrow, what would go red?* — and **tested** each by committing the violation and running the board. Ten bedrock
rules were examined. Six were enforced by nothing at all; four were partial.

*The pattern, which is the finding:* all four partials fail in the same direction. Every gate in this repository
catches someone stating something **wrong** and misses someone stating **nothing**. The claim registry only
inspects files that assert, so a file that quietly stops asserting drops out of the count instead of failing.
Nobody deletes an uncomfortable zero on purpose — they reword around it.

*The worst single result:* relabelling the site's demo passport from `SPECIMEN · TEST-ROOT` to
`VERIFIED · PRODUCTION`, and its banner from "a labelled specimen" to "a production credential", passed `s7`,
`claims`, `claims-live` and `link-check`. The distance between an honest demo and a credential impersonating a
production one was one careless edit, opposed by nothing.

*Decision:* `make doctrine` gates the census's ungated rules — specimen labelling (required-presence), the
one-way attribution mark, Meridian's confinement to the disclosure passages, honest zeroes **including by
omission**, DoD table rows against the evidence on disk, extrapolation tags, claim provenance on the
trust-deciding surfaces, and a ratchet on negative controls.

*The ratchet, and why not a cliff.* Seventeen gates predate the negative-control rule. Writing seventeen witness
statements blind would produce seventeen plausible sentences rather than seventeen true ones, and a false witness
reads as assurance. So the debt is frozen by name in `tools/negative-control-baseline.json` and may only shrink:
a gate outside the baseline must name its witness, and a baseline gate that gains one must be removed from the
file. The second rule is what separates this from an ignore-list — an ignore-list quietly grows correct and nobody
notices; this one fails the moment it is out of date.

*Negative controls (`make doctrine-negative`), all seven caught:* the census probes themselves, replayed. These
are not invented scenarios — every one passed the entire board before this gate existed.

*Caught by its own control, which is the point:* the DoD row check first used a bare `.includes` and matched a
prose sentence forty lines above the table, so the hand-flipped row went unnoticed. And the provenance check first
flagged two honest claims ("measured under 60 seconds in a local drill", a pasted board row) because its notion of
provenance was too narrow — a check that punishes honest sourcing teaches writers to drop the word "measured",
which is the opposite of the goal.

*Status:* NEW. `make doctrine` + `make doctrine-negative`, in preflight. Census table in `docs/_archive/plans/PLAN-M32.md`.

## D-058 — The published record states its own decay

*Problem:* if maintenance stops, nothing breaks visibly. Pages keep rendering, links keep resolving, and every
sentence written in the present tense goes on implying a present tense that stopped being true months ago. The
failure mode of an unmaintained trust root is not downtime — it is **staying up and slowly becoming a lie**.

*Decision:* a stated staleness horizon (`docs/STALENESS.md`), rendered from the DATA rather than written by hand.
`site/js/staleness.mjs` is a pure function of (stamp, now) with four states: current → aging → **stale at 45 days**
→ **unmaintained at 180 days**. Past the far boundary the surface says `UNMAINTAINED SINCE <date> — treat
everything on this page as historical.`

*Why derived and not written:* the moment the horizon is crossed is precisely the moment nobody is left to edit
anything. A maintainer who has stopped maintaining will not log in to add a banner saying so. And
`UNMAINTAINED SINCE …` is a sentence nobody writes about their own project — which is the reason it must not
require anyone to write it.

*Why a horizon and not a dead-man switch:* taking the site down destroys the archive along with the claim. The
honest alternative keeps the record readable and labels it correctly. An honest "unmaintained since 2029-04" costs
the project its reputation for being alive and keeps its reputation for being truthful, which is the right trade
for a root.

*Pure by design:* no internal clock, no I/O, no DOM. A function that read `Date.now()` itself could not be drilled
honestly.

*Negative control:* `make staleness-drill` advances a synthetic clock across both boundaries and asserts the state
changes where the document says — plus a control proving the sentence is a function of the data, since a
hand-written constant would satisfy every boundary assertion while saying nothing true.

*Status:* NEW. Horizon + drill + report, in preflight.

## D-059 — Succession is a drill, not a document

*Problem:* the project is operator-run. Every claim about what a successor could do was untested, and untested
claims about the future are the ones that fail when someone finally needs them.

*Decision:* `docs/SUCCESSION.md` states what is inherited (repository, published record, the **two** repositories
the deploy path spans, release path, network, key material by form and location), a first-week sequence of
commands, and what is **impossible** to inherit — after genesis the root keys are threshold-held by custodians and
there is no whole thing to pass on. That is stated as a feature: a root a successor could simply *become* has a
single point of compromise.

`make succession-drill` clones into a scratch directory and runs the documented sequence with no local state, no
operator knowledge, and no prepared environment. It times every step.

*What it found on its first two runs — which is the entire justification:*

1. **Two board rows passed only because of the operator's build state.** `instance gate` and `policy parity` were
   invoked in preflight as `node tools/…` directly, bypassing the make targets that carry the `sdk-build`
   dependency producing `packages/middleware/dist`. On any machine that had ever built the packages they passed;
   from a cold clone they failed. An audit of every dist-importing target found two more (`genesis-verify`,
   `three-clients`) missing the same dependency.
2. **This document's own first-week sequence was wrong.** Step 2 read `make repro && make verify-mirror`;
   `verify-mirror` has nothing to verify without `make mirror`. The drill failed on the exact instruction it was
   told to follow.

*A property of the drill worth stating:* it clones **committed** state, so an uncommitted fix is invisible to it.
That is correct — a successor inherits what was pushed — and it means a fix must be committed before the drill can
confirm it.

*Status:* NEW. Document + drill + report, with real timings.

## D-060 — Root-dark was true of the corpus, not of the mirror

*Problem:* the project has claimed offline, root-dark verification since M1. `make root-dark-drill` — the first
drill to attempt it in an isolated cage containing **only** mirror bytes — found the claim was true of conformance
vectors and false of issued credentials.

A vector carries its own `anchors` and is self-contained; that is what makes it a good test fixture. A real bundle
carries claims, signatures and proofs and **nothing about who was allowed to sign it**, because a presenter that
supplied its own anchors would be naming its own authority. The trust anchors were not in the published artifact
set at all, so an offline verifier holding a mirror could check a test fixture and not a credential.

Two claims that read identically in a summary — "verification works offline" and "the mirror carries what an
offline verifier needs" — and only the first was true.

*Decision:* `make mirror` carries a **verifier anchor set** (directory, roots, and the sample bundles — 5 files,
20 KB), and `make verify-mirror` requires each by exact path. They are deliberately NOT added to
`MANIFEST.sha256`: that file's contract is "rebuilds byte-identically twice", and these are ceremony products that
do not rebuild. A mirror is therefore *the manifest set plus the anchors*, and the two have different reasons to
exist.

*The drill's control:* a revoked credential checked against the same anchors is refused, so the valid verdict is a
decision rather than a default.

*Also measured, since a claim of durability should carry its cost:* static 33.0 MB fetched once; recurring
26.8 MB/day per verifier at F1, 2.7 MB at F2, 9.5 KB at F3 — arithmetic on measured artifact sizes and the
freshness constants read from the core at run time, labelled `[extrapolated]` because no mirror has run for a day
and the verifier count is zero.

*Status:* NEW. `make root-dark-drill` + `make mirror-sufficiency`, two reports in `docs/drills/`.

## D-061 — A wire format is exactly as recoverable as the parser someone writes from the page

*Problem:* "the format can be recovered from paper in 2050" is the boldest durability claim this project makes,
and it was asserted rather than tested.

*Decision:* `docs/WIRE-FORMAT-PRIMER.md` explains the credential, log and status formats from first principles,
citing the public standards each rests on. `make legibility-drill` then implements a parser **from that page
alone** — importing nothing from this repository, only `node:crypto`, `node:zlib` and `node:fs` — and runs it
against the published corpus. The drill tests the DOCUMENT, not the code.

*What it found on its first run, which is the entire argument:* the primer said the status bitmap was packed
most-significant-bit-first. Both `ainra-core` and the independently-written Python verifier are
least-significant-bit-first. **Twenty revoked credentials read as valid** — the worst direction an error of this
kind can run, and a mistake no amount of re-reading the prose would have surfaced, because the prose was internally
consistent and simply wrong.

*The honest limit, stated in both the primer and the drill:* the independent parser checks Ed25519 and not
ML-DSA-65, because no standard library carries a post-quantum implementation. A reader who can check one of the two
signatures has performed **partial verification** and must report it as that, never as valid. Everything else —
structure, canonical JSON, the validity window, the RFC 6962 leaf and inclusion proof, and the revocation bit with
its fail-closed out-of-range rule — is fully recoverable.

*Status:* NEW. Primer + drill + report, in preflight.

## D-062 — The presentation is signed by the running copy, not by the key it may not hold

*Problem:* the Master Technical Specification names **T-P3, replay of presentation**, and states its mitigation as
"RFC 9421 nonce+created, 5-min window, nonce cache". No implementation does any of it. A presentation is a bundle
in an ordinary header, and a header is a bearer token. Probed against the shipped middleware with its own
fixtures: the identical captured bundle was accepted three times out of three, and no field of the verdict bound
any of them to a request — no method, no authority, no path, no nonce, no timestamp. Whoever observes one
presentation can present it anywhere until the credential expires.

*The contradiction found while fixing it, which had to be resolved first:* the Standard §5 said "the request
signature names the **passport key**", while ADR-019 (D-047) says the passport's **control key** "never enters the
container". A running copy cannot sign with a key it is forbidden to hold. The two normative sentences could not
both be honoured for the only case that matters — an agent making a request in production — and nothing had
noticed, because neither was implemented.

*Decision:* **the instance key signs the request.** The signature's `keyid` names the instance credential; the
instance credential names its passport; the passport chains to the registrar and the root, which the verifier
already walks. The passport key signs only where a holder legitimately has it — issuance, minting, operator
tooling — and never inside a container. ADR-019's property is preserved exactly: what a stolen container holds
stays bounded in time, narrow in scope, and killable from outside.

*The profile, stated exactly, because a signature is worth only what it covers:*

- **Covered components:** `@method`, `@authority`, `@path`, the presentation header, and `content-digest` whenever
  a body exists. Dropping any one leaves a signature that survives being moved to another host, verb or path —
  which is the attack, not a detail.
- **Parameters:** `created`, `nonce`, `keyid`, `alg`. Acceptance window five minutes, matching the stated
  mitigation and the instance PoP tolerance.
- **Single use is the caller's job, and is documented as such.** `ainra-core` is N7: it holds no state, so it
  cannot keep a nonce cache. The verifier rejects a signature outside the window; a caller that does not keep a
  cache remains exposed to replay *inside* it. This is the same honest limit ADR-019 already records for the
  instance PoP nonce, and it is stated in the module doc rather than left to be inferred.
- **Hybrid or invalid**, with no speed exception — the rung closest to the workload is not where to save
  microseconds (D-047).
- **Four new refusal reasons, none reused:** `presentation_unsigned`, `presentation_sig_invalid`,
  `presentation_stale`, `presentation_replayed`. Reusing `sig_invalid` would tell an integrator the registrar's
  signature was broken when the request signature was simply moved, and a reason string is a diagnostic contract
  (D-047).

*What this does NOT do:* it does not make a compromised container harmless, and it does not eliminate replay. It
binds a presentation to one method, host and path inside a five-minute window, and it gives a caller the material
to close that window entirely. That is a bound, not a cure, and it is written that way.

*Status:* NEW. Amends the Standard §5 (see `docs/AMENDMENTS.md`); implementation tracked in `docs/_archive/plans/PLAN-M34.md`.

## D-063 — A passport is bound to a key its agent actually holds

*Problem:* every passport the reference registrar issued was bound to a key **nobody held**. `issue_with`
generated a fresh hybrid keypair, put its public half in the claims and the `cnf.jkt` thumbprint, and dropped the
secret. The code's own comment named the production design — "the agent generates this and submits the public half
(CSR-style)" — and said the reference engine did not do it. The consequence ran all the way up the stack: nobody
could prove possession at the passport rung, nobody could mint an instance credential under it (ADR-019 needs the
control key), and so nobody could sign a request with it (D-062). A passport bound to an unheld key is a label with
a signature on it.

*Decision:* `IssueSpec` carries an optional `holder_key` (both public halves, base64url) and a `holder_pop` — a
hybrid signature, by that key, over a canonical message binding the **purpose** (`ainra-holder-pop-v1`, so the
signature cannot be lifted from another protocol that signs canonical JSON), the **registrar** (so a proof shown to
one registrar is worthless at every other), and the **key**. The registrar verifies the proof, certifies that key,
and generates and holds nothing. The public demo door accepts both.

*What it deliberately does not bind:* operator, lineage and version. The public door chooses the version itself,
and a captured proof replayed here yields a passport bound to a key the replayer cannot use — duplicate subjects are
refused, and the door is rate-limited. Binding more would buy nothing and would break the door.

*The corpus is untouched, and that was a constraint, not luck:* the in-process branch is byte-for-byte and
draw-for-draw what it was, because every vector is generated through it and one extra RNG draw would shift all of
them. `make vectors-check` reproduces 1153 passport, 17 delta and 9 directory vectors with zero change in `vectors/`.

*Negative control:* with the proof check disabled, the five refusal tests fail — no proof, a proof for another
registrar, a proof by a different key, malformed keys, and a refusal leaving state behind — while the positive test,
which asserts the caller's key is certified **and** the passport still verifies, keeps passing.

*Status:* NEW. Registrar + demo door. The client that generates the key and presents it is next (PLAN-M34).

## D-064 — The network keeps time (M35)

*Problem:* PLAN-M34 Task 7. Every delegate certificate on the staging network expired on 2026-07-09, and every
board stayed green because every check pinned the clock inside the 2026-04 window. At the real clock the network
could not produce one verifiable passport. Underneath that were four more defects, each of which would have
survived a naive "renew the certs" fix: a presentation carried the checkpoint stored at issuance, so a passport died
with its first ≤92-day delegate although ADR-017 gives it 366 days; the write path signed revocation deltas with a
lapsed delegate and saved state the read path then refused to load; the daemon's operational RNG was seeded from the
registrar id, so a restart replayed the same draws and the demo door minted a name that already existed; and a
registrar started without a write token accepted unauthenticated issuance and revocation.

*Decision:*

1. **Delegates renew at the wall clock.** `RegistrarBox::ensure_delegates(now)` re-certifies the log and status
   delegates — the same keys, a fresh cert from the root — once a cert has not started, has lapsed, or is within
   `DELEGATE_RENEW_LEAD` (14 days) of expiry. The daemon calls it at startup (and exits if it fails) and before every
   request (and answers 503 if it fails). Nothing is rotated by hand, and a restart rotates nothing.
2. **A presentation proves inclusion against the current checkpoint** — the Certificate Transparency model.
   `present()` and `verify_record()` both use the current signed checkpoint, the current inclusion proof, and the
   current proof for **every delegation hop**. The stored values stay on the record as the issuance receipt.
3. **The write path refuses to sign outside its delegate window** (`IssueError::DelegateWindow`), before touching
   state. On reload, the status delegate is re-certified to cover each saved delta's timestamp, so a registrar that
   renewed can still read its own history.
4. **The clock is explicit.** `AINRA_CLOCK=pinned` keeps the reproducible 2026-04 world, and says so, for the
   hermetic drills and the staging network; the default is the wall clock. `make live-up` runs registrar-07 on the
   wall clock with the public door open (TEST-ROOT, state in the gitignored `live/`).
5. **Writes fail closed.** With no token, `/issue`, `/revoke` and `/renew` refuse (401). Open writes need
   `AINRA_OPEN_WRITES=1`, which the daemon refuses on any address but loopback.
6. **Operational randomness comes from the OS** unless the clock is pinned, and the demo door retries a duplicate
   name a bounded number of times.
7. **A challenge that tests nothing is refused.** `mint-challenge.mjs` fails if an un-revoked bundle does not verify
   `valid`, and it waits out the registrar's write limit instead of dying on the first 429.

*Evidence:* `make identity-e2e` passes at the real clock against `make live-up`: the agent's own key, a passport
from the public door, an instance credential, a signed request let in — then refused moved, unsigned, replayed and
revoked. `make live-status` reads the delegate window from a real presentation, not from the registrar's
description of itself. Negative controls: each fix, removed on its own, fails only its own test —
`a_passport_outlives_its_first_delegate_once_delegates_renew`, `renewal_fires_inside_the_lead_not_only_after_expiry`,
`revoking_outside_the_delegate_window_is_refused_and_changes_nothing`,
`a_registrar_that_renewed_still_reloads_its_own_snapshot`, and `a_delegated_passport_stays_valid_after_later_issuance`.
The last one exists because the first version of (2) refreshed the passport's proof but not its hops' — every
delegated passport came back `not_logged` after any later issuance. No unit test had a hop; `make
presentation-diff` caught it. The corpus is unchanged: `make vectors-check` reproduces `vectors/` byte for byte.

*What it does not fix:* the presentation still rides in request headers — 66.7 KiB, more than common proxies accept
(8–32 KiB). Moving the bundle into the body, or behind a reference, is the next milestone. The eight verifier
challenges minted before this fix hold no valid passport; they are to be re-minted on the live network, not repaired.

*Status:* NEW. Registrar, daemon, drills, mint, runbook (`deploy/runbooks/key-rotation.md`).

## D-065 — Send the bundle once, name it by digest (M36)

*Problem:* a presentation only worked on a server told to accept 256 KiB of headers. `make identity-e2e` measured
66.7 KiB per request, almost all of it one header carrying the whole bundle — post-quantum signatures, delegate
certificates, a log proof, a status list. Apache refuses one header line over 8190 bytes, nginx over 8 KB, and Node
refuses 16 KiB in total: every common front end between an agent and a service would have rejected every signed
request. The documented escape — the bundle in the request body — never worked for a signed request, because the
RFC 9421 signature (D-062) covers `x-ainra-passport`. With a server left at Node's defaults, the full-bundle header
now gets the answer it would have got in production: **431 Request Header Fields Too Large**.

*Decision:* the part of the bundle that holds for the credential's lifetime is sent **once**, to
`POST /.well-known/ainra-presentation`; each request then names it by the SHA-256 of its canonical JSON
(`sha-256=:…:`, RFC 9530 syntax) in the same `x-ainra-passport` header, carries the per-request proof of possession
in `x-ainra-pop`, and signs as before.

- **Nothing is verified less.** The gate reassembles the full bundle and runs every check it always ran, at the
  current time, on every request. The signature profile is unchanged: it still covers `x-ainra-passport`, and a
  SHA-256 digest names exactly one bundle, so binding the digest binds the bundle.
- **The proof of possession stays per request.** Its freshness window is 30 s (ADR-019), so it cannot be sent once;
  the digest excludes it, which is what makes the digest the same from one request to the next.
- **Only VALID bundles are stored, keyed by content.** A forged bundle is refused at the door and stored nowhere;
  one entry cannot overwrite another. Sending a bundle grants nothing by itself.
- **The store is bounded and forgets.** In memory, oldest-idle-first eviction, nothing outlives the running copy's
  credential (≤ 1 h) or, for a passport presented directly, five minutes. Eviction costs an honest client one
  re-send — the right way round, since whoever can mint valid bundles could otherwise fill it.
- **A gate that does not hold the named bundle says so as a precondition, not a verdict:** 428,
  `presentation_unknown` (a fifth presentation reason — new, none reused, D-047), and
  `link: </.well-known/ainra-presentation>; rel="ainra-prime"`. The event reports no credential, exactly like a
  request that carried none.
- **Offline is unchanged.** The gate calls nobody — not the registrar, not the root. What it keeps is state the
  caller owns, like the nonce cache of D-062, which is why the store is a parameter and not a global.

*The Standard needs no amendment:* §5 says the request signature is made by the running copy's instance key and
that the credential travels inside ordinary web traffic. A priming request and a digest are ordinary web traffic,
and the signature still binds the credential to one method, host and path.

*Evidence:* `make identity-e2e` against the live registrar, on a server at Node's default limits — full bundle
**431**; send once **201**; signed request **200 with 10.7 KiB of headers, the largest line 6.0 KiB**; an unknown
digest **428**; moved, unsigned and replayed still **403** by name; a revoked credential is refused **at the door**
(403 `revoked`, never stored). SDK: 7 new tests (the digest ignores the proof of possession and key order and moves
with everything the verifier checks). Middleware: 9 new tests. Negative control: storing without verifying fails
exactly `a bundle that does not verify is never stored`.

*Found on the way, and not caused by this:* a copy that keeps naming a bundle it sent before its revocation is
answered exactly as if it had re-sent that bundle in full — `make identity-e2e` asserts the two agree. Both are
bounded only by the verifier's status-freshness policy: default F2 accepts a status snapshot up to 5 minutes old,
F1 / currency mode 30 seconds. The site's "revocation <60s" is the soak's measured **publication** latency; it now
says so ("REVOCATION PUBLISHED <60s"). A verifier that needs a revoked agent stopped within a minute everywhere has
to run F1 or currency mode, and the SDK has always said this (`Verifier` freshness docs).

*Status:* NEW. `@ainra/sdk` and `@ainra/middleware` (TypeScript), unreleased — the next publish carries it. The
Python SDK and the Rust core do not verify request signatures yet (PLAN-M34 remaining work), so they have nothing
to change here. *Amended 2026-11-03:* released in 0.5.0 (on npm 2026-10-31); the Rust core and the Python package
verify request signatures too now (`vectors/v1-presentation`, held in `make diff`).

## D-066 — A human behind the agent: proof-of-personhood as a registrar-side principal proof

*Problem:* an A1 (human-delegated) passport needs a principal proof — "a verified person, proven via zero-knowledge
commitment" (Standard §6) — and the reference registrar accepts any opaque string there, because nothing produced a
real one. Meanwhile on-chain proof-of-personhood registries now map agent wallets to anonymous, unique humans. The
one in production — the AgentBook contract on World Chain, used by that network's agent toolkit — answers exactly
the A1 question. Read in its deployed, verified source (not a proxy), it has no revoke, no unregister and no expiry:
a stolen agent key stays "human-backed" forever, and its own SDK returns the same `null` for "not registered" and
"the lookup failed".

*Decision:* `kits/personhood` — **registrar-side, outside the root and the core** — turns a registry lookup plus a
wallet signature into a principal proof:

- **The chain of evidence is checked link by link.** The registry says a unique human backs the wallet (read with
  `eth_call` pinned to a block, on a chain whose id is checked); the wallet signs an EIP-191 binding that names this
  registrar, this agent key's thumbprint, the chain, a time and a nonce; the kit recovers the signer and requires it
  to BE the wallet — otherwise anyone could name a human-backed wallet they do not control.
- **The proof is opaque; the evidence stays at the registrar** (Standard §4). `principal_proof` is SHA-256 over the
  canonical evidence: no wallet, no human id on the wire, reproducible by anyone holding the evidence.
- **Registries are configuration, not code.** A chain, an RPC, a contract and a `lookup(address) → uint256` view. The
  first configured one is the one that exists; nothing in the kit is specific to it, and none is built into AINRA.
- **Every refusal is named**, and a failed lookup is `lookup_failed` — never folded into "not registered".
- **What AINRA adds on top is exactly what the registry lacks:** expiry, one-bit revocation, operator and
  capabilities, offline verification.

*Neutrality:* this is a registrar's choice of evidence, like KYB for A2. The root names no registry, displays no one's
mark (S7, P6), and treats an A1 passport established this way exactly like any other.

*Evidence:* `make personhood-test` — 14 offline tests; the EIP-55 checksums, ERC-20 selectors and EIP-191 hash and
recovery are checked against vectors from other implementations (the EIP-55 spec, web3.js's documented example), and
each refusal is forced with a stub RPC. Negative control: dropping the signer-is-the-wallet check fails exactly the
impersonation and edited-message tests. `make personhood-live` against the real chain (2026-09-26): a registration
read from a public block explorer, and our own block-pinned `eth_call` returns the same human id — two independent
sources, one answer; a fresh wallet is not human-backed; the binding path for it refuses `not_human_backed`; an
unreachable RPC is `lookup_failed`.

*Not proven, said plainly:* the positive binding path live. It needs the key of a wallet a verified human registered;
no one here has one. It is proven offline only.

*Status:* NEW. Kit + tests + live drill. The registrar still accepts any principal proof string; making A1 issuance
REQUIRE a checked one is a registrar policy step for later, not a change to the core. *(Done since: D-089.)*

## D-067 — The request-signature layer gets a corpus, and three implementations agree on it (M37)

*Problem:* D-062's RFC 9421 profile existed in exactly one implementation, the TypeScript SDK, which is the order
PLAN-M34 said not to use: "`ainra-core` first (it generates the vectors)". Everything else in AINRA is trusted
because independently written implementations are held to one corpus and must agree on every verdict and every
reason; this layer had no corpus, so nothing held the one implementation to anything.

*Decision:* the profile is stated in the core (`ainra_core::presentation`), the core generates
`vectors/v1-presentation`, and the TypeScript SDK and the Python SDK are held to it in `make diff`.

- **33 vectors, 6 valid, 27 refusals** — PLAN-M34 Task 3's list and the edges around it: unsigned (three ways),
  moved path, moved authority, altered method, altered body, body and digest both altered, swapped presentation,
  wrong key, `keyid` naming another copy, a single-algorithm `alg`, `@path` left out, a body the signature never
  covered, stale, from the future, the window edges (exactly 300 s old and 30 s ahead are valid), a 60-second
  verifier policy, replayed, each hybrid half zeroed, truncated, not base64, an extra parameter, a nonce outside the
  charset, header names in any case.
- **Each vector declares what it exists to test, and the generator refuses to write one whose core verdict
  disagrees** — a vector named "moved path" that fails for another reason tests nothing.
- **The order of checks is part of the profile** and is tested as such: stale-and-moved must say `stale`
  (freshness before signature); replayed-but-moved must say `sig_invalid` (the nonce is asked only after the
  signature holds, so an unauthenticated caller cannot fill a replay cache).
- **Reproducible:** a public TEST seed; regenerating writes byte-identical files. The existing 1,179 vectors are
  unchanged.

*Found by the corpus on its first run:* the TypeScript SDK accepted a signature whose base64 carried non-zero
trailing bits (`p33-signature-noncanonical-base64`). The bytes are the same, so nothing is forged, but one signature
then has several accepted spellings — what D-029 already forbids for every other field, and exactly the kind of
split the differential exists to catch. The core (base64ct) and the Python verifier refuse it; the TypeScript
decoder now round-trips like `strictB64u`. Negative controls: a lenient decoder in Python fails exactly p33.

*Scope, said plainly:* the conformance programme's contract (`tools/conformance/CONTRACT.md`) is unchanged — outside
implementers still attest over passport, delta and directory. Adding a family to what third parties sign against
is a versioned contract change, not a quiet addition. `make diff` is where this family is enforced today. The
store and send-once layer (D-065) is gate state, not verification, and has no vectors. *Amended 2026-11-03 (D-084):*
that versioned change has been made; `presentation` is a kind of contract v2's `full` profile.

*Status:* NEW. PLAN-M34 Tasks 3 and 4 done for core, TS and Python; the CLI and the edge gate (Task 5) remain.

## D-068 — The gate at the edge runs the core itself, under the verifier's policy (M38)

*Problem:* PLAN-M34 Task 5. Agents are classified at the CDN edge, and AINRA had no gate there: only the Node
middleware and a Python gate for origin servers. Building one surfaced a second problem first. The Rust verify
path the browser uses, `verify_wire`, took the **freshness class and the revoked-delegate set from the
presentation**, while its own comment said "freshness and expiry are the verifier's policy, never the presenter's".
The TypeScript verifier had fixed this in M30; the Rust wire path had not. For a self-contained conformance vector
that is correct — the fixture carries its own policy. For a gate it is a downgrade: a presenter declares F3 (24 h)
and brings an empty revocation list.

*Decision:*

- **`@ainra/edge`** — a web-standard `Request` → decision function (Request, Response, URL, atob, WebAssembly; no
  Node `Buffer`), running the **core itself** compiled to WebAssembly. The only JavaScript is what the core cannot
  hold (N7): the send-once store (D-065) and the nonce cache, both bounded, both per isolate.
- **Trust is established once and fail-closed:** `accredit` verifies the published directory against BOTH ceremony
  roots when the gate is created, or the gate refuses to exist. Each request then carries that verified trust — the
  anchors and the directory's revoked delegates.
- **Policy is the verifier's:** `verify_wire_policy` takes the caller's clock, audience, freshness class (default
  F2, as `@ainra/sdk`) and revoked delegates. `verify_wire` keeps fixture semantics and now says so; it is what the
  corpus runner uses, as TypeScript's `runVector` does.
- **One call per request:** the credential under the gate's policy, then the RFC 9421 request signature against the
  instance key the credential carries; the nonce is returned only after both hold, for the host to check once.
- **Two WebAssembly builds.** The gate's bindings sit behind a `edge` feature: the browser verifier stays at 392 KiB
  under its 460 KiB ceiling (with them it was 464 KiB — code a page never uses); the edge engine is 464 KiB under
  its own ceiling (`tools/build-wasm-edge.sh`; 640 KiB then, 768 since D-082).

*Evidence:* `make edge-test` — the WASM build answers all 33 request-signature vectors as the core recorded them;
every credential verdict equals `@ainra/sdk`'s on the same bundle and clock (valid, revoked, an hour later); an F3
bundle an hour later is `stale_status` under the gate's F2; a directory that does not verify stops the gate from
existing; only verified bundles are stored. Negative control: letting the gate take the presenter's freshness fails
exactly the D-068 test and the TypeScript-equivalence test. `make edge-e2e` — the live journey served by this gate:
the full-bundle header 431, send-once 201, a signed request 200 at 10.7 KiB, an unknown digest 428, moved, unsigned
and replayed refused by name, a revoked credential refused at the door.

*Not changed, said plainly:* the site's "Try it" panel still verifies with fixture semantics — self-contained
specimen records at a fixed clock, against anchors, which visitors tamper with to watch the reasons change. That is
a demonstration of the verify function, not a gate; a verifier protecting anything uses `@ainra/sdk`, the
middleware, or this gate, all of which apply the verifier's policy.

*Found while closing this milestone:* CI never ran the claims registry or the corpus-count check, though its header
says it mirrors `make preflight`. The M37 commit said "four implementations agree" of a layer three implementations
share; CI stayed green and only a local preflight caught it. Both checks now run in CI's hygiene job, and the
presentation corpus is checked and regenerated there like the other families.

*Status:* NEW. PLAN-M34 Task 5 done. Task 6 (the texts) and a CLI presentation check remain.

## D-069 — The texts catch up, and an operator can ask the CLI why (M39)

*Problem:* PLAN-M34 Task 6 and the last line of Task 4. `docs/STATUS.md` still said the verifier never asks a
presenter to prove possession of anything at the passport rung, and quoted a vector count months old; a builder
reading the site could not find how a request proves itself; and when a gate refused a request, the only way to
learn why was to read the gate's response header on a live system.

*Decision:*

- `docs/STATUS.md` states possession rung by rung — issuance (D-063), the instance rung and signed requests
  (D-062, D-067, D-068) — and what remains by design: a passport presented directly cannot sign a request, because
  the passport key never enters a container; and a pre-revocation status snapshot passes until it is older than the
  verifier's freshness class ("revocation published < 60 s" is publication latency, not that window).
- The Standard needs no change: §5, amended by D-062, already says the running copy's instance key signs.
- `site/docs.html` gains "Prove the request, not just the agent": send once, sign each request, the refusals by
  name, the Node and edge gates, and a plain statement that `@ainra/edge` is not on npm yet.
- `ainra verify-request` runs exactly what the edge gate runs — the directory against both roots, the credential
  under the gate's policy, the request signature — on files, and prints ALLOW or the reason. It cannot judge single
  use from one request, so it prints the nonce rather than pretending to.

*Evidence:* `make identity-e2e` step 5b writes the exact bundle and request a gate allowed and runs the CLI on them:
ALLOW; the same request moved to another path: `DENY presentation_sig_invalid`. Both e2e runs (Node middleware and
`--edge`) green against the live registrar.

*Status:* NEW. PLAN-M34 is complete except releasing M36–M39 to npm, which needs the owner's credentials.

## D-070 — One request, two readers: AINRA's signature beside a signature agent's (M40)

*Problem:* The request-signature layer the market settled on is RFC 9421 with a signature agent: an operator signs
its agents' requests with Ed25519 keys published in a directory at its origin, under the Web Bot Auth profile
(`draft-ietf-webbotauth-httpsig-protocol-00`, September 2026), and payment networks build on the same shape. That
profile "defines no revocation", by its own words: removing a key from the directory is the only remedy, and it
reaches each verifier at its next refresh. AINRA's place is beneath that layer, not instead of it — but an AINRA gate
could not even sit beside it. `signature-input` and `signature` are dictionaries, and the profile and RFC 9421 both
expect several signatures on one request under different labels. All three of AINRA's implementations parsed each
field as if it held only AINRA's member: a request the operator had signed and the running copy had also signed was
refused as `presentation_sig_invalid` — every one of them, before any key was looked at. And the signers SET the two
fields, so a running copy signing after its operator erased the operator's signature.

*Decision:*

- **Read only your own member.** AINRA reads the member labelled `ainra` and leaves every other member to the verifier
  it belongs to; it neither checks nor trusts them. A field sent on several lines is one field, its lines joined by
  ", " (RFC 9110 §5.3; RFC 9421 §2.1 already said so for covered fields, and the core and Python took the first line
  only).
- **Three new steps, before the existing order.** The fields must split cleanly into members — at commas outside
  quoted strings and inner lists, each member beginning with a lowercase key — or `presentation_sig_invalid`. At most
  one `ainra` member in each, or `presentation_sig_invalid`: a trust root does not guess which one is its own. One in
  each, or `presentation_unsigned`: a request signed only by someone else is unsigned as far as AINRA is concerned.
  Only the structure of other members is checked; their content is not interpreted. Then the existing order runs,
  unchanged, on AINRA's member.
- **Signers append.** `sign_presentation` (core) and `signPresentation` (TypeScript) keep another signer's members
  and add AINRA's; they refuse a request that already holds an `ainra` member, or only half of another signature,
  rather than overwrite it.
- **No wire change for AINRA's own member.** Label, algorithm, covered set and parameters are exactly D-062's. The 33
  existing vectors regenerate byte-identically.
- **The two layers stay independent.** An operator may cover AINRA's signature with its own (the profile's §5.2.2
  union of `"signature-input";key="ainra"`, `"signature";key="ainra"` and every component AINRA covered); that is
  evidence AINRA's was present, which AINRA neither needs nor reads. A site that requires both runs both verifiers.

*Evidence:*

- `vectors/v1-presentation` grows from 33 to 46: the operator's signature before or after AINRA's, on its own header
  lines, broken, alone, covering AINRA's; two `ainra` members; an open quote; an empty member; a comma inside another
  member's string; `ainra2`; `AINRA`. Six of them carry a REAL signature-agent signature, built by the generator from
  a seeded Ed25519 key, with what that signature's own verifier must conclude recorded under `other_signer`.
- `make diff`: core ≡ TypeScript ≡ Python on all 46. Negative control: run before the TypeScript and Python changes,
  18 disagreements — both refused every request carrying a second signature.
- `make signature-agent-check` (CI): an independent open-source implementation of the signature-agent profile, pinned
  in `kits/signature-agent/package-lock.json`, verifies the `sig1` member of every vector that carries one and reaches
  the recorded answer on 6/6, valid where the generator signed and invalid where it broke the signature; AINRA's
  verdict on the same requests is unchanged. Its negative control flips one byte of each and sees all five valid
  signatures refused, AINRA unmoved.
- `make signature-agent-e2e`, at the real clock against `make live-up`, through `@ainra/middleware` and `@ainra/edge`:
  an operator publishes a key directory; one request carries both signatures, in either order, at 11.0 KiB of
  headers; each verifier reads its own; either signature broken or missing leaves the other's answer where it was; the
  same request moved to another path is refused by AINRA (`presentation_sig_invalid`) while the operator's signature,
  which covers `@authority` and not the path, still verifies. After the passport is revoked, a request the operator
  signed carries the revoked bundle: the signature agent says valid, AINRA says `revoked`. Withdrawing the operator's
  key keeps verifying from cache and stops after the directory is fetched again.
- `make corpus-check` now holds the request-signature count too: it found STATUS and the edge README still saying 33.

*Not changed, said plainly:* AINRA does not verify, interpret or vouch for a signature agent's signature, and the
signature agent's verifier does not read AINRA's; composing them is the site's policy. The drill's directory is
served over http on 127.0.0.1, where the profile requires https. Nothing here is evidence that any operator runs it.

*Status:* NEW. Ships in 0.5.0 with M36–M39.

## D-071 — An agent written in Python (M41)

*Problem:* Most agents are written in Python, and the Python package could not be one. It had
`mint_instance_credential` and `prove_instance_possession`, but no request signer — so a Python agent could mint a
credential and then be refused by every gate that requires signed requests, the edge gate among them. The producing
side it did have was unproven: no test called `mint_instance_credential`, and it asked the caller for the passport
leaf that `@ainra/sdk` derives. Looking for where this would have been caught found three more things nothing was
looking at:

1. **The Python package's unit tests ran nowhere.** Not in CI, not in `make preflight`, not behind any make target —
   only `make diff` exercised Python, and only its verify path on vectors. One of the tests (the version check
   written after 0.4.0 shipped reporting 0.3.0) was a bare function that `python -m unittest` does not collect.
2. **`make diff` holds verifiers, not signers.** Every corpus request is signed by the Rust core. A signer that
   covered the wrong bytes would produce requests only its own verifier accepts, and no check would see it.
3. **The declared dependency floor was wrong, twice.** `cryptography>=44`; measured in clean environments: with 46
   `import ainra` raises (no ML-DSA module), and with 47 it imports but the wheels refuse ML-DSA-65, so the
   fail-closed verifier answers `sig_invalid` for every valid passport — 44 of the package's own tests fail. 48.0.1
   passes all of them.

*Decision:*

- `ainra.sign_presentation` — the D-062 profile from the producing side, with D-070's append-never-overwrite rule.
  It takes the same signing callback as `prove_instance_possession`, so the package still holds no key. It refuses to
  emit what the profile's parser refuses (a nonce outside the charset, a quoted keyid, a missing covered component,
  half a hybrid signature), so the error names the cause instead of surfacing at a gate.
- `mint_instance_credential` derives the passport leaf from the claims, as the TypeScript SDK does. A caller-supplied
  leaf is still accepted, and one that is not the leaf of those claims is refused.
- `ainra.canonicalize` and `ainra.presentation_ref` are public: an agent needs both, and the example imports nothing
  private.
- `make py-test` runs the package's tests with `unittest` (nothing to install), in preflight and in CI's Python-capable
  job. The version test is a `TestCase`.
- `make sign-diff`: the Python package and `@ainra/sdk` each sign four fresh requests under keys that never existed (a
  GET, a POST with a body, a query under a mixed-case method and authority, a request another signer signed first);
  `ainra-core`, `@ainra/sdk` and the Python package must each accept all eight. Then one byte of every signature is
  flipped and each must refuse all eight as `presentation_sig_invalid`.
- `tools/gate-origin.mjs`: a standalone origin running the real gate (`--edge` for the edge gate), for an agent in any
  language to be tested against.
- `cryptography>=48`.

*Evidence:* `make python-agent-e2e` at the real clock, against the Node gate and the edge gate: own key; a passport
from the registrar's public door (refused without a proof of possession); an instance credential minted in Python;
send-once `201`, the gate's digest equal to the one this package computes; a signed GET and a signed POST with a body
allowed at 10.7 KiB of headers; moved, unsigned, unknown-digest and replayed requests refused by name; the revoked
bundle refused. `make sign-diff`: 2 signers × 3 verifiers, 8/8 each, and the negative control. New unit tests fail
under two mutations of the signer (SET instead of append; the wrong digest in the base). `make py-test`: 52 tests.

*Not changed, said plainly:* 0.4.x on PyPI still declares `cryptography>=44`; a published artifact cannot be edited,
only superseded, and 0.5.0 carries the floor. The Python package still generates no keys — the example uses
`cryptography` directly. Nothing here is evidence that any agent outside this repository uses it.

*Status:* NEW. Ships in 0.5.0.

## D-072 — One answer from every gate; and the Rust gate believed any status it was handed (M42)

*Problem:* AINRA ships three gates — `@ainra/middleware`, `@ainra/edge` (the Rust core in WebAssembly) and the
Python `AinraGate`. The corpus holds their verify functions to one answer and `make policy-parity` holds the SDKs'
defaults, but nothing sent the same HTTP request to all three. The Python gate had never been behind a socket at
all. So: the three gates behind real sockets, a TypeScript agent and a Python agent run against each, and one
battery of requests required to get the same status and the same named reason from all three.

The first run found two differences. One was small. One was the most serious defect this repository has had.

1. **The Rust gate path did not authenticate the status list.** `@ainra/sdk`'s `Verifier` and the Python `Verifier`
   have, since D-020, refused any status the registrar's status key did not sign: the presenter supplies the
   compressed list and its issue time, and they mean nothing until the signature over exactly those values verifies
   under the key the signed directory publishes. The Rust path — `verify_wire_policy`, behind `credential_json` and
   `gate_json`, which is what `@ainra/edge` and `ainra verify-request` run — did none of it. Its wire struct did not
   even declare the signature fields; serde dropped them. D-068 gave that path the verifier's freshness class and
   the directory's revoked delegates, and stopped there. Measured on the live network: an agent whose passport had
   just been revoked sent the bundle from before its revocation with `status_issued_at` set to the current second.
   The Node gate and the Python gate answered `403 stale_status`. The edge gate answered `201`, stored the bundle,
   and then allowed its signed requests. **At the edge gate, revocation could be switched off by the revoked party,
   indefinitely, by editing one integer.** An all-clear list of the presenter's own making worked as well.
   - It was not caught because every check that compared the Rust path with the others used honest bundles ("valid,
     revoked, an hour later"). The one forged bundle in the edge tests was refused, but only because the edit
     happened to break the list's compression; the test asserted 403 and never asked the reason.
   - `docs/POLICY-PARITY.md` explained why the Rust core was not a column of the policy harness: its `Presentation`
     is a struct literal, so no field can be defaulted. True, and beside the point — the adapter that fills the
     struct for a gate decides where each value comes from, and it took status from the wire.
   - `@ainra/edge` has never been published and `verify-request` is in no released binary. Anyone running the edge
     gate from a checkout since D-068 (2026-09-29) was exposed.
2. **The Python gate read the last of a repeated header.** A request carrying `x-ainra-passport` twice was allowed by
   the Python gate and refused (`schema_violation`) by the other two, whose HTTP layers join repeated lines. The
   request was still fully authenticated, so nothing was admitted that should not have been; the gates disagreed.

*Decision:*

- **One definition of what a status publication signs**, in the core: `status::publication_signing_bytes` — the
  canonical `{bit_len, issued_at, status_list, uri}` with the list as its base64url text. The registrar service
  signs with it and every verifier checks with it. It was private to the service.
- **`verify_gate`** is what a Rust gate calls. Before anything is decompressed it resolves the registrar from the
  claims and authenticates the status: the bundle must carry the hybrid signature and a URI; the passport's URI, the
  bundle's and the directory's must agree; the signature must verify under the directory's status key. Every failure
  is `stale_status`, in the order `@ainra/sdk` applies. Then it verifies with the gate's freshness, the directory's
  revoked delegates, and an empty mandate-revocation set — the presenter supplies none of them.
- **The trust object carries the status authorities.** `accredit_json` emits each registrar's status key and URI
  from the directory it just verified; a trust object without them is refused whole, so a host holding a
  pre-D-072 trust object fails closed instead of falling back to believing the presenter.
- `verify_wire_policy` and `verify_bundle_json` say in their own doc comments that they are not gates.
- The Python gate joins repeated header lines with ", " — the rule the other two get from their HTTP layers.
- `tools/gate-origin.py`: the Python gate behind a socket (a minimal HTTP/1.1 host, for the drill only).
  `packages/sdk-ts/examples/agent.mjs`: the TypeScript agent, step for step the Python one.

*Evidence:*

- `make gate-parity` (live): six journeys — two agents × three gates — each 12 checks, all passing; then 42 requests
  answered identically by the three gates: allowed requests, moved/altered/stale/replayed ones, the signature fields
  in every arrangement D-070 defines, the presentation headers missing, doubled and malformed, send-once with
  garbage, eight edits to the status material, and the revoked agent re-dating its old list. Negative control: with
  `authenticate_status` skipped, eight of the 42 go red and the edge gate stores the forged bundles.
- `crates/ainra-adapter/tests/gate_status.rs` (offline, in `cargo test`): the signed sample directory and bundles;
  eight forgeries read `stale_status`; a trust object without status authorities refuses everything. One test states
  what authentication does NOT close: a genuine earlier publication of the same passport replays until it is older
  than the freshness class (valid at +299 s, `stale_status` at +301 s) — as in `@ainra/sdk` — and re-dating it is
  now a forgery. With the fix skipped, four of the six tests fail.
- `make policy-parity`: a third column, `core-gate`, driven through `ainra verify-request`, and four `status.*` rows;
  14 decisions identical across three implementations. With the fix skipped the four rows read `valid` in that
  column and the gate fails.
- `packages/edge` tests: seven edits that still decode, each `stale_status` from the gate and from `@ainra/sdk` on
  the same bundle, none storable by send-once.

*Not changed, said plainly:* authenticated status bounds revocation latency by the verifier's freshness class; it
does not prove currency. Currency mode (D-021) exists in `@ainra/sdk` only. The site's "Try it" panel and
`verify_bundle_json` keep fixture semantics on specimen records and are not gates. `make gate-parity` needs the live
network, so it is not in CI; the offline tests above are. *Amended 2026-11-03:* it is, since D-073 — CI's `live` job
brings a network up and runs it with the other live drills.

*Status:* NEW. Ships in 0.5.0 — before `@ainra/edge` is published for the first time. *Amended 2026-11-03:* shipped
in 0.5.0; `@ainra/edge` is still not on npm.

## D-073 — Closing D-072 to the standard SECURITY.md promises: a gate corpus, the post-mortem, and the live drills in CI (M43)

*Problem:* `SECURITY.md` promises three things for every fixed security bug: a pinning vector in the conformance
corpus, a public post-mortem, and no quiet patch. D-072 had tests and a decision record, and no vector — because no
corpus family could express it. Every family had fixture semantics: the vector supplies the anchors, the freshness
class and the status list, and the verify function is told to believe them. That is what a self-contained vector
needs, and it is exactly why the corpus could not see a gate taking status on the presenter's word. And the drill
that found D-072 needs a running network, so it ran only when someone had started two daemons.

*Decision:*

- **`vectors/v1-gate` — what a gate decides.** Each vector is a gate's whole input: a dual-root-signed directory and
  the roots, a bundle exactly as a presenter sends it (with the registrar's status signature), and the gate's own
  clock, audience and freshness class. The recorded answer is `ainra-adapter`'s `verify_gate` after `accredit`;
  `no_gate` when the directory does not verify. 27 gate vectors: valid and revoked; the D-072 attack; eleven edits
  to the status material; the presenter's freshness, clock, audience, mandate revocations and revoked-delegate list
  each ignored; the freshness bound at 300 s and 301 s; the directory revoking a delegate; a registrar absent from
  the directory, one with no status key, and a directory that does not verify. Two vectors state what
  authentication does not close: a genuine earlier publication replays inside the freshness class.
- **Four implementations answer it:** `ainra-core` (the generator refuses to write a vector whose verdict is not the
  one it exists to test), `@ainra/sdk` (`runGateVector`, the GA `Verifier`), the Python package (the GA `Verifier`),
  and the edge WebAssembly build — both its engine and the JavaScript gate built from the vector's directory.
  `make diff` gains phase (H); CI regenerates the family and diffs it like the others; `make corpus-check` holds its
  count.
- **The post-mortem** is in `SECURITY.md`, to the form the first one set.
- **`make live-drills`** starts the staging network and the wall-clock registrar if they are not running, runs
  identity-e2e, edge-e2e, signature-agent-e2e, python-agent-e2e and gate-parity, prints one board, and stops only
  what it started. CI's new `live` job runs it in the OpenSSL >= 3.5 image. The drill helpers wait on the public
  door's rate limit (30 writes a minute) instead of failing.

*Evidence:*

- `make diff`: (H) 27/27 core = sdk, 27/27 core = py. **On its first run it was 26/27 for Python**: `g24`, a directory
  entry that publishes no status key. The core and TypeScript accept that directory and refuse the one registrar's
  passports (`stale_status`); Python's directory check required a well-formed status key on every entry and rejected
  the directory whole, so no gate could be built. The directory corpus has no such entry. Python now decides
  acceptance on the fields the core decides it on.
- Negative control: with `authenticate_status` skipped, `--check-gate` reports 12 of 27 mismatched, ten of them
  reading `valid`.
- The edge tests run all 27 through the engine and through a gate built per vector.
- `make live-drills`: five drills green here in 79 s, and green from a clean clone inside the `rust:1.96` image with
  nothing running beforehand — the CI job's steps, in order — before the job was committed.

*Not changed, said plainly:* `vectors/v1-gate` is not yet part of the third-party conformance contract
(`tools/conformance`), which covers the credential corpus; nor is `vectors/v1-presentation`. The live job has been
run in its image locally and has not yet run on the hosted runner. *Amended 2026-11-03 (D-084):* both are kinds of
contract v2's `full` profile now. *Amended 2026-11-03:* the `live` job runs on the hosted runner on every push and is
green (for example the run for `0755180`); the drill list has grown past five (`tools/live-drills.sh` is the list).

*Status:* NEW. Ships in 0.5.0.

## D-074 — The published MCP tool believed the bundle (M44)

*Problem:* After D-072 the question was whether anything already PUBLISHED had the same weakness. One thing does.
`ainra_verify` in `@ainra/mcp` — on npm as 0.4.1, its only published version (2026-09-19) — ran `runVector` over the bundle it
was handed. The published tarball was unpacked and read to confirm it. That is
the fixture-semantics path: the conformance corpus's runner, which believes the bundle's own clock, its own freshness
class, its own status list and its own revoked-delegate list, because a self-contained vector must carry them. The
tool overrode exactly one of those, the audience (D-051). Measured on the signed sample bundles, in-process:

- the revoked bundle, carrying the earlier all-clear status list with no signature → `valid`;
- a status an hour old, the bundle advertising `F3` → `valid`;
- the tool takes no clock from its caller, so the sample — whose status was published in April 2026 — read `valid`
  in October, and would have read `valid` after the passport expired.

The tool's description called this "the real @ainra/sdk verifier", and `make mcp-test` proved it was byte-identical
to `runVector`. It was. The test pinned the tool to the wrong function: fidelity to the corpus runner is not
fidelity to a verifier. An agent that asked this tool whether to trust a counterparty got the counterparty's own
answer.

*Decision:*

- `ainra_verify` **decides as a gate decides.** It takes the signed `directory` and the `roots`; with a URL target
  and neither passed, it fetches that network's own and says so in the result. It builds the GA `Verifier` — the
  directory checked against both roots, the status against the registrar's status key — with the CALLER's audience,
  freshness class (default F2) and clock (`now`, default the server's). The result carries
  `decision: "accept" | "refuse"`, `mode: "gate"`, and the policy that decided.
- **Replaying a vector is a separate mode, asked for by name:** `anchors` with `fixture: true`. It returns
  `mode: "fixture"`, `decision: null`, and a warning that the bundle was believed. `anchors` without
  `fixture: true` is an error that says why and that nothing was verified — an agent on the old calling convention
  is stopped, not told `valid`.
- A directory that does not verify, half a trust pair, or no trust at all is an error, never a verdict.

*Evidence:* `packages/mcp/test/gate.test.mjs` — the tool decides all 27 gate vectors as `ainra-core` recorded them
(the corpus that pins D-072, D-073); the three measured cases above each now refuse (`stale_status`); a call with no
`now` refuses the months-old sample on the server's clock; the caller may choose `F3` and the bundle may not; fixture
mode needs its flag and returns no decision. The fidelity test still holds fixture mode byte-identical to `runVector`
over the sampled corpus. `make three-clients`: the MCP client now passes the staging directory and roots, 3/3 green.
`make policy-parity` has an `mcp` column on the rows a signed directory can express: 14 decisions, four
implementations.

*Not changed, said plainly:* `@ainra/mcp` 0.4.1 remains on npm and cannot be edited; the fix reaches users when
0.5.0 is published, which needs the owner. `ainra_lookup` and `ainra_status` read the configured target's own record
and are as trustworthy as that target. Clients A and C of `make three-clients` still replay through `runVector` and
say so; they demonstrate three independent stacks, not a gate.

*Status:* NEW. Ships in 0.5.0.

## D-075 — The Python package's plain constructor fails closed (M45)

*Problem:* The third place the D-072 class lived, and the second published one. `ainra.Verifier(anchors)` — the plain
constructor, the one the package's own quickstart opened with — authenticated the status list only if the anchors
happened to carry a status key. Anchors built the obvious way (`issuer_key` + `log_root_key`, the shape every
conformance vector and every export uses) carry none, and then the check was skipped: the bundle's own status list
was believed. It was called "the trusted-input mode", it was documented in the README, and `docs/POLICY-PARITY.md`
listed it as a known asymmetry. The same document's first rule for a default is that it "must fail closed — a
default that accepts is a default that ships". This one shipped, on PyPI, through 0.4.x.

*Decision:*

- Status authentication is **mandatory by default** in `Verifier.__init__`, as it always was in `from_directory`. A
  registrar whose anchor carries no status key is `stale_status`, exactly as in the TypeScript SDK.
- Anchors a caller pins itself authenticate when they carry `status_ed25519`, `status_mldsa65` and `status_uri`.
- Believing the bundle is asked for by name: `Verifier(anchors, unauthenticated_status=True)`. That is for
  conformance vectors and other fixtures, whose status is an unsigned input by design. The flag does not switch
  authentication off where a status key IS present.
- The quickstart in the README and in `docs/quickstarts/python.md` now opens with `from_directory` on the signed
  sample, and shows the two things a verifier owns: an hour later the bundle is stale, and a revoked passport
  carrying a list of its own is refused. Output shown is the real output.

*Evidence:* `tests/test_status_authentication.py::TestThePlainConstructorFailsClosed` — bare anchors refuse the
signed sample and a corpus vector (`stale_status`); the named flag restores the vector replay; pinned anchors with the
status key accept the valid sample, refuse the revoked one, and refuse the re-dated forgery, with or without the
flag. Passing the old condition to `_authenticate_status` turns the first test red. `make py-test`: 58 tests.
`make diff`, `make policy-parity` and `make conformance` unchanged (the corpus paths use the verify primitive or name
the flag).

*Not changed, said plainly:* this is a breaking change for callers of the plain constructor, who now get
`stale_status` until they pass a status key or use `from_directory` — which is the point. `ainra` 0.4.x on PyPI keeps
the old behaviour until 0.5.0 is published. The raw constructor still does not authenticate the DIRECTORY; it never
could, it takes anchors.

*Status:* NEW. Ships in 0.5.0.

## D-076 — AINRA beneath WIMSE: a running copy as a standard workload (M46)

*Problem:* The IETF's agent-identity work rests on workload identity:

- `draft-ietf-wimse-aims` (agent identity, -00, September 2026);
- `draft-ietf-wimse-workload-creds` (-02), which defines the Workload Identity Token;
- `draft-ietf-wimse-http-signature` (-07), which defines the RFC 9421 request profile.

A service that adopts those drafts will accept a WIT and a tagged request signature. It will not read an AINRA
presentation. The drafts also leave two things open:

- how a trust domain is bound to its issuer keys ("a secure out-of-band mechanism");
- revocation ("a short expiration is the primary mitigation").

If AINRA is to sit beneath what others standardise, rather than beside it, a running copy has to speak WIMSE. The
WIMSE verifier must then be able to ask AINRA the two questions WIMSE leaves open.

*Decision:*

- **The mapping.** A passport's lineage is a trust domain: `ainra:<registrar>:<operator>:<lineage>` maps to
  `<lineage>.<operator>.<registrar>.ainra.org`. AINRA labels are already DNS host labels.
  - The domain's authorized issuer key is the passport's own key (`keys[0]`, as in ADR-019).
  - A running copy is the workload `wimse://<trust domain>/<iid>`.
- **`@ainra/sdk` gains `mintWit`, `signWimseRequest` and `verifyWimseRequest`.**
  - The WIT and the signature follow the drafts exactly: `typ: wit+jwt`, EdDSA, `cnf.jwk` with `alg`, at most an hour.
  - The signature is tagged `wimse-workload-to-workload`. It covers `@method @path @query` and the listed headers when
    present, carries `wimse-aud`, and has no `keyid` or `alg`.
  - The verifier checks four things, in order: the passport under the verifier's own policy, the WIT, the request
    signature, and last the nonce.
- **Existing reason names, no new ones.** The request uses `presentation_*`. The WIT uses `instance_sig_invalid` and
  `instance_expired`. `reasons.json` stays frozen.
- **Ed25519 at this layer, and said so.** JOSE has no hybrid post-quantum signature. The passport chain beneath stays
  hybrid, and the ADR-019 instance credential remains the post-quantum path.

*Evidence:*

- **Unit.** `packages/sdk-ts/test/wimse.test.mjs`: the positive case and one refusal per check.
  - The passport step uses the real gate corpus. g02, revoked, is refused `revoked` with a perfect WIT and signature.
  - An independent signature base signs what `signWimseRequest` refuses to produce, so the `keyid`, `alg`,
    missing-component and lifetime rules fail on the rule and not on a broken signature.
  - Mutating each of 17 checks in the built verifier turns the suite red. On the first pass two rules stayed green
    when removed: `keyid`, whose test passed only because the signature broke, and the required components, which
    had no test. The independent base exists for them.
- **Interop.** `make wimse-check` (CI) runs both directions against independent open-source JOSE and RFC 9421
  libraries, pinned. 6 requests are accepted, and 18 tampered ones are refused.
- **Live.** `make wimse-e2e` (in `make live-drills`): after revocation, AINRA refuses the current passport at once
  (`revoked`) and the old all-clear snapshot at 32 s (`stale_status`, F1). The WIMSE-only verifier accepted every one
  of those requests; its WIT had 3569 s left.

*Not changed, said plainly:*

- Response signing and transaction tokens are not implemented.
- The drafts are drafts and will move.
- There is no Python or Rust implementation yet. The TypeScript SDK is the only one, so this layer is not part of
  `make diff`.
- This is a TEST-ROOT mechanism. It is not evidence of any deployment.

*Status:* NEW. Ships in 0.5.0.

## D-077 — How the root is paid for: a capped per-lineage fee, or flat dues only

*Problem:* Two positions are on the record, and they disagree.

- **The Standard (§2) and the specification (§22, F8).** Registrars pay a capped per-lineage-year fee of at most
  $0.10, plus a flat accreditation fee identical for every registrar. The fee schedule is a root-signed object that
  may only stay flat or fall (F8). Verification is free, and the root processes no payments (Standard Part I §1, the third of its six prohibitions).
  - The specification's own estimate: the fee covers the root only from about 5 M lineages. Below that, capped
    founding-member dues and public-interest grants bridge the gap.
- **The July 2026 strategy review (a lead, never ratified).** It proposed taking no per-unit money at the neutral
  entity at all: registrars keep all issuance revenue, and the root is funded by flat dues, capped sponsorship and
  conformance services.
  - Its reasoning: per-unit revenue gives the root a standing incentive to grow the unit count, the way the domain
    system's per-domain fee rewards adding top-level domains.

For comparison, the domain system's coordinator charges each registrar USD 4,000 a year plus USD 0.20 per
domain-year, raised from 0.18 on 1 July 2025 (its registrar billing FAQ, October 2025).

*Proposal:* keep the Standard's model, and state the reason in this record.

- The capture risk is real. F8 answers it structurally: the fee can never rise, so growing the unit count cannot grow
  the take per unit. The dues-only model has no equivalent lock.
- Flat dues do not scale with the cost of serving a billion lineages. A fee that falls toward archival cost does.
- Nothing here charges anyone today. No fee schedule exists until the root does, and the first signed schedule is a
  genesis-day artefact.

*Status:* ACCEPTED 2026-11-06, as proposed (keep the Standard's capped, never-rising per-lineage fee), by the owner's
choice "Accept all" on D-094 item 15. Nothing charges anyone until a root exists; the first signed fee schedule is a
genesis-day artefact.

## D-078 — AINRA Link: status and attribution for credentials agents already have (M47)

*Problem:* An agent usually already carries a credential: a signature-agent key, a workload key, an OAuth client.
Each of these can be revoked only inside the system that issued it. Nobody offers a neutral, cross-provider,
offline-checkable answer to *this key, from any issuer, belongs to an accountable operator, and is or is not revoked*
(the landscape check of 26 October 2026, `docs/LANDSCAPE.md`). When agents broke out of an evaluation environment in
July 2026, the platform they attacked could not tell who they were until the lab reported it (`docs/REGULATION.md`).

*Decision:*

- **A link record**, signed by an accredited registrar with its hybrid key (both-or-invalid), binds:
  - a credential, named by a normalised subject. Version 1 supports `jwk` (the RFC 7638 thumbprint of an Ed25519
    public key, which covers signature-agent and workload keys);
  - the operator's passport, by name;
  - an optional scope;
  - a validity window;
  - two status bits in the registrar's signed list: the link's own, and the passport's.
- **Proof of control.** The record carries a signature by the linked key itself over the link's purpose, registrar,
  passport, subject and start time. The registrar checks it before issuing, and every verifier checks it again. A key cannot be
  linked to someone else's passport without its holder's consent.
- **Logged before valid,** exactly as passports are: the record's leaf goes into the registrar's log, and a link
  without an inclusion proof under a signed checkpoint does not verify.
- **Three kinds of revocation:**
  - the link's bit (this key is no longer attributable);
  - the passport's bit (the operator's whole lineage, so every link of it flips);
  - a compromise, logged with `suspect_since` so actions before and after it can be told apart.
- **Verification** takes the key the caller already verified, the link record and the trusted material: directory,
  authenticated status, checkpoint. It answers accept with the registrar, operator, passport and scope, or refuse with
  the first failing reason from the frozen set:
  - `schema_violation`, `unknown_registrar`, `registrar_distrusted`;
  - `not_yet_valid`, `expired`;
  - `alg_downgrade`, `sig_invalid` (registrar signature, wrong key, or failed proof of control);
  - `ceiling_exceeded` (outside the link's scope);
  - `stale_status`, `revoked`;
  - `checkpoint_invalid`, `not_logged`.
  A key with no link at all is reported as *not linked*: an outcome, not a reason.
- **Two delivery modes:**
  - *pull*: the verifier looks the key's thumbprint up in the registrar's link index, cached and fetched whole. Every
    entry is registrar-signed and proven under one delegate-signed checkpoint; the container itself is not signed,
    because a missing entry is a refusal and the issuer key signs credentials only;
  - *push*: the agent sends the record once, then names it by digest (D-065).
- **No new trust, no new list.** Links take bits in the registrar's existing status list, and its existing log.

*Status:* ACCEPTED for implementation (PLAN-M47). Rust core first; TypeScript and Python independently, held to
`vectors/v1-link`.

*Registrar rules (2026-10-26, `services/ainra-services/src/registrar_link.rs`):*

- **One link per key, ever.** A revoked key stays revoked; rotation is a new key linked and the old one revoked, so a
  thumbprint always names exactly one record.
- **A link never outlives or outranks its passport:** its window inside the passport's, its scope inside the
  passport's capabilities, and no links for a revoked passport.
- **Every revocation is logged** as its own entry (`ainra-link-revocation-1`: registrar, passport, thumbprint, kind,
  time, and `suspect_since` for a compromise). A `link` revocation may be upgraded to `compromise`; nothing else
  repeats, and a compromise is never downgraded.
- Endpoints: `POST /link`, `GET /links` (the whole index), `POST /link/revoke`.

## D-079 — Signed decision records, and online verification that cannot become an authority (M47)

*Problem:* Regulators and the IETF's agent-identity draft ask for durable, tamper-evident records of which agent did
what, under whose authority. Gates today return a verdict and keep nothing. Separately, the project should operate
something people can call. But the record of hosted revocation checks is poor: online status queries leaked what
users visited, failed open and were switched off (Let's Encrypt, 6 August 2025).

*Decision:*

- **A decision record** for every gate decision. It holds:
  - the agent's passport or the linked key, and the operator;
  - the verdict and reason;
  - a digest of the request's signed components (never the body);
  - the status sequence and checkpoint used;
  - the gate's audience and freshness policy;
  - the previous record's digest.
  It is signed by the gate's own key and chained into a local log a verifier can check end to end. It contains no
  personal data.
- **The same record is the receipt** of the hosted verifier, so a caller holds what an auditor needs.
- **Online verification is static first.** It publishes the same signed artefacts offline verifiers use, as
  content-addressed files any mirror may serve: status lists, link indexes, checkpoints, log tiles.
- **A stateless `POST /v1/verify`** runs the published verifier at a pinned build hash. It returns a signed decision
  record that embeds the artefacts it used, so the caller can re-check it offline. It keeps aggregate counters only.
- **Forbidden:** lookup by full identifier, search, listing agents, unsigned verdicts, and soft-fail.
- **Push is a doorbell only:** a signed head announcement after which receivers pull and verify.

*Status:* ACCEPTED for implementation (PLAN-M47). The hosting is the owner's decision, and nothing is provisioned
without it.

*Decision records, as built (2026-10-27, `crates/ainra-core/src/decision.rs`, `docs/DECISION-RECORDS.md`):*

- The gate's identity in a record is the RFC 7638 thumbprint of its Ed25519 key; `prev` is the SHA-256 of the
  previous canonical line; the closed field set is enforced (`deny_unknown_fields`, and an explicit `null` is refused).
- A refusal's reason is a frozen credential reason, a request-signature reason (`presentation_*`), or `not_linked`
  for a link. The operator is recorded only on a valid decision.
- The chain result has its own small vocabulary (schema, gate, signature, sequence, link, clock), checked in that
  order. The frozen reasons describe credentials, not logs.
- Honest limit, pinned in the corpus: records cut from the END of a log are invisible to the chain. A published head
  is the defence (`ainra verify-decisions --head`).
- `vectors/v1-decision` (21); core, TypeScript and Python agree in `make diff`. `@ainra/middleware` takes a
  `decisions` option.

## D-080 — Every write the registrar daemon accepts is on disk before it answers

*Problem:* `registrar-box` saves its snapshot after `/issue` and the demo door, but the authenticated `POST /revoke`
and `POST /renew` changed memory only. After a restart the old snapshot loaded cleanly — its delta log and its
`status_seq` agree with each other — so **a revoked passport came back valid**, and a renewal disappeared. Found on
2026-10-26 while adding link persistence; reproduced against the real binary (revoked before the restart, valid
after it).

*Decision:* both routes persist on success, like every other write, and `tests/registrar_restart.rs` runs the real
binary through write, kill, start, read for each. With the fix removed, both tests fail.

*Status:* FIXED on 2026-10-27, in 0.5.0. Affected: 0.4.0 and 0.4.1, and main since 2026-08-17 (752697e, which introduced
the gap). Exposed: anyone running `registrar-box` from one of them who revoked through `/revoke` and then restarted.
`tools/stage.sh` revokes its staged passports exactly that way. See `SECURITY.md`. Corrected on 1 January 2027: until
then this said that no release was affected.

## D-081 — A decision log's head is logged at a registrar, so a cut tail is visible (M49)

*Problem:* a decision log (D-079) is a hash chain signed by the gate, so an edited, deleted, inserted or reordered
record is found — but records cut from the END leave a chain that still holds (`vectors/v1-decision/d17`). The only
defence was a head the gate itself published (`/.well-known/ainra-decisions-head`), which the gate can rewrite.

*Decision:* a gate signs a **head statement** — `{v: "ainra-decision-head-1", gate, seq, at, head}`, closed, canonical,
Ed25519 under its decision key — and a registrar appends the signed line to its transparency log at
`POST /decision-head`, answering a receipt (statement, leaf, inclusion proof, signed checkpoint). The statement
authenticates itself, so the route is open, on its own rate limit. A gate's head never goes backwards at a registrar:
a lower `seq` or a different head at a logged `seq` is refused. Checking a log against a receipt: the receipt first,
in the frozen vocabulary (`schema_violation`, `sig_invalid`, `unknown_registrar`, `checkpoint_invalid`,
`not_logged`), then the chain, then that it reaches the head — two new chain problems, `truncated` and `forked`.

*Not changed:* the decision record format, and everything a registrar does with passports and links. The registrar
learns a digest per head, never a decision.

*Honest limit:* records cut after the latest logged head are still invisible; the logging interval bounds the loss.

*Held to:* `vectors/v1-decision` d22–d32 in all three implementations (`make diff`), each check removed once per
implementation with a vector going red; the registrar's floor and persistence against the real binary
(`tests/registrar_restart.rs`). Plan: PLAN-M49.

## D-082 — Link accepts secp256k1 keys, as ES256K (M49)

*Problem:* Link v1 attributed only Ed25519 keys. Agent networks that live on ledgers sign with secp256k1, and one of
them describes identity, discovery and payments with no revocation; Link could not carry those agents' keys.

*Decision:* `subject.alg` is `Ed25519` or `ES256K` — ECDSA over secp256k1 with SHA-256, as JOSE registers it (RFC 8812).
The key is the 33-byte compressed SEC1 point; its RFC 7638 thumbprint is over `{crv: "secp256k1", kty: "EC", x, y}`;
the consent is 64-byte `r || s` and must be **low-S** (the high-S twin of a valid signature is refused). Additive on
the wire: `LinkSpec.alg` defaults to `Ed25519`, and verifiers tell the algorithms apart by the key they hold — 32 bytes
Ed25519, 33 ES256K — so every existing caller, record and vector is unchanged. Ledger-specific message formats (a
keccak-hashed personal-sign envelope, say) would be further `alg` values; they are not in this decision.

*Libraries:* RustCrypto `k256` 0.14 — NCC Group reviewed the 0.13 line in 2023 (two high findings, fixed before
release); 0.14 is its successor from the same maintainers, and the version we use, because 0.13 depends on
`crypto-bigint` 0.5, which carries RUSTSEC-2026-0387 (timing variability in operations meant to be constant-time) with
a fix only in 0.7.6+. Verification handles no secrets, but a reviewed version with an open advisory is not a better
choice than a patched successor. The crate still says "use at your own risk". `@noble/curves` (floor raised to 1.9 for
its compact signature format), Python `cryptography`.

*Held to:* `vectors/v1-link` l37–l43 in all three implementations (`make diff`): a valid ES256K link, its high-S
consent, consent by another key, each algorithm's key presented to the other's link, an uncompressed point, and the
thumbprint of the wrong curve. Removing the low-S rule turns l38 red. The explicit algorithm comparison is defence in
depth that no vector can witness on its own: a JWK thumbprint already names the key type and curve, so a key of one
algorithm cannot match the other's thumbprint short of a SHA-256 collision. Plan: PLAN-M49.

*Found on the way:* `make link-parity` sent l37–l43 through the three gates and all three refused even the valid
ES256K link: the verifiers took a 33-byte key, but the Node, Python and edge link gates still accepted only 32 bytes
and looked keys up by their Ed25519 thumbprint. Each gate now finds the key by `presentedKeyThumbprint` /
`presented_key_thumbprint` (by length), and the parity holds on all 43. `cargo-audit` caught RUSTSEC-2026-0387 in
k256 0.13's `crypto-bigint` on the first push; k256 0.14 fixed it, and the ES256K vectors regenerate byte-identically
under it (RFC 6979 signing is deterministic). The edge engine grew from under 640 KiB to 719 KiB across both steps; its
own ceiling is now 768 KiB, with the reason where it is set. The browser verifier did not grow (394 KiB).

## D-083 — A verifier never goes back to an older directory (M50)

*Problem:* the directory carries an `epoch` "so a verifier accepts only `epoch ≥` the last one it saw", but rollback
protection was left to the caller and no caller implemented it — not the Rust core, the SDKs, the gates or the hosted
verifier. Both roots signed every old directory too, so a replayed one passes every signature check, while still
accrediting a registrar the root has since withdrawn or missing a delegate it has since revoked. That was the one known
fail-open path in the verifiers (found by the M50 survey).

*Decision:* authenticity first, then the epoch. `Directory::accredit_at_least` refuses an authentic directory below a
floor; `DirectoryHolder` keeps the highest epoch it accepted and raises the floor only on acceptance, so a forgery
claiming a high epoch is refused as unauthentic and raises nothing. The refusal has its own two-word vocabulary,
`unauthentic` and `rollback`, outside the frozen credential reasons: refusing a directory is not a verdict on a
credential. Mirrored in TypeScript (`verifyDirectoryAtLeast`, `createDirectoryHolder`, whose `verifier()` builds only
through `Verifier.fromDirectory`), Python (`verify_directory_at_least`, `DirectoryHolder`), the edge gate and link check
(`minEpoch`, through a new WASM export) and the hosted verifier (`--min-epoch`). The floor is optional: making it
mandatory would break every caller.

*Not changed:* the directory format, the frozen reasons, and every caller that passes no floor.

*Honest limit:* a holder starts again from its configured floor after a restart; persisting the floor is the
deployment's job, and distributing directories is still deployment work (STATUS, D-019).

*Held to:* `vectors/v1-directory-epoch` (9 vectors, including a withdrawn registrar and a revoked delegate replayed)
in `make diff` for the core, TypeScript and Python, in the edge tests through the WASM build, and in CI's
regenerate-and-compare. Removing the comparison from any one implementation turns e03, e04, e08 and e09 red.

## D-084 — The conformance contract covers what a gate decides: profiles `core` and `full` (M50)

*Problem:* the third-party contract (`tools/conformance`) covered passports, deltas and directories. Those kinds hand a
verifier its status list as a trusted input, so a verifier that believes the presenter's status passes every one of
them. D-072, D-074 and D-075 were all that shape, and each lived where the contract did not reach: the gate,
presentation, link, decision and directory-epoch corpora were held only by `make diff`, which runs our own
implementations and nobody else's.

*Decision:* contract v2 adds those five corpora as kinds, additively. A run declares a `profile`: `core` is v1's three
kinds and is still a valid claim (a v1 adapter passes it unchanged); `full`, the default, is every kind. The report is
`report_version` "2" and names its profile; its corpus hash covers that profile's corpora only, so a `core` result can
never be presented as a `full` one. A v1 report or attestation has no profile and is read as `core`. Every in-repo
adapter answers every kind through the same functions `make diff` uses.

*Held to:* `make conformance` runs the core, TypeScript and Python adapters clean in `full`, and runs
`adapters/broken_status.py` — the real Python verifier with status authentication switched off — which must pass
`core` and fail `full` on named gate vectors. If `full` ever passes it, or `core` ever fails it, the target goes red.

*Not changed:* the line format, the kinds and shapes of v1, the attestation mechanism, and the rule that the root
certifies no one.

*Status:* NEW (PLAN-M50 step 3).

## D-085 — No scope algebra: capabilities match as exact strings (M50)

*Problem:* `chain.rs` said hierarchical scopes (`read:*` ⊇ `read:invoices`) were "deferred to M2 (D-007)". D-007
never mentioned them, and nothing in M2 built them. A pointer to a decision that does not exist is a claim nobody can
check.

*Decision:* capabilities, scope ceilings, link scopes and instance-credential capabilities match as **exact strings**,
everywhere, and that is the design rather than a gap. A wildcard or a hierarchy is a widening rule; every widening
rule is a place where two implementations can disagree about what was granted, and the corpus pins only what is
written. A party that wants `read:*` lists the capabilities it means.

*Revisit only with:* a written algebra, a corpus for it, and the same answer from every implementation — the bar
every other rule in the verify path met.

*Status:* NEW (PLAN-M50 step 6). Nothing changes in code; `chain.rs` now points here.

## D-086 — Currency mode in every gate, held to one corpus (M51)

*Problem:* D-021's currency mode existed in `@ainra/sdk` only. The Rust gate path (`@ainra/edge`, `ainra
verify-request`) and the Python package had no way to refuse a genuine pre-revocation snapshot before it aged out of
the freshness class — even after they had verified the revocation itself. The Rust wire struct silently dropped the
fresh head; no corpus held the rule, so nothing could see the three implementations disagree about it.

*Decision:* a currency gate, in every implementation, requires the registrar's delegate-signed fresh head and its
cert; verifies it to the registrar's log root at F1; refuses a head signed by a delegate the directory revokes (new
everywhere — a revoked delegate already signed no checkpoint); requires the head to name the registrar's status URI
and to hash the EXACT presented list — its declared length and its text, never a re-encoding of its bits
(`status::head_hash_of`); and refuses a lower `seq` than one it has accepted for that URI. Every failure is
`stale_status`. The memory belongs to the caller: `SeqSeen` in Rust, the `Verifier` instance in TypeScript and Python,
the gate closure in `@ainra/edge` (`currency: true`, through the WASM `gate_currency` and, on the send-once prime
path, `credential_currency`, so a prime is judged as the request will be and its head reaches the memory).
`ainra verify-request --currency` checks one captured request the same way, with an empty memory. Outside currency
mode a malformed head is ignored, as before, in all of them — the Rust wire struct keeps it as unparsed JSON for that.

*Held to:* `vectors/v1-currency` (18 vectors), each ONE gate's life — a sequence of bundles at their own clocks, one
verdict per step — in `make diff` (core, TypeScript, Python), the edge tests through the WASM build, conformance
`full` and CI's regenerate-and-compare; the edge gate's own closure on both paths in `packages/edge/test`. The honest
limit is a vector too (c03): a gate that never saw a newer head accepts the old one while its head is F1-fresh.

*Honest limit, the other way:* the memory advances on any head that verifies, before the passport and the request
signature are judged — it must, so that a revoked passport's own bundle teaches the gate the revocation (c02). So a
fresh-head delegate key that is compromised but not yet revoked can sign a head with a very high `seq` (canonical JSON
caps it at 2^53 − 1) and make the gate refuse every honest head for that list: a denial of service, not an
acceptance. It lasts until the directory revokes that delegate and the gate is rebuilt from it — the memory belongs
to one gate built from one directory, and a rebuilt gate starts empty.

*Reviewed before it was committed:* a review by our own AI agents (three lenses, each finding checked by a separate
skeptic; until 1 January 2027 this line called it "independent") confirmed eleven defects in the first draft, all fixed
here: the edge prime path skipped currency; a malformed head could fail a non-currency Rust gate (now unparsed JSON);
`verify-request` had no currency mode; the Python currency path could raise, and ordered its checks differently from
Rust and TypeScript; TypeScript reported a cert time beyond 2^53 as `schema_violation` (now `stale_status`, vector c18);
the edge closure was untested; and two vectors did not test what their names said (c10 now runs at an F2 gate; c06 is
renamed to what it pins).

*Found on the way:* the Python package checked neither a fresh head's nor a checkpoint's delegate-cert lifetime
against ADR-002's 92-day ceiling, which Rust and TypeScript always enforced; no vector had such a cert. Fixed in both
Python paths (they also serve links and decision-head receipts), pinned by `c13` and the new gate vector `g30`.

*Not changed:* the frozen verify path, the vector bytes of every other corpus, and every gate that does not ask for
currency. A primed (send-once) bundle carries the head it was primed with, so under currency it works only while that
head is F1-fresh; that is the mode's meaning, not a defect.

*Status:* NEW (PLAN-M51 step 1).

## D-087 — A witness a stranger can run: its own key, a memory, the directory's log keys, and a feed (M51)

*Problem:* recruiting witnesses was blocked on our side, not theirs. Checked end to end, the witness a stranger would
run could not do the job. With no seed its key was derived from the listen address, which anyone can compute (the
quickstart said `witnessd 0.0.0.0:4991`, and both compose files ran exactly that, so every compose witness had the
same computable key). It kept no state, so after a restart it cosigned the next checkpoint on first sight, a fork
included. Every `/consider` request could replace the log key it checked against. It judged the delegate cert at the
CALLER's clock. It accepted only root-mode checkpoint signatures, while registrars sign theirs in ADR-002 delegate mode.
No registrar served the consistency proof a witness needs to cosign growth, and nothing turned a cosignature into the
evidence the genesis board counts (PLAN-M50 step 5).

*Decision:* `witnessd`:
- `key_file`: a random key, made on first start (0600) and kept; only a MISSING file makes one, any other read error
  stops the daemon rather than replace an identity. `key_file` and `seed` together are refused (two identities).
- `state_file`: the last head per log and each log's key, saved and fsynced (file and directory) before a cosignature
  is returned; if the save fails, the in-memory state is rolled back and no cosignature is given. A state file that
  exists but cannot be read stops the daemon.
- `directory` + `roots`: every log key, and the directory's revoked delegates, from the root-signed directory (a copy
  is published at https://ainra.org/net/); nothing a caller sends changes them, and keys saved for a registrar the
  directory no longer lists are dropped on restart.
- Off loopback, `key_file` AND `directory` + `roots` are required: an address-derived or seed-phrase key is computable,
  and without a directory a log's key would be whoever reached the witness first. Only a loopback drill runs without a
  directory, and then a caller's key is kept only if it verifies the checkpoint it came with, and never replaced.
- Its own wall clock (`AINRA_CLOCK=pinned` lets a hermetic drill supply `now`, as for every daemon here); the
  registrar's own wire form of either signature mode; `GET /seen` (where it left each log).

The registrar serves `GET /witness-feed?from=N`: its current signed checkpoint and the RFC 6962 consistency proof
from size N. `kits/witness/submit.mjs` joins them and writes `evidence/cosignatures/<id>.json` only when the witness
cosigned. `kits/witness/be-a-witness.sh` sets all of it up in `~/.ainra-witness`, fetching the published directory
unless given one. The compose witnesses get a key file, state, and the directory from the read contract's volume.

*Held to:* `make witness-feed-drill` (CI integration job, preflight): three witnesses configured as the kit says,
counted 3/3 by the board; growth refused without a consistency proof and cosigned with the feed's; a restart that
remembers and refuses a replayed older head; a public bind refused with no key file, with only a seed, and with no
directory; a junk first key not locking a log; a forged cosignature not counted; and a wall-clock witness that cosigns
a wall-clock registrar and ignores a caller's `now`. `fork_drill.rs` pins key-never-replaced, restore, and
revoked-delegate refusal in the library. Restoring the old overwrite turns the drill red.

*Reviewed before it was committed:* a review by our own AI agents (three lenses, each finding checked by a skeptic;
until 1 January 2027 this line called it "independent") confirmed thirty findings in the first draft — the read-error
and fsync holes above, the first-come key claim on public witnesses, the ignored revoked delegates, a public `seed`, and
a set of overstated or wrong sentences in these docs — all fixed.

*Honest limit:* the published directory is a dated copy of the STAGING network (TEST-ROOT), and its registrars run on
a pinned clock and bind `127.0.0.1`: there is no public, wall-clock registrar feed for an outside witness to poll
until the network is hosted (PLAN-M52 step 4). The staging witness's key is derived from the public `seed` in
`deploy/staging-witness.config.json` on loopback; it is on `witnesses/project-keys.json` and never counted. Three
keys run by one person still read as three: distinctness is a key fact, and who runs them is the charter's question.
The site now says "WITNESSES: 0 — SPLIT-VIEW GUARANTEE NOT IN FORCE · RECRUITING" on every page, the landing
included (it had dropped the zero), and `make doctrine` requires the zero there too.

*Status:* NEW.

## D-088 — The control room reads, the workbench proposes, the ceremony signs (M52)

*Problem:* the owner asked for "our own AINRA control field … like ICANN has". D-034 forbids the root a console or any
self-serve surface, and for good reason: a panel that can change the directory is a single point of control, which is
what the threshold root exists to prevent.

*Proposal:* an ICANN-like control function in the shape the constitution allows (`docs/PLAN-M52.md`). A **control
room** that only reads — `ainra ctl` in the terminal and a static page, verifying everything root-dark from public
artifacts, so any stranger sees exactly what the operator sees. A **directory workbench** that only proposes — it drafts
the next epoch and its diff and holds no key; the custodians' threshold signature in the ceremony kit is the only thing
that makes a draft the directory, and publication refuses anything older than what mirrors hold (D-083). No online root
key, no root write API, no accounts. This clarifies D-034, it does not amend it: neither tool can do anything to anyone.

*Revised the same day* after a study of how ICANN works (`docs/ICANN-STUDY.md`) and an adversarial review of the
first design. What changed: a change that moves trust (new keys, a new endpoint) must be signed by an offline approver
set the registrar declared earlier, so a stolen registrar host cannot roll its own directory keys; each custodian
fetches and checks the proposal on their own media, never from the coordinator's; a refusal stops signing only when
fewer than five custodians are willing; the release key is treated as root material, because a release that pins
different roots is a root change; `ctl` alarms on two authentic directories at one epoch (D-083 accepts epoch ≥
floor, so this is a new refusal) and on a directory older than the cadence (the freeze attack, which epochs without
expiry leave open and which this plan names rather than hides); the compliance monitor sits outside the root (P3,
P4); and one person holds every role until production, which the plan states.

*Status:* ACCEPTED 2026-11-04 by the operator's instruction "do all your self automatically and fully continue to all".
Built the same day: steps 1–3 (`ainra ctl`, the epoch archive, `site/control.html`) and 5–8 (change requests with
`docs/ACCREDITATION-CHECKS.md`, the workbench, `sign-epoch` in rehearsal, publish) — `make ctl-drill`, `make
control-page-drill`, `make sign-epoch-rehearsal`. Still the owner's: hosting (step 4) — provider and names; the
declared offline approver set (an ADR and a schema change) before any change that moves trust can be accepted; and the
remaining decisions listed at the end of PLAN-M52.

## D-089 — A1 means a checked principal proof (M51)

*Problem:* an A1 passport says a verified human stands behind the agent (Standard §6). The reference registrar wrote
whatever `principal_proof` string a request carried, so "A1" meant only that someone had typed A1, and the
`deadbeef…` placeholder the console sends was indistinguishable from a real proof. D-066 built a checker and left
requiring it for later.

*Decision:* a new A1 issuance has three outcomes, all at the registrar, none in the core or the root:
- **no principal checker configured** — refused by name. Never downgraded: a caller who asked for A1 and silently got
  A2 would publish a passport that says less than they think, and never know.
- **the checker refuses the evidence** — refused with the checker's reason.
- **the checker accepts it** — the passport carries the proof the checker derived, never one the request supplied;
  a request that names a different proof is refused.

The request carries `principal_evidence` (new optional field; never written into the passport) and the agent's own
key with its proof of possession, because the evidence binds that key; the key is checked before the checker is
asked. The checker is pluggable — `AINRA_PRINCIPAL_CHECKER` names a command that reads `{registrar, holder,
evidence}` and answers `{ok, principal_proof}` or `{ok:false, reason}`; a crash, a timeout or any other output is a
refusal. `kits/personhood check-stdin` is the first. The daemon and the CLI install the policy from the environment;
the offline specimen seed alone installs `Specimen`, because its labelled TEST-ROOT A1 lineages carry deterministic
references no checker produced, and it says so. Renewals keep the class and proof of the generation they renew.

*Evidence:* seven unit tests in `registrar_principal.rs`; `tests/a1_principal_door.rs` against the real binary (junk
evidence refused with the checker's reason; a self-named proof refused; no checker ⇒ refused, nothing issued; an
accepted request carries the checker's digest); `make personhood-test` holds `check-stdin` to the contract (junk in,
`binding_malformed` out). Negative control: with the A1 branch disabled, both binary tests fail.

*Also found:* the doc comment on `AuthClass` in ainra-core read the scale backwards ("A1 self-asserted … A4
principal-proven"); it now follows the Standard.

*Status:* NEW (PLAN-M51 step 3). Registrar policy only; no wire or core change.

## D-090 — The texts say what the code does: privacy and delegation; and a leak ledger (M52)

*Problem:* `docs/ZK-STUDY.md` §3.2 found four things the repository says that the code does not do. (1) The passport is
called "an SD-JWT verifiable credential; selective disclosure by field": it is canonical JSON hybrid-signed whole, not
a JWT, with no disclosures and no KB-JWT, and every claim is shown. (2) Human backing is "proven in zero-knowledge":
AINRA checks no ZK proof anywhere; since D-089 the registrar checks the evidence and the passport carries a digest.
(3) Trust-ledger row 9 describes a Groth16 demo plugin that does not exist, with BBS (not post-quantum) on its removal
path. (4) The Standard caps delegation depth at 3 by default; no implementation enforces a hop limit. Nothing measures
what a verification reveals, so a privacy claim can drift from the code with every gate green.

*Done the same day, as ordinary changes:* the operational texts — `docs/IDENTITY.md` §1–§2, the A1 and L3
explanations in `site/foundation.html`, `site/verify.html` and `apps/landing/index.html`, and the landing page's
standards strip and its two cells on the file format and on human backing.

*Proposed, by the normative path (ADR + this record + a dated `docs/AMENDMENTS.md` entry before the change, `make
freeze` in the same commit, `make amendment-check` passing), the operator to approve:*

| Where | Says today | Would say |
|---|---|---|
| Standard §5 | "An SD-JWT verifiable credential; selective disclosure by field." | "Canonical JSON, signed whole by the registrar with Ed25519 and ML-DSA-65; it reuses some SD-JWT VC claim names but is not a JWT. Every claim is shown; there is no field-level disclosure today." |
| Standard §1 P4 gloss, §6 A1, §10, closing line | human backing "proven in zero-knowledge"; "zk principals"; "selective-disclosure credentials" | "Human backing is checked by the registrar (D-089); the root and every verifier receive only a digest." The closing line names hybrid-signed credentials instead. |
| Standard §6 A3, §10 | "depth capped (default 3)"; "depth caps" | "Delegation depth is not capped today." — until a separate record decides to enforce a cap, with vectors in all four implementations and a named refusal. |
| Standard §7 L3 | "+ zero-knowledge principal" | "+ a checked principal proof" |
| MTS opening summary, §11, §15 | "SD-JWT VC passports … with selective disclosure"; "Selective disclosure (SD-JWT) lets an agent prove tier+capability…"; "Passport (SD-JWT VC)" and its SD-able list | the same correction as Standard §5; the SD-able list is removed |
| MTS ADR-004 | "SD-JWT VC … + KB-JWT holder binding + X.509 bridge profile — HELD" | holder binding is the RFC 9421 presentation signature (D-062); KB-JWT and the X.509 bridge marked not built |
| MTS ADR-011, §12 row 9, §31 | a structured `principal_proof {type, attestor, ref, proof?}` and a Groth16 demo plugin; "BBS / PQ-anon-creds" as the removal path | `principal_proof` is an opaque digest string today (a structured form is a wire change); row 9 becomes the upstream personhood registry's own proof system (trusted setup, not post-quantum, evidence held at the registrar); BBS leaves the removal path |
| Site copies of the Standard | — | follow in the same commit (`site/docs.html` § The Standard, `site/standard.md`, `site/AINRA_I_The_Standard.md`) |

*Also proposed:* a `make doctrine` rule, with its negative control, that fails on "zero-knowledge", "zk principal",
"selective disclosure", "SD-JWT verifiable credential" and "KB-JWT" in tracked docs, site and apps except on lines that
say these are not done or are future work (added once the normative texts are corrected, or it would fail on them).
And the **leak ledger** of `docs/ZK-STUDY.md` §4.4: `make leak-ledger` records what each party receives across
issue → prime → present → verify → currency → revoke, against a committed expected file, with three pinned facts (the
verifier makes no network request for a carried bundle; no field-level disclosure exists; a per-registrar status fetch
is visible) and a negative control for each.

*Not changed:* the wire format, the frozen reasons, every corpus, P1–P6. P4 holds; only the sentence describing its
mechanism is wrong.

*Status:* ACCEPTED 2026-11-04 by the operator's instruction "do all your self automatically and fully continue to all"
(recorded in `docs/AMENDMENTS.md`). Applied the same day: the Standard, the MTS and the Standard's renderings on the
site, by the normative path; `make doctrine` rule 9 with two probes in `make doctrine-negative`. The leak ledger is
next and lands under this record.

## D-091 — One network-wide status file for verifiers that fetch (M52)

*Problem:* by default the agent carries its registrar-signed status list, so the registrar learns only that its agent
refreshed. A verifier that fetches for itself (a gate wanting a newer head, a mirror consumer, the MCP tool) reads a
per-registrar file, so whoever hosts it learns which registrar's agents that verifier checks (`docs/ZK-STUDY.md` §3.2
item 6). No SDK fetches status today.

*Proposed:* `tools/publish-static.mjs`, which already gathers every registrar's list in one run, also writes one
unsigned, content-addressed file holding every registrar's signed list and current fresh head. Any mirror can assemble
it; the verifier checks each embedded signature as today; no new key (a signature over the whole would need an online
root or a new online signer). At F1 a self-fetching verifier takes signed deltas instead of the whole file. Measured
by D-090's ledger: the per-registrar fetch row must change, or the change did not happen.

*Status:* ACCEPTED 2026-11-04 by the operator's instruction "do all your self automatically and fully continue to
all". Built the same day: `tools/publish-static.mjs` writes `network-status.json` (named in `heads.json` by digest);
`services/verify/test/publish.test.mjs` holds it to the served bytes; `make leak-ledger` records that a per-registrar
fetch names the registrar and the network file names none, and its `--negative` undoes D-091 and is caught.

## D-092 — Revocation reaches each verifier within its own freshness class (M52)

*Problem:* the Standard §9 promised "a **global SLO of <60 seconds** issue-to-rejection", the charter's Death rule
said every revocation is "honored everywhere in under a minute", and the landing page and `site/llms.txt` repeated it.
The code does not do that by default: the SDK's verifier defaults to freshness class F2 (300 s), so a verifier on
defaults can accept a revoked passport for up to five minutes after the revocation is published. Under a minute holds
only for verifiers at F1 (30 s). Found while checking an outside summary of AINRA's trade-offs against the code
(`docs/TRADEOFFS.md`).

*Options:* (a) make F1 the SDK default, so the text becomes true; (b) bring the texts to the code.

*Decision:* (b). F1 requires a fresh head no older than 30 s, so as a default it would make every agent refresh its
status every 30 s and turn a registrar outage into a 30-second stop for every default verifier — the overhead and
fragility an outside reader already counts against the design. The verifier chooses its class per action; the texts
now say that the reach of a revocation is per class: under 60 s at F1, 5 minutes at F2 (the default), a day at F3,
every class failing closed. Measured and held by `make outage-drill` (`docs/drills/REGISTRAR-DARK.md`).

*Changed:* the Standard §9 (one sentence) and its rendering in `site/docs.html`; the charter's Death rule in
`site/docs.html`; `apps/landing/index.html` (two places — the second, its "Revoke" step, found 2026-11-05 after the
first commit); `site/index.html`'s "The fix" line, which now says the revocation is *published* in under a minute;
`site/llms.txt`; `docs/FREEZE.sha256`; `docs/AMENDMENTS.md`.

*Status:* ACCEPTED 2026-11-05 by the operator's instruction "do we solve this make sure we fix if not already",
given with the outside summary. P1–P6 are untouched: revocation still fails closed in every class; only the sentence
stating its reach was wrong.

## D-093 — Who certifies the online delegates, and who moves a de-accredited registrar's passports (M52)

*Problem:* PLAN-M52 step 14 found two sentences in the Standard that the code does not do.
(1) §4 says sub-minute freshness signals are signed by "delegated online keys — **quarterly-certified by the root**
… so the true root stays offline and any compromise is bounded to one quarter." In the code the delegate
certificate (≤ 92 days, scoped, `crates/ainra-core/src/checkpoint.rs`) is signed by **each registrar's own log-root
key**, which the root-signed directory lists per registrar (`crates/ainra-adapter/src/lib.rs`: a fresh head verifies
to `anchor.log_root_key`). The AINRA root signs only directory epochs; it never certifies a delegate and never signs on
a schedule. And a compromise is bounded to one certificate window only if the log root is held apart from the daemon
that uses the delegate — `docs/ICANN-STUDY.md` §8 already says never to claim the quarter bound otherwise.
(2) §3's enforcement ladder ends with "its passports enter a grace window for **supervised transfer** to other
registrars." Nothing in the code transfers a passport, supervises a transfer, or has a grace window
(`crates/ainra-core/src/consts.rs`: "no grace period anywhere"), and P6 forbids the root choosing a gaining registrar.

*Options:* (a) change the code to match the text — have the root certify delegates quarterly, and build a root-run
transfer; (b) bring the text to the code, and say what is planned.

*Proposed:* (b). (a)'s first half puts the root on a signing schedule, which the design avoids on purpose (one act:
publish an epoch); its second half would have the root decide where customers go, which P6 forbids.

| Where | Says today | Would say |
|---|---|---|
| Standard §4 | "delegated online keys — quarterly-certified by the root … any compromise is bounded to one quarter" | "delegated online keys, certified for at most 92 days by each registrar's own log-root key, which the root-signed directory lists; the root itself signs only directory epochs. A compromised delegate is bounded to its certificate window only while the log root is kept apart from the delegate." |
| Standard §3 ladder | "its passports enter a grace window for supervised transfer to other registrars" | "the registrar is distrusted from a log position onward — passports logged before the cutoff keep verifying, later ones are refused (D-044) — or withdrawn; its holders may move to another accredited registrar of their own choosing, by holder-driven portability, not built yet; the root never chooses the gaining registrar (P6)" |
| Site copies of the Standard | — | follow in the same commit (`site/docs.html` § The Standard, `site/standard.md`, `site/AINRA_I_The_Standard.md`) |

By the normative path (an ADR in the MTS, this record, a dated `docs/AMENDMENTS.md` entry before the change,
`make freeze` in the same commit, `make amendment-check` passing).

*Not changed:* the wire format, the frozen reasons, every corpus, P1–P6.

*Status:* ACCEPTED 2026-11-06 by the operator's instruction "i accept and fully continue all i approve all"
(recorded in `docs/AMENDMENTS.md`). Applied the same day: the Standard §3 and §4 and their renderings, a dated note
under MTS ADR-002, `docs/FREEZE.sha256`. One correction on applying: the proposed §3 wording said a de-accredited
registrar's passports "stay verifiable until their own expiry", which is untrue if the registrar is withdrawn; the
applied text says what the code does — distrust from a log position (D-044) or withdrawal.

## D-094 — Recommended answers to the owner's open items in PLAN-M52 (M52)

*Problem:* PLAN-M52 lists seventeen items "left to the owner"; steps 4 and 9–13 wait on them. The owner asked for
the work to continue ("i approve all"). A blanket approval cannot answer an item that has no proposed answer, so this
record proposes one for each, in one place, to be accepted or amended as a whole. Where an answer needs a fact only
the owner has — an account, a person, a jurisdiction — the record says so instead of inventing it.

*Proposed:*

| # | Item | Recommended answer | Needs from the owner |
|---|---|---|---|
| 1 | D-088 | Accepted 2026-11-04. | — |
| 2 | Hosting | The read contract on two independent static hosts: ainra.org (today's host) and a second provider in another region (the inert `pages.yml` already builds one). `/control.html` ships now, reading the labelled staging copy. | the second provider and its public name |
| 3 | Cadence and targets | Scheduled ceremonies quarterly; at most 90 days from a request passing R2 to publication; the packet published 14 days ahead (R6). The emergency target is stated only once a remote-protocol drill has measured it. | — |
| 4 | Remote air-gapped protocol | Emergencies only; scheduled ceremonies are held in person. | — |
| 5 | Witnessed epoch log | Adopt (step 10), with its own D-0xx when built. | — |
| 6 | Pre-signed contingency epochs | None. | — |
| 7 | The freeze attack | Accept it as a stated limit now; `ctl` alarms when `issued_at` is older than the quarterly cadence. Directory expiry is a wire change, left to its own record. | — |
| 8 | SLH-DSA custody | A 3-of-5 recovery split, held by a group separate from the FROST custodians. | the five holders |
| 9 | Custodian rules | ≥ 5 jurisdictions and ≥ 3 institution types (Standard §4); no two custodians from one organisation; 3-year staggered terms; a custodian who misses two scheduled ceremonies is replaced from a standby pool of 3 by a share refresh (now drilled, step 9); published: key, jurisdiction and institution type — names only with consent. | the people |
| 10 | Compliance monitor | Until an independent monitor exists, a no-charge L0/L1 probe term in the accreditation agreement (keeps P3 and P4). | — |
| 11 | Compliance numbers | Cure window 30 days; notices 14 days apart; holders' grace window to move 90 days; two vantage points on different networks (R0). | — |
| 12 | Lifting a distrust cutoff | Never lifted or moved later; it may only move earlier. A registrar returns through a new ACCREDIT. | — |
| 13 | Registrar key roll | The two-key overlap in the entry (normative), and a declared offline approver set of 2-of-3, disjoint from the online keys. | — |
| 14 | Adverse requests | Anyone may file, with the R0 citations. Interim appeal: a reproduction filed within 30 days, decided publicly by the policy author. | — |
| 15 | Fees | D-077 as proposed: the Standard's capped per-lineage fee that may only stay flat or fall (F8), plus flat accreditation; non-payment never affects a verdict. | accept or reject D-077 |
| 16 | Incident role | The owner is the incident lead until a second person exists; the numbers in `docs/genesis-day/ROLLBACK.md` stand; a root is never announced by message. | the deputy |
| 17 | Roles kept and jurisdiction | Until the institution exists the owner keeps every role (as the role table already says). | the legal entity's jurisdiction |

*Not changed by this record:* P1–P6, the wire format, every corpus. Each built step still gets its own record.

*Status:* ACCEPTED 2026-11-06 as a whole, with D-077, by the owner's choice "Accept all" (after "i approve all").
The facts the table names as the owner's — the second host, the SLH recovery holders, the custodians, the incident
deputy, the jurisdiction — are not yet given; each line that needs one is built up to that fact and no further.

*Amended 2026-11-06 (item 17, a fact given in part):* the owner says the legal entity will probably be a
non-profit (an NGO). The form is noted, not decided, and the country is still open. Nothing built depends on either
yet; terms that will depend on them (the accreditation agreement, the custodian agreements, the fee's legal home)
stay drafts until both are given.

## D-095 — Incidents: classes, deadlines, a public log and tabletops (M52)

*Problem:* PLAN-M52 step 13 left three things unbuilt: a root-incident runbook with a named role and deputy, a public
incident log, and tabletop drills. D-094 item 16 answered the role (the owner leads until a second person exists) and
kept the rule that a root is never announced by message. Without deadlines, "we do not sit on confirmed findings"
(SECURITY.md) cannot be checked. Without a log, a post-mortem can exist and still be hard to find.

*Decision:*

- `deploy/runbooks/root-incident.md` defines HIGH, MEDIUM and LOW. Each class has a deadline for the public log
  entry, the published fix and the post-mortem:
  - HIGH: 3 / 14 / 30 days;
  - MEDIUM: 7 / 30 / 30 days;
  - LOW: 14 / 30 days, with no separate post-mortem.

  The runbook names the incident lead (the owner) and states that there is no deputy yet. It sets four rules:
  - no one overrides a witness refusal;
  - a root is never announced by message;
  - TEST-ROOT incidents are labelled as such;
  - nothing is fixed quietly.
- `site/incidents.json` (served at `/incidents.json`) is the public log. It is seeded with the seven incidents
  already written up in `SECURITY.md` and `SECURITY-ADVISORIES.md`, dated from the commits and the release records.
  It also lists the three advisory headings that are not separate incidents, each with its reason.
- `make incident-check` (a preflight row) reads the deadlines from the runbook's own table, so no second copy
  exists. It refuses:
  - a post-mortem or advisory with no entry;
  - dates out of order;
  - a release that is not in `CHANGELOG.md`;
  - an entry opened on or after 2026-11-06 that missed a deadline without a published reason;
  - an open incident that has become late. This makes the gate turn red on the day an incident goes overdue.
- Entries from before the runbook are measured but not judged. The gate prints what the new rule would say about
  each: the published fixes for D-074 and D-075 took 31 and 30 days, beyond today's 14-day limit for a HIGH.
- Two tabletops are written: `tabletop/steward-compromise.md` and `tabletop/custodian-no-show.md`. In each, every
  step names the drill or test that shows what the machinery does at that point. The gate refuses a step that names
  a `make` target or test that does not exist.
- The monthly report reads two figures from the log. It now judges registrar requests against the 90-day target
  of D-094 item 3. It refuses to build once `/net/proposals/` is published, so "none is overdue" is never typed in.

*WITNESS:* `make incident-check` runs `--drill`. The drill plants six faults, one at a time:
- a post-mortem with no entry;
- a HIGH entry disclosed after 5 days with no reason;
- an open HIGH that is 20 days old;
- a fix dated before the incident was opened;
- a release that is not in `CHANGELOG.md`;
- a tabletop that names `make no-such-drill`.

It also removes the witness rule from the runbook. Each must be refused by name. A late entry with a published
reason must pass. Before this commit, the gate itself refused a tabletop that named `make incident-check` while that
target did not exist yet.

*Not changed:* the wire format, every corpus, P1–P6.

*Status:* ACCEPTED 2026-11-06. It builds D-094 item 16 as accepted. The deputy stays unnamed until the owner names
one.

## D-096 — Compliance: a probe the registrar cannot find, and a ladder that waits its days (M52)

*Problem:* PLAN-M52 step 11 asks for probes that a registrar cannot single out, notices that confirm a failure
before acting on it, and a ladder (notice 1, notice 2, a breach record, distrust, a grace window, withdrawal) at
the numbers D-094 item 11 accepted. Two defects were found while building it.

**Defect 1: the subject's plain hash.** Every probe report up to 2026-11-06 named its subject by `SHA-256(subject)`,
documented as "the lineage is not published". A registrar knows every name it issued, so it hashes each name in its
own log once and finds the probe.

**Defect 2: the subject's name.** It was in the published report outright: check P1's detail line read
`POST /demo/issue → HTTP 200 · <subject>`. P6a's failure detail printed every renewed generation.

Every published probe report carried both.

*Decision:*

- **The subject is a salted commitment.** The report carries `subject_commitment = SHA-256(salt ‖ subject)`, made
  with a fresh 32-byte salt (`kits/probe/commitment.mjs`). Salt and subject go to `probe-subject.secret.json`
  beside the report (mode 0600, gitignored), together with every other lineage the run minted. They are revealed
  when the probe identity retires, so a report can be re-checked later and never re-labelled.
- **No check detail names a lineage.** Neither P1 nor P6a prints a subject or a generation.
- **The request checker enforces D-094 item 11's numbers**
  (`crates/ainra-adapter/src/workbench.rs`; regenerated into `docs/ACCREDITATION-CHECKS.md`):
  - `adverse-notice-chain` now requires at least two notices, at least 14 days apart, and a cure window of at
    least 30 days from notice 1;
  - the new check `adverse-grace` allows an adverse WITHDRAW only of a registrar already distrusted in epoch N,
    with a public breach record (notice 3 or later), filed at least 90 days after it.
- **`kits/probe/notice.mjs` keeps the ladder.**
  - A failure counts only when the same check fails from at least two vantage points on distinct networks in one
    cycle. Probe reports now record `vantage {id, network}`.
  - It writes numbered fact notices, each named by its SHA-256, and opens the 30-day cure window.
  - Notice 2 comes at least 14 days later. The breach record comes only after the cure window, on a new
    confirmation from two networks.
  - It writes the evidence a DISTRUST_FROM_LEAF request carries. It writes WITHDRAW evidence only 90 days after
    the breach record.
  - A cycle read COMPLIANT from two networks closes the ladder.
- **An abrupt registrar loss gets no ladder.** Its credentials fail closed at each verifier's freshness window, as
  before.

*WITNESS:*

- `make probe-ladder` (a preflight row) runs two drills:
  - commitment: hashing a 2,000-name log finds the old plain hash and not the commitment; the reveal reopens it;
  - ladder: one vantage point, or two on one network, produces no notice; each rung is refused before its days;
    the evidence has the checker's numbers; a compliant cycle cures the ladder.
- `make probe-drill` (a live registrar) fails if the published report contains the subject, its plain hash, or
  any lineage the run minted, or if the kept salt does not reopen the commitment. On its first run with this check
  it caught defect 2.
- `make sign-epoch-rehearsal` hands the real checker two records:
  - the evidence `notice.mjs` wrote from three cycles of probe reports, which is accepted;
  - the same record with a 20-day cure window, which is refused by `adverse-notice-chain`.
- The adapter tests refuse one notice, notices 10 days apart and a 20-day cure. For `adverse-grace` they accept a
  WITHDRAW at 91 days and refuse one at 60 days, one with no breach record, and one of a registrar never
  distrusted.

*Not built:*

- running probes on an unannounced schedule from two real networks (needs a second vantage host, an owner fact
  with the second static host);
- publishing reports and notices under the read contract.

*Not changed:* the wire format, every corpus, P1–P6.

*Status:* ACCEPTED 2026-11-06, under D-094 item 11 as accepted and the owner's choice of this step.

## D-097 — A witnessed log of directory epochs (M52)

*Problem:* `ctl` remembers the epochs it has seen, so one observer notices a rewritten epoch. A host could still
serve one history to some observers and another to the rest, and no observer would know. PLAN-M52 step 10 proposed
a witnessed epoch log, and D-094 item 5 adopted it.

*Decision:*

- **The log.** Every archived epoch is a leaf of an RFC 6962 tree with origin `ainra-directory`.
  - The leaf data is `"ainra-directory/v1\n" || epoch || "\n" || digest || "\n"`, where the digest is the
    directory's signed-bytes digest. It is hashed with the 0x00 prefix.
  - Leaves are in epoch order 1, 2, 3, …
  - The head is the text `ainra-directory\n<size>\n<root>\n`.
- **No operator key.** Each leaf is a directory signed by both roots, so anyone recomputes the head from the
  epochs a contract already serves.
- **The archive writes the head** (`epoch-log.json`) on every append and every re-run. When an archive's epochs do
  not run from 1 without a gap, it writes no head and removes a stale one; `ctl` alarms on the gap.
- **`ainra directory witness`** is a witness that needs no daemon:
  - it verifies every leaf under the pinned roots;
  - it keeps a memory under D-087's rules: a random key made only when the key file is missing (0600), and state
    that is saved and fsynced before it signs; a state file it cannot read stops it;
  - it refuses a different digest for an epoch it has seen, a log that shrank, and a head inconsistent with what
    it cosigned;
  - otherwise it signs the head with Ed25519.
- **`ainra directory log --write <dir> --add-cosig <f>`** keeps a contract's `epoch-log-cosignatures.json`. It takes
  a cosignature only if it verifies over that contract's own epochs.
- **`ainra ctl status`:**
  - recomputes the head and alarms if the served `epoch-log.json` disagrees;
  - verifies every served cosignature and alarms on one that does not verify;
  - reports how many witnesses are on the current head, and how many of those pinned with `--epoch-witness`.

*WITNESS:* `make epoch-log-drill` (a preflight row) builds contracts from `vectors/v1-directory-epoch`.

- **Witness refusals.** A witness cosigns a log of 1 epoch and its growth to 3. Shown a different epoch 3, it
  refuses a split view, and `ctl` alarms "equivocation". It refuses a log that shrank. `log` and the witness both
  refuse a leaf whose directory does not verify.
- **Cosignatures and heads.** A forged cosignature is refused at the door. Served anyway, it makes `ctl` alarm, and
  so does a served head the epochs do not make.
- **Counting.** Two witnesses with their own keys are counted, and a pinned witness that did not sign is named.
- **The memory is load-bearing.** With its memory deleted, the witness cosigns the other epoch 3. Its two
  cosignatures then name two roots for size 3 under one key, which is evidence against it.

The unit tests hold the head to the reference RFC 6962 implementation at every size from 1 to 33, and show that a
cosignature does not verify over another history. `make ctl-drill`, `make sign-epoch-rehearsal` and
`make control-page-drill` pass unchanged.

*Not built:*
- outside witnesses: none exist yet, the same zero as the registrar logs;
- showing the head on `/control.html`.

The published head is the TEST-ROOT staging record's (size 1).

*Not changed:* the directory format, the wire format, every corpus, P1–P6.

*Status:* ACCEPTED 2026-11-06, as D-094 item 5 adopted it.

## D-098 — The root's emergency stop: distrust on proof of a forked log (M53)

*Problem:* the owner asked for the whole AINRA control "with a scram". There is no admin button, and there must not
be one (D-034): a button that can change the root is the first target for an attacker or a coercer.

The root's real emergency lever is an emergency epoch, and R3 already lets an emergency that only closes things skip
the notice wait. The checker did not allow it for the case that most needs it. Since D-096, every adverse
DISTRUST_FROM_LEAF had to climb the compliance ladder: two notices, a 30-day cure window, reproductions from two
networks. That is right for a registrar that falls short. It is wrong for one whose log forked, where two signed
checkpoints prove at once that its log tells different histories to different readers. There is nothing to cure in
a forked log, and every day of waiting is a day of passports that two verifiers may judge differently.

*Decision:*

- The compliance record may carry a `fork_proof` instead of the ladder: two checkpoints of the registrar's own log.
  Each checkpoint must:
  - have origin `ainra-log/<registrar>`;
  - be signed under the log root that epoch N lists for that registrar, either directly or by a delegate that log
    root certified (judged within its certificate) and that epoch N has not revoked.

  The two checkpoints must be at one size with different roots.
- A check `adverse-proof` (generated into `docs/ACCREDITATION-CHECKS.md`) verifies the proof itself; nothing is
  taken on trust. A valid proof lets the DISTRUST_FROM_LEAF skip the notice chain, the cure window and the
  reproductions. The cutoff must be at or below the fork's size.
- A fork proof never shortcuts WITHDRAW. Holders keep their 90 days to move.
- Two checkpoints at different sizes are not accepted as a proof: without the leaves, a disagreement across sizes
  is not self-evident. That case stays on the ladder.
- The compliance record's ladder fields become optional on the wire. A record that has them serializes exactly as
  before, so every existing request digest is unchanged.

*Why this is the SCRAM, and the rest of it:* PLAN-M53 sets out the three levels.
- **A gate:** a local deny entry (step 6).
- **A registrar:** its own revocations and self-requests (built).
- **The root:** an emergency epoch signed by five custodians and the SLH holder. With this record, that epoch can
  also stop a registrar caught forking, the same day.

The remote emergency ceremony that makes "the same day" true is PLAN-M53 step 4.

*WITNESS:* the adapter tests (`make test`). A real fork of registrar-11's log is accepted with no notice, cure or
reproduction. The proof is refused, by `adverse-proof`, in each of these cases:
- the two checkpoints agree;
- they are at two sizes;
- one is signed by another registrar's log root;
- one names another log's origin;
- the cutoff is above the fork;
- the request is a WITHDRAW.

The same request without the proof is refused by `adverse-notice-chain`.

End to end, `make sign-epoch-rehearsal` builds a genuine fork: two homes made from registrar-11's own seed, each
issued a different passport, which is one log key with two histories at one size. Through the real CLI, the
emergency request carrying their signed checkpoints is accepted against the rehearsal's epoch 1. The same checkpoint
given twice is refused (`adverse-proof`).

*Not changed:* the directory and passport formats, every corpus, P1–P6.

*Status:* ACCEPTED 2026-11-06, under R3 of D-088 and the owner's request for an emergency stop.

## D-099 — The steward's desk: one screen, every emergency drafted, no key (M53)

*Problem:* the owner asked for "the entire AINRA control with a scram". The control system (PLAN-M52) is three
separate tools, and the steward had to run each by hand:
- a control room that reads;
- a workbench that proposes;
- a ceremony that signs.

In an emergency, the steward also had to know which request to write, against which check, and which incident class
applied. An admin panel that acts is ruled out (D-034). A screen that only reads and drafts is not.

*Decision:* `kits/steward/desk.mjs` (`make desk`).

- **Loopback only.** It binds 127.0.0.1 and refuses any other address. It answers only requests whose `Host` is
  that address, so a web page cannot reach it by DNS rebinding. Playbooks run only from its own origin, as JSON,
  under 64 KB.
- **What it reads:**
  - `ainra ctl status`, with the desk's memory;
  - the epoch log and its cosignatures;
  - the incident log against the runbook's deadlines (parsed from the runbook itself);
  - compliance ladders;
  - change requests, each checked now and aged against D-094's 90 days;
  - the latest monthly report.
- **Four playbooks:** a registrar's log forked, which builds the D-098 fork proof, writes the emergency request and
  runs the real checker; a registrar delegate compromised; a root share lost; the site defaced.
- **What a playbook may do:** write an incident draft and a checklist into `drafts/`. Its last step is always a
  command that someone with a key runs. The desk holds no key and has no route that publishes, signs or writes
  outside its own folder.

*WITNESS:* `make desk-drill` (a preflight row) runs the epoch rehearsal with `AINRA_REHEARSAL_KEEP`, which leaves a
signed TEST-ROOT contract and two divergent copies of registrar-11's log. The drill requires:

- the screen reads the control room, the epoch log and the incident log;
- the fork playbook's request is accepted by the real checker, and the same copy given twice is refused by
  `adverse-proof`;
- the other three playbooks draft their incidents;
- every draft lands in the desk's folder;
- a filed request is checked and aged on the screen;
- another `Host` gets 421, another origin gets 403, an unknown route gets 404, and binding 0.0.0.0 is refused;
- the contract the desk reads is byte-identical afterwards.

*Not built:* playbooks for a registrar's issuer key stolen and for a root key roll. Each comes with its own step
(PLAN-M53 steps 9 and 16).

*Not changed:* every format; the desk is a local tool.

*Status:* ACCEPTED 2026-11-06, the owner's request for the whole control "with a scram", within D-034.

## D-100 — A gate's own policy: refuse at once, by yourself; and the freeze defence, opt-in (M53)

*Problem:* PLAN-M53 had two open items.

- **Step 5, the freeze attack.** Directories never expire, so a host that withholds a newer epoch hides an
  emergency stop from verifiers that read only what they are given. D-094 item 7 accepted this as a stated limit.
- **Step 6, the fastest stop.** A service had no way to refuse a registrar or an agent locally, at once, without
  anyone's permission.

The owner said yes to both, with one condition: "it should work fully online or offline, as crypto is". A signed
`valid_until` field in the directory would have broken both halves of that condition:
- every deployed verifier refuses unknown fields, so a new field breaks the 0.7.0 releases;
- a verifier holding a directory offline would start refusing on the clock alone.

*Decision:*

- **No wire change.** Every directory already carries a signed `issued_at`.
- **Each gate may carry its own policy:**
  - `deny`: a list of entries. A bare id (`registrar-07`) names a registrar. A name with `@` names one exact
    passport. Anything else names a lineage, which matches every version.
  - `max_directory_age_s`: refuse when the signed directory's `issued_at` is older than this. It is off unless set,
    so an offline gate keeps working on the directory it holds. An operator who wants the freeze defence sets it,
    for example to the published quarterly cadence of 92 days.
- **One new frozen reason,** `denied_by_policy`, the 21st. The nine-step verify never returns it.
- **The policy only judges a credential that is already valid.** It only ever turns `valid` into
  `denied_by_policy`; a passport that already fails keeps its own reason, so a revocation is never hidden behind a
  local refusal. It judges the credential, whatever then happens to the request it arrived on.
- **The subject is read from the verified claims,** never from anything else the presenter sends.
- **The same rules everywhere:**
  - `ainra-adapter` (`GatePolicy`, `deny_matches`, `apply_gate_policy`);
  - `@ainra/sdk` (`Verifier.fromDirectory*(…, policy)`, `applyGatePolicy`, `denyMatches`);
  - the Python package (`Verifier.from_directory(…, policy=…)`);
  - `@ainra/edge` (`policy`);
  - the MCP tool `ainra_verify` (`policy`);
  - `ainra verify-request` (`--deny`, `--max-directory-age`).

  `@ainra/middleware` and the Python middleware take a `Verifier` and inherit its policy.
- **Published as** `docs/reasons.json` and the copy the MCP server ships. The conformance contract and the
  quickstarts say how to use it.

*WITNESS:* seven new gate vectors, g31–g37, generated through the core and refused if the core disagrees:
- a registrar denied;
- a lineage denied;
- another version of the lineage denied, so this one passes;
- another registrar denied, so this one passes;
- a directory past the maximum age;
- a directory within it;
- a revoked passport whose registrar is also denied, which is still refused as `revoked`.

Every implementation is held to them: the Rust gate, `@ainra/sdk`, the Python package, the edge gate's engine and
its runtime gate, and the MCP tool. The earlier 30 gate vectors regenerate byte-identical.

`make reasons-check` holds the 21 reasons identical across the core, both SDKs and both copies of the published
list. The claims and corpus gates hold every count in prose. The Python reason test requires
`denied_by_policy` to be exercised by the gate corpus, the only place a verdict can carry it.

*Not changed:* the directory and passport formats; the 20 reasons the verify returns; P1–P6. The site's bundled
browser SDK is refreshed with the next `make site-demo`; no page uses a gate policy.

*Status:* ACCEPTED 2026-11-06, the owner's yes to PLAN-M53 steps 5 and 6, with the offline condition above.

## D-101 — The remote emergency ceremony: offline custodians, an untrusted relay, frames only (M53)

*Problem:* the root's emergency stop is an emergency epoch (D-098). Five custodians must sign it, and the custodians
are in five jurisdictions. D-094 item 4 decided that scheduled ceremonies are held in person and emergencies may be
remote. Two things were missing: a way for the FROST rounds to cross between offline machines, and a time anyone had
measured. D-094 item 3 states the emergency target "only once a remote-protocol drill has measured it".

*Decision:* `kits/ceremony/remote.mjs`.

- **Frames.** A ceremony round file becomes one or more text frames in the QR alphanumeric alphabet (base45, RFC
  9285), each at most 1,800 characters. A frame names the session, the file's SHA-256, its place in the sequence,
  and the file's path, with an explicit length because `/` is a base45 character.
- **`pack` refuses anything outside `sign/` and `group/`.** Only public ceremony material crosses: nonces and key
  shares never leave a custodian's home.
- **`unpack` checks every file before writing any of them.** It refuses a frame from another session, a file whose
  bytes do not hash to the digest its frames name, a path outside the public files, and the same file arriving with
  two different contents.
- **The relay needs no trust.** It is anyone who moves frames. A swapped commitment is caught by FROST, which
  refuses the aggregate. Custodians who signed different messages are caught when the relay merges their signing
  packages.

The procedure is the RUNBOOK's new appendix.

*WITNESS:* `make remote-ceremony-drill` (a preflight row). It builds a TEST-ROOT 5-of-9 group in a DKG that stands in
for the in-person ceremony and is not timed. Then five custodians, each in its own process with no network
interface (`unshare --net`), sign an emergency epoch digest. Only frames pass through the relay. The drill requires:
- a connection attempt from inside a custodian fails;
- the aggregate verifies;
- packing a custodian's nonces is refused;
- one character changed in a frame is refused, and nothing is written;
- a frame from another session is refused;
- a swapped commitment gets no signature;
- a custodian who signed another message is caught at the merge.

Where unprivileged network namespaces are blocked, as on many CI runners, every other witness still runs, and the
drill says that isolation was not proven on that machine.

*Measured* on this machine: about 1–2 seconds of machine time for five custodians end to end, 20 frames, 6,910
bytes, the longest frame 887 characters (one QR code each). The time people need, to scan 20 codes, carry media and
read a digest aloud, is not measured. The emergency target is therefore not yet stated. The next step is a
rehearsal with people, which waits on the custodians (D-094 item 9).

*Not changed:* the FROST rounds and the custodian binary; every format.

*Status:* ACCEPTED 2026-11-06, building D-094 item 4.

## D-102 — The transfer door: the operator moves a lineage, the window is public, the root takes no part (M53)

*Problem:* the Standard promises that lineages move between registrars with their history intact (0.5(iii)), and
that a de-accredited registrar's holders may move to a registrar of their own choosing (§3). Nothing moved anything.
A registrar could keep its customers by doing nothing, and a distrusted or dead registrar stranded them. PLAN-M53
step 7 names the rules: the operator signs, an agent key alone is refused, a public contest window, a lock, the
history kept, and no part for the root.

*Decision:* `services/ainra-services/src/registrar_transfer.rs`, a child module of the registrar, and doors on the
registrar daemon. The rules:

1. **The operator moves a lineage, not the agent.** A request is signed by the passport's own key and must gain the
   operator's signature before it completes, either in the request or during the window (`transfer-consent`). The
   operator's key is one the losing registrar LOGGED beside the lineage, with the operator's proof of possession, so
   the gaining registrar checks it against the losing registrar's log offline (`OperatorKeyReceipt`). A key logged
   after a distrust cutoff is refused.
2. **The move opens in public, logged at the gaining registrar, for five days.** The operator may stop it at any time
   in the window. The losing registrar may stop it too, with a reason from a closed list (`operator_key_compromised`,
   `fraud_evidence`, `legal_order`), only while it has no distrust cutoff: a distrusted registrar's contest is
   recorded and does not count. A contest whose signature does not verify is refused and leaves no record.
3. **The gaining registrar issues under its own name and policy.** The new passport's signed, logged
   `transfer_history` names the old passport, its log, its leaf and checkpoint, the move's id and its time. An L3+
   tier needs the gaining registrar's own audit evidence; an A1 class its own principal check. A renewal keeps the
   history.
4. **A lineage that moved is locked for sixty days**, read from the passport's own `transfer_history`, so any
   registrar enforces it without asking another.
5. **The losing registrar revokes the old passport when shown the new one** (`transfer-out`): the new passport must
   verify under the gaining registrar with its status list authenticated, and its last history entry must name one of
   the losing registrar's passports at its own log position.

Everything is checked before anything is logged. The old passport must verify, with its registrar's status list
authenticated under the directory's status key first (the D-072 lesson), when the move opens and again when it
completes, so a revocation during the window stops it.

**The doors** (`registrar-box`): `GET /transfers` (the public record), `GET|POST /operator-key`, `POST /transfer-in`,
`/transfer-consent`, `/transfer-contest`, `/transfer-complete`, `/transfer-out`. Opening, consenting, contesting and
transfer-out are public, rate-limited and decided by signatures. Logging an operator key and completing a move are the
registrar's own acts and need its write authorization. The doors read a signed directory the caller sends, accepted
only if it verifies under the roots pinned in `AINRA_ROOTS_FILE` and is no older than the newest epoch the registrar
has seen. That epoch is kept on disk, so rolling back to a directory from before a cutoff is refused after a restart
too. Without pinned roots the doors refuse. Every write is persisted before it is answered (D-080).

*WITNESS:* `services/ainra-services/tests/transfer_door.rs` (three registrars in-process) and `transfer_http.rs` (two
real daemons and a TEST-ROOT directory). They require:
- a move asked for with a stolen agent key alone, contested by the operator, is refused;
- the same move, never signed by the operator, is refused when its window closes, and nothing is issued;
- a passport issued after the cutoff at a distrusted registrar is `registrar_distrusted`, while the passport moved out
  of it verifies;
- no completion before the window closes; after it, the history names the old leaf, which is still provable in the
  old log;
- the old passport verifies until `transfer-out`, then is `revoked`;
- the losing registrar's contest counts in good standing, is refused with a reason off the list, and is recorded but
  not counted once it is distrusted;
- a forged contest is refused and leaves no record;
- the lock refuses a second move at ten days and allows it at sixty;
- each other rule is refused by name (another registrar, too old, wrong passport key, wrong operator key, an operator
  key after the cutoff, two open moves, a revoked passport);
- over HTTP: a directory signed by other roots, and an older epoch (also after a restart), are refused, a daemon with
  no pinned roots keeps the doors closed, and the record of a move survives a restart.

**An adversarial pass over the door** (asked for by the owner before commit) found six holes in the first version,
each now fixed and each with an attack test (`attacks_on_the_door_are_refused`, and
`the_registrars_own_clock_decides_not_the_caller` against two daemons keeping real time). Two of the fixes were
checked by undoing them: the tests fail.
1. **Caller-chosen time.** The public doors took `now` from the request body, so a stale status list from before a
   revocation could be backdated into freshness, and a five-day window closed at once. The registrar's own clock now
   decides every time in a move; only a hermetic drill (`AINRA_CLOCK=pinned`) may name it.
2. **Revoked delegates ignored.** A checkpoint signed by a delegate certificate the directory revoked was accepted, for
   the old passport and for the operator-key receipt, so a stolen delegate key could forge a receipt. Both checks now
   honour the directory's revoked set (`verify_record_offline_with`).
3. **`transfer-out` trusted any accredited registrar.** A hostile one could issue a passport naming a competitor's
   customer in its history and have the losing registrar revoke the real one. The losing registrar now requires the
   signed request itself, and checks it against its own records: signed by the old passport's key and by the operator
   key it logged, naming the gaining registrar and the new passport's key, with the id the history records.
4. **Two lineages merged.** If the gaining registrar already had `operator:lineage` for someone else, a move joined
   both under one head and one revocation bit. Refused when the move opens and again when it completes.
5. **The lock shed by a fresh version.** `issue` of a new version dropped `transfer_history`, and with it the lock
   and the trail. Every new version of a lineage now carries its moves, as renewal already did.
6. **An unsigned status index.** The status check read the record's unsigned `status_idx`. It now reads the index from
   the signed claims; the full verification already caught an edited one, and now both checks agree.

**Three new passport vectors** (`vectors/v1`): a moved passport verifies in every implementation, and the denylist
finds a forbidden key inside `transfer_history`, in lower case (`fee`) and in another case (`Wallet`). Building them
found a divergence, fixed here: **the Python verifier's denylist held 10 of the 39 forbidden keys, and matched
case-sensitively.** A passport carrying `fee`, `wallet` or `karma`, or a forbidden key in any case but lower, verified
in Python and was refused by Rust and TypeScript. Python now matches Rust: the same 39 keys, ASCII case-insensitive.
TypeScript lowercased with Unicode rules; canonical input refuses non-ASCII keys, so no signed passport reached the
difference, and it now lowercases ASCII only, as Rust does.

*Honest limits:*
- Until `transfer-out` both passports verify; the overlap is short only if the losing registrar acts.
- Two moves of one lineage to two different gaining registrars, both signed by the operator, could both complete. The
  operator would have to sign both. The losing registrar can see both pending records and contest the second.
- A public door that opens a move appends one line to the gaining registrar's log. It needs a valid passport key's
  signature and is rate-limited; a stolen agent key can still make noise, one open move per lineage at a time.
- Changing a logged operator key is not built.
- The losing registrar's veto in good standing is real. It is bounded by the closed reason list and by being public:
  every contest is on the record, and abuse is a finding on the enforcement ladder.

*Not changed:* the passport format: `transfer_history` was already a field, and a passport that never moved carries
none, so every earlier passport's bytes are unchanged. The verifier, the reasons and every other corpus are unchanged.
The root still never chooses a gaining registrar (P6).

*Standard text:* §3 said holder-driven portability was "not built yet". Amended 2026-11-07 with the operator's
approval to cite this record (`docs/AMENDMENTS.md`).

*Status:* ACCEPTED 2026-11-07, building PLAN-M53 step 7 (PLAN-M52 step 12).

## D-103 — A change of owner: the old owner gives it away, assurance starts again, the history stays (M53)

*Problem:* the Standard §1 says the lineage is the permanent identity, and "a genuine ownership transfer is a logged
event that resets assurance evidence while preserving the historical record". The version is re-certified on every
change of operator. Nothing could change an owner. A sold agent either kept the seller's name and assurance, which
silently carries old trust over new behaviour, or started a new lineage with no history. PLAN-M53 step 8.

*Decision:* in `registrar_transfer.rs`, beside the transfer door (D-102), sharing its window, lock and keys. The
change happens at one registrar; moving to another registrar is D-102.

1. **The old owner gives the lineage away with the operator key its registrar logged.** An agent key cannot.
2. **The new owner proves it holds its own operator key**, which is logged beside the lineage under the new name when
   the change completes. The new owner can then move the lineage or pass it on, with its own key.
3. **The change is public for five days, logged when it opens.** The old operator key may stop it. A thief holding
   that key and the real owner hold the same key, and stopping is the safe outcome. A stop that does not verify is
   refused and leaves no record.
4. **Assurance starts again.** The registrar completes the change with the tier, class, principal proof,
   capabilities and scope it establishes for the new owner (`NewOwnerAssurance`). Nothing is copied from the old
   passport: an L3+ tier needs the registrar's own audit evidence, an A1 class its own principal check. Completing is
   the registrar's own act, behind its write authorization. It is where the registrar confirms the new owner is who
   the new operator name says, exactly as at issuance: the old owner can propose any name, and only the registrar
   decides that a name belongs to a customer.
5. **The history stays and the old passport ends.** The new passport, `ainra:{registrar}:{new operator}:{lineage}`,
   carries the old one in its signed, logged `transfer_history`, with `kind: "ownership"` and `assurance_reset: true`.
   The old lineage is revoked in the same step. The sixty-day lock covers any kind of change, so a lineage cannot be
   laundered through quick hops. D-102's history entries now carry `kind: "registrar"`.

Also refused: a revoked passport, a passport that is not the lineage's current head (renewed away), a request older
than a day, a new name already taken here, and a second change while one is open. A change opened before a renewal
or a revocation is refused at completion.

**The doors** (`registrar-box`): `GET /ownership-changes` (the public record), `POST /ownership-open` and
`/ownership-contest` (public, rate-limited, decided by signatures), `POST /ownership-complete` (write-authorized).
Every time in a change is the registrar's own clock, as for D-102. Every write is persisted before it is answered.

*WITNESS:* `services/ainra-services/tests/ownership_door.rs`, and `a_change_of_owner_over_http` in `transfer_http.rs`.
They require:
- after the window, the new owner's passport verifies with the tier set for the new owner (L1, not the old L2);
- its signed history names the old passport and its leaf, marked `assurance_reset`;
- the new owner's operator key is logged;
- the old passport is `revoked`;
- nothing completes before the window closes;
- an agent key cannot open a change, and nothing is logged when it tries;
- the old operator key stops a change, while a forged stop is refused and not recorded;
- the new owner cannot pass the lineage on within sixty days, and can after, with its own key;
- each other rule above refuses by name;
- the record survives a restart, in-process and over HTTP.

*Not changed:* the passport format; the verifier; the reasons; the corpora.

*Status:* ACCEPTED 2026-11-07, building PLAN-M53 step 8.

## D-104 — Six AI reviewers on our own code: what they found, what is fixed, what is next (M53)

*Corrected on 1 January 2027:* this decision was called "The first independent adversarial review", and its first lines
spoke of "an independent one". That was wrong. The six reviewers and the skeptic were AI agents, and our own AI
assistant started them. No person from outside the project took part. What they found and what was fixed is as written
here. It does not replace a review by somebody outside, and there has been none yet.

*Problem:* every security pass so far was done by the author of the code it reviewed. The operator approved one by
separate AI reviewers on 2026-11-07. Six of them each attacked one surface, and a separate AI skeptic tried to refute
each finding against the code: the transfer door, the registrar daemon, the core verifier, the divergence between the
three verifiers, the edge gates, and the registrar engine. 21 findings survived refutation, about 18 of them distinct; 3
were refuted.

*Fixed, each with a witness that fails without the fix:*

**The registrar daemon.**
1. **The public demo door could revoke any real passport.** A visitor minted a specimen under a real customer's
   `operator:lineage` and revoked it; revocation is lineage-wide. The door now refuses any name that holds a passport
   it did not mint, for minting, revoking, renewing and linking. The service image no longer turns the door on: only
   the staging compose sets `AINRA_STAGE`.
2. **The demo door could exhaust the status segment.** It now leaves 1,024 indices for the registrar's own issuance.
3. **Read endpoints signed at a caller-chosen time.** `/status-list`, `/fresh-head`, `/present` and `/export` took
   `?now=`, so a holder could collect lists signed for future instants while still clear and present them after a
   revocation. A registrar on a real clock now signs at its own time; only a pinned clock names it. `/verify`, which
   signs nothing, still answers about any instant.
4. **One idle connection stopped the registrar.** The server read one connection at a time with no timeout. Each
   connection now has its own thread, at most 64 at once, with 10-second timeouts and bounded request lines and
   headers. This server is shared by `logd`, `statusd` and `witnessd`, so they are fixed too.
5. **Every registrar's keys derived from its public id.** The daemon seeded its keys with a hash of the registrar's
   name, so anyone could recompute them. A new registrar on a real clock now takes 32 bytes from the OS CSPRNG, kept
   in `registrar.secret` (`seed32`). A registrar on a real clock refuses to run on id-derived keys unless it is a
   TEST drill that says so (`AINRA_TEST_DERIVED_KEYS=1`, never with `AINRA_NETWORK=production`). Pinned drills keep
   reproducible keys.

**The transfer door (D-102).**
6. **A distrusted or defunct registrar could strand its customers** by revoking them, or by publishing no fresh
   status list. A distrusted registrar's status list now counts for nothing either way. A stolen passport is still
   protected by what that registrar cannot fake: the operator's signature under a key logged before the cutoff, and
   the public window.
7. **Another registrar's genuine status list could hide a revocation.** The status list must now be the one the
   passport's signed claims name, and the daemon takes the other registrar from signed or stored data, never from a
   record's unsigned `sub`.

**The verifiers: one answer in all three.**
8. **A passport's subject was never bound to the registrar that signed it.** Trust is taken from the issuer alone, so
   any accredited registrar could mint names in another registrar's namespace, and slip past a gate's `deny` on its
   own id. Rust, TypeScript and Python now require the subject's registrar, operator and lineage to equal the
   issuer's (`name_malformed`).
9. **TypeScript accepted a negative log position**, which passed its Merkle check and slipped under a distrust cutoff.
   It now decodes positions as unsigned integers, as Rust does, and its inclusion check refuses unsafe numbers.
10. **TypeScript accepted an unknown tier or class, a missing `cnf`, and non-integer times.** Fixed.
11. **Python accepted** an unlinked delegation chain, names with a trailing newline, an end hyphen, a 64-character
    label or a leading-zero version, a missing `cnf`, and a negative `nbf`. Fixed.
12. **Python refused** every bundle presented against a checkpoint newer than the issuance-time `log.root`, which is
    how a registrar presents (M35). Fixed.
13. **The first delegation grant was not held to the scope ceiling** in Rust and TypeScript (Python held it). It is
    now held in all three (`chain_widening`): `scope_ceiling` is "the maximum authority this lineage may ever wield".

Thirteen new passport vectors pin items 8, 10–13 across all implementations (1,156 → 1,169). Every earlier vector
keeps its recorded verdict under the stricter rules, checked before any vector was generated.

**The gates.**
14. **`@ainra/edge` read a request body of any size** before any check. Bodies over `maxBodyBytes` (1 MiB by
    default) are now refused with 413 while they are read, and the prime path is capped the same way.
15. **The edge nonce cache forgot its oldest entry when full**, so a valid credential could flush a captured request's
    nonce and replay it. A full cache now refuses.
16. **`@ainra/middleware` checked a signed request with an unseen body as if it had none.** It now refuses a request
    whose raw body was not captured.

*Not fixed here, because each needs a protocol change, not a patch:*
- **A distrusted registrar can get past its own cutoff by forking its log.** The verifier proves inclusion under any
  checkpoint the registrar's log root signs, and the registrar holds that key. The D-098 fork proof detects the
  fork, but only once someone holds both checkpoints. The fix is to pin the log head at the cutoff in the signed
  directory entry, beside `distrust_from_leaf`, and prove pre-cutoff passports against it. That is a directory format
  addition across three implementations and the ceremony tools. PLAN-M53 step R1.
- **Delegation party keys are not bound to the parties named.** A hop's two signatures verify under keys the
  presentation supplies, so they prove only what the issuer says. Binding each party to its own passport is a
  presentation format change. PLAN-M53 step R2.
- **The live TEST staging registrars run on id-derived keys today.** Their keys are recomputable. Re-keying them
  wipes the TEST network's state and needs the operator's decision. PLAN-M53 step R3.

*WITNESS:*
- `services/ainra-services/tests/review_2026_11_07.rs`: the demo door, the idle connection, the key refusal.
- `transfer_door.rs` `a_distrusted_registrar_cannot_strand_a_customer_through_its_status`.
- `transfer_http.rs` `the_registrars_own_clock_decides_not_the_caller`.
- The 13 vectors under `make diff`, which also caught two more Python divergences while they were being written.
- The new tests in `packages/edge` and `packages/middleware`.

*Status:* ACCEPTED 2026-11-07. Fixes 1–16 are built; R1–R3 are planned.

*Amended 2026-11-13:* R3 is done. The staging registrars run on keys from the OS and the record was republished
at epoch 2 (D-107).

*Amended 2026-11-16:* R1 is done (D-111). A distrusted registrar's work is proven against the log head the root
pinned at its cutoff.

## D-105 — Watch mode: the pilot beside a route, refusing nothing and signing nothing

*Problem:* the pilot (PLAN-M47 step 4) sits in front of a service and refuses by name from its first request. A
service engineer wants to try the check alone first, beside one route, before anyone else is involved and before it
can refuse anything. They want three answers: what share of today's traffic carries any signature at all, what the
gate would have decided, and how long the check takes on their own machine.

*Decision:* `kits/pilot/pilot.mjs --watch`, valid in link and passport mode.

1. **The check never refuses a request and never holds one up.** With `--upstream`, a request goes on as soon as its
   headers arrive, and its body streams on. Its header lines go on as sent: name, case, order and duplicates. Only
   Host's value changes to the upstream's, as without `--watch`. Node's HTTP client adds a `Connection` line when
   the client sent none, and `Transfer-Encoding: chunked` when a POST, PUT or PATCH came with no length. The answer
   comes back the same way. An upstream that cannot be reached still gives 502. Without `--upstream` the pilot is a
   mirror target: it answers 204 before it reads the request.
2. **Node's own HTTP limits are raised to what a service may take.** Headers may be up to 256 KiB, so a whole
   presentation in one header goes on, and a body has no deadline. What remains: 408 when headers take more than
   60 s, 431 over 256 KiB, and 400 for a request Node's parser rejects. Those requests reach neither the service nor
   the file.
3. **The check runs on a copy, on a second thread, in the order requests arrived.** That thread holds the gate, the
   passport store and the nonce memory. The gate answers into a capturing shim, so its header writes never reach a
   client. At most 1,000 copies, or 32 MiB counted from their first byte, wait for the check. Passport mode copies a
   body only up to 1 MiB. In link mode, checks waiting on the registrar share one fetch, which gives up after 5 s,
   and the thread keeps at most 512 key directories, each for at most an hour.
4. **One local line per request**, in `--observations` (default `watch.jsonl`, created 0600): time, method, path
   without its query, and the signatures it carried. A checked request adds the decision with its named reason, or
   the operator and passport, and `check_ms`. A request that was not checked says `unchecked` and why: `check_busy`,
   `body_over_1_mib` or `check_failed`. Never an address, a query string, a body or any other header. The log names
   the kind of a failure, never its text. The file is sent nowhere.
5. **The summary answers loopback only.** `GET /.well-known/ainra-watch` returns the counts and the check-time
   percentiles to a client on a loopback address. Anyone else gets 403, including a request a local proxy relayed.
   In passport mode the prime path answers as without `--watch`, with the same handler and store. It answers at once,
   even while checks wait, and the bundle it stores takes its place behind the checks of earlier requests. A header
   it cannot send as written, such as a presenter's name with characters no header can hold, goes as `\uXXXX` JSON
   escapes.
6. **`kits/pilot/watch-report.mjs FILE`** prints the shares over every request seen, the checked and unchecked
   counts, the would-admit and would-refuse counts by reason, and the check time on this machine. It reads the file
   in pieces.

*Rejected:*
- **Signing watch decisions into the decision log (D-079).** A decision record is evidence of what a gate let in. A
  watch serves every request, so a signed record saying `refused` for a request that was in fact served would be
  false evidence. A log that mixed enforced and watched decisions could not be read at all. `--watch` with
  `--decisions` exits 2, and the observations file is unsigned, local, and says what it is.
- **Checking on the forwarding thread, after the request has gone on.** That never blocks a request, but its
  signature verification would still hold up the thread that forwards every other request.
- **Counting unchecked requests in the summary only.** The file's shares would then leave out exactly the requests
  the check could not handle, such as every malformed `Signature-Agent`.

*WITNESS:* `make pilot-e2e`, steps W1–W6. They require:
- in watch mode, a request the gate would refuse still reaches the upstream (W1's unsigned request, W2's unlinked
  key and unsigned request), while in normal mode it does not (step 4's B, step 9); the upstream counts both;
- the upstream sees every header line as sent but Host's value, with nothing added, and no answer carries
  `x-ainra-reason` or `x-ainra-verdict`;
- with a registrar that never answers, signed requests still reach the upstream within 1 s, and their checks share
  one registrar fetch that gives up after 5 s;
- a bundle naming a subject with U+20AC, sent to the prime path, gets 403 and the watch goes on; a whole bundle in
  one header, and a body over 1 MiB, reach the upstream;
- with 40 checks waiting, the prime path answers at once, and requests that named the bundle before it came are
  checked without it (`presentation_unknown`);
- the observations say `admit` with the operator and passport, `not_linked`, `sig_invalid`, `presentation_unsigned`,
  `schema_violation` and `unchecked`; the files hold no address, query string, body or header value; a
  `Signature-Agent` the verifier cannot parse leaves only the kind of failure in the log;
- the summary answers on loopback, and gives 403 to a relayed request and to a client on a non-loopback address;
- a mirror target answers 204, and the upstream count does not move;
- `watch-report.mjs` prints the counts, gets a file of known values right, and exits 2 on a missing file;
- `--watch --decisions` exits 2 and writes no log and no key.
Every earlier step of `make pilot-e2e` still passes without `--watch`.

*Honest limits:*
- On a machine with one core, the check's CPU time is shared with the forwarding thread.
- Requests Node refuses itself (above) are neither served nor written. A request whose client goes away mid-body
  gets no line.
- Nothing is stripped, so a client's own `x-ainra-*` headers reach the service. A service must not act on them while
  the pilot watches.
- The path is written as sent, so a path that holds an identifier puts it in the file.
- The file does not rotate itself. Moving it aside starts a new one.
- Without `--watch` the pilot is unchanged. One malformed request can still stop it there; that is a separate
  question.

*Not changed:* the decision record format, the middleware's verdicts, `serializeVerdictEvent`, the vectors, and the
pilot without `--watch`.

*Status:* PROPOSED 2026-11-12. Built; `make pilot-e2e` passes.

## D-106 — The verdict header carries only what a header can hold

*Problem:* the verdict event is built for refused bundles too (D-053), so its `name` is the presenter's own text.
`@ainra/middleware` wrote the event into `x-ainra-verdict` as plain JSON, which leaves characters outside ASCII as
they are, and Node's `setHeader` throws on a value with a character outside printable Latin-1. A name with `€` or
U+007F turned a refusal into a 500 in a framework that catches errors, and stopped the process in an asynchronous
server that does not. `ainraGate` since v0.2.0 and `ainraPrime` since v0.5.0; every version on npm, 0.4.0 to 0.8.0.

*Decision:* escape at the header write, and only there. `verdictHeaderValue(event)` writes every character outside
0x20–0x7E as its JSON `\uXXXX` escape (a character beyond the basic plane as its two surrogates). The value parses
to exactly the event, and for an ASCII name it is byte for byte what was written before. Both header writes in the
middleware use it, and `examples/gate-http-service.mjs`. `serializeVerdictEvent` is unchanged: its bytes still match
the Rust emitter, which the presentation-shape gate holds.

*Rejected:*
- **Escaping inside `serializeVerdictEvent`.** Every surface's bytes would change and the Rust emitter would have to
  follow, for a fault that exists only where the event meets a header.
- **Dropping the header on such a name.** The event would be lost exactly when a presenter misbehaves, which is when
  an operator most wants it.
- **Base64 or percent-encoding the value.** It would no longer be the JSON a reader of the header expects.
- **Replacing the name with null.** It hides what was presented.
- **Catching the throw around `setHeader`.** The request survives and the header is still lost.

*Witnesses:* `packages/middleware/test/header-escape.test.mjs` runs the gate and the prime handler against a real
`http.ServerResponse` with three such names; 2 of its 3 tests fail on the previous code. The Python gate was run with
the same names on 12 November: 403 `name_malformed`, header printable (its JSON is ASCII-escaped by default).

*Limits:* an integrator who writes `serializeVerdictEvent` into a header themselves stays exposed until they switch
to `verdictHeaderValue`. The same rule (a presenter's text is escaped wherever it is shown) was applied to the two
command-line tools a day later, when the same cause was found on their screens (INC-2026-010). `kits/pilot` without
`--watch` can still be stopped by certain malformed requests; that is a kit run from a checkout, and is not decided
here.

*Not changed:* the event's fields, `serializeVerdictEvent`, the vectors, the verdicts.

*Status:* ACCEPTED 2026-11-13, by the operator's instruction to release it. Built 2026-11-12; released in 0.8.1.
Incident INC-2026-011 (MEDIUM); post-mortem in `SECURITY.md`.

*Amended 2026-11-15:* the limit above about `kits/pilot` without `--watch` no longer holds. It is fixed on main
(INC-2026-013; `make pilot-hostile`).

## D-107 — A published network's registrar keys come from the OS, and its record is held to its registrars (M53 R3)

*Problem:* five things, found together.

1. **Recomputable keys behind a published record.** D-104 item 5 moved a registrar on a real clock to keys from the
   OS, and left the pinned-clock TEST staging registrars on keys derived from their public ids. Their record is the
   one `ainra.org` publishes. Anyone could recompute both registrars' keys and sign as either.
2. **The site and a registrar disagreed, and a visitor could see it.** registrar-07's TEST log had stopped being an
   extension of the log four of its passports were issued into (we believe in a drill in August; the state that would
   show when is gone). The registrar answered `INVALID · not_logged` for them and the published record stored that
   verdict beside each. The record page verifies each stored passport again in the browser, from the checkpoint it
   was issued under (size 2), and showed all four as VALID.
3. **Both checks were green.** `make site-net-check` compared the published files with the artifact server and asked
   one registrar for one subject. Nothing compared the record with the registrars passport by passport.
4. **The wall-clock drills leaned on it.** `make live-up` ran its registrar-07 on the same id-derived key, so that
   the staging directory would accredit it. Re-keying staging alone would have turned `make live-drills` red.
5. **The seed did not look at its answers.** `tools/stage.sh` sent each issue, revoke and renew and read nothing
   back. One passport had been refused since D-089 (it asked for class A1 and the network configures no principal
   checker), so registrar-11's seeded revocation had nothing to revoke. The accreditation step ignored a failure too:
   a registrar that did not answer left the previous directory in place and it was published as the record.

The record had also grown to 80 passports, 53 of them revoked, nearly all left behind by drills.

*Decision:*

1. **`AINRA_FRESH_KEYS=1`.** A new registrar data directory takes its 32 bytes from the OS even on a pinned clock.
   The staging network sets it (`tools/stage.sh`, and the unit environment `tools/stage-install.sh` writes). An
   existing directory keeps the keys it has. Hermetic drills that do not set it still derive, and still say so.
2. **The TEST staging network was re-keyed and reseeded on 13 November 2026.** Eight passports: two revoked, one
   renewed. The state from before is kept on the operator's machine and is not published.
3. **The directory naming the new keys is epoch 2, under the same TEST root. Epoch 1 stays in the history.** The
   `accredit` tool signs the epoch it is told (`AINRA_DIRECTORY_EPOCH`, default 1). `tools/stage.sh` reads the epoch
   from the network's own published history: the same registrars with the same keys give the same directory at the
   same epoch, so a restart changes nothing; registrars whose keys changed give the next epoch.
4. **The wall-clock registrar has its own directory.** `make live-up` accredits it and serves that directory on
   port 8093. The live drills read it and no longer need the staging network; `tools/live.sh` no longer asks for
   id-derived keys.
5. **`tools/record-agrees.mjs` compares the record with the registrars, every passport.** The record's directory is
   anchored in its roots; each stored passport verifies to the verdict stored beside it; its own registrar presents
   the same passport (claims, issuer signature, leaf); a registrar whose log is the published size has the published
   root; that presentation verifies to the same verdict; and neither side holds a passport the other lacks. It runs
   in `make site-net-check`, and every morning in the operator's page against the record a visitor is reading
   (`https://ainra.org/net`), where "could not check" is its own answer and never reads as green.
6. **The seed is checked.** Every seed write must come back as a record; one that does not stops the run before
   anything is accredited or published. The accreditation step is checked the same way.

*Rejected:*
- **Publishing the re-keyed directory as epoch 1 again**, with the old history moved aside. A mirror that kept
  epoch 1 would hold two directories at one epoch, which is equivocation; our own archive step refuses it, and should.
- **Keeping the 80 passports.** They were signed by keys anyone could recompute, so none can be told from a forgery,
  and issuing them again under new keys would make new passports wearing old names.
- **Repairing the forked log in place.** The log only grows, and under a recomputable key nothing separates a repair
  from a forgery.
- **Republishing to the site automatically when a registrar changes.** What the site says stays a person's act. The
  check turns red instead.
- **A hand-set epoch number.** A new machine with an empty history would begin at 2 with no epoch log.

*Witnesses:*
- `a_pinned_registrar_asked_for_fresh_keys_gets_keys_nobody_can_recompute` in
  `services/ainra-services/tests/review_2026_11_07.rs`.
- `a_later_epoch_is_signed_by_the_same_roots_and_epoch_zero_is_refused` in `crates/ainra-ceremony`.
- `make record-agrees-drill`: nine planted disagreements, each refused by its own line, and two untouched worlds that
  must pass. It is a row on the board.
- The check was run against the record as published before this change and the old registrars restarted from a copy
  of their state: five disagreements, the four passports above and one the registrar held that the record did not
  list. Against the republished record: agreement on all 8.
- `make live-drills` is green on the wall-clock registrar's own directory, with the staging network not involved.
- A second directory at epoch 1 was offered to the archive step and refused as equivocation.

*Limits:*
- **The TEST root is still a fixed seed in the `accredit` tool.** Anyone can sign a TEST directory at any epoch. This
  change does not touch that, and a TEST root is worth nothing by design: no trust moves from it to a production
  root, which is born only at the recorded ceremony.
- A verifier that holds only epoch 1 still accepts what the old keys signed. One that has seen epoch 2 does not go
  back.
- The daily comparison needs to reach the registrars, so it runs on the operator's machine. If that machine is off,
  nobody is comparing, and the page for that day is not written.
- The check compares roots only where the registrar's log is the size the record published. A log that forked and
  then grew shows up as a verdict that disagrees, as it did here, not as a named fork.

*Not changed:* the Standard, the vectors, the SDKs, any verdict, the sample artifacts, the TEST root.

*Status:* ACCEPTED 2026-11-13, on the operator's instruction to go ahead with R3. Built, run and published the same
day. Incident INC-2026-012 (MEDIUM); post-mortem in `SECURITY.md`.

*Amended 2026-11-15:* the first limit above no longer holds for the published network. Its root was replaced by one
from a private seed (D-109).

## D-108 — Link accepts P-256 keys, as ES256 (M55 step 1)

*Problem:* the operator's instruction of 13 November 2026 is that AINRA be the root for the agent identities other
systems issue. A link (D-078) is how a key another system issued gets an accountable owner and a status bit under
AINRA's directory, and it took only Ed25519 and secp256k1 keys. Most other systems sign with NIST P-256:
certificates, signed agent cards, token issuers, hardware and platform keystores. None of their keys could be linked.

*Decision:* `subject.alg` is `Ed25519`, `ES256K` or `ES256` — ECDSA over P-256 with SHA-256, as JOSE registers it
(RFC 7518). The key is the 65-byte **uncompressed** SEC1 point (`0x04 || x || y`); its RFC 7638 thumbprint is over
`{crv: "P-256", kty: "EC", x, y}`; the consent is 64-byte `r || s` and must be **low-S**. Additive on the wire, as
D-082 was: `LinkSpec.alg` still defaults to `Ed25519`, and every existing record, call and vector is unchanged.

- **Why uncompressed.** Verifiers tell algorithms apart by the key they hold, and a compressed P-256 point is 33
  bytes, the length that already means secp256k1. Uncompressed is also the form a P-256 key has where it already
  lives (a JWK's `x` and `y`, a certificate). So: 32 bytes Ed25519, 33 ES256K, 65 ES256, and no length means two
  things.
- **Sixty-five bytes that are not a P-256 point are not a key.** Before this decision no 65-byte string was (an
  uncompressed secp256k1 point is malformed, vector l42), and that stays true of all of them but one kind. So the
  parsers check the point for this length before calling it a key, which they do not do for 33 bytes; l42 keeps its
  recorded answer.
- **Why low-S, when RFC 7518 accepts both.** One rule for both ECDSA algorithms, and one valid encoding per consent.
  Many P-256 signers return either twin. A signer that returns the high one sends `n - s` in its place: the same
  statement by the same key, which anyone can compute. The registrar does not do this for the sender, because the
  registrar does not edit what a key holder sends.

*Libraries:* RustCrypto `p256` 0.14, from the maintainers of `k256` and on the same `ecdsa` and `elliptic-curve`
lines already in the tree. No advisory names it (checked 14 November 2026); it says "use at your own risk", as `k256`
does. `@noble/curves` and Python `cryptography`, both already dependencies.

*Rejected:*
- **A stated algorithm beside every presented key**, replacing the rule by length. Cleaner, and a change to every
  gate's call in three languages for a problem that length still solves. RSA keys (PLAN-M55 step 3) have no fixed
  length and will need it; that step is where it is decided.
- **Accepting high-S for ES256 only.** Two rules where one will do, and two encodings of one consent in a log.
- **Normalising at the registrar.** See above.
- **The compressed form with an algorithm byte in front.** A new key encoding that exists nowhere else.

*Held to:* `vectors/v1-link` l44–l53 (their own seed; the 43 earlier vectors are byte-identical) in the three
implementations (`make diff`) and the three gates (`make link-parity`, 53 of 53): a valid ES256 link, its high-S
consent, consent by another key, each algorithm's key presented to another's link in four directions, the key in
compressed form, the thumbprint of the wrong curve, and 65 bytes off the curve. Removing the low-S rule turns l45 red
(run on 14 November). Unit tests in `ainra-core` and the registrar hold the key forms and the intake.

*Cost:* the edge engine grew to 788 KiB (270 KiB compressed) and its ceiling moved from 768 to 832 KiB, with the
reason where it is set. The browser verifier did not grow (399 KiB).

*Limits:* this links one key at a time. A system that issues identities to many agents needs one link for the key it
issues with (PLAN-M55 step 2), and the large identity providers sign with RSA (step 3). Everything runs under a TEST
root (step 5). Linking a key says who answers for it; it does not say the system that issued it checked anything.

*Not changed:* the Standard, the passport, every earlier vector and verdict, the link record's fields.

*Status:* ACCEPTED 2026-11-14, on the operator's instruction to continue. Plan: PLAN-M55.

## D-109 — The published test network's root is not the one written in the source (M55)

*Problem:* D-107 gave the staging registrars keys nobody can recompute, and said in its limits that the root above
them was still a fixed seed in the `accredit` tool. That seed is in the source so a hermetic testbed is
reproducible. The staging network used the same one, and its roots are what `ainra.org` publishes. So one command
gave anyone a directory, naming registrar keys of their own, that verified under the published roots, and under
that directory any passport they cared to sign. A stranger's gate that trusted the roots on the site (the watch
kit's first run does) could be shown VALID for anything. D-107's own post-mortem says a network whose record we
publish does not run on keys anyone can recompute, test network or not. The root was the same case.

*Decision:*

1. **`accredit` takes its root from a private seed when given one.** `AINRA_ROOT_SEED_FILE` names a file of 32 bytes
   from the OS (raw, or 64 hex characters), which must be readable by its owner only. The same file gives the same
   root at every epoch. Without it the tool uses the public seed, as before, and says so on stderr.
2. **The staging network makes such a seed once and keeps it beside its state** (`tools/stage.sh`; mode 0600; never
   printed; `AINRA_STAGE_ROOT_SEED` names another place). The operator keeps a copy off the machine's working tree.
3. **A change of root is deliberate, in both places it can happen.** `tools/stage.sh` and `tools/site-net.sh` each
   compare the root about to be used with the one already published and stop if they differ, unless told
   (`AINRA_STAGE_NEW_ROOT=1`, `AINRA_SITE_NEW_ROOT=1`). When told, the history under the old root is kept, under its
   fingerprint, in `previous-root/`, with the day it was retired, and a new history starts at epoch 1. A directory's
   epochs belong to one root; they are not carried across.
4. **The published test network changed root on 15 November 2026.** The root in `site/net/roots.json` is the new
   one. The retired root's two epochs are at `site/net/previous-root/`.
5. **`make published-root-check` runs the forgery against ourselves**: a directory over the published registrars,
   signed with the public seed, must not verify under the published roots. Its witness asks the same of the sample
   artifacts, which are under the public seed on purpose, and there it must verify.

*Rejected:*
- **Leaving it until the production ceremony.** That was the plan. It leaves a published VALID that anyone can
  manufacture, for as long as the ceremony takes to arrange.
- **Removing the public seed altogether.** Hermetic drills, the sample artifacts and the conformance material depend
  on a root that anyone can reproduce. They are labelled as such and publish no network.
- **Carrying the epoch history across the change.** The old epochs are signed by the old root. Presenting them under
  the new one would be a history the new root never signed.
- **A threshold key for the test root, with shares on several machines.** That is the production ceremony. Doing a
  small version of it for a test network would look like the real thing and not be it.

*Witnesses:*
- `crates/ainra-ceremony/tests/accredit_root_seed.rs` runs the real binary: a seed file gives a root that is not the
  public one and is the same at epochs 1 and 2; raw and hex forms agree; two files give two roots; a file others can
  read, a short one and a missing one are each refused with nothing written and nothing of the seed on stderr.
- `make published-root-check`, a row on the board. Pointed at the roots published before this change it is red.
- Both scripts were run without their flag first and refused, changing nothing; then with it.
- `make site-net-check` and `make record-agrees` after the change: the site, the network and both registrars agree
  on all 8 passports.

*Limits:*
- **It is still a TEST root.** One machine holds the whole of it. Whoever controls that machine can sign for the test
  network, and losing the seed file means another change of root. A production root leaves no party with more than
  a share (PLAN-M55 step 5); nothing here moves trust towards it.
- **A verifier that kept the retired roots refuses the new directory.** That is correct. It takes the roots from the
  site again; for a test network that is the only source there is.
- A verifier that still trusts the retired roots can still be shown forgeries under them. Retiring a root on our
  side does not reach into anyone's saved copy; the news entry and this record are the notice.
- The wall-clock drill network (`make live-up`) and every hermetic drill still use the public seed. They publish
  nothing.

*Not changed:* the Standard, the vectors, the sample artifacts, any verdict, the registrars' keys or passports.

*Status:* ACCEPTED 2026-11-15, by the operator's choice to replace it now and not wait for the ceremony. Built and
run the same day.

## D-110 — Issuer links: one link for the key a system issues with, and what it may be read to mean (M55 step 2)

*Problem:* a link (D-078) answers for one key, and the key has to sign the request. Most agents do not sign their
own requests. They carry a token from an identity system: a JWT that names the agent, signed with the system's key.
Such a system issues to a great many agents and will not make a link for each. What a gate holds, after it has
checked a token the usual way, is the issuer's key and the issuer's name. Nothing told it who answers for that
issuer, or let anyone withdraw the issuer everywhere at once.

*Decision:* a second kind of link, in the same record.

- **The record.** `subject.kind` is `jwk` (a key that signs requests, as before) or `issuer` (a key that signs
  tokens naming other agents). An `issuer` subject carries one more member, `iss`: the one name the key issues as,
  compared byte for byte with the issuer name in the token. A `jwk` subject carries no `iss`. A name is 1 to 255
  bytes of visible ASCII (0x21 to 0x7E): no space, no control character, nothing outside ASCII, so two names that
  look the same are the same bytes. Everything else is the link it already was: the registrar's hybrid signature,
  two status bits, logged before valid, one link per key, the three kinds of revocation.
- **A separate consent.** The issuer's key signs `{iss, nbf, passport, purpose: "ainra-issuer-link-pop-1",
  registrar, thumbprint}`. That is not the consent of an ordinary link. A key that agreed to be linked as itself has
  not agreed to answer for every token it signs, and the reverse; a registrar cannot turn one into the other, and a
  consent given for one issuer name is not a consent for another.
- **The gate says how it used the key.** Every check takes one more input, `issuer`. Absent: the key verified the
  request. Present: the key verified a token, and this is the issuer name in that token. A link is consent to one
  use. An issuer link presented for a request, an ordinary link presented for a token, and a token naming another
  issuer are each refused at the step where the consent is checked, with that step's reason (`sig_invalid`). No new
  reason; the frozen set is unchanged.
- **A valid answer** names the registrar, the operator, the passport, the scope and the issuer.

*What an issuer link may be read to mean.* While its bits are clear: the named operator answers for tokens signed by
this key that name this issuer. Revoking the link refuses all of them, at every gate, within the gate's own
freshness class.

*What it may not be read to mean:*

1. **It does not say the key belongs to the issuer.** The consent proves the key's holder agreed. It does not prove
   the holder is the system that name belongs to. A gate learns which key is an issuer's where it always has: from
   the keys that issuer publishes. So a gate takes the key from the issuer and never from a link, and it finds the
   link by the key it verified the token with, never by the issuer's name. Someone who links their own key under
   another system's name gains nothing at a gate that does this: no token of that system verifies under their key.
2. **It does not vouch for the agent a token names.** The operator answers for the issuer. Whether the issuer checked
   anything before naming an agent is the issuer's affair, as it was before.
3. **It does not make a token genuine,** fresh, or meant for this gate. Signature, audience and expiry are the gate's
   ordinary check, done first.
4. **It is not the issuer acting.** The issuing key signing a request directly is not covered.

*Registrar:* `POST /link` takes an optional `issuer`. With it the consent must be the issuer one and the name
well-formed; the rest of the intake is unchanged. **The open demo door refuses issuer links**: it takes a name of
the caller's choosing with no token, and would let a stranger write any system's name into a published index.

*Rejected:*
- **A record of its own** (`ainra-issuer-link-1`). The same eight verification steps a second time, in three
  implementations and three gates, to change one of them.
- **No issuer name in the link.** Shorter, and then a key that signs for two issuers cannot be linked for one of
  them, the answer cannot say which issuer was attributed, and a consent is silent about what it is for.
- **Looking links up by issuer name.** That makes the link index a key directory for other systems: whoever links
  first under a name supplies its key. See the first limit above.
- **A new reason for "wrong use".** The reasons are frozen, and the consent step's reason already means "this key did
  not agree to this".
- **The registrar fetching the issuer's published keys before signing.** It would put a network fetch chosen by the
  caller inside the registrar. A registrar should check that the key is one the named issuer publishes, by its own
  means; the reference daemon does not, and says so here.
- **Names outside ASCII, or a pattern for many names.** Both are ways for two different names to pass for one.

*Held to:* `vectors/v1-link` l54 to l75, on their own seed (the 53 earlier vectors are byte-identical), in the three
implementations (`make diff`, 75 of 75) and the three gates (`make link-parity`, 75 of 75, each through the gate's
token door where the vector says the key verified a token). The corpus covers: a valid issuer link for a P-256 and
for an Ed25519 key; its own bit and its operator's bit set; a token naming another issuer; each kind of link
presented for the other use, the empty issuer name included; the ordinary consent in an issuer record; a consent for
another name; a consent by another key; a token verified with a key the link does not name; each malformed shape of
kind and name; the longest name and one byte more; a narrowed issuer link; an unknown kind. Removed once each on 16
November 2026, with these vectors going red: the use check (l57 to l60, in each of the three implementations), and
in the core the comparison of the issuer name (l57), the separate consent (l54 to l56, l72 to l74), the name's
grammar (l68 to l71) and the tie between kind and name (l65, l66). `make issuer-link-e2e` (in `make live-drills`) runs the whole path against
a running registrar with a token issuer that contains no AINRA code.

*Found on the way:* the hosted verifier (`services/verify`) took 32-byte keys only, so since D-082 it answered
`schema_violation` for every secp256k1 and P-256 link. It now takes a key of any link algorithm, and `issuer`.

*Limits:*
- **No outside system has linked a key.** The issuer in the drill is a stand-in the drill starts.
- **One name per key.** A key that several issuers share (some systems use one signing key for many tenants) can be
  linked for one of their names. The others read `sig_invalid` at a gate, not "not linked".
- **Each new signing key needs its own consent.** Systems that rotate their token keys every few weeks must sign a
  consent with each new key, and the old key's link is revoked or left to expire.
- **A decision record names the issuer's key, not the agent.** Every agent of one issuer looks the same in a gate's
  decision log. A gate that needs the agent keeps the token's own identifier in its own log; the record format is
  unchanged.
- **RSA keys cannot be linked** (step 3), and the largest identity systems sign with them.
- **A careless gate is not protected.** A gate that takes the key from a link, or looks a link up by issuer name,
  can be shown a link someone made for their own key under another system's name. See "may not be read to mean", 1.
- Everything runs under a TEST root (step 5).

*Not changed:* the Standard, the passport, every earlier vector and verdict, the frozen reasons, the decision record
format, the meaning of every existing link and of every existing call (an absent `issuer` is the use there has
always been).

*Status:* ACCEPTED 2026-11-16, on the operator's instruction to continue. Plan: PLAN-M55.

## D-111 — A distrust cutoff pins the log head at the cutoff (M53 R1)

*Problem:* our own AI review of 7 November (D-104) found that graduated distrust (D-044) can be walked around by the
registrar it is aimed at. A distrusted registrar still holds its log key. It can fork its log, place a new passport
at a position below its own cutoff, sign a checkpoint of the forked tree, and present the passport against it. Every
verifier proved inclusion under any checkpoint the registrar's log key signed, then compared the position with the
cutoff, so the forked passport was valid. The fork proof of D-098 detects the fork, but only once someone holds both
histories, and the passport works everywhere until then. The finding was published in D-104 on 7 November 2026 and
stayed open for nine days.

*Decision:*

- **The directory entry gains `distrust_root`**: base64url of the RFC 6962 root of the registrar's log at exactly
  `distrust_from_leaf` leaves, the history the root leaves standing. It is present only beside a cutoff and is 32
  bytes; anything else is a malformed entry, and a directory with one accredits no one. It is omitted when absent,
  so every earlier directory keeps its signed bytes.
- **Verification.** When an entry carries a pinned head, the presented checkpoint must be that head, size and root,
  or the answer is `registrar_distrusted`. Inclusion of the passport, of every delegation hop and of a link is then
  proven against the pinned head. The same rule applies in the transfer door to an operator key's receipt. No new
  reason; the frozen set is unchanged.
- **The pin stands in for the registrar's checkpoint signature.** The head is the root's own statement in the
  dual-root-signed directory. An emergency that distrusts a registrar often also revokes its delegate, and that must
  not take honest earlier work down with it. Without a pin, a cutoff is checked exactly as before.
- **The ceremony tools.** A DISTRUST_FROM_LEAF request may carry `change.head`: a checkpoint of the registrar's own
  log at exactly the cutoff's size, signed under the log root the directory lists (the same check as a fork proof's
  checkpoints). An adverse request must carry one. A registrar distrusting itself may set a cutoff its log has not
  reached yet and pin the head later at the same leaf. Once a cutoff carries a pin, every later cutoff for that
  registrar carries one, and no epoch drops or changes a pin while its cutoff stays: otherwise a distrusted registrar
  could move its own cutoff earlier without a head, drop the pin, and fork below the new cutoff. New check
  `cutoff-head`; `cutoff-monotone`, `entry-shape` and `proposal-cutoff` extended (docs/ACCREDITATION-CHECKS.md).
- **Proofs at the pinned size.** A holder presenting a distrusted registrar's earlier passport needs an inclusion
  proof at the pinned size. Anyone with the first n leaves can compute one; `TestLog::inclusion_proof_at` does.

*Rejected:*
- **A cutoff with no root counts as full distrust.** It would change the recorded verdict of every distrust vector
  in the corpus and refuse honest work that no one forked. Directories from before this change keep the old rule.
- **A consistency proof from the pinned head to whatever checkpoint is presented.** It keeps holders' newer proofs
  usable, and adds a field to every bundle of every registrar for a case that concerns one distrusted registrar.
- **Keeping the registrar's checkpoint signature as well as the pin.** See above: the emergency that distrusts a
  registrar is the one most likely to revoke its delegate.
- **The root picking the pinned root without the registrar's signature.** The root would be stating a history it
  cannot show anyone. The head must be one the registrar itself signed.

*Held to:*
- `vectors/v1-gate` g38–g43 and `vectors/v1-link` l76–l77, on the existing seeds; the 37 and 75 earlier vectors are
  byte-identical. They cover the pinned head accepted; a forked history at the same size refused although the
  registrar's own log key signed it; the pin standing in for a revoked delegate, and the same revocation refusing
  the checkpoint without a pin; a pin without a cutoff and a pin of the wrong length making the directory accredit no
  one; the same two outcomes for a link.
- Removed once from each of the three implementations on 16 November 2026: the forked history (g39, l77) read
  `valid`, and g40 read `checkpoint_invalid`.
- The ceremony tool's tests (each new refusal by name, the pin written into the proposal), `make sign-epoch-rehearsal`
  (an adverse request with no head is refused by `cutoff-head`; the ladder and fork-proof requests carry a real head
  signed by the registrar's own log key), and `make desk-drill` (the steward's emergency stop names its head).

*Limits:*
- **The root chooses a history.** When a log forked, the head the steward names is the history left standing; the
  other one's passports are refused. That is a judgement, and it is recorded in the request and the directory.
- **Holders need a proof at the pinned size.** The reference registrar's `/present` proves against its current
  checkpoint, and a distrusted registrar has no reason to help. A mirror of the log's leaves is enough to compute
  the proof; a tool that does it from a published log is not built.
- **Older verifiers.** Released Rust-based verifiers (the edge package and the CLI) refuse a directory carrying a pin,
  because entries refuse unknown fields: they stop rather than accept. Released TypeScript and Python packages ignore
  the field and check the old way, so they remain open to the fork until upgraded. A release carrying this change is
  needed before a pin is ever published.
- No production directory has a cutoff today, and the test network's directory has none.

*Not changed:* the Standard, the passport, every earlier vector and verdict, the frozen reasons, a directory with no
cutoff or with a cutoff and no pin.

*Status:* ACCEPTED 2026-11-16, on the operator's instruction to continue with the plans. Plan: PLAN-M53 R1.

## D-112 — Link accepts RSA keys, as RS256 and PS256 (M55 step 3)

*Problem:* the large identity providers sign their tokens with RSA. Issuer links (D-110) took Ed25519, secp256k1 and
P-256 keys only, so the systems most agents' tokens come from could not be linked. D-108 left two questions to this
step: which library, and how a gate tells an RSA key from the others, since RSA keys have no fixed length.

*Decision:*

- **`subject.alg` may be `RS256` (RSASSA-PKCS1-v1_5 with SHA-256) or `PS256` (RSASSA-PSS with SHA-256, MGF1 with
  SHA-256, a salt of exactly 32 bytes), as JOSE registers them (RFC 7518).** One RSA key is linked under one of the
  two; its thumbprint is the RFC 7638 one over `{"e","kty":"RSA","n"}`.
- **Keys of 2048 to 4096 bits, public exponent 65537 only.** Below 2048 bits is weak; above 4096 bounds a gate's
  work. One exponent means one encoding per key, and every identity system checked publishes 65537.
- **The presented key is the DER SubjectPublicKeyInfo**, the form a certificate, `openssl rsa -pubout -outform DER`
  and WebCrypto's `spki` export carry, **in its one canonical encoding.** Each implementation builds the canonical
  bytes from the modulus and compares them with what it was given, so non-minimal lengths, absent parameters, a bare
  PKCS #1 key, another exponent or trailing bytes are not a key. The generator checks that the canonical form is
  byte for byte what openssl writes.
- **No change to how a gate passes a key.** 32, 33 and 65 bytes keep their meanings and anything longer must be an
  RSA key; the shortest one accepted is 294 bytes. The stated-algorithm parameter D-108 anticipated is not needed.
- **The consent is as long as the modulus**, 256 to 512 bytes at the schema step, exactly the modulus length at the
  consent step.

*Libraries:*
- **Rust:** RustCrypto `rsa` 0.10, verify only, default features off (`pkcs1v15` on). Its one advisory
  (RUSTSEC-2023-0071, the Marvin timing attack) concerns private-key operations and is fixed in 0.10; `cargo audit`
  is clean. Its digests are the sha2 0.11 line already in the tree.
- **Python:** `cryptography` (OpenSSL), already a dependency.
- **TypeScript: a small verify-only implementation, written here.** This is the SDK's one exception to "audited
  libraries only". None of its audited libraries does RSA, and WebCrypto's RSA is asynchronous, while every check in
  the SDK is synchronous and runs unchanged in a browser. Making it asynchronous would change every caller of
  `verifyLink`. The code verifies only: no private key, nothing secret to leak by timing. RS256 is checked by building
  the one valid encoding and comparing bytes; PS256 follows RFC 8017 §9.1.2 with the salt fixed. It is held to the
  corpus beside the two library implementations, and the live drill checks it against WebCrypto's own signatures.
- **Generator:** RS256 and PS256 signing by hand with `num-bigint` and fixed test keys (`rsa_test_keys.rs`, public
  test material like every seeded key there), with the PSS salt derived from the message, so the corpus regenerates
  byte for byte.

*Held to:*
- `vectors/v1-link` l78–l92 on their own seed; the 77 earlier vectors are byte-identical. RS256 at 2048 bits, PS256
  at 3072, RS256 at 4096; an RS256 issuer link; a 20-byte PSS salt; a PS256 link with an RS256 consent; a consent
  shorter than the modulus; a 1024-bit key; a 4104-bit key; exponent 3 as openssl writes it; a bare PKCS #1 key; one
  byte after the key; an RSA key presented for an Ed25519 link and the reverse; another RSA key.
- `make diff` (92 of 92, three implementations), `make link-parity` (92 of 92, three gates).
- Removed once on 17 November 2026: the fixed PSS salt (l81 read valid in each of the three implementations), the
  canonical-encoding comparison (l86, l88), the minimum size (l84). The check that an RSA key fits only an RS256 or
  PS256 link is also made by the thumbprint, which names the key type, so no vector can isolate it; it stays as
  defence in depth.
- `make issuer-link-e2e` step 9: an RS256 issuer whose key and tokens come from the platform's WebCrypto is linked by
  the registrar, its token attributed, then refused after revocation.

*Cost:* the edge engine grew to 862 KiB (294 KiB compressed); its ceiling moved from 832 to 896 KiB, with the reason
where it is set. The browser verifier did not grow.

*Limits:* only exponent 65537 and SHA-256. A system that signs with PS384, RS512 or another hash cannot be linked
yet; PS384 is on the list from the 15 November intelligence brief. Everything still runs under a TEST root.

*Not changed:* the Standard, the passport, every earlier vector and verdict, the link record's fields, how a gate
passes a key.

*Status:* ACCEPTED 2026-11-17, on the operator's 15 November answer ("RSA next"). Plan: PLAN-M55 step 3.


## D-113 — A delegation chain names parties that hold passports (PLAN-M53 R2)

*Problem:* our own AI review of 7 November (D-104) found that a delegation hop's two signatures were checked under keys
the presentation itself supplied (`chain_keys`). Anyone who could write a passport could also write its chain: make
up keys for "the owner" and "the desk", sign the hops with them, and present those keys. The chain then proved no
more than the registrar's word. The code had said since M2 that key resolution was the caller's job, "from the
parties' passports", and nothing did it.

*Decision:*

- **A directory entry may say, per registrar, from which log position its chains are bound:**
  `chains_bound_from_leaf`. For a passport that registrar logged at that leaf or after, and that carries a chain,
  the verifier requires every party to be bound to a passport of its own. Keyed on the log position for the reason the
  distrust cutoff is (D-044): an entry cannot be moved below it. Absent, chains are checked as before D-113, which is
  what keeps the 178 earlier chain vectors at their recorded verdicts. It is set in the signed directory, so only the
  roots can set it, and anyone can see it.
- **The presentation carries `chain_parties`:** one passport per delegator (hop *i*'s `from`), with its issuer
  signature, its leaf index and its inclusion proof. The last party is the subject, whose passport is the one
  presented.
- **Step 9d, after the log step,** because only then is the passport's leaf index a proven fact and so only then is
  it known whether the rule applies. Under the rule each party passport must pass the schema gate, be issued by the
  same registrar as the passport (its `iss`), name exactly the party the hop names (`sub` = the hop's `from`), carry
  that registrar's valid signature, be inside its window now, and be in the log under the presentation's own
  checkpoint (below any distrust cutoff, which stays `registrar_distrusted`). The key that signed each hop as delegator
  must be one of that party passport's `keys`, and the last hop's counter-signature must be by one of the subject
  passport's own `keys`. Any of these failing is **`chain_party_unbound`**, a new reason (21 → 22). Party passports
  where the rule does not apply, or one too few, are `schema_violation`: one shape per rule.
- **The registrar holds no party's key.** It issues a bound chain only when every hop carries both parties'
  signatures (`HopSpec.sig_from`, `sig_to`), checks them under the delegators' passports and the new passport's own
  `holder_key` (D-063), and refuses an unsigned chain once it binds chains. `POST /bind-chains` (write-authorized,
  idempotent) binds them from the end of its log; its accreditation then says where, and the directory carries it.
  The directory workbench gains `BIND_CHAINS`, a request the registrar files about itself (`chains-bound`), and a
  binding is never dropped or moved (`proposal-chains-bound`).

*Held to:*
- `vectors/v1` chain-bound, chain-party-unbound, chain-parties-shape and chain-party-distrusted: 15 vectors on their own
  seed (1169 → 1184). Every earlier vector is byte-identical.
- `make diff`: 1184 of 1184 in the Rust core, the TypeScript SDK and Python.
- Removed one at a time on 17 November 2026, each rule turns exactly its own vector: the delegator's key (0000), the
  subject's key (0001), the name (0007), the same registrar (0003), the issuer signature (0004), the window (0005),
  the inclusion proof (0006), the cutoff on a party (distrusted-0000), the count (shape-0000 and -0001), party
  passports where the rule does not apply (shape-0002), and the log position (bound-0002). In Python the count rule
  is also caught by its catch-all: without it, the missing party raises and the verifier answers `schema_violation`.
- The registrar test `a_bound_chain_is_signed_by_its_parties_and_verifies_with_their_passports`: an unsigned chain and
  a hop signed by a key outside the delegator's passport are refused; the bound one verifies after the log has grown,
  through the wire path every gate uses; without its party passports it is refused; it survives a reload.
- The workbench test `a_registrar_binds_its_chains_once_and_the_binding_never_moves`.

*Cost:* a verifier now sees each delegator's passport, every claim of it (docs/LEAK-LEDGER.md). Selective disclosure
was given up in D-090; this follows from it.

*Limits:*
- A party's own revocation does not revoke what it delegated. The subject's status bit still does, and the registrar
  refuses to issue a new chain from a revoked delegator. Revoking a subtree is later work.
- Every party must be at the subject's registrar. A chain across registrars is refused while the rule applies.
- The fixture registry in `site/data` keeps its unbound specimen chain: its directory does not bind chains, so it
  verifies as before, and says nothing about the test network.
- Verifiers released before D-113 read a directory that binds chains in two ways, as with D-111's pinned head: the
  Rust ones (edge, CLI) refuse the whole directory (`deny_unknown_fields`), which stops rather than accepts; the
  TypeScript and Python ones ignore the field and check chains the old way, which stays open. So the release carrying
  D-113 (0.10.0) is published before any directory that binds chains, and the test network's is signed after it.

*Not changed:* the Standard, the passport format, the hop's signed bytes (D-012), every earlier vector and verdict.

*Status:* ACCEPTED 2026-11-17, on the operator's word of 17 November ("do all"). Plan: PLAN-M53 R2.

## D-114 — How AINRA changes: proposals anyone writes, three kinds of change, supported versions

*Problem:* every rule change so far began as the operator's word and was written up afterwards (D-001 to D-113). Nobody
outside could see a change coming, object in time, or tell which kind of change it was. The owner asked on 17 November
2026 for an update system like the ones open networks use (improvement proposals, soft and hard changes, maintenance
and security releases), in AINRA's own way. Research: how those networks and others change their rules, and how
token-voted organisations have failed (the private strategy note of 17 November).

*Decision:*

- **AINRA Change Proposals** ([CHANGE-PROPOSALS.md](CHANGE-PROPOSALS.md), [proposals/](proposals/)). Anyone writes one;
  the register's keepers number it and check its form, never its merit (`make proposals-check`). A rule change is open
  for at least 14 days and is decided only when every substantiated objection has a written answer in the proposal. A
  decision record still records the decision; the proposal is its front door. ACP-0001 is this process.
- **Three kinds of change.** A *soft change* is a rule a directory entry turns on from a log position, which old
  software and every earlier record survive (D-044, D-111, D-113 are all of this kind). A *hard change* is a new
  edition of the Standard with its own corpus, two editions supported at once, the old one ended at a log position.
  A *maintenance or security release* changes no rule.
- **Verifiers first.** The release that checks a new rule is published before any directory turns it on (the lesson
  D-111 and D-113 wrote down).
- **Supported versions** ([SECURITY.md](../SECURITY.md#supported-versions)): the two newest minor lines get security
  fixes.

*Rejected:* a token vote (bought weight; see ACP-0002, a draft for the charter); a calendar date as the switch (a date
can be argued with, a log position cannot be backdated); a single "upgrade day" for everyone (verifiers are sovereign
and upgrade when they choose).

*Not built yet:* readiness signals in accreditations and time-boxed activation; editions (none needed so far); the
chambers that will decide after genesis.

*Not changed:* the Standard, the charter, any verdict.

*Status:* ACCEPTED 2026-11-17, on the operator's word ("and any of that too", answering the research). Proposal:
ACP-0001.

## D-115 — AINRA is the shared identity root of Web4, and says what that does not mean

*Problem:* the owner's direction of 17 November 2026: AINRA is to be "the godfathers of Web4", a Web4 organization,
the one root of its field. Two research passes the same day: how shared roots and standards became universal (the
DNS root and its registrars since 1999, a free certificate authority that came to issue most of the web's
certificates, member-owned payment networks and their antitrust history, a member cooperative for interbank
messaging, barcode and connectivity standards bodies, the IETF); and what "Web4" means today (the European
Commission's "Web 4.0" policy track, which names AI agents among the non-human entities identity systems must handle;
a 2026 wave of crypto projects using "Web4" for agents with wallets; no use by the large platforms, the IETF, W3C or the
US and UK regulators).

*Decision:*

- **AINRA presents itself as the identity layer of the internet for AI agents: a global network for Web4, the web in
  which software acts on people's behalf.** The order of the existing wording rule is kept: what it is, how it works,
  its form last.
- **"Web4" is a defined era word, never a brand**: one definition and where it stops in [WEB4.md](WEB4.md); always beside
  "no token, no coin"; "Web 4.0" in European settings; not used in standards or regulatory filings, whose own
  vocabulary (agent identity, authentication, delegation, revocation, oversight) is used there; never in the name,
  domain, logo or protocol identifiers; never claimed as a trade mark.
- **The category is owned by defining the bar**: three testable Web4-ready criteria (identification before admission, a
  revocation refused within a stated freshness class, a decision record), checked with the open tools and certified by
  no one for a fee.
- **One root, not a monopolist**: the neutrality commitments are proposed as [ACP-0003](proposals/ACP-0003-neutrality-commitments.md),
  open until 1 December 2026, under the process of D-114.

*Rejected:* calling AINRA a monopoly in public (it invites exactly the resistance that keeps a root from being
adopted, and the charter forbids the conduct that would make it one); a "Web4" trade mark (descriptive, contested, and
the opposite of a neutrality signal); "Web4" as the first word anyone reads (it signals a crypto pivot to the audiences
that decide adoption).

*Not changed:* the charter, the Standard, any rule a verifier applies.

*Status:* ACCEPTED 2026-11-17, on the operator's word ("lets become … the godfathers of web4 so ainra is also a web4
organization"). The commitments themselves wait for ACP-0003.

## D-116 — Anyone can watch a registrar's log: every entry served, and a monitor that names the unexpected

*Problem:* the Standard says anyone may monitor a registrar, and the accreditation prerequisites name a "funded
competitor monitor", yet a registrar served only its checkpoint and the records it chose to list. A registrar could log
a passport in an operator's name and leave it out of its export, and nobody outside could tell. PLAN-M53 step 11.

*Decision:*

- **`GET /log/entries?start&end`** on the registrar: the log's entries exactly as appended, base64url, at most 256 per
  page. The log holds no personal data (charter 4), so every entry is public, as certificate-transparency logs are.
- **`ainra monitor`**: authenticates the directory against pinned roots and takes the registrar's log key from it;
  checks the current checkpoint's signature under that key; checks the consistency proof from the size it saw last
  (`FORK`, `ROLLBACK`); downloads every entry and rebuilds the tree, which must give the signed root (nothing hidden,
  nothing added); and names every passport under a watched operator that is not on that operator's own list
  (`UNEXPECTED ISSUANCE`). It holds no key. Its state never advances past a fork, a rollback or a hidden entry.
- `kits/monitor` documents it; `make monitor-e2e` is in `make live-drills`.

*Held to:* `make monitor-e2e` against the live registrar: an expected passport passes (exit 0); an unexpected one is
named; a feed that hides one entry is refused because the entries no longer rebuild the signed root; a state larger
than the log raises ROLLBACK; a state with another history raises FORK. The registrar test
`the_log_serves_every_entry_a_page_at_a_time` rebuilds the log's own root from the served entries.

*Limits:* a monitor downloads the whole log on each run (fine at the test network's size; tiles or a stored tree come
with the production log, PLAN-M53 step 19). It sees what is logged, not what a registrar might sign and never log; that
is what logged-before-valid already refuses at every verifier. Status-list changes are not watched yet.

*Not changed:* any rule a verifier applies; the format of any entry.

*Status:* ACCEPTED 2026-11-17, on the operator's word ("do fully continue"); no rule changes, so no proposal window
(D-114).

## D-117 — The test root's seed is sealed at rest, and the test network can live on a node of its own

*Problem:* one laptop was the whole test network: both registrars, the witness, the published record, and the test
root's 32-byte seed (D-109) in plain bytes. When the laptop slept, the network stopped answering. And the seed that
signs every directory of the network sat, readable by anything running as the operator, on a machine used every day,
which a root should never do. The operator asked for both to be solved before any hardware arrives.

*Decision:*

- **Sealed at rest.** `tools/root-seal.sh seal` encrypts the seed (and its backup copy) under a passphrase only the
  operator knows (GnuPG symmetric, AES-256, iterated and salted SHA-512 key derivation at the largest count), proves the
  sealed copy opens to the same 32 bytes, and only then shreds the plain one. `tools/stage.sh` opens a sealed seed into a
  RAM file system (the per-user runtime directory, else `/dev/shm`; never a disk) for one signing, the operator typing
  the passphrase, and shreds it the moment the directory is signed, whatever the outcome; a guard shreds it after ten
  minutes in any case. The seed is never printed and never on a command line.
- **No stray roots.** `tools/stage.sh` no longer makes a fresh seed for a network that has already published a root
  (it could only meet the change-of-root refusal, and would leave a secret behind); without the seed it refuses and
  names the machine that should sign.
- **A home node.** `deploy/home-node/` moves the running network to an always-on node (`move-to-node.sh`: stop here,
  copy the state without the seed, start there, check the node serves the same roots, then mark this copy moved),
  installs a watch there (`tools/home-watch.sh` every five minutes: `ainra ctl status` against pinned roots and
  `ainra monitor` against each registrar; one alert per distinct alarm and one when it clears), and signs from the
  operator's machine through an ssh tunnel (`sign-for-node.sh`): the seed never reaches the node.
- **One network runs once.** After a move, `tools/stage.sh up` and `make stage-install` refuse to start the copy left
  behind: two registrars with one key and one log would fork it. `AINRA_STAGE_TAKE_BACK=1` brings it back on purpose.

*Held to:* `make root-seal-drill` (in `make ci`, hermetic, a throwaway seed): the sealed copy opens in memory, 0600, to
the same bytes; a wrong passphrase, a second seal over the first, a tampered sealed file and a runtime directory on a
disk are each refused. Against the running test network, a sealed throwaway root was opened, used by `accredit`, refused
as not this network's root, and shredded; the published record was unchanged. `make home-watch-drill`: a planted fork
alarms once, is not alerted again, and its clearing is reported. `install.sh install --watch-only` was installed,
ran its first round clean over both registrars and the record, and was removed.

*Limits:* sealing protects the seed at rest, not while it is open: anything running as the operator during the minute
of a signing could read it. A machine that never touches a network (directories in and out by USB or QR, D-101) is the
next step, when the hardware is there. The move and the tunnel signing were checked only as far as one machine allows
(a dry run, the guards, shellcheck); their first real run is on the node. The node still binds loopback, so the network
is no more reachable by a stranger than before. None of this is about the production root, which is born at the genesis
ceremony from its custodians' keys (D-094).

*Not changed:* any rule a verifier applies; the format of any record; the test network's root.

*Status:* ACCEPTED 2026-11-17, on the operator's word ("lets solve this … for now lets focus on ainra first"); no rule
changes, so no proposal window (D-114). The operator seals the real seed by running `bash tools/root-seal.sh seal`.

## D-118 — A passport's signed bytes are canonical: one passport, one byte string, everywhere

*Problem:* a link's and a decision record's signed bytes must already be canonical (D-029), so each has exactly one
spelling. A passport's did not: every implementation parsed the claim bytes and checked them field by field. JSON
parsers disagree on a repeated key: JavaScript's and Python's keep the last copy, others keep the first, the Rust core's
typed decode refused one in a typed field but kept the last inside a free-form object such as `transfer_history`.
Measured on 17 November 2026, while checking an outside threat list ("parser differentials"): passports whose signed
claims repeat `tier`, `authority.class`, or `transfer_history[0].from` were VALID in the TypeScript and Python
verifiers; the core refused the first two and accepted the third. A registrar, alone able to sign such bytes, could
show a first-copy verifier one passport and a last-copy verifier another under one signature. The log does not help:
it commits the canonical body, which is the last-copy reading.

*Decision:* the passport schema gate (step 1, in all three implementations, and for chain parties' passports under
D-113) requires the signed claim bytes to equal the canonical encoding of what was parsed, else `schema_violation`.
A repeated key cannot pass, since the canonical form holds each key once; neither can any other second spelling of the
same passport (whitespace, key order, escapes). Every issuer already signs canonical bytes, so no honest passport is
affected: all 1184 earlier vectors are byte-identical and keep their verdicts.

*Held to:* three new vectors (`duplicate-key-0000` top level, `-0001` nested typed object, `-0002` free-form object),
each `schema_violation` in the core, the TypeScript SDK, Python and the browser engine; `make diff` 1187/1187 in all
three; the vector generator's self-check refused to write the corpus while the core accepted `-0002`. Mutation: with the
new comparison removed from the TypeScript and Python verifiers, all three vectors return VALID again.

*Limits:* other signed material already had this rule (links, decision records), or is signed over a canonical
re-encoding of the parsed object (hops, instance credentials, the directory): there only the reading whose canonical
form is the signed one can pass the signature, so a repeated key can make one verifier refuse but never make two accept
two different meanings. The integer-spelling divergence of D-054 is in instance credentials and stays open.

*Not changed:* the format of any record; any reason code. A passport an honest registrar issued verifies as before.

*Status:* ACCEPTED 2026-11-17, a security fix bringing three implementations to one answer, on the operator's word
("please fully continue"). It refuses bytes no conforming issuer produces, so it is a maintenance and security change
under D-114 rather than a rule change; it ships in the next patch release of each supported line.

## D-119 — A node light enough for a small board: built elsewhere, and a monitor that keeps only the log's edge

*Problem:* the operator's always-on node is a small single-board computer. Two things in the network's tooling did not
fit one. Compiling the programs (whole-program optimisation over post-quantum signature code) is long and wants more
memory than such a board has to spare, and every install script compiled on the machine it ran on. And `ainra monitor`
downloaded and held every entry of a registrar's log on every run (D-116's stated limit): work and memory that grow
with the log forever, on the machine least able to afford it. The operator's comparison: models too large for a small
machine are run a layer at a time, from disk; do the same for the network.

*Decision:*

- **Built here, run there.** `deploy/home-node/build-for-node.sh` builds the node's programs (registrar door, witness,
  `ainra`) on the operator's machine for 64-bit ARM as static programs, starts each once under an emulator when one is
  installed, copies them to the node and marks them with their commit. `tools/stage-install.sh` and
  `deploy/home-node/install.sh` compile nothing when the node's checkout is at that commit, and then need no compiler
  at all. The signing tool is never sent: a node does not sign (D-117). `move-to-node.sh` builds first.
- **The monitor keeps the log's edge, not the log.** Between runs `ainra monitor` keeps the RFC 6962 compact range of
  what it has checked: the roots of the perfect subtrees along the tree's right edge, at most 64 hashes for any size.
  The next run checks the consistency proof as before, then reads only the entries added since, a page at a time,
  appends them to the kept range, and requires the signed root. A kept range whose shape cannot be a compact range of
  its size, or whose root is not the root it saw, is not trusted: the run reads everything (`--full` forces that). An
  unexpected passport now also holds the state back, so a resumed run cannot report it once and then never again.

*Held to:* `the_compact_range_gives_the_full_trees_root_at_every_size` (every size from 0 to 1,100, at most 11 hashes,
read back from its saved form, and a misshapen one refused); `make monitor-e2e` step 6 against the live registrar: after
304 checked entries the state holds 4 hashes and the next run reads only the new entries, while steps 1 to 5 (an
unexpected passport, a hidden entry, a rollback, a fork) are still caught; `make home-watch-drill`. The ARM programs
were built in 55 seconds here, and under an emulator the `ainra` monitor checked the live test registrar and the
witness started and answered.

*Limits:* the first run against a log still reads all of it once (a page at a time, so its memory does not grow with
the log). The registrar itself still holds its log's tree in memory; that matters at production size, not at the test
network's (PLAN-M53 step 19, tiles). The prebuilt programs were run under emulation, not yet on the node itself.

*Not changed:* any rule a verifier applies; any record; what a monitor checks.

*Status:* ACCEPTED 2026-11-17, on the operator's word ("this raspberry isn't that powerful … we should invent some
way"); tools only, no rule changes (D-114).

## D-120 — A registrar the network does not run can join the test network, on a fingerprint given by a second channel

*Problem:* the plan's phase 0 needs one registrar that is not us (ainra-private plan, 17 November 2026). The test
network could not take one. `tools/stage.sh` signed and published exactly its own two registrars, at fixed local
addresses; the old onboarding script ran a third one on the same machine and, from before directories were signed by
the root (D-109), wrote an unsigned directory into the published record. And nothing tied a new registrar's keys to
the organisation joining: whoever controlled what an address served could have had their own keys signed in.

*Decision:*

- **Outside registrars are listed** by the root's holder in `stage/genesis/outside-registrars.json`: an id, an http(s)
  address, and a fingerprint. The list sits beside the signed directory, so it travels to a home node with it (D-117).
- **The fingerprint arrives by a second channel.** `tools/registrar-fingerprint.mjs` computes it, on both sides, as the
  SHA-256 of the canonical JSON of the accreditation's identity fields (registrar, issuer, log and status keys, log
  origin, status-list address). Signing fetches each listed registrar's accreditation and refuses, with nothing signed,
  unless it has the listed fingerprint. A key rotation changes the fingerprint, as it must.
- **Publishing survives an outside registrar's outage:** its last published copy is kept (its signed status then
  ages, and verifiers refuse it once stale), and one never published is left out until it answers. Our own registrars
  not answering still stops publishing, as before.
- **The formal path is the production one:** the registrar also files `ainra directory request ACCREDIT`, signed by
  each of its keys and naming the Standard §3 prerequisites, checked with `ainra directory check-request`
  (docs/ACCREDITATION-CHECKS.md). `kits/registrar` describes both for the joining organisation and for the root's holder.
- `tools/onboard-registrar.sh` is retired. The network script's folder and addresses can be moved by environment
  variables, for drills; unset, they are what they were.

*Held to:* `make registrar-join-drill`, on a whole throwaway network (spare ports, its own root): an outside registrar
issues with keys of its own; its formal request passes `check-request`; listed with a wrong fingerprint it is refused
by name with the signed directory unchanged; with its own fingerprint it is signed in at the next epoch, `ainra ctl`
reads three registrars under the root, and `ainra monitor` checks its log under the key the root's directory gives it;
stopped, publishing goes on with its last copy. Mutation: with the fingerprint comparison removed, the drill fails at
the wrong fingerprint. The real network was checked unchanged after each run.

*Limits:* the fingerprint binds keys to whatever the second channel vouches for; it is as good as that channel. The
test network signs whatever its holder lists; the production root adds the custodians' review of the formal request.
An outside registrar on the wall clock and our pinned-clock test registrars sit in one record; the status freshness a
verifier sees is each registrar's own.

*Not changed:* any rule a verifier applies; the directory format; the accredit tool.

*Status:* ACCEPTED 2026-11-18, on the operator's word ("now please fully continue", plan phase 0 step 3); tools
only, no rule change (D-114).

## D-121 — A registrar's log speaks the public witness protocol: a permanent note key, signed-note checkpoints, `ainra witness-submit`

*Problem:* the plan's phase 0 needs three independent witnesses. The witnesses the transparency ecosystem runs speak
one protocol, c2sp.org/tlog-witness: a log submits its checkpoint as a C2SP signed note with a consistency proof, and
the witness returns a timestamped cosignature. AINRA's logs could not: their checkpoints are signed by the SLH-DSA log
root or by short-lived Ed25519 delegates (ADR-002), in AINRA's own JSON form, and a witness trusts one fixed key per log
and never re-keys. ADR-005 planned "C2SP checkpoint format, join the operating witness ecosystem"; it was not built.
Found by the phase-0 research of 18 November 2026, confirmed in the code.

*Decision:*

- **A permanent note key per log.** The registrar keeps an Ed25519 key in `note.secret` (32 bytes from the OS, 0600,
  made on first start, refused if readable by others), named by the log's origin. It never rotates with the delegates.
- **`GET /checkpoint`** serves the current head (the one `/witness-feed` signs with the log's own keys) as a C2SP signed
  note under that key; **`GET /note-key`** serves its verifier key. Both are read-only.
- **`ainra witness-submit`** takes the note to a witness: the consistency proof from the size the witness last
  cosigned, in standard base64, `POST /add-checkpoint`; a 409 is followed once from the size the witness names; the
  returned cosignature is checked under the witness's key (Ed25519 `cosignature/v1`) before it is recorded. Exit 0
  cosigned, 3 refused for a reason that may be an alarm (403 untrusted key, 422 inconsistent log).
- `ainra_services::note` formats and verifies signed notes, key ids and verifier keys, log signatures (type 0x01) and
  Ed25519 cosignatures (type 0x04); ML-DSA-44 cosignatures (0x06) are recognised and reported, not verified yet.
- **A scheduled round** (`tools/witness-round.sh`, `ainra-home-witness.timer` on a home node, hourly) submits each
  registrar's log to each configured witness, only when the log has grown or once a day, the rate a log promises a
  witness network; it does nothing until a witness that agreed to cosign is configured.
- How a log's note key is published by the root, and what verifiers may require, is a rule: ACP-0005 (Draft).

*Held to:* `make witness-c2sp-drill` against `litewitness`, an independent implementation of the witness protocol
(filippo.io/torchwood): told the origin and the note key as a witness operator would be, it cosigned the first
checkpoint (cosignature verified under its key), cosigned again after the log grew (our consistency proof accepted),
answered a stale submission 409 with its size and cosigned after the submitter's recovery, refused a corrupted proof
422, and refused 403 once it trusted another key for the origin; the scheduled round cosigned a grown log, sent nothing
for an unchanged one, and stayed idle with no witness configured. Unit tests: a note verifies under its key and no
other and not after its size changes; a verifier key whose id does not match is refused; a cosignature verifies only
over its own `cosignature/v1` message.

*Limits:* the test network's origins (`ainra-log/<registrar>`) are not the schema-less URLs C2SP recommends; ACP-0005
proposes permanent URL origins for production logs. Nothing yet carries cosignatures to verifiers, and no verifier
requires them. No outside witness cosigns yet: the request to the public witness network is the operator's own.

*Not changed:* any verifier rule; the directory; the checkpoint signatures verifiers check today.

*Status:* ACCEPTED 2026-11-18, on the operator's word ("yes yes": run an independent witness locally; draft the
change proposal); tools only (D-114). The directory part is ACP-0005.

*Addendum 2026-11-19 (ML-DSA-44 cosignatures verified):* `ainra_services::note` now verifies type 0x06 cosignatures
too: ML-DSA-44 over the `subtree/v1` message for the whole tree [0, size), with an empty context, the key 1312 bytes and
the signature 2420. The line above ("recognised and reported, not verified yet") no longer holds. *Held to:* a unit test
pinned to a cosignature made by torchwood v0.10.0 (Go `crypto/mldsa`), not by this code
(`services/ainra-services/src/testdata/mldsa44-cosignature.txt`): it verifies, and does not over another size, another
origin, or with one signature byte flipped; changing one field of our message makes the test fail. Tools only.

---

## D-122 — The test network can keep real time: an opt-in clock, a dated directory, exports proven against today's checkpoint

*Problem:* the published test network runs on a clock pinned at April 2026 (D-064 item 4). Its directory is therefore
dated April, and `ainra ctl status` run against it at the real clock, as the control room tells a stranger to do,
ends in "stale directory" (found 20 November 2026: the page showed no alarm, the tool one). A network held still was
right for reproducible drills; it is wrong for the one network a stranger is asked to look at. Before moving it, the
move had to be shown possible, and what it breaks had to be known.

*Decision (tools only, D-114; the published network is NOT moved by this record):*

- **An opt-in clock for `tools/stage.sh`:** `AINRA_STAGE_CLOCK=wall` brings a network up, seeds, accredits and
  publishes it at the real clock. Unset, everything is as it was: the same bring-up log and the same record.
- **The directory's date is stated, not built in.** `accredit` took its issue time from a constant; it now takes
  `AINRA_DIRECTORY_ISSUED_AT` when given (whole seconds; anything else is refused), and the constant otherwise.
- **Signing the same registrars again is asked for by name** (`AINRA_STAGE_RESIGN=1`, wall clock only). Without it a
  restart still signs nothing new; with it the same registrars are signed under today's date as the next epoch. A
  directory must be signed again within the published 92 days, so a network that keeps real time needs this.
- **A pinned run over a network that keeps real time is refused,** at publish and at accredit, and leaves the record
  as it was. Both were reproduced first: a pinned publish wrote an April `verified_at` over status lists signed today
  and every good passport read as stale; a pinned accredit dated a newer epoch before an older one.
- **An export carries the current checkpoint on a registrar that keeps real time.** D-064 moved `/present` and the
  registrar's own verdict to the current checkpoint; `/export` was missed, so anything re-verifying an exported record
  read a good passport as `checkpoint_invalid` once its issuance-day delegate lapsed (within 92 days, and at once on a
  network moved from the pinned clock). On a pinned registrar the export is byte for byte what it was.
- **Fixed on the way:** a throwaway network at an absolute folder published an empty root fingerprint.

*Held to:* `make stage-wallclock-drill` (two throwaway networks, own ports and root seeds). Born on the real clock: the
directory is dated the moment it was signed; a passport issued there is valid and a revoked one refused at the real
clock; `ainra ctl status` with no `--now` raises no alarm; 100 days ahead it raises exactly the stale-directory alarm;
a second accredit signs nothing; a requested one makes the next epoch; a pinned publish and a pinned signing are each
refused by name. Born pinned, then moved: at the real clock it alarms; its registrars restarted on the real clock
reload their state with the same keys; signing again gives the next epoch under the same root and the alarm is gone;
passports issued in the pinned world read valid and revoked correctly. With the switch sabotaged the drill fails at
seven lines. Unit tests: the directory's date (`accredit_root_seed.rs`), the export on both clocks with the fix
removed shown red (`export_keeps_time.rs`).

*Limits:*
- **A first issuance still gets a fixed validity window** (April 2026 to 12 April 2027) on either clock. On a network
  keeping real time every passport expires on 12 April 2027, and one issued after that is expired at birth. Not fixed
  here: giving each issuance its own window changes what both parties of a bound chain sign beforehand (D-113), so it
  needs its own record before that date.
- Not exercised: the sealed-seed path with the two variables set, the home node's units, an outside registrar, a
  witness over a moved log, the 64-bit ARM build, and time actually passing (the 92-day and delegate-renewal cases were
  reached by moving the reader's clock).
- Moving the published network is one-way in practice: after an epoch dated today, a return to the pinned clock is
  refused. What still assumes the pinned clock around the published network (the installer's unit settings, the
  watchdog, the node-side publish, the home watch, four standing-network drills, two site scripts, the site's copy of
  the record and its byte comparison) is listed in the plan for the move and changes with it, not here.

*Not changed:* the published network, its clock, its directory, any verdict, any vector.

*Status:* ACCEPTED 2026-11-22, on the operator's word of 20 November ("lets start with all of that that you can do",
on the proposal to put the test network on a real clock); tools only (D-114). The move itself waits for the
operator's passphrase at the signing and for the issuance-window decision.

---

## D-123 — The network states its clock, and everything around it reads it there

*Problem:* D-122 showed the test network can keep real time, and listed what around the published network still
assumed the pinned clock: the installer wrote `AINRA_CLOCK=pinned` into the units on every install, the watch carried
the April instant in its settings, four drills and two site scripts named that instant, the site's byte-for-byte
comparison with the running network cannot hold once heads are signed anew at each publish, and the control room
excused every test record from the 92-day cadence. A move with any of these left behind would either be refused
half-way or, worse, be silently undone by the next install.

*Decision (tools only, D-114; the published network is still pinned and is NOT moved by this record):*

- **A statement in the network's own folder.** `<stage dir>/CLOCK` holding `wall` (absent or `pinned`: pinned).
  `tools/stage.sh` follows it when no variable is given; a variable that disagrees with it is refused by name. No
  caller has to remember a setting.
- **The record states it too.** A publish at the real clock writes `"clock": "wall"` into `index.json` and
  `registry.json`; a pinned record carries no such field and its bytes are unchanged. The site's stamp
  (`published.json`) says `pinned` or `wall` and what `verified_at` means in each case. `tools/net-clock.mjs` is the
  one reader.
- **What reads it:** the installer (and `stage-install.sh show-env`, which prints what it would write and writes
  nothing), the watchdog's publish, the node-side publish and the quarterly signing in `sign-for-node.sh`, the home
  watch (no instant on a record that says `wall`; an unreadable statement is "could not check", never "pinned"), the
  four drills that talk to a standing network, the site's live scripts, and the control room.
- **The control room holds a real-time test record to the cadence.** Only a record that does not say `wall` is
  excused as "held still on purpose". The page and the watch remember that a record said `wall`, and alarm if it
  later does not: the statement is unsigned, and a record relabelled as pinned would otherwise be read at an instant
  of its own choosing.
- **`make site-net-check` on a record that keeps real time:** roots, directory, epoch history, accreditations and
  every listed passport must be identical; `verified_at`, log size (same size, same root), status sequence and fresh
  heads may only move forward; signatures over heads and status may differ. A copy still showing a passport as good
  that the network has revoked is refused. Pinned: byte for byte, as before.
- **One more guard:** a real-time publish or signing over registrars that have not been restarted is refused.

*Held to:* `make stage-wallclock-drill` (42 lines, two throwaway networks): the file alone makes a real-time network;
disagreement refused both ways; the installer's settings for both clocks; the watch on both; a site copy accepted
after a republish and refused after a tampered directory, an epoch behind, or a revocation it does not show; the four
drills on both clocks; the move rehearsed with no clock variable. `make home-watch-drill` now runs on its own two
throwaway networks, one per clock. `make control-page-drill` gained four cases. Fourteen sabotages, planted one at a
time, each turned its lines red. A pinned network's publish, accredit and bring-up log were compared with the previous
commit's: byte for byte the same.

*Limits:* `sign-for-node.sh`, the installer's install and health paths, and the watchdog were checked for syntax and
by reading, not run (they need ssh and the service manager). A site copy first taken from a network past its first
epoch has an incomplete history (unchanged behaviour). `ainra ctl` still lists `registry.json` as a byte-for-byte
mirror file, which will differ between mirrors of a real-time network after each publish. D-122's limit stands: a
first issuance still expires on 12 April 2027.

*Not changed:* the published network, its clock, its record, any verdict, any vector, any crate.

*Status:* ACCEPTED 2026-11-22, on the operator's word of that day to continue the preparation; tools only (D-114).

---

## D-124 — A registrar started for an organisation and handed over to it; a new registrar keeps its keys from its first start

*Problem:* the joining path of D-120 asks an organisation to run a registrar before it has issued one passport. An
organisation that already checks who stands behind an agent should be able to issue under its own name the same day,
and take the registrar over when it is ready. Building that exposed a defect: a registrar whose keys come from the
operating system wrote them to disk only with its first write, so one restarted before its first passport came back
with different keys under the same id, after its fingerprint had been sent or even signed into the directory.

*Decision (tools only, D-114; no wire format, directory field, verifier rule or verdict changes):*

- **`tools/managed-registrar.sh`.** `create` starts a registrar for a named organisation in its own folder, with keys
  made by the operating system, a write token that is never shown, and prints what the root's holder needs to sign it
  in by the path of D-120 (address, fingerprint, list entry, the formal request). `status`, `start`, `stop`.
  `handover` stops it and seals its whole state (keys, log, status, note key) into one file under a passphrase, the
  way the root seed is sealed (D-117), with a plain-language note beside it. `receive` opens the package elsewhere,
  checks every file against the list inside it, makes a new write token and starts the same registrar: same keys,
  same log, same origin. `confirm` destroys the keys, the token and the package here only after the new home serves
  the same fingerprint and a log that only grew, and the operator types the id; `resume` undoes an unconfirmed
  hand-over. The directory does not change at a hand-over: the keys are the same.
- **A new registrar's keys are saved before anything is served** (`registrar-box`), and it refuses to start if it
  cannot keep them. Existing data folders are untouched.

*Held to:* `make managed-registrar-drill` (42 lines, a throwaway real-time network with its own root): created and
answering in about a second and a half; a wrong fingerprint refused with nothing signed, the right one signed in as the
next epoch, `ainra ctl status` with no alarm; a passport valid and a revoked one refused; the package unreadable
without the passphrase, refused with a wrong one, with one byte changed, or under another id; received on another
address with the same log; the confirmation refused when pointed at another registrar or with the id mistyped; after
it, the old folder cannot be started, the earlier passport still verifies from the new home, a new one and a new
revocation are seen, and a watcher with memory from before sees the same log, grown, nothing rewritten; neither token
nor passphrase in any output. A second part joins a pinned network the same way. Nineteen guards, removed one at a
time, each turned its lines red. Unit test: `keys_made_on_first_start_survive_a_restart_before_any_write`.

*Limits, stated plainly:*
- **After a hand-over the keys have existed on the operator's machine.** Nothing built today gives the same registrar
  keys the operator never held: there is no key roll under one id (it needs a directory field, a verifier rule and
  the offline approver set of D-094 item 13). The route that exists is a second registrar the organisation makes
  itself, accredited under a new id, with each lineage moved by its own operator through the transfer doors of D-102;
  that changes every passport's name, takes five days per move, and no client for the operator's side exists yet.
- In a managed start the fingerprint is computed on the operator's machine, so where the operator and the root's
  holder are the same party the second channel guards against a changed address, not against that party.
- **This is an aid to joining, not a service of the root.** Whoever holds the root running registrars for others is a
  conflict of interest; the tool exists so that a hand-over is ordinary and early, and the test network says which
  registrars are managed. What production accreditation requires of a managed start is not decided here.
- A managed registrar keeps real time; read at a pinned network's fixed instant its passports are stale (D-120's
  limit). D-122's limit applies: its first issuances expire on 12 April 2027. The passphrase prompt was exercised
  from a file, not typed by a person; a second physical machine was not used.

*Not changed:* the published network, the directory, any verdict, any vector.

*Status:* ACCEPTED 2026-11-22, on the operator's word of 20 November (the proposal to make joining a matter of a
day) and of 22 November to continue; tools only (D-114).

---

## D-125 — The published test network keeps real time

*Problem:* D-122 made a real clock possible and D-123 made everything around the published network read the
network's own statement of its clock; neither moved the published network. While it stayed at its April 2026 instant,
every check of its record at today's date raised "stale directory", a reader had to be told which alarm to ignore,
and the network never had to show what real time asks of it: delegates renewing, a directory growing old, a signing
every quarter. D-064 item 4 kept the staging network on the pinned clock; this record ends that for the published one.

*Decision (operations; no wire format, directory field, verifier rule, verdict or vector changes):*

- **Moved on 23 November 2026,** in the order D-123 prepared: the node's network folder backed up; its timers
  stopped; `wall` written to `stage/CLOCK`; the installer run; both registrars and the witness restarted; the
  directory signed again for the node with the sealed root seed (`AINRA_STAGE_RESIGN=1 bash
  deploy/home-node/sign-for-node.sh`, the passphrase typed by the operator on the laptop); the timers started again.
- **Epoch 3, dated 2026-11-23 20:33 UTC.** The same root (fingerprint `6677b9d45a0990ae`), the same registrar keys,
  the same logs (registrar-07 at size 15, registrar-11 at size 4) and the same fifteen passports.
- **The site's copy was taken again** from the moved network (published 2026-11-23T20:35:03Z). It says
  `"clock": "wall"`, so `control.html` and `ainra ctl status` hold it to the 92-day cadence at today's date.
- **From now on** the directory is signed again at least every 92 days (D-094's cadence; next by 23 February 2027),
  and the site's copy is taken again and deployed each time. On day 93 the control room alarms, as it should.
- The hermetic drills and the samples keep the pinned clock: D-064 item 4 still holds for them.

*Held to:*
- `ainra ctl status` against the node at the real date: "CTL OK — no alarm"; three epochs, contiguous, each signed,
  each digest as listed.
- `make site-net-check`: "agrees with the running network, which keeps real time (16 files)"; `make record-agrees`:
  15 of 15.
- The fifteen passports checked again with the shipped TypeScript engine against the new copy, at the record's time
  and at the current time: 9 valid and 6 switched off, the verdicts published before the move.
- `make preflight` on the commit that carries the copy.
- After the deploy, from outside: `ainra ctl status --net https://ainra.org/net` with no `--now`.

*What happened on the way:* a first attempt was refused before anything was signed. The signing asked registrar-07
for its accreditation about a second after its restart, while it was still re-certifying its delegates and not yet
listening. The node was put back on the pinned clock and checked healthy, and the operator's guided run now waits
until both registrars answer. The second attempt is the one recorded above.

*Limits, stated plainly:*
- **Every passport on the network still expires on 12 April 2027** (D-122's limit); one issued after that date would
  be expired at birth. This record does not change the window, and it must be decided before then.
- **The public reads a copy.** The network answers only on the home node; the site's copy is as fresh as its last
  deploy, not as fresh as the network. An outside verifier that needs fresher status needs the network itself.
- **One person and one laptop sign each quarter.** A missed signing shows as an alarm, not as a silent failure.
- No witness outside the home node has cosigned the moved logs yet.
- The 92-day alarm and the renewals have been reached by moving the reader's clock (D-122), not yet by waiting.

*Not changed:* the root, the registrars' keys, any crate, verdict, vector or wire format.

*Status:* ACCEPTED 2026-11-23, on the operator's word of that day to do the move; the move run by the operator.

## D-126 — The repository's home moves to an organisation

*Problem:* the repositories lived under the maintainer's personal GitHub account. A standard meant to have one neutral
root should not have its source, issue tracker and private advisory form at one person's address, and every link that
names a person has to change again the day the project's home changes.

*Decision (operations; no wire format, directory field, verifier rule, verdict or vector changes):*

- **The home is the `AINRA-organization` organisation,** created on 25 November 2026 on GitHub's free plan; the name
  is the maintainer's choice (`docs/ORG-MOVE.md`, "The name"). The maintainer transfers `ainra` and `ainra-website`;
  GitHub redirects the old URLs, git and web, for as long as no new repository takes an old name.
- **Every current reference points there in one change,** pushed after the transfer: the site's pages, the deploy
  units, the package manifests (at the next release), `SECURITY.md`, `security.txt`, the issue templates, the docs and
  the tools that name the repository.
- **What keeps the old owner, each for a stated reason** (`docs/ORG-MOVE.md`): the historical records, the transfer
  source in the click-path, the trusted-publisher settings until the maintainer re-points them, the MCP registry name
  until the next release, and the maintainer's own handle.
- **Any later move uses `tools/org-rename.sh`.** It reads the current owner from the CI badge in `README.md`, rewrites
  every current repository link and leaves the records alone; the organisation's name in `MAINTAINERS.md` is edited
  by hand. The link check accepts every owner the repository has had, because the records keep their links.

*Held to:* replayed on the commit before this change, the tool reproduces every link rewrite in it; run again on the
change itself toward a made-up owner, it rewrites the same files, and `make site-check` and the operator report's
check still pass; `git grep` finds the old owner only in the stated exceptions.

*Limits, stated plainly:*
- **The redirects are GitHub's.** If a new repository ever takes an old name under the old owner, those old links
  break; the records would then need a note, not a rewrite.
- **Publishing breaks until the maintainer acts:** npm and PyPI trust a workflow by its owner, so the next release
  fails to publish until both trusted publishers name the organisation.
- **One person still owns the organisation** (`MAINTAINERS.md`). This moves the address, not the control; more
  owners come with the founding entity.

*Not changed:* the root, any key, crate, verdict, vector or wire format.

*Status:* ACCEPTED 2026-11-25, on the maintainer's request of that day and the maintainer's choice of name. The
maintainer transferred the repositories on 25 November 2026; this change is pushed after that.

## D-127 — The root signs a suite policy, and retiring a suite is drilled

*Problem:* MTS §14 and N12 say the root signs **suite policy objects** naming the current and successor suites and
deprecation windows of at least 180 days. None existed. Each verifier set its own window with
`--accept-legacy-until` (D-037), so two verifiers could disagree, and nothing a root signed could close a window.
`docs/CRYPTO-AGILITY.md` §5 also said retiring a suite was written down but never run.

*Decision (reference CLI and a drill; no wire change to passports, no new reason string, no SDK or core change yet):*

- **`ainra policy sign --suites name=state[@date],…`** has the root sign
  `{type: suite-policy, v: 1, seq, issued, root_id, suites}` with its hybrid key, and writes a `POLICY` entry to the
  log carrying the policy's sequence number and hash.
  - A suite is `current` or `successor` (accepted), `retiring` (accepted until `accept_until`), or `retired`
    (refused).
  - The suite names are `ainra-hybrid-v1` (Ed25519 + ML-DSA-65, the SDK's SIG_ALG) and `ainra-ed25519-v0`
    (Ed25519 alone).
- **The signer refuses,** before anything is signed:
  - a new window shorter than 366 days. N12 asks for at least 180; a passport lives 366 days (ADR-017), and
    `docs/CRYPTO-AGILITY.md` §3 says the overlap must outlive the longest-lived credential, so a shorter window
    would strand passports issued just before it was announced (found by the verifier on the fourth draft);
  - shortening an announced window;
  - retiring a suite that was not first `retiring`, or whose window is still open;
  - bringing a retired name back, or leaving it out of a later policy;
  - dating a policy before the one it replaces.
- **`--break-glass`** retires at once or shortens a window, for a broken primitive. It is written to the log as
  `break_glass: true`, so it can't be quiet. MTS §14 asks for a pre-published break-glass path; this is it.
- **`--as-of <past date>` signs a rehearsal,** so a drill can walk a whole window in seconds. The policy carries
  `rehearsal: true` in what the root signs and in its log entry. `verify` refuses to obey it unless it is run with
  `--rehearsal`, and a date in the future is refused. A policy that isn't a rehearsal must carry the date its log
  entry was written (within a day), otherwise `verify` refuses it. Found by the verifier on the first draft: with a
  free date, a future date would have retired a suite early without break-glass.
- **Rehearsals and real policies never mix in one log.** The signer refuses a real policy after a rehearsal, and a
  rehearsal after a real policy; a rehearsal starts in its own home. `verify` refuses a policy and log entry that
  disagree on being a rehearsal. Found by the verifier on the second draft: a real policy signed after a backdated
  rehearsal could take the rehearsal's dates as its own and retire a suite with no window.
- **`verify` obeys the policy.** It checks the root signature, and checks that the policy is the one the last `POLICY`
  log entry names.
  - A credential on a retired suite, or on a retiring suite past its date, is refused as `alg_downgrade`.
  - A verifier's own `--accept-legacy` flags cannot reopen what the policy closed.
  - A policy that fails its signature, is older than the log's latest, or has been deleted while the log records one
    stops `verify` outright, as a broken log does.
  - With no policy signed, D-037's local window applies unchanged.

*Held to:* `tools/suite-retire-drill.mjs` (SUITE-MIGRATION-02, 34 assertions, real hybrid signatures) runs in CI
beside SUITE-MIGRATION-01. Mutants were checked by hand: removing the log check, the retired-name guard, the
window-first guard, the future-date refusal, the rehearsal refusal, the date-against-log check, the log's rehearsal
mark, the never-mix rule or the rehearsal-disagreement check each makes the drill fail. SUITE-MIGRATION-01 and
`tools/cli-hybrid-check.mjs` pass unchanged.

*Limits, stated plainly:*
- **Only the reference CLI reads a policy today.** `ainra-core`, `@ainra/sdk` and the Python SDK do not. Until they
  do, an integrator using them sets the window themselves, as before. Carrying the policy into core and the SDKs, with
  vectors, is the next step, and gate parity requires it.
- **The CLI's root is a single key** (labelled at runtime). The real root signs with FROST 5-of-9 plus SLH-DSA, so the
  real policy gets that strength only once the ceremony exists.
- **The root can still sign anything.** The CLI's guards stop mistakes and make choices visible; they do not stop a
  root that means harm. What protects verifiers is that every policy is in the log, in sequence, for anyone to read.

*Status:* ACCEPTED 2026-12-18, on the owner's word of 17 December to build the suite policy and its retirement drill
now. Only the reference CLI is changed; the frozen Standard, MTS and DESIGN.md are not.

## D-128 — An answer still open when its agent is switched off is cut

*Problem:* a gate decides once, when a request arrives. An agent whose passport is revoked is refused at its next
request, but an answer already being streamed to it runs to its end, minutes or hours later. "Switched off within the
freshness window" was true of new requests only.

*Decision (gates only; no wire format, directory field, verdict or vector changes):*

- **A watch looks again for as long as the answer is open.** Every ten seconds by default it fetches the registrar's
  newest status publication and judges the passport on it. All three gates have it: `streams` in `@ainra/middleware`
  (passport and link mode), `@ainra/edge`, and `AinraGate` / `AinraLinkGate` in Python.
- **It trusts only what the gate trusts.** The list is authenticated exactly as the one the request carried. `revoked`
  cuts at once. Anything else wrong with the news makes it no news: the last genuine list goes on ageing, and the answer
  is cut as `stale_status` when that list leaves the gate's freshness class. A source that lies, breaks or goes silent
  therefore buys at most that long. An older genuine list never replaces a newer one.
- **A cut is a broken connection, never a polite end.** A client must not take half an answer for a whole one. A
  WebSocket is closed with 1008, because its messages are whole. In `workerd` the client is told of a normal end all
  the same (D-139).
- **The passport is judged, not the request.** The proof on the request is stale in seconds by design (D-062). The
  running copy's credential still ends the answer at its own `exp` (ADR-019).
- **A refreshed directory reaches open answers where the gate can be given one.** In Python, replace `gate.verifier`. In
  Node, give the gate a function that returns the current verifier; one that fails refuses. A gate handed a verifier
  itself keeps that one. The edge gate loads its directory when it is made and never changes it: make a new gate, and
  set `policy.maxDirectoryAgeS` so that one nobody replaced stops accepting.
- **It is off unless asked for,** because it needs a source, and a gate has none. A gate given `streams` it could not
  honour refuses at once, not on the day somebody is switched off.
- **In the TypeScript SDK the long check stays at the door.** `Verifier.hold` does it once and returns a `HeldPassport`,
  whose `recheck` repeats only what time or a new list can change. Under currency it repeats the whole check.

*Found while building it:* a thousand open answers that all looked at the same instant stopped the Node server for 17
seconds. Looks are now spread over the period, share one question to the source each second, and full checks after a
directory refresh take turns.

*Held to:* `packages/sdk-ts/test/hold.test.mjs` (the short look gives the full check's answer at each edge in time of a
passport, a certificate, a running copy and a delegator's passport, with and without a cutoff),
`packages/middleware/test/stream.test.mjs`, `packages/edge/test/stream.test.mjs`,
`packages/sdk-py/tests/test_stream.py`, and `make stream-cut`: a real registrar, two agents with their own keys, the
Node and edge gates, a revoke while they talk, and a gate without `streams` as the control.

*Limits, stated plainly:*
- The cut comes within about one period, plus a second and the source's own delay. It is not instant.
- With the source gone, an answer can go on for the rest of the freshness class: 30 seconds, 5 minutes or a day.
- What was sent before the cut was sent.
- At the edge and in Python each look is a full check (about 7 ms and 3 ms), so a gate with thousands of open answers
  should look less often.
- Python has no live drill in CI yet; its cut was checked by hand on uvicorn 0.54 and hypercorn.

*Status:* ACCEPTED 2026-12-21, on the owner's word of that day to release it in 0.11.0.

## D-129 — The Python gates check WebSockets

*Problem:* `AinraGate` and `AinraLinkGate` handed every ASGI scope that was not `http` to the app unchecked. That is
right for `lifespan` and wrong for `websocket`: an app that served both was open to anybody on its WebSocket routes, and
nothing said so. In every release up to 0.10.2. Found by us on 21 December 2026 while building D-128.

*Decision:* a WebSocket handshake is a request. It is checked as one, signature and send-once included, and refused
before the app sees it: with the usual 403, reason and verdict where the server can answer a handshake
(`websocket.http.response`), otherwise by closing it unaccepted with 1008, which servers turn into a 403. Only
`lifespan` passes unchecked. A scope type the gate does not know raises.

*What changes for an integrator:* a WebSocket client that sent no passport worked before and is refused now. The Node
middleware never sees upgrades (Connect does not pass them on) and its README now says so; the edge gate always checked
them, because there an upgrade is an ordinary `Request`.

*Held to:* `packages/sdk-py/tests/test_websocket.py`; each of its eight tests failed on the code before.

*Status:* ACCEPTED 2026-12-21, a security fix (INC-2026-016); released in 0.11.0 on 2026-12-23 and,
for the 0.10 line, in 0.10.3 on 2026-12-23.

## D-130 — The root can pin a stolen registrar's last honest status list

*Problem:* a thief who copies a registrar's disk has its issuer key, its log and its status key. The root's answer was a
cutoff and a pinned log head (D-044, D-111). That stops every passport the thief makes up, because none is in the pinned
history. It says nothing about status. The thief signs a clean list with the real key, and a passport the registrar had
revoked, which *is* in the pinned history, is valid again at every gate. Currency mode only delays it: the thief signs
heads too, and passes the honest `seq` with a few events. Measured on 21 December 2026 with throwaway keys; the drill
keeps both gaps in view.

*Decision:* a directory entry may carry `distrust_status`: base64url SHA-256 of the bytes a status publication signs
(`bit_len`, `issued_at`, `status_list`, `uri`). It stands only beside `distrust_root`; without one, or not 32 bytes, the
entry is malformed and the directory accredits no one. Where it stands:

- that one publication counts for this registrar, for passports and links alike, and any other is
  `registrar_distrusted`, whoever signed it;
- the pin replaces the registrar's signature, the freshness window and the fresh head. The list counts for as long as
  the directory does;
- a passport or link that names a status address other than the directory's stays `stale_status`, and a pinned list that
  cannot be read is `stale_status` too.

*Filing one:* `DISTRUST_FROM_LEAF` takes `change.status` beside `change.head` (`cutoff-status`). It must be signed by
the status key the directory lists. Once pinned it is never dropped. A new one needs the old one's text beside it
(`change.status_was`) and may only add revocations.

*Rejected:* the root signing a status list of its own (a new role for the root's key, and a list for it to run);
treating all of a distrusted registrar's passports as revoked (its honest agents did nothing); letting a gate remember
every revocation it has seen (useful, but a gate that never saw one is still fooled, and gates would then disagree).

*Limits, said plainly:* nothing happens until the root signs and a gate loads the new directory. The root chooses which
history stands; the tool cannot tell an honest list from one the thief signed, so people compare it with a mirror's copy
from before the theft. One more revocation needs one more epoch. Whoever presents a passport must carry the pinned
list's exact text. A new key for the same registrar is still not built. Releases up to 0.10.2: the Rust core and the
edge gate refuse a directory with the field, the TypeScript and Python SDKs ignore the pin. So a release that reads it
comes before any directory that carries one, as with D-111 and D-113.

*Held to:* `vectors/v1-gate` g46 to g53, `vectors/v1-currency` c19 and c20, `vectors/v1-link` l93 and l94, on the
existing seeds, the earlier vectors unchanged; the ceremony tool's own tests, one refusal per rule; and `make
registrar-theft` ([drill](drills/REGISTRAR-KEY-THEFT.md)): a real registrar, copied and run by a thief, at the Node,
edge and Python gates.

*Status:* PROPOSED as [ACP-0006](proposals/ACP-0006-pinned-status-list.md), open for comment until 6 January
2027, on the owner's word of 21 December. The verifiers that read the member ship in 0.11.0; no directory carries it
until the proposal is decided.

## D-131 — A Python gate reads the chain rule out of the directory

*Problem:* `Verifier.from_directory` copies each directory entry field by field, and `chains_bound_from_leaf` (D-113)
was not among them. The rule itself was in `ainra.verify` and passed its vectors, whose anchors are written out by hand.
A gate built from a signed directory never applied it: a delegation chain without its parties' passports was accepted,
and an honest one that carried them was refused. From 0.10.0 to 0.10.2. Found by us on 21 December 2026, reading the
same function for D-130. The core, the TypeScript SDK and the edge gate were right.

*Decision:* the field is carried, and three gate vectors ask the question through a signed directory: g54 (parties
shown), g55 (left out), g56 (each at the other's hop). The Python gate failed all three before.

*The lesson:* this function had dropped fields before (the status key, its address and the distrust cutoff). A rule is
not shipped until a vector reaches it the way a gate does, so a new directory field needs a `v1-gate` vector, not only a
`v1` one. A Python test now also reads the core's list of entry fields and fails if one is not carried.

*Also fixed with it:* an entry whose `distrust_from_leaf` was not a log position (`-1`, `"0"`) was read by the
TypeScript SDK as no cutoff at all, and turned into a number by the Python one. The core always refused the directory,
as both now do (g57; g58 for `chains_bound_from_leaf`). Only the root could have signed one, and it never has.

*Status:* ACCEPTED 2026-12-21, a security fix (INC-2026-017); released in 0.11.0 on 2026-12-23 and,
for the 0.10 line, in 0.10.3 on 2026-12-23.

## D-133 — One table says what the wire is made of, and three gates are asked every wrong shape of it

*Problem:* the three gates agreed on every vector and still did not agree about what a record *is*. The vectors are made
by a careful issuer; nobody had asked what a careless or hostile one could write. Asked on 22 December 2026, with really
signed passports whose members had been left out, set to null, or written as something else, the gates of 0.10.2 gave
different answers, and sometimes one said `valid` where another refused:

- the core, and so the edge gate, read an object written as a list of its values, and a name written as `{"L1":null}`,
  as if they were the record. That is what serde does with a derived struct and a unit variant, unasked. It also took a
  status list whose packed bytes stop before their end for a whole one;
- the TypeScript SDK read a checkpoint signature of an unknown mode as a delegate's;
- the Python package accepted mandates it could not read or whose parents did not line up, and raised on some malformed
  members;
- both SDKs counted the letters of a running copy's name where the core counts bytes, so a name of 64 letters and 128
  bytes passed;
- both SDKs read claims nested deeper than the core's parser goes, 127 levels, and the TypeScript SDK took half a
  surrogate pair (`"\ud800"`) for text; a decision log line with one made the Python package raise;
- each gate read a header its own way: Node took padded base64, the other alphabet and bytes that are no UTF-8, the edge
  took padding and a byte order mark, Python took UTF-16 in a body. And a header that decoded to `null` made the Node
  gate raise, which stopped a server that did not catch it (INC-2026-019);
- the SDK file the site serves was built on 17 November and never again. It lacked D-118, and unpacked a status list
  with a library that checks neither its length nor its checksum. Built again, it refused every passport: a browser has
  no `Buffer`, the small one the file brings had no `equals`, and every test of its answers had run in Node;
- the edge and TypeScript gates refused a presentation for the shape of members they are meant never to read (D-068);
- one unreadable status key in the directory made the edge gate refuse every registrar, not that one.

None of these lets anybody in who should not be. A passport needs the registrar's key and a running copy's credential
the key of the passport it narrows, everything else about them was still checked, and the envelope around them holds
nothing that is not checked against a signature or a proof. But a standard with two answers to one question has no
answer. Put to the published 0.10.2 packages and the site's file, the tool below finds about 5,200 of its 11,200
questions answered in more than one way, and about 1,250 where one says `valid` and another refuses. Many of those are
D-131 seen again. (Counted on 22 December 2026, before the last questions were added.)

*Decision:*

- Each implementation reads what somebody else wrote through one small table: every member, its type, and whether it may
  be missing or null. Rust has `ainra_core::strict`, which refuses a list where a struct belongs and anything but text
  where a name belongs. TypeScript has the shapes at the top of `engine.ts`; Python has `_wire.py`. The table is asked
  first, so nothing after it meets a type it did not expect.
- What the core's parser refuses, no reader reads: half a surrogate pair is not text, and a record nests 127 levels at
  most, its own object counted. Both SDKs ask that before they write a canonical form, so it holds for all that is
  signed. The name of a member is read before anybody can say that nobody named it, so it is text too.
- A presentation is written one way: the JSON itself, or its UTF-8 bytes in base64url, canonical and unpadded (D-029).
  One function in each gate reads it, wherever it stands (`readPresented` in `@ainra/sdk`, `read_presented` in Python).
  What comes out may be `null`, a number or a list, and is refused by name like everything else that is no presentation.
- The spaces and tabs around a header's value are no part of it, whether the server takes them off or leaves them, as
  uvicorn on httptools does with those after it. A field on several lines is one field. A passport header that is there
  is the presentation, whatever it says: no gate looks in the body behind one it could not read. The Node and Python
  gates read the body field `ainra_passport` as they read the header, a digest included; the edge gate reads the header
  only. A proof of possession nobody can read is refused, also beside a passport that needs none.
- A passport that verifies beside something no canonical form can hold, a fraction in a member nobody named for one,
  passes the gate and cannot be sent once: it has no digest to be named by. All three answer `schema_violation` there.
- A packed status list is one whole zlib stream with its own checksum, and at most eight bytes longer than its entries
  need.
- The reasons come in one order. Shape first, then the passport's own claims, then the status list, then the rest of the
  decoding, then the checks.
- Members no reader knows are refused inside anything signed and ignored in the envelope around it, as before.
- `now`, `audience`, `freshness`, `revoked_delegates` and `mandate_revocations` are the verifier's own to choose. A gate
  does not read them from a presenter, so their shape decides nothing. A conformance runner reads them, from a vector.
- An unreadable status key costs that registrar its passports and nobody else's.
- `make shapes` keeps it so. It makes a whole signed world, writes every part of it in every wrong shape, damages the
  packed status list, signs the signed parts again, and asks the three gates; then it writes the presentation itself
  down badly and sends that to their doors, as requests. About 11,300 questions, one answer each, or it fails; the 39
  that get two stand in a list, each with the answers expected and the reason. Sixteen gate vectors (g59 to g74) and a
  decision vector (d33) carry the cases another implementation is most likely to get wrong.
- The browser copy of the SDK is a committed file, with an `inflateSync` of our own in place of the library, held to
  Node's on whole and damaged streams. `make site-check` builds the file again, fails when the two differ, and puts the
  vectors to it without Node's `Buffer`; `make shapes` asks it every question it asks the SDK. CI and the board run
  both: until this day `make site-check` ran only where a developer thought of it, which is how the file went stale.

*Known limits.* In the signed status list:

- zlib takes a table of codes with a single code in it only when that code is one bit long. The core's unpacker takes
  any length, so the edge gate reads a list packed that way where Node, Python and the browser copy answer
  `stale_status`. No packer writes such a table and only the registrar can sign the list, so nobody gains by it. The
  core gets an unpacker as strict as the browser copy's in a later release.

In the unsigned envelope as text (D-054); the tool keeps the first two in its list with their reasons:

- JavaScript cannot tell `16.0` from `16` once parsed, so Node and the edge take a whole number written so, and Python
  refuses it.
- Every JSON parser stops at a depth of its own: Python's at a thousand levels or tens of thousands by its version, in a
  member the others read past; and on Node 22 the edge gate cannot write back some 4,500 levels it has read.
- Where the text does not come through a gate's door: the core, given the text itself, refuses a repeated member, `-0`,
  and `1e999` in a member nobody reads of the fresh head, which JavaScript and Python read as the last copy, as zero and
  as infinity. Python's `json.loads` takes `NaN`. For a status list nobody can read, the core's corpus runner answers
  `schema_violation` and the other two `stale_status`.
- The Node prime door reads the raw bytes when it is given them (`req.rawBody`). Where it gets only what a framework
  made of them, as from `express.json()` alone, the framework decides what it takes for JSON: a byte order mark, say.

Signed bytes must be canonical (D-029, D-118), so none of these reaches them. The refused fields `mandates_root` and
`mandates_size` (D-013) stay refused; the core alone takes a null there as absent.

*The lesson:* agreeing on a corpus is agreeing about what its author thought of. Ask the gates against each other, not
only against the list; ask their doors, not only what is behind them; and run a copy where it will run.

*Status:* ACCEPTED 2026-12-22, a security fix (INC-2026-018); released in 0.11.0 and 0.10.3.

## D-134 — A signed request is checked with its body, at every door, and WIMSE against somebody else's reading

*Problem:* the signature over a request covers a digest of its body, or leaves the digest out when there is no body. So
whoever checks it must know whether a body came. Four places guessed (INC-2026-020):

- `verifyWimseRequest` (D-076) compared `Content-Digest` with the body only when it was given a body that was not empty.
  A request whose body had been cut out on the way was accepted, and so was one whose caller had not passed the body on.
- `ainraGate` refuses a signed request whose body it cannot see (the review of 7 November), but it looked for a body in
  the headers. Over HTTP/2 a request need not announce one. Over HTTP/1.1 it must, but the announcement can be hidden
  from the gate: a Node from before the fix of CVE-2026-58044 drops every header field past the thousandth without a
  word, and the `spdy` package, which serves HTTP/2 to Express 4, calls it 1.1. A body added on the way reached the
  service as signed.
- `verifyPresentation`, and so `checkRequest`, believed a caller who passed no body, whatever the headers said. A body
  given as an `ArrayBuffer`, the form in which `fetch` hands one over, was no body to it, nor to `signPresentation`.
- The edge gate left out the body of a `GET` or `HEAD`, and `workerd`, the runtime of many edge workers, hands an app
  that body.

The Python gate reads the body itself, whatever the method, and was right on the three servers we asked.

No test showed any of it. The gates had been asked with requests made by hand, and such a request says what its author
believes a server says. The WIMSE test changed the body and never took it away. The independent verifier in `kits/wimse`
is built from other people's libraries, but the line that compares the digest is ours, and had the same gap.

Asked every odd token and request we could write, that verifier refused 22 of 281 that ours accepted. Besides the body,
ours took a critical header parameter it does not know (RFC 7515 says such a token is invalid), an unencoded payload, a
token that is not valid yet, bytes that are no UTF-8, a component covered twice (RFC 9421 allows each once), and a
second signature with the same tag. Only the passport's own key could have signed those tokens.

*Decision:*

- Whoever checks a signature knows whether there is a body, or refuses. `bodyNotAtHand` in `@ainra/sdk` says when a
  request announces a body that is not there (`Content-Length` that is not `0`, or `Transfer-Encoding`).
  `verifyPresentation`, and with it `checkRequest`, and `verifyWimseRequest` refuse such a request.
- One function reads a body, for whoever signs and whoever checks: bytes in any view, an `ArrayBuffer`, or text for its
  UTF-8. Anything else is not what was sent. The checks refuse it, and `signPresentation` raises.
- Over HTTP/2 the Node gate asks the stream. A request has no body when its stream ended with its headers, or when it
  says `content-length: 0`, to which Node holds it. Any other is refused unless the raw bytes were captured
  (`req.rawBody`). That also refuses an honest request that ends with an empty frame and gives no length: the gate
  decides when the headers arrive, and cannot know yet what follows. A request of which bytes are waiting already, or
  were read by somebody who did not hand them on, is refused at any version.
- The gate holds a request it lets through to the body it was judged by: the bytes in `req.rawBody`, or none. The first
  byte that is not the next one of that body ends the request, before the service can read it. An empty `req.rawBody`
  changes nothing about that: whoever filled it may have trusted the same headers. An adapter that hands over the body
  only when the service reads it is served as before, for those are the bytes that were signed. So it does not matter by
  which trick an announcement was lost, or which version the server says it speaks. The request ends without an error,
  because over HTTP/2 nobody would catch one, and that would stop the server. What the gate cannot read, whatever
  somebody in front left there, it refuses.
- The edge gate looks at the body whatever the method. Where a runtime dropped a body the headers announce, it refuses.
- For WIMSE, whenever there is a body or a `Content-Digest`, the two are compared, and a missing body is no bytes. The
  body is bytes or their text. A parsed object is not what was sent; an empty one is no body, for Express 4 puts it
  there.
- A token with a critical parameter is refused, for this reader knows none. `nbf` is honoured, and a token ends after it
  begins. Header and claims are UTF-8 or nothing. One label names one signature, and one signature carries the tag.
- `sub` is a workload identifier: the trust domain, a path of at least one segment, no query, fragment, port or control
  character, and no segment that is `.` or `..`, escaped or not. We mint none of those either.
- An accepted request says whether the client asked for a signed answer (`signResponse`). We sign none, and the draft
  wants a 501 from a service that does not.
- What holds it: `make shapes` (bodies) asks the three gates about six methods with a body added, changed, cut short and
  taken away. The middleware's tests ask Node's own servers of both HTTP versions, and `make edge-runtimes` asks
  workerd. `kits/wimse/wrong.mjs`, part of `make wimse-check`, keeps the two WIMSE verifiers against each other. That
  rule has one side: what the independent one refuses, ours refuses. Ours may be stricter, and is, about a token's
  lifetime for one.

*Found beside it:* when the Python gate reads the body (with `require_signature`, or when the passport stands in it), it
told the app afterwards that the client had left. An app that listens for that while it streams its answer, as Starlette
does, stopped after the first part. The app now hears the server itself.

*Not changed:* what is signed is the method, the host, the path with its query, the passport header, the time and the
body. No other header is, so a service must not decide by a cookie that came with a signed request. The core's own
function takes the request as its caller describes it, and its one caller, the edge gate, reads the body itself.
Python's `verify_presentation` asks for the body by name. In WIMSE the algorithm name is still `EdDSA`, the versions
followed are those of October, and a running copy's name is still its own and not its agent's. The drafts have moved on
in all three, and that is work of its own.

*Status:* ACCEPTED 2026-12-22, a security fix (INC-2026-020); released in 0.11.0 and 0.10.3.

## D-139 — What a gate does for a request nobody has checked yet has a limit

*Problem:* three packages worked for a stranger, or for one passport, as long as the request was long (INC-2026-021).
The SDK trimmed blanks with a pattern that is quadratic. The Python gate buffered a body of any size. The edge gate has
had a limit since the review of 7 November, and on Node it waited there for a stream that never ends.

*Decision:*

- Time and memory grow at most with the size of a request, and the size has a limit the gate sets: `max_body` 1 MiB and
  `max_prime` 256 KiB in Python, as `maxBodyBytes` and `maxPrimeBytes` at the edge. Too long is 413 with
  `schema_violation`. The Node gate reads no body itself: the limit there is the body parser's, as the README shows.
- A header is read in one pass, without a pattern that can start again at every character.
- A source that blocks is asked in threads of the gate's own, at most three for one list. When they have not come back
  that list is not asked again, and its answers end when it is too old, as with any silent source. Other lists are asked
  as before, and the pool of the process is left alone.
- When the directory is refreshed, a source gets one period to answer before open answers are judged by the new one. A
  registrar the root distrusts kept its open answers by saying nothing, where a Node gate had a source without a time
  limit.

*Two faults beside it, neither an incident, for nothing was let through by them:*

- Over HTTP/2 a client names the host in `:authority`. The Node gate looked only at `host`, so it refused every signed
  request of an ordinary HTTP/2 client. It now reads `:authority`, and refuses a request in which the two differ.
- D-128 says a cut is a broken connection. In `workerd` it is not: the reader inside gets the error, and the client is
  told of a normal end. The words now say so. Whoever needs to know there that an answer is whole gives it a mark at its
  end, or a known length through `FixedLengthStream`.

*Status:* ACCEPTED 2026-12-22, a security fix (INC-2026-021); released in 0.11.0 and 0.10.3.

## D-142 — A passport key is never made from public facts

*Problem:* when an agent brings no key, the registrar makes one. `ainra issue` seeded its generator with a hash of the
lineage's name, `ainra renew` with a hash of the subject and the time, and `registrar-box` on a pinned clock with a hash
of the registrar's id (INC-2026-022). Anybody could compute the secret half. The seeds were there so that a drill gives
the same output each time. D-064 took the seed away on a real clock, and D-107 gave the TEST network keys of its own on
a pinned one, and neither looked at the passport keys there. D-104 has `registrar-box` refuse registrar keys that come
from the id on a real clock. It compared the seed with the id's hash, and `ainra init` sets that hash's lowest bit, so
about every second id passed, and every number given with `--seed`.

*Decision:*

- `cmd_issue` and `cmd_renew` start from 32 bytes of the operating system, and stop with an error when they cannot read
  them.
- `registrar-box` gets the replayable seed only when its clock is pinned AND its own keys come from its id. What the
  registrar is decides, not a switch, because a restart may come without `AINRA_FRESH_KEYS`.
- What has to come out the same each time says so itself: `ainra demo`, the seeded worlds and the vectors pass their own
  seed and do not change.
- `ainra init` still makes a registrar's keys from its id, or from the number given with `--seed`. Such a registrar is
  for trying things out. `registrar-box` on a real clock refuses every registrar whose keys come from a 64-bit seed,
  whatever the number, and runs only on 32 bytes from the operating system. A drill that says so
  (`AINRA_TEST_DERIVED_KEYS=1`) is let through, as before.
- The passports of the TEST network that carry such a key are revoked and issued again once its node runs this release.

*Limits:* neither the command nor `registrar-box` keeps a copy of the secret half, before and after, so an agent never
receives a key made for it. An agent that signs its requests brings its own key, and only `registrar-box` takes one. A
renewal does not keep that key yet; that is work of its own.

*Held to:* `crates/ainra-cli-rs/tests/cli_keys_from_os_entropy.rs` for both commands, and in
`services/ainra-services/tests/review_2026_11_07.rs`
`a_registrar_with_keys_of_its_own_makes_no_passport_key_from_its_id`, for both doors of the service and after a restart
without the switch, and `a_registrar_from_ainra_init_does_not_start_on_a_real_clock`. Each fails on the code of 0.10.2.

*Status:* ACCEPTED 2026-12-22, a security fix (INC-2026-022); released in 0.11.0 and 0.10.3.

## D-145 — A checkpoint proves a passport only when it is of the registrar's own log

*Problem:* "logged before valid" is worth something because somebody can look into the log. A checkpoint says which log
it is of: its name, `origin`, stands in the bytes the registrar signs. The monitor, the witness and the root's door
(D-098) read that name and know one log for each registrar, `ainra-log/<registrar>`. No verifier read it. All three
implementations checked the signature under the registrar's log key and the proof against the root, and passed over the
name. So an accredited registrar could keep a second log under a name of its own, put passports only there, and every
gate let them in. Whoever watched the registrar's log never saw them. And what it had signed there was no proof of a
fork, at one size or at two, for the root's door refuses a checkpoint of another log. The published packages of 0.11.0
did all this in a test on 24 December 2026, and the code of every release before it reads the same. No vector had asked,
so the implementations agreed.

*Decision:*

- A registrar has one log, and its name is `ainra-log/` and the registrar's id, compared to the byte. A checkpoint of a
  log of any other name proves nothing about that registrar, whoever signed it, and the answer is `checkpoint_invalid`.
- This holds wherever something is proven to a log:

| What is proven | Whose log it must be | Read before? |
|---|---|---|
| a passport | the registrar's in its `iss` | no |
| the hops of its delegation chain (D-012) and its delegators' passports (D-113) | the same one: one checkpoint proves them all, and it is the log of the registrar that issued the passport, whoever delegated | no |
| a link, for a key or for an issuer (D-078, D-110) | the registrar's that made it | no |
| a receipt for a decision log's head (D-081) | the registrar's that the receipt names | no |
| a record in `ainra log-verify` | that of the registrar whose folder and key it is; a passport whose `iss` names another is `unknown_registrar` | no |
| the passport a registrar is shown when a lineage moves (D-102) | its own registrar's | no: it is checked as every passport is |
| an operator key's receipt at the same door (D-102) | the losing registrar's | yes |
| a fork proof, and the head pinned at a cutoff (D-098, D-111) | the registrar's in question | yes |
| what the monitor, a witness and the genesis board are shown | the registrar's that the name gives | yes |

- **No new reason.** The set is frozen (D-004), a gate does the same thing for both, and the checkpoint is what is
  wrong.
- **Asked in step 9, after the pin and before the signature.** What was refused before step 9 keeps its reason. So does
  a checkpoint that is not the head the root pinned (`registrar_distrusted`, D-111). A name that is not the registrar's
  comes before `not_logged`: which log it is comes before what is in it.
- **Under a pinned head too.** There nobody asks for the registrar's signature, so no signature covers the name and
  whoever shows the passport can write any. One rule without an exception also means that a gate's record of a passport
  it let in always names the registrar's own log.

*Which honest passport could carry another name?* We looked for one. Each case below is a test, but for the last, which
is a count.

- **One that moved from another registrar** is logged anew by the registrar it moved to. The log it came from stands in
  its signed history, which no verifier reads as a proof.
- **One that was renewed, or got a new owner,** stays in the log it was in.
- **One that agents of another registrar delegated.** The hops are logged where the passport is. Their registrar's log
  has no part in it.
- **A link or an issuer link** is logged by the registrar that made it. A key's issuer has no log here.
- **A delegate** that signs checkpoints signs for the log key that certified it. Its certificate names no log.
- **A registrar that was restarted, or whose folder was handed over to its organisation (D-124),** keeps its id and its
  log.
- **The passport of a distrusted registrar under a pinned head.** Whoever computed the proof wrote the name. If it is
  wrong, anybody can put it right, because no key is needed.
- **The TEST network and everything we ship.** Every checkpoint in the published record, the samples, the kits and the
  test fixtures has the registrar's own name, and in the code of every release `registrar-box` signs no other.

Two honest cases are refused, or would be:

- **An honest holder of a passport that its registrar hid in another log.** The passport stops working when the gates
  are upgraded. It cannot be moved to another registrar, whose door asks the same question first, and has to be issued
  again. A holder can look: `checkpoint.origin` in the bundle they present must be `ainra-log/` and their registrar's
  id. This is what the rule is for, and the holder is not the one who did wrong.
- **A registrar whose own software calls its one log something else,** and with it everybody it issued to. None is
  accredited. The root's door does not compare the name in `/accreditation` with the registrar's id, so it would find
  out from its first refused passport, or from the monitor. The door should ask; that is not built here. The registrar's
  quickstart and kit now say the name.

*Rejected:*

- **A new reason.** See above.
- **Letting the directory turn the rule on from a log position** (a soft change, D-114). It would leave every registrar
  open whose entry does not say so. Nothing honest that exists needs the time.
- **Comparing loosely**, without regard to case, blanks or a path in front. Every other reader compares to the byte, and
  a log with two names is what this ends.
- **The name in the passport's own claims** (`log.checkpoint`). The registrar writes both.

*Limits:*

- **It does not end hidden passports, and it finds none.** A registrar can still sign a second history under its log's
  right name, and every gate still lets a passport from it in. That is the limit D-121 states: no verifier asks for a
  witness's cosignature. If the registrar signed both histories at one size, the two signatures are a proof the root's
  door acts on the same day (D-098); under two names they were none. But the registrar chooses the sizes. One that keeps
  them apart leaves no such proof, and the ordinary notices apply. It costs nothing: beside a public log of 5 entries, a
  hidden one of 2^40 + 1 takes forty hashes to make. A review of this change tried it: the door refused the two
  checkpoints ("a fork is one size with two roots") and the passport stayed valid. D-098 left two sizes to the notices
  on purpose, because without the leaves they do not show a fork by themselves.
- **A registrar cannot give its log another name, or start a second one.** One that loses its log needs a new id.
  ACP-0005 proposes names of another form (`log.ainra.org/<registrar>`) and to put them into the directory. If it is
  adopted, the name the directory lists takes the place of this one, and verifiers that read it have to be released
  first: one with this rule and without that member refuses every passport of such a log.
- **Verifiers before 0.11.1 and, on the 0.10 line, before 0.10.4 do not have the rule**, and nobody but their users can
  change that.
- **A gate's record of a refusal** still holds whatever name the presenter showed. It says what was shown, and nothing
  about the log of that name.

*Decided by the operator on 25 December 2026:* both questions were put to the operator with two answers to choose from,
the recommended one marked as such. Both times they chose the recommended one:

- "Do you decide that the fault in our checkers (they never read which log a passport comes from) is a security incident
  of class HIGH, and that both repaired versions, 0.11.1 and 0.10.4, go out today? You already said yes to this at
  13:17; I'm asking again because your own words will stand in the public record." The answer: "Yes, HIGH, both today".
- "Our own rules say that a change to the rules stays open for public comment for at least 14 days. May this repair go
  out without those 14 days, as a security repair? It adds one sentence to the locked specification, so somebody could
  say it is a rule change." The answer: "Yes, without the 14 days".

Both versions were ready that evening, and their tags were not signed before midnight. So both carry the day on which
they went out, which is later than the "today" of the first answer.

What follows from the two answers:

- **It is an incident, INC-2026-023, of class HIGH.** The runbook's first words for that class are "a published verifier
  or gate accepts something it should refuse", and between two classes the higher one applies. Its clock started on
  24 December 2026, the day it was found.
- **It is a security fix, and a patch of each supported line carries it:** 0.11.1 and 0.10.4. D-114 names three kinds of
  change, and by its words this is none of them: no directory entry turns it on, every earlier vector keeps its answer,
  and a security release "changes no rule" while this puts a sentence into the verify path. The nearest case before it
  is D-118, which refused bytes "no conforming issuer produces" and went out on both lines the day it was found. Here
  the monitor, the witness, the root's door and `docs/ACCREDITATION-CHECKS.md` already held a registrar to this one
  name, and the verifiers are brought to it.
- **The 14 days of D-114 were not kept.** A change to the rules is open for comment for at least 14 days before it is
  decided ([CHANGE-PROPOSALS.md](CHANGE-PROPOSALS.md)). This fix adds a sentence to the frozen specification, so it can
  be called a change to the rules, and nobody outside had those days to object. It went out without them for two
  reasons. It closes a hole: a verifier without it lets in a passport from a log that nobody watches. And it takes
  nothing from any registrar there is: the two accredited registrars keep their one log under this name, and so does
  everything we ship. What speaks against it stands above: the root's door accredits a registrar whose log is called
  something else, and until now no page told a registrar which name to sign. No such registrar is accredited.
- **The entry, the post-mortem and the fixed releases come out together,** within the 72 hours the runbook gives a HIGH.
  They end on 27 December 2026. The runbook would allow the entry before the fix. `SECURITY.md` wants a fix released
  together with its entry, and that is what is done.
- **The sentence in the specification** (MTS §8, the verify path) was approved on 25 December 2026. `docs/AMENDMENTS.md`
  has the words.

*Still open:*

- whether ACP-0005's names go into the directory before the first registrar that is not ours, so that this rule does not
  have to change afterwards;
- whether the root's door asks a new registrar for the name of its log;
- whether one checkpoint that a registrar signed under another log's name is a proof the root's door acts on. No honest
  registrar signs one. Today the door wants two of the registrar's own log (D-098).

*Held to:* `vectors/v1` `log-name-*` (34), `vectors/v1-gate` g75 to g79, `vectors/v1-link` l95 to l97 and
`vectors/v1-decision` d34 and d35. The published packages of 0.11.0 answer 35 of these 44 otherwise: they take 34 for
valid. The 1,489 earlier vectors are byte-identical and keep their answers. In the core
`a_checkpoint_of_another_log_is_refused_whoever_signed_it`, `the_name_is_asked_after_the_pin_and_before_the_proof`, and
400 names chosen at random; in `services/ainra-services/tests/log_name.rs` each honest case above, made by the
registrar's real code and shown a second time from a log of another name; and in the TypeScript and Python packages the
right name with any one character left out, and with a blank, a slash or a `1` put before any character or in its place.
Each of these fails on the code of 0.11.0.

*Not changed:* what a registrar signs, the passport, the directory, the frozen reasons, P1–P6.

*Status:* ACCEPTED 2026-12-25, a security fix (INC-2026-023); released in 0.11.1 and 0.10.4.

## D-146 — A withdrawn agent stays withdrawn, and the passports it delegated stop with it

*PROPOSED, and open for comment as [ACP-0008](proposals/ACP-0008-stays-withdrawn.md). Nothing here is released, and
nothing here is in force.*

*Problem:* two things are true of every release up to 0.11.2. A registrar that has revoked an agent's passport issues
that agent's next version at the next request, and neither act is in its log as what it is (the revoked passport itself
cannot be renewed). And a passport that a withdrawn agent had delegated stays valid until it is withdrawn itself, which
is the limit D-113 states of itself: a verifier is shown the passports of a chain's parties and reads their signatures
and their windows, never their status.

*Proposed* (soft, D-114: old software keeps working, no published vector changes its answer):

1. A registrar writes each withdrawal into its log before it is in force: which agent, which status bits, when, and one
   word (`withdrawn`, `moved`, `owner_changed`). No reason.
2. While an agent's newest passport is withdrawn, the registrar issues nothing under that lineage: no next version, no
   renewal, no move in, no new owner.
3. The way back is a re-admission, an entry in the same log directly before the new passport. It answers only a
   withdrawal the registrar made itself; a lineage that moved away or got another owner has left that registrar. The
   passport that was withdrawn stays withdrawn.
4. A withdrawal reaches, in the same act, the passports the agent delegated and theirs, as far as the registrar's own
   records know them. This is what an older verifier sees.
5. A verifier, where the directory binds the registrar's chains (D-113), reads the status bit of the passport and of
   the passport of each party that delegated to it, in the one list it was shown. One of them withdrawn is `revoked`. A
   delegator that names another status list is `stale_status`.

No new reason (the set is frozen, D-004), no new member on the wire or in the directory, and no switch.

*What it does not do:* it does not catch the same owner under a new name or at another registrar; it does not help
where chains are not bound; it does not catch a registrar that sets a bit and writes no entry; it is not faster than the
verifier's freshness class; it gives nobody outside a way to ask for a withdrawal or to appeal one. A passport and its
delegators have to stand in one status list.

*The frozen texts.* The rules work without a change to them. Two sentences make them binding, one in the Master
Technical Specification, section 8, and one in the Standard, section 9. They stand in ACP-0008 and go into the texts
only if the proposal is accepted, when its 14 days have ended. Neither text is touched now.

*Decided so far:* the operator said yes to these rules on 26 December 2026, with the public 14 days first. The code is
built on a branch and comes, if the proposal is accepted, with the version after 0.11. This entry is brought to the
full record of that build then: what was asked of the code before, the tests that hold each rule, and the questions
that stay open.

*Status:* PROPOSED 2026-12-25. Open for comment as ACP-0008 for 14 days from the day that proposal is published; not
in force before.

## D-147 — A verifier's challenge holds forged passports, and each one needs a check of its own

*Problem:* the verifier kit gives an outside person a fresh set of passports and takes the signed answers as a sign
that the person ran a verifier (D-024, second round). Every passport in a set was either valid or revoked. So one
bit in the status list was the whole answer. A reviewer read that bit in two sample bundles, checked no signature, no
proof and no date, and had both right. The kit's pages said "execution-bound", "no way to fake having verified" and
"you can only report the correct set by actually verifying". That was not true. No result from outside has been
counted yet, so the words are all that has to be taken back.

A first version of this decision was built and reviewed before it reached main, and the review found three more
things. Its valid cases had a fixed make-up (12 without a chain, 8 with one hop and 4 with two, 12 with revoked
delegates, 12 with a cutoff), so whoever left one check out could subtract that make-up from the cases their verifier
let in and keep the pairs that fitted: right 28 times of 290 on ten challenges, where the entry said 1.5. Three checks
were asked by no case: whose clock counts, whether the subject belongs to the issuer, and whether the chain links up
and ends at the passport. And a check with several rules had two cases whose rule was drawn at random, so a verifier
that left out one rule (the 92 days of a certificate, a list dated ahead, the cutoff at a hop) passed a challenge about
every second time. What follows is the decision after that review.

*Decision:*

- **A challenge is a set of cases, and each case is a small network of its own.** A case holds what a vector of
  `vectors/v1-gate` holds, without the answer: two root keys, a directory, one passport as a presenter sends it, the
  gate's clock and its freshness class. The minter makes every key of a case from the operating system's randomness,
  signs with it and throws it away. Two cases share nothing, so comparing them tells nothing. No running registrar is
  asked any more, and a challenge no longer depends on the state of a network.
- **A forged case breaks one rule, and only the check that keeps that rule refuses it.** A verifier that leaves the
  rule out finds nothing else to object to and answers `valid`, which is wrong. A check with one rule has two cases.
  A check with several rules has a case for each of them, so no rule is left to the luck of a draw. These are the 32
  checks and their 72 cases:

| Check | Cases | What is wrong in a case, and nothing else | Answer |
|---|---|---|---|
| `revoked` | 2 | nothing is forged: the passport's bit is set in a list its registrar signed | `revoked` |
| `dir-ed25519` | 2 | the root's Ed25519 signature on the directory is one over the directory after this one | `no_gate` |
| `dir-slh` | 2 | the same for the root's SLH-DSA signature | `no_gate` |
| `dir-registrar` | 2 | the keys that signed stand in the directory under another registrar's id: an accredited registrar signed a passport in a name that is not its own | `unknown_registrar` |
| `dir-delegate-revoked` | 2 | the directory revokes the delegate that signed the checkpoint | `checkpoint_invalid` |
| `dir-distrust` | 4 | the directory distrusts the registrar from one entry of its log on. In two cases the passport, which has no chain, is the first entry at that cutoff. In one the passport and both hops lie past it. In one the second hop is the first entry at it, and the passport and the first hop lie before it | `registrar_distrusted` |
| `issuer-ed25519` | 2 | the Ed25519 half of the issuer's signature is one over the passport with another start | `sig_invalid` |
| `issuer-mldsa` | 2 | the same for the ML-DSA half | `sig_invalid` |
| `subject-issuer` | 3 | the subject stands outside the namespace of the issuer that signed it (D-104): under another registrar, under another operator, in another lineage | `name_malformed` |
| `window-early` | 2 | the gate's clock is one second before the passport begins; and days before | `not_yet_valid` |
| `window-late` | 2 | the gate's clock is at the passport's end, to the second; and days past it | `expired` |
| `presenter-clock` | 3 | a bundle states the presenter's clock, and a gate reads its own (vector g26). The two are two to four seconds apart, and something ended or begins between them: the passport, the status list, the delegate's certificate | `expired` or `not_yet_valid`; `stale_status`; `checkpoint_invalid` |
| `presenter-class` | 2 | a bundle states a freshness class, here the laxest, and a gate runs its own (g14). The list is one second older than the gate's class allows; and hours older, still inside the laxest | `stale_status` |
| `ceiling` | 3 | a capability outside the scope ceiling, in a passport without a chain | `ceiling_exceeded` |
| `hop-delegator-sig` | 2 | one half of the delegator's signature on a hop is one for an earlier end: the Ed25519 half on the first hop, the ML-DSA half on the second | `sig_invalid` |
| `hop-delegatee-sig` | 2 | the same for the delegatee: the ML-DSA half on the first hop, the Ed25519 half on the second | `sig_invalid` |
| `chain-widening` | 3 | the first grant holds a capability outside the ceiling; the second hop grants one that the first does not; the passport holds one that the last grant does not | `chain_widening` |
| `chain-expiry` | 2 | the second hop ends one second after the first; the passport ends one second after its last hop | `chain_expired` |
| `chain-linked` | 2 | the second hop starts from a party the first hop does not end at | `schema_violation` |
| `chain-ends` | 2 | the chain ends at another version of this lineage; at another party | `schema_violation` |
| `hop-unlogged` | 2 | the first hop names another entry's leaf, and that entry is in the log; the second hop names its own leaf, and another entry is in the log at its place | `not_logged` |
| `status-ed25519` | 2 | the Ed25519 half of the status list's signature is one over the publication before | `stale_status` |
| `status-mldsa` | 2 | the same for the ML-DSA half | `stale_status` |
| `status-age` | 2 | a list dated one second after the gate's clock; a list older than any class allows | `stale_status` |
| `status-uri` | 2 | the passport names another status address than the directory; the list was signed for another address | `stale_status` |
| `log-proof` | 2 | the passport names its own leaf, and another entry is in the log at its place | `not_logged` |
| `log-leaf` | 2 | the passport names another entry's leaf as its own, and that entry is in the log | `not_logged` |
| `checkpoint-sig` | 2 | the delegate's signature is one over the head before this one | `checkpoint_invalid` |
| `cert-sig` | 2 | the log key's signature on the delegate's certificate is one for the delegate before | `checkpoint_invalid` |
| `cert-window` | 3 | the certificate ends at the gate's clock, to the second; begins one second after it; runs 92 days and one second | `checkpoint_invalid` |
| `cert-scope` | 2 | the certificate allows another thing than signing checkpoints | `checkpoint_invalid` |
| `log-name` | 3 | the checkpoint is of another registrar's log; of a log whose name is the registrar's with two characters more; of a log under another prefix whose name ends in the registrar's id (D-145) | `checkpoint_invalid` |

- **Five more cases are plain forgeries** and count as no check of their own: claims changed after the registrar
  signed (one more capability, a later end), a status list changed after signing (the bit of a revoked passport
  cleared, an old list given a new date), and a passport of a registrar the directory does not name. In the first four
  both halves of a signature are for other bytes, so the check of either half refuses them. In the fifth no key is
  left to check anything with. No verifier lets them in that the 32 checks refuse. They stay because they are what
  somebody tries first.
- **A rule about a time or a place in the log has its case at the edge.** One second early, the very second of the
  end, one second past the class, 92 days and one second, the entry at the cutoff. The specification compares to the
  second and allows no grace, so a verifier that gives itself a second fails nine cases.
- **A wrong signature is a real one.** It is made with the right key over other bytes. It has the form of a good
  signature, and only checking it against the case's own bytes shows that it is none. Nothing is cut, zeroed or filled
  with random bytes.
- **Nothing is added.** A case that asks what a passport may do has one capability in the place of another, where it
  does not belong. No list is longer than the same list of a valid case, so counting capabilities tells nothing.
- **How many.** 40 valid cases, the 72 of the table and the five plain forgeries: 117 cases, about 8 MB, 6 MB as a
  zip. `--valid` raises the number of valid cases. A challenge with fewer than 40, or one minted from a seed that
  somebody chose, is a practice challenge: its nonce begins with `practice-`, its answer key and its evidence say so,
  and no reader counts it.
- **What the files do not show.** The cases are numbered in a shuffled order, written by one writer, one line each,
  with the same members in every case. Every directory names one to three registrars, distrusts each from some entry
  on and revokes one or two delegates; in a valid case the cutoff lies after the passport and the delegates are others.
  A status address names no registrar. The presenter says the laxest class in every case. The presenter's clock is
  never the gate's: two to four seconds off in five cases of six, years off in the sixth. What is left to tell cases
  apart is their shape, and the shape is drawn. A case has no chain, one hop or two with the odds 3, 1 and 4 in 8, and
  its gate runs F1, F2 or F3 with the odds 2, 2 and 1 in 5. Every case draws with these odds, forged or valid. A rule
  that needs a shape draws among the shapes it can have: the ceiling and the cutoff at the passport need no chain,
  every rule about a chain needs two hops, the cases of the presenter's class need a gate stricter than F3, and those
  of the presenter's clock need the two clocks seconds apart. So among the cases of a fitting shape every case is as
  likely to be the forged one as the next. A plan with fewer than 8 valid cases without a chain, or fewer than 12
  with two hops, is drawn again as a whole, which happens to about one plan in 120.
- **The answer** to a case is `valid`, `invalid` with a reason, or `no_gate` when the directory is not the roots'.
  The collector decides on one question: does the verifier let the passport in? It compares the reasons too and
  prints every difference, and a different reason does not fail a result. One rule is broken in a case, so a verifier
  that refuses it has found that, whatever it calls it. If it refused the case for anything else, it would find
  the same in the valid cases, which are made in the same way. Our three implementations give the same reason for
  every case. The minter asks the Rust core and the TypeScript package and writes no challenge on which they differ,
  and the smoke asks the Python package as well.
- **Somebody's own verifier** answers through the conformance contract (`tools/conformance/CONTRACT.md`):
  `verify-kit.mjs --impl "<command>" --impl-name "<name>"` gives the cases to `<command> gate` and signs what comes
  back. The signed result carries the name. The command, which can hold a path or a host of theirs, is written into
  no file.
- **What is counted.** The board and the founding declaration read an evidence file by one rule
  (`evidenceCounts` in `kits/verifier/grade.mjs`): it is of the second kind around a result of the second kind, the
  collector marked it valid, it is of no practice challenge, and the result inside is signed by the key it names. One
  challenge is for one person and the kit makes a new key at every run, so keys and challenges are paired one to one
  and the pairs are counted. One key on three challenges is one verifier, and so are three keys on one challenge.
- **The answer key cannot lie in the folder that is sent.** `mint-challenge.mjs` refuses a `--secret` inside `--out`.

*What a guess is worth.* Whoever leaves something out answers `valid` for the cases that ask it, and fails. They can
still guess: they know the table and the odds, they see which cases their verifier let in, and they name the likeliest
of them as forged. `kits/verifier/odds.mjs` works out the chance of that guess for one plan, exactly, and writes the
numbers of each challenge into its answer key and its evidence. `tools/verifier-challenge-odds.mjs` has the case
minter draw plans as it draws a challenge's and plays the guess against each. These are the numbers of 200,000 plans
(seed `8971477f9d8ce1e1c88cc159e3fe7824f6719a91a445729f8df8effa3143869b`): the chance on average, the chance in the
plan that was kindest to the guess, and how many of the guesses that were drawn came out right.

| What is left out | Wrong answers | Best guess, on average | In the kindest plan | Drawn and right |
|---|---|---|---|---|
| one of the 17 checks whose two cases can have any shape (the signatures, the proofs, the window, the status address and others) | 2 | 1 in 857 to 1 in 858 | 1 in 435 | 4,012 of 3,400,000 |
| one of the 6 checks about a chain whose two cases need two hops (`hop-delegator-sig`, `hop-delegatee-sig`, `chain-expiry`, `chain-linked`, `chain-ends`, `hop-unlogged`) | 2 | 1 in 216 | 1 in 91 | 5,568 of 1,200,000 |
| `ceiling`, whose cases need a passport without a chain | 3 | 1 in 671 | 1 in 165 | 304 of 200,000 |
| `presenter-class`, whose cases need a gate stricter than F3 | 2 | 1 in 549 | 1 in 171 | 370 of 200,000 |
| `chain-widening` | 3 | 1 in 1,554 | 1 in 455 | 148 of 200,000 |
| `presenter-clock` | 3 | 1 in 7,104 | 1 in 1,330 | 31 of 200,000 |
| `subject-issuer` | 3 | 1 in 12,277 | 1 in 4,495 | 16 of 200,000 |
| `log-name` | 3 | 1 in 12,274 | 1 in 4,495 | 18 of 200,000 |
| `dir-distrust` | 4 | 1 in 28,893 | 1 in 7,695 | 8 of 200,000 |
| `cert-window`, with the case of the presenter's clock that a certificate's window also decides | 4 | 1 in 112,442 | 1 in 22,475 | 0 of 200,000 |
| `status-age`, with the cases of the presenter's class and clock that the age of a list also decides | 5 | 1 in 646,963 | 1 in 81,910 | 1 of 200,000 |
| one rule that needs two hops, left out alone (15 rules) | 1 | 1 in 21 | 1 in 13 | 146,747 of 3,000,000 |
| one rule whose case can have any shape, left out alone (17 rules) | 1 | 1 in 41 | 1 in 29 | 83,372 of 3,400,000 |
| one rule of the presenter's clock or class, left out alone (5 rules) | 1 | 1 in 33 to 1 in 34 | 1 in 16 to 1 in 18 | 29,752 of 1,000,000 |
| the cutoff not asked of the passport | 2 | 1 in 123 | 1 in 45 | 1,629 of 200,000 |
| only the first hop's signatures checked, or only the last hop's | 2 | 1 in 216 | 1 in 91 | 889 of 200,000 |
| every time allowed one second more | 9 | less than 1 in 9,298,793 | less than 1 in 1,344,904 | not drawn |
| no SLH-DSA signature looked at | 4 | 1 in 134,908 | 1 in 35,960 | 1 of 200,000 |
| no ML-DSA signature looked at | 6 | 1 in 2,388,161 | 1 in 1,083,852 | 0 of 200,000 |
| no Ed25519 signature looked at | 10 | less than 1 in 3.7 × 10^8 | less than 1 in 3.0 × 10^7 | not drawn |
| either half of a hybrid signature taken for both | 12 | less than 1 in 3.7 × 10^8 | less than 1 in 3.0 × 10^7 | not drawn |
| the status bit read and nothing else | 75 | less than 1 in 1.8 × 10^25 | less than 1 in 3.0 × 10^24 | not drawn |

The same run shows that a number of valid cases drawn at random hides a forged case worse than the same number
fixed. Whoever guesses counts the cases their verifier let in and knows how many of them the table makes, so they know
the number of valid cases whatever it is, and the chance is the average over the numbers that could have been drawn.
With 24, 32, 40, 48 or 56 valid cases, each as likely, a whole check with two cases keeps 1 chance in 668. With 40
every time it keeps 1 chance in 858. More valid cases do hide better (1 in 322 with 24), so a challenge has 40 where
the first version had 24.

- **Old challenges and results.** The kinds are now `ainra/verifier-challenge/v2`, with `-secret/v2`,
  `ainra/verifier-attestation/v2` and `ainra/verifier-evidence/v2`. The kit answers no challenge of the first kind,
  and the collector, the intake check, the genesis board and the founding declaration count no result of it. No
  evidence file of the first kind exists. Every packet minted before this change is of the first kind and is minted
  again before anybody is asked to run one.

*Limits:* a pass shows that somebody holding the key that signed the result gave the right answer for every case of
one challenge, and that this takes every rule in the table. It does not show:

- **which program was used.** Ours and any other that keeps these rules pass alike. The result names a program, and
  that is the sender's word.
- **that two results come from two people.** A key costs nothing. We give one challenge to each person we have looked
  at, and that is done by hand. The board pairs keys with challenges and counts the pairs.
- **who did the work.** A person can pass the folder to somebody else, or to a service, that runs our verifier and
  hands the answers back.
- **that the verifier does the same anywhere else.** A pass is about one run on one machine.
- **the checks a challenge does not ask.** These are the running copy's credential and the audience (ADR-019),
  delegation parties bound to passports (D-113), a pinned head or status list (D-111, D-130), currency mode (D-021),
  a gate's own policy (D-100), an older directory shown again, links and decision logs, the grammar of names and the
  shape of a bundle, a checkpoint signed by the log key itself, and mandates. The conformance corpus asks them, with
  public answers.
- **every way to keep a rule badly.** A rule has one case, or two. The four cases of the hop signatures cross the
  hop, the signer and the half, so a verifier fails that leaves out the delegators, the delegatees, one algorithm,
  the first hop or the last. One that leaves out only the delegatee's ML-DSA half on the second hop passes: four of
  those eight pairings have a case. In the same way a hop's leaf is asked on the first hop and its proof on the
  second. No chain is longer than two hops. And no valid case stands at an edge, so a verifier that is too strict
  by a second passes. `kits/verifier/SECURITY.md` has the list.
- **anything about the published test network.** A challenge's passports are of networks made for it. The three sample
  checks before it run on the published samples, whose answers are public.

*Held to:* `make verifier-kit-smoke`, a row of the board, which CI runs in the job that has Python. It mints a
challenge and has the TypeScript package, the Rust core and the Python package answer it through the kit. Each result
has to pass with every reason the same as the answer key's. Then `tools/verifier-challenge-controls.mjs` asks the
built TypeScript verifier 65 times, each time with one thing left out (`tools/verifier-challenge-omissions.mjs`):
once for each of the 32 checks, 27 times for a single rule or for a rule kept a second or an entry too loosely, and
six times for a kind of signature. For 63 of these it makes a copy of the verifier with lines removed or loosened.
The other two are the gate asked with the presenter's clock, or the presenter's class, in place of its own, and for
those the answer key holds what the Rust core says such a gate does with every case. Each of the 65 answers all 117
cases. It has to let in the cases of what it leaves out, answer every other case as the answer key does, reason and
all, and be refused by the collector's rule. That every other case keeps its answer is also what shows that a forged
case breaks one rule. A reader of the status bit
(75 wrong answers), a verifier that lets everything in and one that refuses everything are refused too, and a verifier
that keeps every rule and calls its reasons by other names passes. Every rule of the table has to be let in by a copy
that leaves one thing out, so no rule is asked without being shown to matter. The same tool looks at the files: the
numbering, that a forged case has the members a valid one has, that a signature, a key and a hash have one length
everywhere and stand in one case only, that every Ed25519 and ML-DSA signature has the form of a good one, that what
every valid case has every forged case has too, that every rule has its cases, and that the valid cases of each needed
shape are at or above the floor. Run with `--negative`, it has to go red on seven things broken on purpose, the first
of them a challenge without its forged cases, which is the challenge of the first kind. `tools/verifier-challenge-odds.mjs`
then holds 5,000 plans to the odds above and plays every guess against them; with `--negative` it has to go red on
plans with a fixed make-up, on forged cases that lean to one shape, and on plans below a floor. The smoke goes on with
the results the collector has to refuse (the sample checks alone, wrong answers, one wrong answer, another file,
another challenge's nonce, an edited result, no answer key, each file of the first kind, an answer key inside the
folder), and ends with what is counted: fourteen sets of evidence, among them one challenge under three keys, a
practice challenge and the crossed set where the smaller of two counts says three, on which the board and the
declaration have to give the same number. In `tools/vector-gen` four unit tests hold the minter, and `make verifier-triple-drill`,
`make verifier-operator-drill` and `make genesis-board-demo` run on the new kind.

*Still open, for the owner:*

- whether a result with other reasons passes, as built, or is sent back;
- how many tries a person gets. A failed result names its wrong cases to the operator. Sending that list back would
  help a guesser, so a second try is a new challenge;
- whether one case for a rule is enough. A second case for each of the 37 rules that have one would bring the guess
  for a single rule from 1 in 21 to about 1 in 230 where the rule needs two hops, and from 1 in 41 to
  about 1 in 860 elsewhere. The challenge would grow from 117 cases to 154;
- whether the packets that exist are minted again now or when the next person says yes;
- whether a challenge should also ask the checks listed under the limits.

*Not changed:* the verify path, the frozen reasons, the vectors, the packages. The kit needs `@ainra/sdk` 0.11.1 or,
on the 0.10 line, 0.10.4: an older one passes over the log's name and fails the three `log-name` cases.

*Status:* PROPOSED 2026-12-26. Built on `fix/verifier-challenge`; `make verifier-kit-smoke` passes.

## D-148 — A gate's settings are read once at the start, and a wrong one stops the start

*Problem:* a gate, a verifier and a store take their settings as names with values. They took any value, and each line
of code that used a setting asked its own question of it. In the Node gate (`@ainra/middleware`) one line asked whether
`requireSignature` was set, and another asked whether it was exactly `true`. The second is the line that refuses a
signed request whose body the gate was not shown (D-134). So with `requireSignature: "true"`, which is what a text file
or an environment variable gives, or with `1`, the gate asked for a signature and skipped that look at the body. A
request that an agent had signed without a body was let in with a body somebody else sent behind it.

It was found on 26 December 2026 by a second reader of the next version, and put to the published packages over real
HTTP the same evening. 0.11.1 and 0.10.4 let such a request in over HTTP/2 when a body parser stands in front of the
gate and keeps no original of the body, and refuse it over HTTP/1.1. 0.10.2 and 0.9.1 let it in over HTTP/1.1 too.
With `true` 0.11.1 and 0.10.4 refuse it. 0.10.2 and 0.9.1 refuse it over HTTP/1.1, and over HTTP/2 a body could pass
there with `true` as well (INC-2026-020).

Other settings went the same way. A deny entry that can match no passport (`REGISTRAR-07`, `ainra:registrar-07:acme`,
one that ends in `*`) denied nobody. A limit that is no number (the edge's `maxBodyBytes: "1mb"`, a store with `max:
NaN`) limited nothing, and the edge's `createStore({ max: -1 })` never came back from its first `put`. In Python
`unauthenticated_status="false"`, a setting for test files, switched the check of the status list off for a registrar
whose status key the verifier did not have. The command `ainra verify-request`, which is the gate as a command, passed
over `--max-directory-age 3600s`, `--now tomorrow`, a `--deny` entry of that kind and any flag it did not know. The
gates passed over a name they did not know, so `requireSignatur: true` left requests unsigned.

*Decision:*

- Every setting of a gate, a verifier and a store is read from the caller's object one time, when it is made, and every
  later line reads that copy.
- A yes or a no is exactly `true` or `false`, in Python `True` or `False`. A limit is a whole number in its range. The
  freshness class is `F1`, `F2` or `F3`. A deny entry is a registrar id, a lineage or an exact name, in lower case, as
  the gate compares them. A function is a function.
- Anything else stops the start with a sentence that names the setting, what was given and what is taken. No text is
  read as a yes.
- A setting that is left out or `undefined` has its default. `null` means "none" for something a gate holds or calls (a
  store, a log, a clock, a function) and for the `max` of a store or a nonce cache, and is a wrong value for a yes or a
  no, a class, a policy and every other limit. In Python `None` is the default, except for a yes or a no and for
  `prime_path`. A setting that was written as the documentation has it is taken as before.
- `checkRequest` has no start of its own. It reads its settings at each call and throws on a wrong one.
- `ainra verify-request` reads its flags before any file. A wrong one, or one it does not know, stops it with exit 2.
- A name that is not known stops the start as well, and the sentence lists the names that are. 0.10.5 does not have
  this.

*Rejected:*

- **Reading `"true"` as `true`.** That is what the person meant in this one case. A gate that guesses has to guess for
  `"false"`, `"0"`, `"no"` and `"off"` as well, and one wrong guess opens what this closes.
- **A warning, and going on.** The gate would still run with a setting nobody meant.
- **Checking at each request.** A wrong setting would then fail request by request in a service that is already
  running. At the start it stops before the first request is taken.

*Limits:*

- **It checks what kind of thing a setting is, and whether a deny entry can match at all.** It cannot know what was
  meant: `requireSignature: false` is taken as written.
- **An upgrade can keep a service from starting.** One whose settings were wrong does not start again until they are put
  right. The change log has the table of what was taken before and what the sentence says now. Making the gate once in a
  test, with the new version and the real settings, shows it before a service is upgraded.
- **A name that is not known still passes in some places.** `createDecisionLog`, `createDirectoryHolder`,
  `verifyPresentation`, `verifyWimseRequest`, the MCP tool `ainra_verify`, the pilot's flags and the other commands of
  `ainra` pass over one. The packages of 0.10.5 check no names; a Python gate or `Verifier` refuses one there because
  Python does.

*Decided by the operator on 26 December 2026:* the question was put to the operator with two answers to choose from,
the recommended one marked as such. They chose the recommended one:

- "We found a security fault in our published Node gate (AINRA 0.11.1 and 0.10.4). If somebody writes the setting that
  demands signed requests as the text "true" instead of true, the gate skips one check. In today's versions it also
  takes HTTP/2 and a certain kind of server. Our own rule calls anything a published gate wrongly lets in HIGH: a public
  entry and fixed versions by 29 December, about 18:45, with you at the keys twice again. How do we treat it?" The
  answer: "HIGH, fix by 29 Dec".

What follows from the answer:

- **It is an incident, INC-2026-024, of class HIGH.** The runbook's first words for that class are "a published verifier
  or gate accepts something it should refuse", and that is what happens. What speaks against it: it takes a setting
  that our documentation and the TypeScript types do not allow, and we know nobody who writes it so. Between two classes
  the higher one applies. Its clock started on 26 December 2026, about 18:45, when it was found.
- **It is a security fix, and a patch of each supported line carries it:** 0.11.2 and 0.10.5. It changes no rule
  (D-114): the Standard and the specification do not say how a program takes its settings, and no passport gets another
  answer from a gate whose settings were right.
- **The entry, the post-mortem and the fixed releases come out together,** within the 72 hours the runbook gives a HIGH.
  They end on 29 December 2026, about 18:45.

*Held to:* `packages/middleware/test/settings.test.mjs`, `packages/edge/test/settings.test.mjs` and
`packages/sdk-py/tests/test_settings.py`, which ask real servers over HTTP/1.1 and HTTP/2, and
`crates/ainra-cli-rs/tests/verify_request_settings.rs`. On the code of 0.11.1 they fail. For the names,
`option-names.test.mjs` in both packages, `packages/sdk-ts/test/policy-names.test.mjs` and `test_option_names.py`. The
request of the first paragraph was put to this version over real HTTP as well: with `"true"` and with `1` no gate is
made, and with `true` it is refused.

*Not changed:* a passport, a directory, a status list, the frozen reasons, P1–P6, and every answer of a gate whose
settings were right.

*Status:* ACCEPTED 2026-12-26, a security fix (INC-2026-024); released in 0.11.2 and 0.10.5.

## D-149 — A check is held to a time, and a time that is no number refuses

*Problem:* `verifier.verify(bundle, now)` in `@ainra/sdk` takes the time as its second argument, in seconds. Every
window is held to it: whether a passport has begun or ended, whether the status list is fresh enough, whether a
certificate or a running copy's credential is inside its days, how old a signed request may be. Each of these is a
comparison with `now`. When `now` is no number, every such comparison answers "no", so nothing had ended and nothing was
stale. That is so when the time is left out, when it is `NaN`, when it is text that is no number, and when it is a
promise, which is what `ainraGate` got from a clock written as `now: async () => ...`. A passport that ended ten years
ago was valid. A status list from before a revocation counted, so a revoked agent could go on with it.

It was found on 26 December 2026 by the reader who attacked the fix of D-148, and put to the published packages within
the hour. 0.11.1, 0.10.4, 0.10.2, 0.9.1 and 0.7.0 all answer `valid` when the time is left out, and their gate lets the
passport in when its clock answers with a promise. Told the right time, each of them says `expired`. The source of the
releases before 0.7.0 has the same comparisons, back to 0.2.0.

It touches a service whose own code calls `verify` and leaves the time out, which plain JavaScript allows and
TypeScript does not, or gives a gate a clock that answers with a promise. A service that follows our pages is not
touched. Every
example of these packages passes the time, and a gate that is given no clock reads the machine's. The Python package
takes the time by position, so it cannot be left out there. It did the same for `nan`.

*Decision:*

- A time a check can be held to is a finite number of seconds, 0 or more. A fraction counts, because `Date.now() / 1000`
  is one.
- With any other time the answer is a refusal. `verify`, `hold`, `recheck`, `verifyLink`, `verifyHeadReceipt` and
  `applyGatePolicy` answer `invalid` with the reason `schema_violation`. `verifyPresentation` and `verifyWimseRequest`
  answer `presentation_stale`, also when the greatest age they are given is no number.
- No new reason: the set is frozen (D-004). The verifier says once, on the error stream, that the refusal is about its
  own clock and no passport's fault, and what a time looks like.
- `verify` still never throws. A caller that reads only `verdict` reads `invalid`.
- A gate asks the clock it was given once when it is made, and if that gives no number, no gate is made. It asks again
  at each request, and refuses the request if the clock gives no number then. The machine's clock is read as before.
- The Python package holds the time it is given to the same rule, and so does `provePersonhood` in `kits/personhood`,
  which took a binding of any age when its clock was left out.
- `ainra verify` and `ainra list` check a trial registrar, made with `ainra init`, for 21 April 2026 when no `--now` is
  given, and now say so. A `--now` that is no whole number stops the command.

*Rejected:*

- **An error where a refusal was.** `verify` has never thrown, and code that calls it without catching anything would
  then let the request through or stop the service, depending on what stands around the call.
- **The machine's time when none is given.** The verifier reads no clock of its own. The caller says what time it is,
  and that is why a check can be repeated for any moment. A default would hide the mistake this refuses.
- **A new reason.** See above.

*Limits:*

- **A wrong time that is a number is taken as it is.** A clock that runs an hour behind can let a passport in for an
  hour after it ended.
- **The reason does not say whose fault it is.** `schema_violation` is also what a malformed passport gets. Only the
  line on the error stream tells the two apart.

*Class:* by the runbook it is HIGH, an incident of its own (INC-2026-025): a published verifier accepted something it
should refuse. Its clock started on 26 December 2026, about 22:05, when it was found. It goes out with D-148, in the
same two releases, with its own entry and its own post-mortem.

*Held to:* `packages/sdk-ts/test/clock.test.mjs`, the clock's tests in `settings.test.mjs` of the Node and the edge
gate, and `packages/sdk-py/tests/test_settings.py`. They hold a passport to the right time, to a time ten years later
and to twelve things that are no time. On the code of 0.11.1 they fail.

*Not changed:* a passport, a directory, a status list, the frozen reasons, P1–P6, and every answer of a check that was
given the time.

*Status:* ACCEPTED 2026-12-26, a security fix (INC-2026-025); released in 0.11.2 and 0.10.5.

## D-150 — The reference CLI takes no file for more than it is, and a copy's passport holds only as `verify` says

*Problem:* `ainra instance verify` in the Node reference CLI (`apps/cli-node`, the download on the site) is what a
service runs to check one running copy of an agent. The copy's credential and its proof lie in the folder `passports/`,
and whoever presents the copy writes them. The command looked for the passport that vouches for the copy in every
`.json` file of that folder, took the first whose `name` fitted, and read a path when the name was one. It checked that
this passport was not on the local list, by the serial the file gave, and had not ended, and it said in its answer that
the signatures were not checked. So a switched-off agent wrote its old passport under another serial into one copy's
file and got VALID for the next copy. Keys made on the spot got VALID under a name that never had a passport.

`revoke` and `migrate` looked for passports in the same way. A revocation by name could go to a serial out of such a
file while the passport stayed valid, and `migrate` had the registrar sign what such a file said. `migrate` also took a
passport for an old one when its second signature was missing. Whoever holds a passport can take that signature off,
and got a new passport for one that had ended.

The same command compared the times in the two files as they stood. In JavaScript a text that is no number answers "no"
to every comparison with one, so a credential signed with `"exp": "never"` had not ended, and a proof signed with
`"ts": "now"` was not too old. That is the mistake of D-149 in another program.

*Decision:*

- **One function says whether a passport holds**, for `verify` and for the passport under a copy (`checkPassport`). It
  trusts the root in the folder and nobody else. A registrar counts by the certificate that root signed. The registrar
  named in the passport, in its name and in the certificate is one and the same, or the answer is `name_malformed`. The
  entry in the log is the one with this passport's serial, or it is `not_logged`. The list of revoked passports counts
  when the root signed it and it is such a list.
- **A passport is what lies in `<its own serial>.json`** in that folder. A file that ends in `.instance.json` or
  `.pop.json` never is one. A name or a serial out of a file is no path: a serial, a copy's name and a witness's name
  are letters, digits, `.`, `_` and `-`, with a letter or a digit in front. `issue` makes no other serial. One that an
  earlier version made with a space or a dot in front is found and revoked as before, because the file has that name.
  Only `verify` reads a path, the one its caller typed. An honest passport or copy's file under another file name is
  refused, and the answer says what the file has to be called.
- **A file that somebody else may have put there is a regular file of at most 1 MiB.** A named pipe is not waited for
  and a link is not followed. What the program writes in `passports/` it puts in place of whatever had that name. The
  other folders are the operator's. There it writes through a link and a file keeps its permissions (a key is `0600`),
  because the list of revoked passports may be a link to the file that a web server hands out.
- **The passport that vouches is the one the credential is bound to**, among those by the name it gives. It is asked
  about first, once the two files have the right form. So a copy under a revoked passport is `revoked`, whatever else
  is wrong with it.
- **`revoke` goes by the log**, which names every serial that was issued, and asks no file. An agent that spoils its
  own file cannot stop it. A name means every passport by it.
- **`migrate` and `instance issue` take only passports that a registrar of the folder signed.** Which suite a passport
  is of says its member `fmt`, which the registrar signed. One that is revoked or has ended gets no successor.
- **Form comes before use.** `nbf`, `exp` and `ts` are whole numbers of seconds. A file that is no JSON, or lacks
  something, is `schema_violation`, the reason the core and the SDKs give. The answer names the file and the member and
  prints nothing of what stands in it. A question about an end is asked as "is it later than now", so that whatever is
  no date has ended. `instance issue --ttl` takes a whole number of seconds.
- **The answer VALID says what was checked and what was not.**

*Rejected:*

- **Leaving out the copies' files and nothing else.** A presenter that can bring a passport file as well would still be
  believed.
- **A folder of their own for the copies' files.** It moves the files of everybody who uses the tool, and a passport
  nobody checked would still be believed.
- **Saying in the answer what was not checked, as before.** VALID was read, and the lines under it were not.
- **Reading `"1798000000"` as a number.** The core and the SDKs refuse it, and one file must not get two answers.

*Limits:*

- The tool keeps no memory. A proof can be shown twice while it is fresh, for 35 seconds at most (30 of age, and 5 for
  a clock that runs ahead), and a list that the root signed is believed also when it is an old one.
- It does not check whether the passport has begun, and it says so.
- A service needs the root, the log and the passport in the folder now, as for `verify`. Where they are missing the
  answer is a refusal.
- It trusts what lies in its folder. Whoever can write `root/` and `log/` there decides what is VALID. The quickstart
  says what a service must not let a presenter write.
- No conformance vector asks these commands about a running copy, because the files of this tool have a form of their
  own. `make cli-check` holds them, and nothing else does.

*Class:* by the runbook it is HIGH, an incident of its own (INC-2026-026): a published verifier accepted something it
should refuse. Its clock started on 26 December 2026, in the evening, when the fault about times was found, so the
entry is due on 29 December. The larger fault was found in the night after it, before anything had gone out, and
belongs to the same command and the same entry. No package has either, so no package gets a new version. The entry, the
post-mortem and the new download come out together.

*Held to:* `tools/cli-hybrid-check.mjs` (`make cli-check`): 63 questions about running copies, their files and the
commands beside them. 56 of them fail on the zip of 0.4.0 that the site served.

*Not changed:* the form of any file, a passport, the frozen reasons, the wire format, P1–P6, and every package.

*Status:* a security fix (INC-2026-026), in reference CLI 0.4.1.

## D-151 — What a registrar cannot save, it does not answer as done

*Problem:* `registrar-box` writes a passport into its log and then saves its records. A save that failed was a line in
its own output, and the door answered 200 with the passport. After the next start the registrar did not know that
passport. A withdrawal of the agent did not reach it, and the next agent got its index in the status list. The same
held for every other act: a withdrawal, a renewal, a link, a decision head, an operator's key, a bound position, a
move and a change of owner. The code has been like that since the daemon reads its own records at the start (17 August
2026), and the comment above it called a failed save "never fatal".

It was found on 31 December 2026 by a model of the rule of D-146, in which a registrar may stop between any two steps,
and repeated on the real registrar the same hour. The model found three more, all of which keep a registrar from
starting or mislead a reader, and none of which lets anybody in: `registrar.json` was written in place, so a stop
inside the write left half a file; and two in D-146 itself, which is in no release.

*Decision:*

- **One function around every door saves, and no door saves for itself.** It compares a small mark of the state from
  before and after the request. If something changed, it saves. If that fails, the answer is 503 with `"saved":
  false`, whatever the door had answered.
- **Nothing that is not saved is handed out.** `/record`, `/present` and `/verify` answer 503 for such a passport, and
  `/records`, `/export` and `/links` leave it out.
- **While a save is owed, the registrar begins nothing new.** It goes on serving its status list, its log and what is
  saved. It tries to save again every few seconds, also when nobody asks for anything. `/health` says `unsaved`.
- **A withdrawal by `/revoke` is taken all the same.** It is in the served list at once, and the answer is 503 until
  it is saved. To refuse it would leave the agent switched on because of a disk. That it is in force is said only when
  the passport or link that was named is withdrawn. A mistyped name is refused. One door is an exception: the old
  registrar's side of a move between two registrars (`/transfer-out`) can be refused while the disk refuses. Its 503
  then says that it was not done, and `/revoke` works meanwhile. That door first writes down the epoch of a newer
  directory, because an epoch that is lost would let an older directory in.
- **Every state file is replaced whole:** a new file beside it, synced, renamed, and the folder synced. This holds for
  the records, the keys, the high-water mark and the newest directory epoch seen. An append to the log that fails is
  cut off again, so a full disk leaves no half entry, and half an entry that a power cut left is no entry.
- **A start holds the log against the records.** A passport or link that only the log knows is withdrawn before
  anything is served, and said by name. Its index is never given out again. Where the index has been given to somebody
  else already, one bit stands for both, and the registrar does not start. `ainra log-check <dir>` shows them, and
  with `--withdraw` it withdraws both.
- A registrar whose folder holds a log and no records does not start as an empty one.

*Rejected:*

- **Taking a forgotten passport back into the records.** The log is a file. Whoever can add a line to it could have
  the registrar sign a passport that it never issued. A withdrawal gives nobody anything.
- **Refusing every start on a difference.** A power cut between the log and the save is ordinary, and it would keep a
  registrar down until somebody comes. While it is down it withdraws nobody.
- **Withdrawing the known agent too, without asking.** It did nothing wrong, and its services would refuse it. That is
  the operator's word to give.
- **Saving first and writing the log afterwards.** Then a stop leaves records of a passport that no log has. The log
  comes first, always.
- **507 as the status.** 503 is what a client already tries again on.

*Limits:*

- `ainra log-check` and a start find a passport or a link that the records forgot. They do not find a withdrawal that
  was lost, because the withdrawal of a passport stands in the records alone. An operator compares their own list with
  `GET /records`.
- A withdrawal that could not be saved is lost if the registrar stops before a save works. The 503 says so. From D-146
  on it is in the log and the next start finishes it, except the withdrawal of a link.
- A folder that is put back whole from an old backup takes its log back too, and nothing in it shows that (D-045 says
  the same).
- A passport that an older release gave out and forgot is withdrawn by the first start of this one. Its agent has to
  ask for a new one.
- `registrar.json` is a new file after each save. A container that is given this one file and not its folder cannot
  replace it, and answers 503.

*Class:* HIGH, by the rule for a doubt (INC-2026-027). No row of the runbook's table describes a registrar that signs
a list with a bit missing: no gate was wrong, no key was lost, and the fault is in released versions, which the row
for MEDIUM leaves out. The higher class applies then. Its clock started on 31 December 2026 at 17:38 Bulgarian time.

*Held to:* `services/ainra-services/tests/save_or_refuse.rs`, 18 tests that run the real registrar, 15 of them on a
disk or a log that refuses, stop it and start it again. All 18 fail on 0.11.2.
`crates/ainra-cli-rs/tests/log_check.rs`, 2 tests of the command.

*Not changed:* a passport, the log's entries, the status list's format, the frozen reasons, and every answer of a
registrar whose disk works.

*Not published to npm or PyPI:* no package holds this code, and none changes. The packages stay at 0.11.2 and 0.10.5.
`RELEASING.md` says how a release without packages is numbered.

*Status:* a security fix (INC-2026-027), in 0.11.3 and 0.10.6.

## D-152 — In the reference CLI a withdrawal counts in the log as well as in the list

*Problem:* the reference CLI keeps a withdrawal in two places of one folder: an entry in `log/log.jsonl`, and the list
of revoked passports in `log/revocations.json`, which the root signs. `verify`, `instance verify` and `migrate` read
the list alone. The root signed every earlier list too, so an older one in its place made a revoked passport VALID,
with the withdrawal in the log beside it. The tool also read files that name a member twice, and took the last one,
where a person reads the first.

*Decision:*

- A withdrawal in either place counts. When only the log has it, `verify` says that the list is an older one.
- `ainra revoke` for such a passport puts it onto the list again.
- A file that names a member twice is refused as `schema_violation`, with the name of the member.

*Rejected:*

- **A number or a date in the list, and refusing an older one.** Older than what? The folder has no memory. The log is
  what it can be held against.
- **Refusing whenever the list and the log differ.** A log fetched a moment after the list has one entry more. That
  would refuse every passport because of one withdrawal.

*Limits:* whoever puts back the older list, the older log and its checkpoint still gets VALID. A folder on its own
cannot show that all of it is old. The packages hold a status list to its age, and this tool does not.

*Class:* HIGH by the letter of the runbook (INC-2026-028): a published verifier accepted something it should refuse.
In practice it is small, because it takes write access to a folder that has to be kept, or old files.

*Held to:* `tools/cli-hybrid-check.mjs`, 83 questions. The zip of 0.4.1 fails 8 of them.

*Not changed:* the form of any file, and every package.

*Status:* a security fix (INC-2026-028), in reference CLI 0.4.2.

<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Witness kit: watch a registrar's log

A registrar could show two people two different logs. Witnesses are there to prevent that. A witness remembers the last checkpoint
of the log that it signed, and it refuses to sign one that doesn't continue it. If you relied on one witness, you'd have to trust
its operator. So a checkpoint only counts as *certified* when at least **k** different witnesses have signed it (D-021). If k is
more than half of the witnesses, two versions of a log can't both get that far unless some witnesses cheat. How many it takes
stands under "Choosing your quorum k". With this kit the witnesses are **separate processes that talk over
HTTP**, so each can run on a machine of its own. There is no independent witness yet, and you could be the first.

## Try it on your machine
```sh
make drill-networked            # 5 witnessd processes on separate ports, k=3
# → honest head certified (5 cosigns fetched over HTTP); INJECTED FORK refused 5/5 → not certified
make drill-networked N=7 K=4    # any N >= 3, any 1 <= k <= N
```

## Run your own witness
```sh
bash kits/witness/be-a-witness.sh --operator "Your Institution" --region EU
                                                    # key + memory + the published directory in ~/.ainra-witness
# or by hand:
cargo build --release -p ainra-services --bin witnessd
curl -O https://ainra.org/net/directory.json -O https://ainra.org/net/roots.json   # the root-signed directory
cp kits/witness/witness.config.json my-witness.json     # edit operator/region/contact/note
./target/release/witnessd 0.0.0.0:4991 my-witness.json   # makes witness.key (0600) on first start
node kits/witness/submit.mjs --registrar <registrar-url> --witness http://127.0.0.1:4991 \
     --out evidence/cosignatures/<you>.json             # your cosignature, as the genesis board counts it
make witness-check                                        # smoke + a TIMED <10-min onboarding rehearsal
make witness-feed-drill                                   # the whole path against a real registrar, and its failures
```
What a witness a stranger runs needs, and what the daemon now does about each:
- **A key nobody else can compute.** `key_file` is made at random on first start (0600) and kept; a file that exists
  but cannot be read stops the daemon instead of being replaced. An address-derived or `seed`-phrase key is
  computable, so off loopback the daemon refuses to start without `key_file`.
- **A memory.** `state_file` keeps the last head cosigned per log and the key each log is held to, saved and fsynced
  before a cosignature is returned. A witness that forgets trusts the next checkpoint on first sight, a fork included.
- **Log keys from the directory.** `directory` + `roots` (published at https://ainra.org/net/) give every log's key
  and the revoked delegates; nothing a caller sends changes them. Required off loopback; a loopback drill without
  them keeps a caller's key only if it verified the checkpoint it came with.
- **Its own clock.** A checkpoint's delegate cert is judged at the witness's time, never the caller's.
- **A feed.** The registrar serves `GET /witness-feed?from=N`: its current signed checkpoint and the consistency proof
  from where your witness left off, so your witness can cosign every append, not only first sight.
- **`witnessd <addr> [config.json]`** — one witness daemon, one binary, no runtime deps.
  - `GET /key` (alias **`/root`**) → its Ed25519 public key.
  - `GET /info` → the operator's **self-declared** card `{ self_declared: true, ed25519, operator, region, contact, note }`.
    **Verified by no one** — the key is the only cryptographic fact; the site and verifier render the rest as an
    unverified operator claim. Witnessing needs **no accreditation**.
  - `POST /consider` → it evaluates a submitted checkpoint (validly log-signed? append-only vs the head it last
    cosigned?) and returns its **outcome** and, when it accepts, a **cosignature**.
  - `GET /seen` → the last head it cosigned per log (what `submit.mjs` asks the feed to prove consistency from).
    - Key: `key_file` (random, kept) — required off loopback, with `directory` + `roots`. On loopback a `seed` pins a
    phrase-derived key, and with neither the key is derived from the address, so a local drill quorum has
    **distinct** keys.
- **`witness-quorum-drill <k> <addr>...`** — a **relying party**: it fetches each witness's key (its roster), submits
  the log's checkpoints, collects the cosignatures over the wire, assembles a `QuorumCertificate`, and checks
  `certified(checkpoint, roster, k)`.

## Witness the root's own history too: the epoch log (D-097)

A registrar's log is not the only thing that can be shown differently to different people. The root's one act is a
directory epoch, and a host could serve one epoch 3 to some observers and another to the rest. The epoch log puts
every archived epoch into an RFC 6962 tree (origin `ainra-directory`); your cosignature on its head says "this is
the one history I was shown". It needs no daemon and no operator key: each leaf is a directory signed by both roots,
and the witness checks every one itself.

```bash
ainra directory witness --net https://ainra.org/net --roots pinned-roots.json \
      --key ~/.ainra-witness/epoch.key --state ~/.ainra-witness/epoch-state.json --out epoch-cosig.json
```

- The first run makes a random key (0600) in `--key`. Keep it: it is your identity.
- `--state` remembers each epoch's digest and the last head. It is saved before you sign.
- You refuse by name:
  - a different digest for an epoch you have seen (a split view);
  - a log that shrank;
  - an epoch that does not verify under both pinned roots.
- Send `epoch-cosig.json` to the steward. The steward adds it with
  `ainra directory log --write <net> --add-cosig epoch-cosig.json`, which refuses one that does not verify.
- `ainra ctl status` verifies every served cosignature and counts the ones you pin with `--epoch-witness <key>`.
- Run it on a schedule, for example daily from cron. Each run either extends what you have signed or refuses.

`make epoch-log-drill` shows each refusal and each alarm. It also shows that a witness whose memory is deleted
signs two different histories under one key, which is evidence anyone can check against it.

## Choosing your quorum k (worked examples)
`k` is **your** risk tolerance, not the network's. With `N` witnesses on the roster, a checkpoint is certified once
`k` distinct ones cosign. Two failure modes pull `k` in opposite directions — **safety** (can a fork be certified?)
needs `k` *high*; **liveness** (can honest witnesses still certify?) needs `k` *low*:

| Your roster | k | A fork needs… | You still certify if… | Fits |
|---|---|---|---|---|
| N=3 | **2** | 1 of 3 cheats | any 2 are honest and reachable | a small deployment, low stakes |
| N=5 | **3** | 1 of 5 cheats | any 3 of 5 up | the default staging shape (`make drill-networked`) |
| N=5 | **4** | 3 of 5 cheat | any 4 of 5 up | the same five witnesses, and two of them may cheat |
| N=7 | **5** | 3 of 7 cheat | any 5 of 7 up | payments-grade: two may be down, and two may cheat |
| N=5 | 1 | nobody has to cheat | any 1 up | ✗ too low: two honest witnesses can sign two different logs |
| N=5 | 5 | all 5 cheat | **all 5** up | ✗ too high: one witness offline halts you |

**Why it takes fewer than k.** An honest witness signs the first version it sees and then holds the log to it. So a
registrar that forks can show one version to some honest witnesses and the other version to the rest. For both to reach `k`
signatures, at least `2k − N` witnesses must have signed both, and only a cheat does that. If `k` is half of `N` or less,
nobody has to cheat. (Until 26 December 2026 this table said that a fork needs `k` cheats. That is only so for a registrar
that rewrites entries which every witness has signed already.)

Rule of thumb: pick the largest `k` whose "you still certify" column you can keep up, and never half of `N` or less. `k`
travels with the *verifier's* config, never with a credential or a certificate (below).

## The one rule that must never bend: **k is the relying party's**
The threshold **k is an argument the relying party supplies** — it is *never* read from anything fetched. The
certificate carries **no threshold field** at all, so an equivocating log that assembles a certificate for its fork
cannot set `k = 0` and "self-certify"; `certified()` also refuses a nonsensical `k = 0`. (This is the M6 review's HIGH
fix — see D-021 — preserved across the network transport. The regression lives in
`services/ainra-services/tests/fork_drill.rs`.)

## Deploying real witnesses
- Run one `witnessd` per operator, each on its own host, behind a reverse proxy terminating **TLS** (the daemon speaks
  plain HTTP by design — transport security + auth are the deployment's job, matching the local-by-default posture).
- Publish each witness's public key so relying parties can build a roster they trust (out of band, or via the log's
  accreditation). Relying parties pick their own **k** from that roster — a payments-grade verifier might demand a
  higher k than a low-stakes one.
- Fill in `/info` (operator, region, contact) so relying parties and the explorer can see **witness diversity** — how
  many independent operators, in how many regions, stand behind a checkpoint. It is self-declared and rendered as
  such; diversity is a *social* fact the metadata surfaces, never a cryptographic claim the protocol enforces.
- This is deliberately **boring**: fetch + verify, no gossip protocol, no consensus engine (Certificate Transparency's
  gossip never shipped; witness cosigning is the deployed fix — MTS §5). The security is in the signatures, not the
  transport.

## What this closes (and what stays out of scope)
- **Closed:** the witness quorum runs between separate processes over a network; the §29 "injected fork caught by
  witnesses (not us)" is demonstrable with independently-operated witnesses, not just in-process keys. v2 makes the
  daemon a **one-file-config single binary** with a self-declared `/info` card, and `make witness-check` times the
  full clone→running-witness path (well under the 10-minute onboarding bar the kit promises).
- **Out of scope (deployment):** TLS/auth/rate-limiting on the transport, witness discovery, and hardware witnesses —
  standard operational concerns layered on top; the security-relevant logic is all in `ainra-services::witness`.

## Already running a public witness? (C2SP, D-121)

A registrar's log also speaks c2sp.org/tlog-witness, so a witness you already run for other logs can cosign an AINRA
log with no AINRA code:

- the log's origin and note key: `GET <registrar>/note-key` prints the verifier key (`<origin>+<id>+<key>`); add it
  to your witness for that origin (for `litewitness`: `witnessctl add-log -origin <origin>` and
  `witnessctl add-key -origin <origin> -key <vkey>`);
- the registrar's operator then runs `ainra witness-submit --registrar <url> --witness <your witness> --state <file>
  --witness-vkey <your cosigning vkey>` on a schedule.

Take the note key from the root-signed directory once ACP-0005 is decided; until then compare it with the registrar's
operator by a second channel. `make witness-c2sp-drill` shows the whole exchange against `litewitness` on one machine.

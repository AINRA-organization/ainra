<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Soak kit: how fast does a revocation spread?

Before the real root can start, we have to show that 95 out of 100 revocations arrive in under 60 seconds, across three regions
and for 14 days (§29). This kit measures that. It revokes a passport and takes the **real time** until a verifier in each place
first answers `INVALID(revoked)`. The verifiers don't contact the root. Every measurement goes into a **log that can only be
added to**, and the live page and the **signed** `soak-report.json` are made from that log. The report also works out from the
data whether the target was met, and if it can't, the answer is no.

## Try it in a few minutes
```sh
make soak-smoke            # from the repo root: real registrar, ~20 issue/revoke cycles, 3 vantage points
```
You'll see the measured p95 and `PASS` or `BREACH`. After that a separate program checks the log and the report against a target
and a challenge that **it sets itself** (see below):
```
measured p95 = 0.0XXs (SLO < 60s) · misses 0 · → PASS
  ✓ report + log soak-start carry the challenge we issued (this run is ours, not fabricated)
  ✓ append-only hash chain intact over N entries
  ✓ soak-report signature covers the whole body
  ✓ SLO verdict recomputed against OUR pinned target → PASS
```
Here the three verifiers and the registrar all run on **one machine**, so you'll see milliseconds. This shows that the kit works.
It says nothing about how long a revocation takes across a real network. `make soak-smoke` recommends a ~10-minute run; pass a
larger cycle count (`make soak-smoke CYCLES=2000`) or use `--duration-sec` directly for longer.

## Run a real 3-region, 14-day soak
The instrument is `kits/soak/soak.mjs`. Run **one process per region**, each pointed at the registrar's public URL
(or that region's mirror), so each vantage point measures what it actually observes from where it is:

```sh
# in region eu-west, us-east, ap-south: the same command with another --vantages label and --out
# NONCE is a single-use challenge the party collecting evidence pins out of band; it binds this run's log + report.
node kits/soak/soak.mjs \
  --registrar https://registrar.example \
  --directory ./directory.json --roots ./roots.json --now $(date +%s) \
  --vantages eu-west,us-east,ap-south \
  --duration-sec $((14*24*3600)) --poll-ms 1000 --slo-p95-sec 60 --challenge <NONCE> \
  --out ./soak-out
```
(For a genuinely independent 3-region measurement, run three copies — one per region — each with a single
`--vantages <region>` — and merge their reports; or run one coordinator that fetches from three regional endpoints.
What matters is that each latency is measured *from* the region, not asserted by us.)

Outputs (all gitignored — evidence is generated, not committed):
- `soak-log.jsonl` — every measurement, hash-chained (append-only, tamper-evident).
- `soak-status.html` — a live status page rendered from the log.
- `soak-report.json` — a signed `{body, reporter_pubkey, sig}` with p50/p95/p99 per vantage + overall, the SLO
  verdict, host/region/time stamps, and the log's tip hash.

## Collecting evidence without trusting the runner
The runner self-signs with an **ephemeral** key, so the signature alone proves only internal consistency. A third
party verifies a run by **pinning the target SLO and the expected challenge themselves** — never reading either from
the report:
```sh
node kits/soak/verify-log.mjs --log soak-log.jsonl --report soak-report.json \
  --slo-p95-sec 60 --challenge <NONCE>          # optionally: --reporter-pubkey <spki-b64 given out of band>
```
It confirms the report + the log's `soak-start` both carry the nonce we pinned (the run is ours, not fabricated for a
challenge we never issued), the hash chain is unbroken (no line edited/inserted/dropped) and its measurement count
matches the report's (catching a trailing drop), the signature covers the whole body, `log_head_hash` equals the chain
tip, and the SLO verdict is **recomputed against OUR pinned target** — a re-signed `PASS` report over a breaching log
is rejected because the threshold is never taken from the report. A `BREACH` is recorded honestly and exits nonzero —
a missed SLO is a finding, never smoothed over.

## Privacy / N7
This is the **kit layer**, not `ainra-core` or the shipped SDK. It makes exactly the requests it needs to the
registrar you point it at, and writes local files. No third-party telemetry, no phone-home.

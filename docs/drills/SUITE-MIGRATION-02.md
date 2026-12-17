<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Suite Migration Drill 02: retiring a suite

**What this proves.** [SUITE-MIGRATION-01](SUITE-MIGRATION-01.md) proved the adding direction: Ed25519 alone became
Ed25519 + ML-DSA-65 without wiping a credential. This drill proves the removal direction that
[CRYPTO-AGILITY.md](../CRYPTO-AGILITY.md) §5 listed as unproven:
1. The root signs a **suite policy object** (MTS §14, N12; D-127).
2. The old suite gets a deprecation window of at least 366 days, a passport's life (N12 asks for 180).
3. Credentials are reissued.
4. The old suite is retired, and its name stays retired.

Every line below comes from real hybrid signatures and a real hash-chained log, and every claim is asserted.

**Reproduce it.**

    make suite-retire-drill                  # assert only (what CI runs)
    node tools/suite-retire-drill.mjs        # the full transcript below

Serials (`AP-…`) are random per run; the structure and every verdict are the same each time.

## What each part shows

- **Part A** is a network in use (local, no network traffic), retiring in an emergency.
  - The root announces a window. A 200-day window is refused; 400 days is signed.
  - Inside the window, the old-suite credential is accepted with no local flag.
  - Shortening the window, or retiring early without break-glass, is refused.
  - Credentials are reissued with history kept.
  - Then the root retires the old suite with `--break-glass`, which the log records for anyone to see.
  - A verifier's own `--accept-legacy` can't reopen it, and the name can never come back.
  - Editing the policy, putting back an older one, or deleting it all stop `verify`.
  - A rehearsal can't follow a real policy in the same log.
- **Part B** is the ordinary path, rehearsed with signed dates (`--as-of`). Such a policy is marked a rehearsal in
  what the root signs and in the log, and a verifier obeys it only with `--rehearsal`. A policy dated 1 January 2025
  opens a 366-day window.
  By today's date that window has closed, so the old-suite credential fails closed. Retirement after the window
  needs no break-glass.
  A real policy can't follow a rehearsal in the same log, so it can't take the rehearsal's dates and skip a window.
  A policy and log entry that disagree on being a rehearsal are refused.

## Transcript

```
— Suite Migration Drill 02 — retiring a suite —

A1. a network with one credential on the old suite (ainra-ed25519-v0): AP-CE58-33
  ✓ with no policy, the old-suite credential fails closed (alg_downgrade), as before

A2. the root announces the retirement: a signed policy with a deprecation window
  ✓ retiring a suite with no announced window is refused: it must be retiring first
  ✓ a rehearsal dated in the future is refused (it would let a window be skipped)
  ✓ a 200-day window is refused: at least 366 days, a passport's life, so none is stranded
  ✓ a 400-day window is signed by the root and written to the log as policy #1
  ✓ inside the window the old-suite credential is accepted with no local flag, and marked legacy
  ✓ the window can be lengthened, never shortened
  ✓ retiring the suite while its window is open is refused

A3. credentials move to the new suite: reissue, history kept
  ✓ the reissued credential AP-CE58-33-h verifies on ainra-hybrid-v1

A4. an emergency: the root retires the old suite at once (break-glass)
  ✓ break-glass retirement is signed as policy #2
  ✓ the log records it as break-glass, for anyone to see
  ✓ the old-suite credential is now refused (alg_downgrade)
  ✓ a verifier's own --accept-legacy cannot reopen what the root retired
  ✓ the reissued credential still verifies
  ✓ a retired suite name can never come back, even with break-glass
  ✓ a later policy cannot drop the retired name (it would become unknown, not retired)

A5. attacks on the policy itself stop verification
  ✓ an edited policy fails its root signature and verify refuses
  ✓ putting back the older policy #1 is refused: the log names #2
  ✓ deleting the policy is refused too: the log still records it
  ✓ a policy whose date is far from its log entry is refused unless it is a marked rehearsal
  ✓ with policy #2 back in place, `policy show` checks it and lists the old suite as refused
  ✓ a rehearsal cannot follow a real policy in the same log
  ✓ the log chain is intact

B1. the ordinary path, rehearsed with signed dates (no break-glass)
  ✓ policy #1 dated 1 Jan 2025 opens a 366-day window ending 2 Jan 2026, marked a rehearsal
  ✓ the log records the rehearsal, and the root signed it as one
  ✓ a verifier that did not ask for rehearsals refuses to obey one
  ✓ the window has closed by date: the old-suite credential fails closed
  ✓ and a local flag cannot reopen it
  ✓ a policy dated before the one it replaces is refused
  ✓ a real policy cannot follow a rehearsal (it would inherit the rehearsal's dates and skip the window)
  ✓ nor can a real one-day window be signed that way
  ✓ after the window, retirement needs no break-glass: policy #2
  ✓ and the log shows no break-glass on this path
  ✓ a policy and its log entry that disagree on being a rehearsal are refused

✓ drill complete — a suite announced, overlapped, retired and kept retired, with real hybrid signatures
```

## What is not proven here

- Only the reference CLI reads a suite policy today. `ainra-core`, `@ainra/sdk` and the Python SDK don't yet
  (D-127, "Limits").
- The CLI's root is a single key. The real root's FROST 5-of-9 + SLH-DSA ceremony is what will sign the real policy.

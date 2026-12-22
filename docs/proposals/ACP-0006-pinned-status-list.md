<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# ACP-0006 — The root can pin a stolen registrar's last honest status list

```
Number:   ACP-0006
Title:    The root can pin a stolen registrar's last honest status list
Kind:     soft
Status:   Open
Created:  2026-12-21
Author:   the operator
Decision: (none yet; comments until 2027-01-06, 14 days from its publication on 23 December 2026)
```

## What it proposes

A registrar's directory entry may carry one more member, `distrust_status`, beside the `distrust_root` the root
already writes when a registrar is stolen (D-044, D-111). It is the base64url SHA-256 of the bytes a status publication
signs (`bit_len`, `issued_at`, `status_list`, `uri`): the registrar's last honest status list, chosen by the root.

1. **One list counts.** Where the member stands, that one publication is the registrar's status list, for passports
   and links alike. Any other list is `registrar_distrusted`, whoever signed it.
2. **The pin replaces the signature, not the check.** A pinned list needs no registrar signature, no freshness window
   and no fresh head; it counts for as long as the directory does. A list that cannot be read is still `stale_status`,
   and a passport that names another status address is `stale_status`.
3. **Only beside a distrust.** Without `distrust_root`, or if it is not 32 bytes, the entry is malformed and the
   directory accredits no one.
4. **Never loosened.** Once pinned, a list is never dropped. A new pin carries the old one's text beside it and may only
   add revocations.
5. **Order of release.** Verifiers that read the member ship first, in 0.11.0. Releases up to 0.10.2 refuse a
   directory with it (the Rust core and the edge gate) or ignore it (the TypeScript and Python SDKs). No directory
   carries the member until this proposal is decided and every supported line reads it.

The full decision record is [D-130](../DECISIONS.md); the drill is [REGISTRAR-KEY-THEFT](../drills/REGISTRAR-KEY-THEFT.md).

## Why

A thief who copies a registrar's disk has its issuer key, its log and its status key. The root's cutoff and pinned log
head stop every passport the thief makes up. They say nothing about status: the thief signs a clean list with the real
key, and a passport the registrar had revoked is valid again at every gate. Currency mode only delays it, because the
thief signs heads too. Measured on 21 December 2026 with throwaway keys.

## What changes, and what does not

- **Changes:** the directory gains an optional member; a verifier that finds it reads status from the pinned list.
- **Does not change:** any verdict where the member is absent; any passport; the status format registrars sign.
- **Kind:** soft. A directory without the member checks exactly as before.

## Objections and answers

- **The root chooses which history stands.** It does; nothing in the tool can tell an honest list from one the thief
  signed. The answer is that the choice is public: the pin is in the root-signed directory, and anyone can compare it
  with a mirror's copy of the list from before the theft.
- **Why not have the root sign a status list itself?** That gives the root's key a new role and the root a list to run.
  A hash of the registrar's own last list needs neither.
- **Why not treat every passport of a stolen registrar as revoked?** Its honest agents did nothing wrong.

## What waits

- One more revocation after the theft needs one more directory epoch.
- Whoever presents a passport must carry the pinned list's exact text.
- A new key for the same registrar, so it can keep issuing, is not built.

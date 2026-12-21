<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Drill — every online key of a registrar is stolen

Run with `make registrar-theft` (about twenty seconds, loopback only, a TEST root made for the run). It is one of the
`make live-drills`, so CI runs it.

**Question.** A thief copies a registrar's whole disk: its issuer key, its log, its status key. What can they do, and
what stops them?

**Answer.** Until the root acts, they are the registrar. They can issue passports, and they can bring back an agent the
registrar switched off. Once the root signs a directory that pins the registrar's real log head and its last honest
status list, both stop, at every gate that holds that directory. Agents the registrar passed honestly keep working.

| What is shown to the gate | Nobody has acted | Log head pinned (D-111) | Head and status list pinned (D-130) |
|---|---|---|---|
| A passport the thief made up | accepted | refused | refused |
| A revoked passport with the thief's clean list | accepted | **accepted** | refused |
| The same passport with the honest list | revoked | revoked | revoked |
| An honest passport with the honest list, a day later | refused, too old | refused, too old | accepted |

The drill checks every cell: each bundle goes to the Node gate, the edge gate and the Python gate, and all three must
give the same answer.

**What the operator does.**

1. Stop the registrar's status and issuing services. Take the last status publication from a mirror's copy made *before*
   the theft, and the log checkpoint of the same moment.
2. File `DISTRUST_FROM_LEAF` with both:
   `ainra directory request DISTRUST_FROM_LEAF … --leaf <size> --head <checkpoint.json> --status <publication.json>`.
   The registrar can file it about itself, without the notice period an adverse request needs.
3. The root signs the next epoch. Gates take effect when they load it, so publish it the same way as any epoch and tell
   operators to refresh.

**What this does not do.**

- *It does not act by itself.* The gap lasts until the new directory reaches a gate. A gate that never refreshes its
  directory keeps trusting the thief. The gate's own policy can bound that (`maxDirectoryAgeS`, D-100).
- *The root chooses the history.* The tool checks that the registrar's status key signed the pinned list. The thief has
  that key, so the tool cannot tell an honest list from a thief's. People compare it with a mirror.
- *The pinned list stands still.* To switch off one more agent of that registrar, the root signs another epoch with a
  list that has it revoked. A new pin can only add revocations.
- *The holder must carry the pinned list*, byte for byte. Any mirror that has it can serve it.
- *Older verifiers.* Releases up to 0.10.2 do not know the field. The Rust core and the edge gate refuse a directory
  that has it. The TypeScript and Python SDKs ignore it, which leaves the gap open there. No directory carries one yet,
  and none should before a release that reads it is in use.
- *A new key for the same registrar* is not built. After a theft it is accredited again under a new name.

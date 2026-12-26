<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# ACP-0008 — A withdrawn agent stays withdrawn, and the passports it delegated stop with it

```
Number:   ACP-0008
Title:    A withdrawn agent stays withdrawn, and the passports it delegated stop with it
Kind:     soft
Status:   Open
Created:  2026-12-25
Author:   the operator
Decision: (none yet; open for comment for 14 days from the day it is published on main, and both dates are entered here on that day)
```

## What is true today

Two things are true of every release up to 0.11.2 that most people would not expect.

- **A registrar that has switched an agent off can issue it a new passport at the next request.** The passport that was
  revoked stays revoked and cannot be renewed. But nothing stops the registrar from issuing the next version, and that
  one can be renewed like any other. The switch-off shows in the registrar's status list. Its log, which is what
  somebody outside can check afterwards, says neither that the agent was withdrawn nor that it came back.
- **An agent that was sent by another agent goes on when that agent is switched off.** A passport can carry a
  delegation chain: an owner sends a desk, the desk sends a helper. Since D-113 a verifier is shown the passports of the
  parties in that chain. No rule asks it to read their status, so none does: the helper stays valid until somebody
  withdraws it by name. [TRADEOFFS.md](../TRADEOFFS.md) says so.

## What it proposes

Five rules. Four are for a registrar, one is for every verifier.

1. **A withdrawal is written into the registrar's log before it is in force.** The entry says which agent, which
   status bits, when, and one word: `withdrawn`, `moved` (it went to another registrar) or `owner_changed`. It has no
   field for a reason.
2. **A withdrawn agent gets nothing new at that registrar:** no next version, no renewal, no move in, no new owner.
3. **The way back is a re-admission,** an entry in the same log, written directly before the new passport. It answers
   only a withdrawal the registrar made itself: an agent that moved away or got another owner is not re-admitted by the
   registrar it left. The passport that was withdrawn stays withdrawn.
4. **The passports it delegated stop with it.** When a registrar withdraws an agent, it withdraws in the same act the
   passports that this agent delegated, and the ones those delegated, as far as its own records know them.
5. **A verifier reads the status of the parties that delegated.** Where the directory binds a registrar's delegation
   chains (D-113), a verifier reads, in the status list it was shown, the bit of the passport and the bit of the
   passport of each party that delegated to it. One of them withdrawn refuses the passport as `revoked`.

No new reason, no new member on the wire and no new member in the directory.

## What changes for a verifier

- A verifier that is updated applies rule 5. A passport whose delegator is withdrawn reads `revoked`. A passport whose
  delegator names another status list than the one shown reads `stale_status`, because that bit cannot be read.
- There is nothing to configure and no switch. An answer that is still being sent is cut the same way as for a
  passport that is withdrawn itself.
- A verifier that is not updated keeps working and keeps its answers. It does not apply rule 5. Rule 4 is there for it:
  an updated registrar sets the helpers' own bits, and every verifier of any version reads those.
- No published test vector changes its answer. New vectors come with the version that carries the rule.

## What changes for an agent that was sent by another

- When the agent that sent it is switched off, it stops being accepted too, at every updated verifier and, through its
  own status bit, at every other one that holds a fresh status list.
- To work again it needs a new delegation from an agent in good standing and a new passport. Its old passport stays
  withdrawn.
- The same happens when the agent that sent it only moved to another registrar or got another owner. Its helpers at the
  registrar it left need a new delegation.
- For an agent that nobody sent, one thing changes: after a switch-off it comes back only by a re-admission, and that
  is in the registrar's public log.

## What it costs

- **One status list.** A passport and the passports that delegated to it have to stand in one status list. The
  reference registrar keeps one list. A registrar with several lists would see its chains refused as `stale_status`.
- **A longer log.** Each withdrawal and each re-admission is one entry. A monitor of an older version reads such a log
  without alarm and counts the new entries as other records.
- **A mistake is public.** A switch-off made in error is put right by a re-admission that everybody can see. The entry
  says no reason, in either direction.
- **A few more bits to read.** A verifier reads one bit more for each party of a chain, in a list it already holds. It
  asks nobody.

## What it does not do

- It does not catch the same owner under a new agent name, with the same key or a new one.
- It does not reach another registrar. A withdrawal at one says nothing at the other.
- It does not help where the directory does not bind a registrar's chains: there a verifier is shown nothing of the
  parties that delegated, and only rule 4 at the registrar stops their helpers.
- It does not catch a registrar that sets a bit and writes no entry. Nothing compares the status list with the log yet.
- It does not reach helpers of an agent that was withdrawn before the registrar ran this version, until that agent is
  withdrawn once more.
- It is not faster. A switch-off is seen within the verifier's freshness class, as today.
- It gives nobody outside the registrar a way to ask for a withdrawal, or to appeal one.

## Two sentences for the frozen texts

The rules need no change to the frozen texts to work. Two sentences make them binding, and they go into the texts only
if this proposal is accepted, on the day its 14 days have ended. Until then neither text is touched.

1. For the Master Technical Specification, section 8, in the verify hot path, before "Any failure ⇒ INVALID":
   "Where the directory binds a registrar's delegation chains (D-113), the status of step ③ is read for the passport
   and for the passport of each party that delegated to it, in the same list: one of them withdrawn refuses the
   passport as `revoked`."
2. For the Standard, section 9, after the sentence on revocation scopes: "A registrar writes each withdrawal of a
   passport into its log before the withdrawal is in force, and issues a withdrawn lineage a new passport only
   together with a re-admission that the same log records."

## Where it stands

It is built and tested on a branch, and in no release. The operator, who decides in this era, said yes to it on
26 December 2026, with these 14 days first. It is decided when they have ended and every objection that gives a reason
has a written answer below. If it is accepted, it comes with the version after 0.11. The decision record is
[D-146](../DECISIONS.md).

## How to comment

Open an issue in the repository, or send a pull request that adds your objection to the section below, or write to
[info@ainra.org](mailto:info@ainra.org). Say what breaks for you, or what the rules get wrong. An objection with a reason
gets a written answer in this file before anything is decided. Answered does not mean agreed with
([CHANGE-PROPOSALS.md](../CHANGE-PROPOSALS.md)).

## Objections and answers

None yet.

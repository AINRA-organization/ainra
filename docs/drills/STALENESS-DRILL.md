<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Drill — honest degradation

**Question.** If nobody maintains this project, does the published record say so by itself?

**Method.** Take the real stamp from `site/net/published.json` (`2026-12-23T19:49:57Z`) and advance a synthetic clock across
the documented horizon. No copy is edited at any point; the sentence is a pure function of the record's age.

**Horizon.** current → aging → **stale at 45 days** → **unmaintained at 180 days**
(`docs/STALENESS.md`).

| Day | State | What a visitor is told |
|---|---|---|
| 0 | current | published 2026-12-23 (today) |
| 44 | aging | published 2026-12-23 (44 days ago) |
| 45 | stale | This record is stale. It was published 2026-12-23, 45 days ago, and we want it no older than 45 days. Check the repository before you rely on it. |
| 179 | stale | This record is stale. It was published 2026-12-23, 179 days ago, and we want it no older than 45 days. Check the repository before you rely on it. |
| 180 | unmaintained | Unmaintained since 2026-12-23: this record is 180 days old and nobody refreshes it any more. Read everything on this page as history. |
| 720 | unmaintained | Unmaintained since 2026-12-23: this record is 720 days old and nobody refreshes it any more. Read everything on this page as history. |

**Verdict: the record degrades honestly on its own.** The strongest sentence, *Unmaintained
since &lt;date&gt;*, is the one nobody would ever write by hand about their own project, and it appears with no
human involved. That is the whole point: the honesty has to survive the person.

**What this drill does not cover.** It proves the wording is correct for a given age. It does not prove a visitor's
browser renders it, which is `make site-check`'s job, nor that the stamp itself is honestly produced, which is
`make site-net`'s.

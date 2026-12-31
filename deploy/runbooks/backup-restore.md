<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Runbook: backup / restore (log + status volumes)
The log says what was issued. `registrar.json` says what the registrar knows and can withdraw, and the log cannot make
it again: put the two back together, from one moment.
Backup:  stop the service first, so that both files are of one moment, then
`docker run --rm -v reg07:/data -v "$PWD":/b alpine tar czf /b/reg07-$(date +%F).tgz -C /data .`  (repeat per volume)
Restore: stop the service, `tar xzf` into the volume, start it. The daemon replays `entries.log` + stored deltas and
**re-verifies every replayed delta** (fail-closed on a tampered snapshot). Then `bash tools/stage.sh publish`.
A passport that the restored log has and the restored records do not is withdrawn at the start, and the service says
which (D-151). Look before you start it: `ainra log-check <the folder>` only reads.
Neither shows a withdrawal that is newer than the backup. Compare your own list of withdrawals with `GET /records`, and
withdraw again what is missing.
Verify a restore: `make stage-smoke`. Integrity-check any mirror: `make verify-mirror MIRROR=<dir>`.

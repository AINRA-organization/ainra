#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
# make live-drills — every drill that needs a running network, on a network this script brings up (D-073).
#
# Fourteen drills prove the identity end to end at the real clock: identity-e2e, edge-e2e, signature-agent-e2e,
# python-agent-e2e, wimse-e2e (D-076), link-e2e (D-078), link-p256-e2e (D-108), issuer-link-e2e (D-110),
# cert-link-e2e (PLAN-M55 step 4), monitor-e2e (PLAN-M53 step 11), pilot-e2e, gate-parity, stream-cut (D-128)
# and registrar-theft (D-130), which bring registrars of their own. Each of the others needs the wall-clock registrar and a
# directory that accredits it; `make live-up` brings up both since PLAN-M53 step R3 (before it, the directory was the
# staging network's, which listed the same recomputable key). None of them ran in CI — and gate-parity is the one that found the Rust
# gate path believing any status it was handed (D-072). A check that only runs when someone remembers to start two
# daemons is a check that mostly does not run.
#
# This starts what is missing, runs all fourteen, prints one board, and stops only what it started. It is hermetic in
# the sense that matters: a clean checkout, the documented toolchain, no network beyond loopback.
#   LIVE_DRILLS_KEEP=1   leave the networks up afterwards
set -uo pipefail
cd "$(dirname "$0")/.."
ART="${AINRA_ARTIFACTS:-http://127.0.0.1:${LIVE_ART_PORT:-8093}}"
REG="http://127.0.0.1:4970"
export AINRA_ARTIFACTS="$ART"
started_live=0
up() { curl -sf -m 2 "$1" >/dev/null 2>&1; }

if ! up "$REG/accreditation" || ! up "$ART/directory.json"; then
  echo "── starting the wall-clock registrar and its directory ──"
  up "$REG/accreditation" || started_live=1
  bash tools/live.sh up || exit 2
fi
cleanup() {
  [ "${LIVE_DRILLS_KEEP:-0}" = 1 ] && return
  [ "$started_live" = 1 ] && bash tools/live.sh down >/dev/null 2>&1
}
trap cleanup EXIT

declare -a NAMES RESULTS
FAIL=0
run() { # run <name> <command...>
  local name="$1"; shift
  local log; log="$(mktemp)"
  printf '  … %-22s ' "$name"
  local start; start=$(date +%s)
  if "$@" >"$log" 2>&1; then
    printf '\r  [PASS] %-22s %s (%ss)\n' "$name" "$(grep -E ' OK[: (]' "$log" | tail -1 | cut -c1-70)" "$(( $(date +%s) - start ))"
    NAMES+=("$name"); RESULTS+=("PASS")
  else
    printf '\r  [FAIL] %-22s\n' "$name"
    grep -E '✗|FAIL|Error|error' "$log" | head -12 | sed 's/^/           /'
    # and where it was when it stopped: on 13 November 2026 a drill failed once in CI with only "fetch failed ·
    # ECONNRESET" on the board, and nothing said which of its steps had been running.
    echo "           ── the last lines of its output ──"; tail -25 "$log" | cut -c1-200 | sed 's/^/           /'
    NAMES+=("$name"); RESULTS+=("FAIL"); FAIL=1
  fi
  rm -f "$log"
}

echo "live drills — the identity end to end, at the real clock (TEST-ROOT)"
run "identity (node gate)"  make -s identity-e2e
run "identity (edge gate)"  make -s edge-e2e
run "signature agents"      make -s signature-agent-e2e
run "python agent"          make -s python-agent-e2e
run "wimse workload"        make -s wimse-e2e
run "link (signature agent)" make -s link-e2e
run "link (P-256 key)"     make -s link-p256-e2e
run "link (token issuer)"  make -s issuer-link-e2e
run "pilot (link mode)"   make -s pilot-e2e
# Last: it writes ten times in a few seconds, and the registrar allows 30 writes a minute. Placed before the pilot it
# left the pilot "rate limited" in CI on 17 November 2026.
run "gate parity"           make -s gate-parity
run "open answers cut"    make -s stream-cut
run "stolen registrar"    make -s registrar-theft
run "log monitor"         make -s monitor-e2e
run "link (certificate)"   make -s cert-link-e2e
echo "────────────────────────────────────────────────────────────────"
if [ "$FAIL" = 0 ]; then echo "  LIVE DRILLS GREEN — ${#NAMES[@]} drills against a running network."; else echo "  LIVE DRILLS RED"; fi
exit "$FAIL"

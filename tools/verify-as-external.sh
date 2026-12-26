#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
# make verify-as-external CHALLENGE=<dir> [OUT=<file>] [IMPL="<command>" IMPL_NAME="<name>"]: the ONE command a person
# from outside runs. Point it at the challenge folder the maintainer sent you. It runs the three sample checks and
# answers every case of your challenge with @ainra/sdk (or with a verifier of your own, IMPL="<command>", which follows
# tools/conformance/CONTRACT.md for the kind `gate`), and writes a signed result that you send back. With IMPL, give
# IMPL_NAME too: what you call your verifier. The result carries that name, and the command stays on your machine.
# Nothing else leaves your machine. About 10 minutes. See kits/verifier/QUICKSTART.md.
set -euo pipefail
cd "$(dirname "$0")/.."
# Friendly toolchain check (this is a stranger's first command). Node 18+ is required by the kit.
command -v node >/dev/null 2>&1 || { echo "✗ Node.js not found — install Node 18+ (see kits/verifier/TROUBLESHOOTING.md)"; exit 1; }
NODE_MAJ="$(node --version 2>/dev/null | tr -d v | cut -d. -f1)"
[ "${NODE_MAJ:-0}" -ge 18 ] 2>/dev/null || { echo "✗ Node $(node --version) is too old — the kit needs Node 18+ (see kits/verifier/TROUBLESHOOTING.md)"; exit 1; }
CHALLENGE="${CHALLENGE:-}"
OUT="${OUT:-verifier-attestation.json}"
if [ -z "$CHALLENGE" ] || [ ! -f "$CHALLENGE/challenge.json" ]; then
  echo "usage: make verify-as-external CHALLENGE=<dir the maintainer sent you> [OUT=<file>] [IMPL=\"<your verifier's command>\" IMPL_NAME=\"<what you call it>\"]"
  echo "  (the dir must contain challenge.json and the case-*.json files it lists)"
  echo "  To TRY the whole loop end-to-end on your own machine instead, run:  make verifier-kit-smoke"
  exit 2
fi
NONCE="$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1])).nonce)' "$CHALLENGE/challenge.json")"

echo "== build the published SDK (@ainra/sdk) + install the kit (SDK-only) =="
(cd packages/sdk-ts && { [ -d node_modules ] || npm install --prefer-offline --no-audit --no-fund --silent; } && npm run build >/dev/null 2>&1)
(cd kits/verifier && npm install --prefer-offline --no-audit --no-fund --silent)

echo "== the three sample checks, then your challenge (nonce $NONCE) =="
if [ -n "${IMPL:-}" ]; then
  node kits/verifier/verify-kit.mjs --challenge "$NONCE" --challenge-dir "$CHALLENGE" --out "$OUT" --impl "$IMPL" --impl-name "${IMPL_NAME:-}"
else
  node kits/verifier/verify-kit.mjs --challenge "$NONCE" --challenge-dir "$CHALLENGE" --out "$OUT"
fi

echo
echo "✓ wrote $OUT. Send THIS FILE back to the maintainer. Nothing else left your machine."
echo "  They check it against their answer key:  check-attestation.mjs --attestation $OUT --challenge $NONCE --secret <their answer key>"

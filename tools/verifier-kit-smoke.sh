#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
# make verifier-kit-smoke: the verifier kit from end to end, and what its challenge catches (docs/DECISIONS.md D-147).
#
#   1. The maintainer mints a challenge. The case minter asks the Rust core every case, mint-challenge.mjs asks
#      @ainra/sdk, and nothing is written unless both give the answer the case was made for.
#   2. A person answers it with the kit and @ainra/sdk, and the collector accepts the signed result.
#   3. The same challenge is answered by the Rust core and by the Python package, through the kit's --impl. Each
#      result has to pass with every reason the same as ours, so the three implementations agree on every case.
#   4. tools/verifier-challenge-controls.mjs: the files give no case away, and a verifier with any one check taken
#      out, a reader of the status bit, and the rest of its list are refused. Then the same tool with --negative: four
#      things broken on purpose, among them a challenge without its forged cases, each of which has to turn it red.
#   5. Results the collector has to refuse: written from public data, wrong answers, one wrong answer, another
#      challenge's nonce, another file, an edited result, no answer key, and everything of the first kind.
#
# Nothing here asks a registrar or opens a port: a challenge's passports are of networks made for it.
# AINRA_REQUIRE_PYTHON=1 makes a missing Python verifier a failure (the board and CI set it). Without it the Python
# part is skipped with a line that says so, for a stranger who has Node and Rust and nothing else.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== build @ainra/sdk and the case minter, install the kit =="
(cd packages/sdk-ts && { [ -d node_modules ] || npm install --prefer-offline --no-audit --no-fund --silent; } && npm run build >/dev/null 2>&1)
cargo build --release -q -p ainra-vector-gen
(cd kits/verifier && npm install --prefer-offline --no-audit --no-fund --silent)

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
OUT="$WORK/verifier-attestation.json"
CHALDIR="$WORK/challenge"            # PUBLIC: goes to the person
SECRET="$WORK/answer-key.json"       # PRIVATE: the maintainer's answer key
check() { node kits/verifier/check-attestation.mjs "$@"; }
refused() { # refused <what> <words of the refusal> <command...>: the command has to fail, and for that reason
  local what="$1" why="$2"; shift 2
  if "$@" > "$WORK/refused.log" 2>&1; then echo "FAIL: $what was accepted"; exit 1; fi
  grep -qF -- "$why" "$WORK/refused.log" || { echo "FAIL: $what was refused, but not because \"$why\":"; tail -4 "$WORK/refused.log"; exit 1; }
  echo "  ✓ refused: $what"
}

echo "== maintainer: mint a challenge and its private answer key =="
CHALLENGE="$(node -e 'console.log(require("crypto").randomBytes(16).toString("hex"))')"
node kits/verifier/mint-challenge.mjs --out "$CHALDIR" --secret "$SECRET" --nonce "$CHALLENGE"

echo "== the person: three sample checks, then the challenge, with @ainra/sdk =="
node kits/verifier/verify-kit.mjs --out "$OUT" --challenge "$CHALLENGE" --challenge-dir "$CHALDIR" > "$WORK/kit.log"
grep -v '^  · case-' "$WORK/kit.log"

echo "== maintainer: check the signed result against the answer key =="
check --attestation "$OUT" --challenge "$CHALLENGE" --secret "$SECRET" | tee "$WORK/check.log"
grep -q "every reason is the one our implementations give" "$WORK/check.log" || { echo "FAIL: @ainra/sdk gave another reason than the answer key"; exit 1; }
node tools/intake-check.mjs "$OUT" >/dev/null || { echo "FAIL: the public intake check refuses the kit's own result"; exit 1; }
echo "  ✓ the public intake check (tools/intake-check.mjs) reads the result"

echo "== the same challenge, answered by the Rust core and by the Python package (--impl) =="
answer_with() { # answer_with <tag> <name> <command>: the kit puts every case to that command; the result has to pass, reasons and all
  node kits/verifier/verify-kit.mjs --out "$WORK/att-$1.json" --challenge-dir "$CHALDIR" --impl "$3" > "$WORK/kit-$1.log" 2>&1 \
    || { echo "FAIL: the kit could not get answers from $2"; tail -5 "$WORK/kit-$1.log"; exit 1; }
  check --attestation "$WORK/att-$1.json" --challenge "$CHALLENGE" --secret "$SECRET" > "$WORK/check-$1.log" 2>&1 \
    || { echo "FAIL: the result of $2 was refused"; tail -12 "$WORK/check-$1.log"; exit 1; }
  grep -q "every reason is the one our implementations give" "$WORK/check-$1.log" \
    || { echo "FAIL: $2 gives another reason than the answer key"; grep -A6 "another reason" "$WORK/check-$1.log"; exit 1; }
  echo "  ✓ $2: every case answered right, with the same reason"
}
answer_with rust "the Rust core" "bash tools/conformance/adapters/core.sh"
# Can this machine's Python verify at all? One published vector, which has to come out valid.
if node -e 'console.log(JSON.stringify(JSON.parse(require("fs").readFileSync("vectors/v1-gate/g01-valid.json","utf8"))))' \
     | python3 tools/conformance/adapters/py.py gate 2>/dev/null | grep -q '"valid"'; then
  answer_with python "the Python package" "python3 tools/conformance/adapters/py.py"
elif [ "${AINRA_REQUIRE_PYTHON:-0}" = "1" ]; then
  echo "FAIL: the Python package cannot verify on this machine (it needs python3 with cryptography >= 48 on OpenSSL >= 3.5)"; exit 1
else
  echo "  SKIPPED, which is not a pass: the Python package was not asked. This machine's python3 cannot verify"
  echo "  (it needs cryptography >= 48 on OpenSSL >= 3.5). The board and CI ask it."
fi

echo "== what the challenge catches =="
node tools/verifier-challenge-controls.mjs --challenge-dir "$CHALDIR" --secret "$SECRET"
node tools/verifier-challenge-controls.mjs --challenge-dir "$CHALDIR" --secret "$SECRET" --negative

echo "== results the collector has to refuse =="
# A copy of the genuine result with its body changed and signed again under a new key: what a person who does not
# verify can make. The key is free, so the signature never stands in the way; the answer key does.
cat > "$WORK/resign.mjs" <<'EOF'
import { readFileSync, writeFileSync } from "node:fs";
import { generateKeyPairSync, sign } from "node:crypto";
const canon = (v) => (v === null || typeof v !== "object" ? JSON.stringify(v) : Array.isArray(v) ? "[" + v.map(canon).join(",") + "]" : "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}");
const [src, out, change] = process.argv.slice(2);
const body = structuredClone(JSON.parse(readFileSync(src, "utf8")).body);
new Function("body", change)(body);
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
body.verifier_pubkey_spki_b64 = publicKey.export({ type: "spki", format: "der" }).toString("base64");
writeFileSync(out, JSON.stringify({ body, sig_ed25519_b64: sign(null, Buffer.from(canon(body)), privateKey).toString("base64") }));
EOF
changed() { node "$WORK/resign.mjs" "$OUT" "$WORK/$1.json" "$2"; }

changed samples-only 'body.challenge_kind = null; body.challenge_corpus_sha256 = null; body.challenge_verdicts = null;'
refused "the three sample checks alone, which anybody can write down from public files" "answers no challenge" \
  check --attestation "$WORK/samples-only.json" --challenge "$CHALLENGE" --secret "$SECRET"
changed turned 'body.challenge_verdicts = body.challenge_verdicts.map((v) => (v === "valid" ? "invalid:revoked" : "valid"));'
refused "every answer turned around" "82 of 82 cases answered WRONG" check --attestation "$WORK/turned.json" --challenge "$CHALLENGE" --secret "$SECRET"
changed one-wrong 'const v = body.challenge_verdicts; v[0] = v[0] === "valid" ? "invalid:revoked" : "valid";'
refused "one answer of all turned around" "1 of 82 cases answered WRONG" check --attestation "$WORK/one-wrong.json" --challenge "$CHALLENGE" --secret "$SECRET"
changed all-valid 'body.challenge_verdicts = body.challenge_verdicts.map(() => "valid");'
refused "valid said of every case" "58 of 82 cases answered WRONG" check --attestation "$WORK/all-valid.json" --challenge "$CHALLENGE" --secret "$SECRET"
changed other-file 'const k = Object.keys(body.challenge_corpus_sha256)[1]; body.challenge_corpus_sha256[k] = "0".repeat(64);'
refused "the right answers beside the hash of another file" "not the ones we minted" check --attestation "$WORK/other-file.json" --challenge "$CHALLENGE" --secret "$SECRET"
node -e 'const fs = require("fs"); const a = JSON.parse(fs.readFileSync(process.argv[1], "utf8")); a.body.verifier = "edited"; fs.writeFileSync(process.argv[2], JSON.stringify(a));' "$OUT" "$WORK/edited.json"
refused "a result edited after it was signed" "signature does NOT verify" check --attestation "$WORK/edited.json" --challenge "$CHALLENGE" --secret "$SECRET"
refused "the genuine result under another challenge's nonce" "challenge mismatch" check --attestation "$OUT" --challenge "00000000000000000000000000000000" --secret "$SECRET"
refused "the genuine result without the answer key" "--secret is required" check --attestation "$OUT" --challenge "$CHALLENGE"

# The first kind (D-024): a challenge of valid and revoked passports only. Its results are counted nowhere.
changed first-kind 'body.kind = "ainra/verifier-attestation/v1"; body.execution_bound = true;'
refused "a result of the first kind, against this answer key" "Only ainra/verifier-attestation/v2 is counted" check --attestation "$WORK/first-kind.json" --challenge "$CHALLENGE" --secret "$SECRET"
node -e 'const fs = require("fs"); const s = JSON.parse(fs.readFileSync(process.argv[1], "utf8")); s.kind = "ainra/verifier-challenge-secret/v1"; fs.writeFileSync(process.argv[2], JSON.stringify(s));' "$SECRET" "$WORK/first-kind-key.json"
refused "an answer key of the first kind" "Only ainra/verifier-challenge-secret/v2 is counted" check --attestation "$OUT" --challenge "$CHALLENGE" --secret "$WORK/first-kind-key.json"
refused "a result of the first kind at the public intake check" "only ainra/verifier-attestation/v2 can count" node tools/intake-check.mjs "$WORK/first-kind.json"
mkdir -p "$WORK/first-kind-challenge"
printf '{"kind":"ainra/verifier-challenge/v1","nonce":"%s","now":1,"registrar":"registrar-07","bundles":[]}\n' "$CHALLENGE" > "$WORK/first-kind-challenge/challenge.json"
refused "a challenge folder of the first kind, by the kit" "A challenge of the first kind held no forged passport" node kits/verifier/verify-kit.mjs --out "$WORK/none.json" --challenge-dir "$WORK/first-kind-challenge"
[ ! -e "$WORK/none.json" ] || { echo "FAIL: the kit wrote a result for a challenge of the first kind"; exit 1; }

echo
echo "verifier-kit-smoke OK: a fresh challenge was minted and answered right by @ainra/sdk, the Rust core$( [ -f "$WORK/att-python.json" ] && echo " and the Python package" || echo " (the Python package was NOT asked)" ),"
echo "with one reason for every case. A verifier with any one check taken out was refused, and so were a reader of the"
echo "status bit, wrong answers, another challenge's nonce, an edited result and everything of the first kind."

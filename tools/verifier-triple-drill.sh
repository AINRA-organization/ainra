#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
# make verifier-triple-drill: the "three external verifiers" flow at smoke scale, as the real event would go. The
# maintainer mints THREE challenges. Three verifier environments (a fresh key each) answer their own challenge and
# send a signed result. The collector accepts all three under three different keys. It refuses the three sample
# checks alone, and the answers to one challenge given for another: each challenge has its own cases in its own order.
#
# This is a DRY RUN on one host. These three do NOT count as external verifiers: the real ones are three people we
# have looked at, on three machines (GENESIS-CHECKLIST §3). What a result shows and does not show: D-147.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== build @ainra/sdk and the case minter, install the kit =="
(cd packages/sdk-ts && { [ -d node_modules ] || npm install --prefer-offline --no-audit --no-fund --silent; } && npm run build >/dev/null 2>&1)
cargo build --release -q -p ainra-vector-gen
(cd kits/verifier && npm install --prefer-offline --no-audit --no-fund --silent)

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

declare -a KEYS NONCES
for i in 1 2 3; do
  echo "== verifier #$i: a challenge of its own, a key of its own =="
  CDIR="$WORK/challenge-$i"; SECRET="$WORK/secret-$i.json"; OUT="$WORK/att-$i.json"
  NONCE="$(node -e 'console.log(require("crypto").randomBytes(16).toString("hex"))')"
  node kits/verifier/mint-challenge.mjs --out "$CDIR" --secret "$SECRET" --nonce "$NONCE" >/dev/null
  # a SEPARATE verifier environment: verify-kit makes its key for each run
  node kits/verifier/verify-kit.mjs --challenge "$NONCE" --challenge-dir "$CDIR" --out "$OUT" >/dev/null
  node kits/verifier/check-attestation.mjs --attestation "$OUT" --challenge "$NONCE" --secret "$SECRET" >/dev/null \
    && echo "  ✓ verifier #$i: result ACCEPTED against its answer key" || { echo "FAIL: verifier #$i rejected"; exit 1; }
  NONCES+=("$NONCE")
  KEYS+=("$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1])).body.verifier_pubkey_spki_b64)' "$OUT")")
done

echo "== the three results are under three different keys =="
UNIQ=$(printf '%s\n' "${KEYS[@]}" | sort -u | wc -l)
[ "$UNIQ" -eq 3 ] && echo "  ✓ 3 different verifier keys" || { echo "FAIL: only $UNIQ different keys"; exit 1; }

# A result with its body changed and signed again under a new key, which costs nothing.
cat > "$WORK/resign.mjs" <<'EOF'
import { readFileSync, writeFileSync } from "node:fs";
import { generateKeyPairSync, sign } from "node:crypto";
const canon = (v) => (v === null || typeof v !== "object" ? JSON.stringify(v) : Array.isArray(v) ? "[" + v.map(canon).join(",") + "]" : "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}");
const [src, other, out, change] = process.argv.slice(2);
const body = structuredClone(JSON.parse(readFileSync(src, "utf8")).body);
new Function("body", "other", change)(body, JSON.parse(readFileSync(other, "utf8")).body);
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
body.verifier_pubkey_spki_b64 = publicKey.export({ type: "spki", format: "der" }).toString("base64");
writeFileSync(out, JSON.stringify({ body, sig_ed25519_b64: sign(null, Buffer.from(canon(body)), privateKey).toString("base64") }));
EOF

echo "== the three sample checks alone, written for verifier #1's challenge, are REFUSED =="
node "$WORK/resign.mjs" "$WORK/att-1.json" "$WORK/att-1.json" "$WORK/samples-only.json" 'body.challenge_kind = null; body.challenge_corpus_sha256 = null; body.challenge_verdicts = null;'
if node kits/verifier/check-attestation.mjs --attestation "$WORK/samples-only.json" --challenge "${NONCES[0]}" --secret "$WORK/secret-1.json" >/dev/null 2>&1; then
  echo "FAIL: a result without answers was accepted"; exit 1
else echo "  ✓ refused: it answers no challenge"; fi

echo "== verifier #1's answers, given for verifier #2's challenge, are REFUSED =="
node "$WORK/resign.mjs" "$WORK/att-1.json" "$WORK/att-2.json" "$WORK/borrowed.json" 'body.challenge = other.challenge; body.challenge_corpus_sha256 = other.challenge_corpus_sha256;'
if node kits/verifier/check-attestation.mjs --attestation "$WORK/borrowed.json" --challenge "${NONCES[1]}" --secret "$WORK/secret-2.json" > "$WORK/borrowed.log" 2>&1; then
  echo "FAIL: the answers to another challenge were accepted"; exit 1
elif grep -q "cases answered WRONG" "$WORK/borrowed.log"; then echo "  ✓ refused: $(grep -o '[0-9]* of [0-9]* cases answered WRONG' "$WORK/borrowed.log")"
else echo "FAIL: refused, but not for its answers"; tail -4 "$WORK/borrowed.log"; exit 1; fi

echo
echo "verifier-triple-drill OK: 3 results accepted under 3 keys, each against its own answer key; a result without"
echo "answers and the answers to another challenge were refused."
echo "The REAL event: 3 people we have looked at run 'make verify-as-external' on 3 machines with 3 challenges you mint."

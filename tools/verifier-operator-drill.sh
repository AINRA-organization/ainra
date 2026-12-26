#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
# make verifier-operator-drill: the OPERATOR's loop for external verifiers from end to end, as the maintainer runs it.
# Mint a challenge for a party, the party answers it with @ainra/sdk, the operator checks the signed result against
# the answer key, a durable evidence/verifier/<party>.json is written, and `make genesis-status` counts it. Three
# parties that are LABELLED AS A DRY RUN: they do NOT count as external verifiers, who are people we have looked at
# on machines of their own (GENESIS-CHECKLIST §3). A result without answers is refused and writes no evidence.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== build @ainra/sdk and the case minter, install the kit =="
(cd packages/sdk-ts && { [ -d node_modules ] || npm install --prefer-offline --no-audit --no-fund --silent; } && npm run build >/dev/null 2>&1)
cargo build --release -q -p ainra-vector-gen
(cd kits/verifier && npm install --prefer-offline --no-audit --no-fund --silent)

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
OPS="$WORK/ops"; EV="$WORK/evidence"; mkdir -p "$OPS" "$EV"

PARTIES="dryrun-alice dryrun-bob dryrun-carol"   # labelled DRY RUN; not counted as external verifiers
for P in $PARTIES; do
  echo "== operator: mint a challenge for '$P' =="
  CDIR="$OPS/$P/challenge"
  N="$(node -e 'console.log(require("crypto").randomBytes(16).toString("hex"))')"
  node kits/verifier/mint-challenge.mjs --party "$P" --ops-dir "$OPS" --nonce "$N" >/dev/null
  # the answer key lands under the (gitignored) ops folder and NOT in the folder that goes to the party
  [ -f "$OPS/$P/answer-key.json" ] || { echo "FAIL: no answer key for $P"; exit 1; }
  if ls "$CDIR" | grep -qv -e '^challenge\.json$' -e '^case-[0-9]*\.json$'; then echo "FAIL: the folder for $P holds more than the challenge"; exit 1; fi
  if grep -lq -e '"expected"' -e '"checks"' "$CDIR"/*; then echo "FAIL: answers leaked into the folder for $P"; exit 1; fi

  echo "== party '$P' (another machine, @ainra/sdk only): answer and sign =="
  node kits/verifier/verify-kit.mjs --challenge "$N" --challenge-dir "$CDIR" --out "$WORK/att-$P.json" >/dev/null

  echo "== operator: check the result of '$P' and write the evidence =="
  node kits/verifier/check-attestation.mjs --attestation "$WORK/att-$P.json" --challenge "$N" \
    --secret "$OPS/$P/answer-key.json" --party "$P" --evidence-out "$EV/verifier/$P.json" >/dev/null
  [ -f "$EV/verifier/$P.json" ] || { echo "FAIL: no evidence written for $P"; exit 1; }
  # the evidence file must NOT contain the answer key
  grep -q -e '"expected"' -e '"checks"' "$EV/verifier/$P.json" && { echo "FAIL: evidence for $P contains the answer key"; exit 1; }
  echo "  ✓ $P onboarded: evidence/verifier/$P.json (no secret inside)"
done

echo "== the board reads the three evidence files =="
BOARD="$(node tools/genesis-board/board.mjs --evidence "$EV" --html "$WORK/board.html" | sed 's/\x1b\[[0-9;]*m//g')"
echo "$BOARD" | grep -E "external verifiers|criteria proven" | sed 's/^/  /'
echo "$BOARD" | grep -q "3/3 distinct valid" && echo "  ✓ the board counts 3/3 results under 3 keys" || { echo "FAIL: board did not count 3/3"; exit 1; }

echo "== evidence of the first kind is NOT counted by the board =="
node -e 'const fs = require("fs"); const e = JSON.parse(fs.readFileSync(process.argv[1], "utf8")); e.kind = "ainra/verifier-evidence/v1"; fs.writeFileSync(process.argv[1], JSON.stringify(e));' "$EV/verifier/dryrun-carol.json"
BOARD1="$(node tools/genesis-board/board.mjs --evidence "$EV" --html "$WORK/board1.html" | sed 's/\x1b\[[0-9;]*m//g')"
echo "$BOARD1" | grep -q "2/3 distinct valid" && echo "  ✓ 2/3: the file of the first kind is left out" || { echo "FAIL: the board counted evidence of the first kind"; exit 1; }

echo "== one challenge answered twice, under two keys, is counted ONCE =="
N_ALICE="$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1])).nonce)' "$OPS/dryrun-alice/answer-key.json")"
node kits/verifier/verify-kit.mjs --challenge-dir "$OPS/dryrun-alice/challenge" --out "$WORK/att-again.json" >/dev/null
node kits/verifier/check-attestation.mjs --attestation "$WORK/att-again.json" --challenge "$N_ALICE" \
  --secret "$OPS/dryrun-alice/answer-key.json" --party dryrun-alice-again --evidence-out "$EV/verifier/dryrun-alice-again.json" >/dev/null
BOARD2="$(node tools/genesis-board/board.mjs --evidence "$EV" --html "$WORK/board2.html" | sed 's/\x1b\[[0-9;]*m//g')"
echo "$BOARD2" | grep -q "2/3 distinct valid" && echo "  ✓ still 2/3: a second key on the same challenge adds nobody" || { echo "FAIL: the board counted one challenge twice"; exit 1; }
rm "$EV/verifier/dryrun-alice-again.json"

echo "== a result without answers is REFUSED and writes NO evidence =="
N1="$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1])).nonce)' "$OPS/dryrun-alice/answer-key.json")"
node -e '
  const fs = require("fs"), c = require("crypto");
  const canon = (v) => (v === null || typeof v !== "object" ? JSON.stringify(v) : Array.isArray(v) ? "[" + v.map(canon).join(",") + "]" : "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}");
  const body = JSON.parse(fs.readFileSync(process.argv[1], "utf8")).body;
  body.challenge_kind = null; body.challenge_corpus_sha256 = null; body.challenge_verdicts = null;
  const { publicKey, privateKey } = c.generateKeyPairSync("ed25519");
  body.verifier_pubkey_spki_b64 = publicKey.export({ type: "spki", format: "der" }).toString("base64");
  fs.writeFileSync(process.argv[2], JSON.stringify({ body, sig_ed25519_b64: c.sign(null, Buffer.from(canon(body)), privateKey).toString("base64") }));
' "$WORK/att-dryrun-alice.json" "$WORK/samples-only.json"
if node kits/verifier/check-attestation.mjs --attestation "$WORK/samples-only.json" --challenge "$N1" --secret "$OPS/dryrun-alice/answer-key.json" --party dryrun-mallory --evidence-out "$EV/verifier/dryrun-mallory.json" >/dev/null 2>&1; then
  echo "FAIL: a result without answers was accepted"; exit 1
fi
[ -f "$EV/verifier/dryrun-mallory.json" ] && { echo "FAIL: a refused result wrote evidence"; exit 1; }
echo "  ✓ refused, and no evidence written"

echo
echo "verifier-operator-drill OK: the operator's loop works from end to end on 3 dry-run parties (the board reads 3"
echo "evidence files under 3 keys), and a result without answers is refused. The REAL three come from people, through"
echo "outreach/EXTERNAL-VERIFIER-CALL.md."

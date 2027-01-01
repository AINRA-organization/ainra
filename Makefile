# AINRA — the acceptance bar (MTS §28, brief §8): a stranger clones, runs `make test && make vectors && make diff`,
# and everything is green in under 10 minutes on a laptop.

.PHONY: shapes pilot-hostile link-parity link-e2e link-p256-e2e issuer-link-e2e tsl-check online-verifier-check pilot-e2e watch
.PHONY: stream-cut registrar-theft counterfeit-drill witness-c2sp-drill registrar-join-drill managed-registrar-drill stage-wallclock-drill root-seal-drill home-watch-drill monitor-e2e proposals-check cert-link-e2e crossed-withdrawal published-root-check record-agrees record-agrees-drill remote-ceremony-drill desk desk-drill epoch-log-drill probe-ladder incident-check monthly-report monthly-report-check outage-drill sign-epoch-rehearsal accreditation-checks leak-ledger control-page-drill ctl-drill negative-controls replay-imports witness-feed-drill release-state-check wimse-check wimse-e2e live-drills gate-parity py-test sign-diff python-agent-e2e signature-agent-check signature-agent-e2e edge-build edge-test edge-e2e edge-runtimes personhood-test personhood-live live-up live-down live-status identity-e2e root-dark-drill mirror-sufficiency legibility-drill cli-deps succession-drill staleness-drill amendment-check amendment-check-negative doctrine doctrine-negative number-syntax engine-parity one-decode-path bench-gate all test vectors vectors-check diff cli-check suite-migration-drill suite-retire-drill ceremony-rehearsal-multi witness-check push-advisory-check changelog-board-check fmt clippy fuzz-smoke bench sdk-build sdk-test ci clean status console samples drill explorer demo scale ceremony testbed wedge-build wedge-test repro mirror verify-mirror check-freeze freeze genesis-local verifier-kit-smoke verifier-challenge-odds ceremony-dry-run soak-smoke drill-networked preflight s7 license gitleaks audit verify-as-external verifier-triple-drill soak-verify genesis-status verify-transcript genesis-board-demo release doctor verifier-operator-drill site site-up site-down site-fresh site-check stage-all stage-all-down explorer-up explorer-down ainrascan stage-up stage-down stage-status stage-smoke demo-walkthrough three-clients genesis-verify config-diff declaration genesis-rehearsal site-demo verify issue-first switch-off registrar-console mcp-test skills-replay presentation-diff conformance campaign-status campaign-init campaign-gates campaign-check publish-preflight stage-install stage-uninstall stage-health stranger probe-drill miri reasons-check corpus-check instance-gate claims-check claims claims-live policy-parity deploy-current site-net site-net-check lockfile-sync soak-ingest outreach-check names-check interop interop-negative

all: fmt clippy test vectors diff

# Rust core + workspace tests (property tests + size-conformance asserts run here).
# Release profile: SLH-DSA-SHA2-128s signing is ~seconds/op unless SHA-2 is inlined via LTO; the release build does
# that (signs in ms) AND shares its compiled artifacts with `make vectors` (also release), so the heavy compile is
# paid once for both targets — the fastest path to the <10-minute acceptance bar.
test:
	cargo test --release --workspace --all-features

# (Re)generate the CC0 conformance vectors deterministically (seeded), then verify the count.
# Release build: SLH-DSA-SHA2-128s signing is the slow FIPS variant (~seconds/op in debug); release keeps the
# whole corpus well inside the 10-minute acceptance budget.
vectors:
	cargo run --release -q -p ainra-vector-gen -- --out vectors/v1 --min 500
	cargo run --release -q -p ainra-vector-gen -- --delta-out vectors/v1-delta
	cargo run --release -q -p ainra-vector-gen -- --directory-out vectors/v1-directory
	cargo run --release -q -p ainra-vector-gen -- --presentation-out vectors/v1-presentation
	cargo run --release -q -p ainra-vector-gen -- --gate-out vectors/v1-gate
	cargo run --release -q -p ainra-vector-gen -- --link-out vectors/v1-link
	cargo run --release -q -p ainra-vector-gen -- --decision-out vectors/v1-decision
	cargo run --release -q -p ainra-vector-gen -- --directory-epoch-out vectors/v1-directory-epoch
	cargo run --release -q -p ainra-vector-gen -- --currency-out vectors/v1-currency
	@echo "vectors present:" && ls vectors/v1/*.json 2>/dev/null | wc -l
	@echo "delta vectors:" && ls vectors/v1-delta/*.json 2>/dev/null | wc -l
	@echo "directory vectors:" && ls vectors/v1-directory/*.json 2>/dev/null | wc -l
	@echo "presentation vectors:" && ls vectors/v1-presentation/*.json 2>/dev/null | wc -l
	@echo "gate vectors:" && ls vectors/v1-gate/*.json 2>/dev/null | wc -l
	@echo "link vectors:" && ls vectors/v1-link/*.json 2>/dev/null | wc -l
	@echo "decision vectors:" && ls vectors/v1-decision/*.json 2>/dev/null | wc -l
	@echo "directory-epoch vectors:" && ls vectors/v1-directory-epoch/*.json 2>/dev/null | wc -l
	@echo "currency vectors:" && ls vectors/v1-currency/*.json 2>/dev/null | wc -l

# Replay every vector back through ainra-core (the generator holding itself honest).
vectors-check:
	cargo run --release -q -p ainra-vector-gen -- --check vectors/v1 --min 500
	cargo run --release -q -p ainra-vector-gen -- --check-delta vectors/v1-delta
	cargo run --release -q -p ainra-vector-gen -- --check-directory vectors/v1-directory
	cargo run --release -q -p ainra-vector-gen -- --check-presentation vectors/v1-presentation
	cargo run --release -q -p ainra-vector-gen -- --check-gate vectors/v1-gate
	cargo run --release -q -p ainra-vector-gen -- --check-link vectors/v1-link
	cargo run --release -q -p ainra-vector-gen -- --check-decision vectors/v1-decision
	cargo run --release -q -p ainra-vector-gen -- --check-directory-epoch vectors/v1-directory-epoch
	cargo run --release -q -p ainra-vector-gen -- --check-currency vectors/v1-currency

# 3-way differential: same vectors through ainra-core, sdk-ts, and the P0 cli-node. Nonzero unless 100% agreement.
diff: sdk-build
	node tools/diff-harness/run.mjs

# D-133 — the vectors ask what their author thought of. This asks the three gates about every part of a signed world in
# every wrong shape (left out, null, a list, a number …), signing the signed parts again. One answer each, or it fails.
shapes: sdk-build wedge-build edge-build
	node tools/shapes.mjs

# M24 Task 2 — the conformance programme: the language-agnostic runner drives the FULL public corpus against ANY
# implementation. Proves BOTH ways offline — the 3 in-repo verdict impls (Rust core, TS SDK, Python) each pass CLEAN
# with the SAME corpus hash, a deliberately broken impl FAILS with named divergences, and the self-attestation
# roundtrip verifies (implementer signs own results, a re-checker re-runs). The root certifies no one. See
# docs/conformance/PROGRAMME.md + tools/conformance/CONTRACT.md.
conformance: sdk-build
	cargo build --release -q -p ainra-vector-gen
	bash tools/conformance/conformance.sh

# The DOWNLOADABLE CLI reaches the core/SDK hybrid standard: Ed25519 + ML-DSA-65 both-or-invalid, with a legacy
# credential (alg_downgrade — overlap-only) distinguished from a tampered one (sig_invalid — always closed). Runs the
# exact source that ships bundled on a live testbed (@noble resolved from the SDK install via NODE_PATH).
cli-check: sdk-build cli-deps
	node tools/cli-hybrid-check.mjs

# Suite Migration Drill 01 (M23 / ADR-017 trap ii): a REAL Ed25519 → hybrid migration over a running network —
# REISSUE + prev_leaf continuity, auto-expiring policy epoch (D-037), legacy-fails / hybrid-passes — asserting every
# claim (add nothing fake). The staging half (network already hybrid, 0 stragglers) skips cleanly when staging is down.
suite-migration-drill: sdk-build
	node tools/suite-migration-drill.mjs --quiet
	node tools/staging-suite-audit.mjs

# Suite Migration Drill 02 (D-127): the removal direction. The root signs a suite policy (MTS §14, N12), the
# Ed25519-only suite gets a window of at least 366 days, credentials are reissued, the suite is retired and stays
# retired; edited, older and deleted policies stop verify. docs/drills/SUITE-MIGRATION-02.md.
suite-retire-drill: sdk-build
	node tools/suite-retire-drill.mjs --quiet

# M23 Task 3 — the DISTRIBUTABLE genesis ceremony: FROST 5-of-9 across NINE ISOLATED OS processes, every round
# message couriered through a shared postbox dir (the air-gap shape). Proves one group key emerges from nine
# independent processes, five shares threshold-sign / four cannot, and the transcript is reproducible. TEST-ROOT.
ceremony-rehearsal-multi:
	bash tools/ceremony-rehearsal-multi.sh

# M23 Task 4 — witness kit v2: single-binary witnessd from a ONE-FILE config, self-declared /meta (verified by no
# one), /root alias, bare-address back-compat, and a quorum that still refuses a fork. Times the <10-min onboarding.
witness-check:
	bash tools/witness-kit-smoke.sh

# PLAN-M51 witness work — a stranger's witness end to end against a real registrar: key file, state, directory-pinned
# log keys, the /witness-feed with consistency proofs, kits/witness/submit.mjs, and the genesis board counting it; plus
# restart, replay, public-key start, key swap and forged cosignature, each required to fail safe.
witness-feed-drill:
	bash tools/witness-feed-drill.sh

# M23 Task 5 — ADR-018 threat proof: PUSH IS ADVISORY, PULL IS SOVEREIGN. Over the real conformance vectors + the
# real sdk-ts verifier: a suppressed push still fails closed on freshness (stale_status); a forged push is ignored
# (checkpoint_invalid). Push can accelerate revocation, never subvert it.
push-advisory-check: sdk-build
	node tools/push-advisory-threat.mjs

# M23.1 — the CHANGELOG cannot claim a released version whose preflight-board evidence is absent (docs/releases/
# <version>-board.md). The claim can never outrun the proof. See RELEASING.md, "The one rule".
changelog-board-check:
	node tools/changelog-board-guard.mjs

# One target the board can call: exactly what CI gates on for style/lints, so a green board implies a green CI
# on this axis. Split out after CI failed on `cargo fmt --check` while `make preflight` reported ALL GREEN.
lint-check:
	@cargo fmt --all -- --check
	@cargo clippy --workspace --all-targets -- -D warnings

fmt:
	cargo fmt --all -- --check

clippy:
	cargo clippy --workspace --all-targets --all-features -- -D warnings

fuzz-smoke:
	./tools/fuzz-smoke.sh

bench:
	cargo run --release -q -p ainra-vector-gen -- --bench > docs/BENCHMARKS.md
	@echo "wrote docs/BENCHMARKS.md"

# The site claims verification takes milliseconds. This makes that claim a gate, using the measurement we
# already produce — no third-party service, no new dependency, no vendor in the path of our own proof.
bench-gate: bench
	@node tools/bench-gate.mjs

sdk-build:
	cd packages/sdk-ts && [ -d node_modules ] || npm install --prefer-offline --no-audit --no-fund --silent
	cd packages/sdk-ts && npm run build

sdk-test: sdk-build
	cd packages/sdk-ts && npm test

# The full local gate mirror of .github/workflows/ci.yml.
ci: fmt clippy lockfile-sync soak-ingest proposals-check root-seal-drill reasons-check corpus-check instance-gate claims-check release-state-check replay-imports negative-controls leak-ledger outage-drill counterfeit-drill policy-parity test vectors diff conformance cli-check suite-migration-drill suite-retire-drill ceremony-rehearsal-multi sign-epoch-rehearsal accreditation-checks witness-check push-advisory-check changelog-board-check sdk-test site site-check
	node tools/s7-lint.mjs
	node tools/license-check.mjs
	./tools/fuzz-smoke.sh
	@grep -rnE "std::net|std::fs|reqwest|tokio|SystemTime|Instant|std::env" crates/ainra-core/src/ && (echo "ainra-core must be pure (N7)"; exit 1) || echo "no-network: ainra-core clean"
	@echo "== CI local pass =="

# Local test console: passport book viewer + LIVE verify API (real sdk-ts verifier + tamper switches).
console: sdk-build samples
	node apps/console/server.mjs

# M3 registrar explorer: build the fictional registry (real crypto + real verdicts) and serve the explorer.
explorer:
	cargo run --release -q -p ainra-cli-rs -- seed apps/registrar-explorer/data
	@echo "serving http://127.0.0.1:8099/  (Ctrl-C to stop)"
	cd apps/registrar-explorer && python3 -m http.server 8099

# The M3 end-to-end lifecycle demo (issue → verify → revoke → re-verify), one process, real crypto.
demo:
	cargo run --release -q -p ainra-cli-rs -- demo

# M16 — the sixty-second VERIFY path: one command, no account/server/config. Verifies bundled sample credentials
# ROOT DARK (LOCAL TESTBED); set AINRA_NET=http://host:8091 to verify a live network's public record (STAGING·TEST-ROOT).
verify: sdk-build
	@node tools/verify-60s.mjs

# M16 — the five-minute ISSUE path: boot a LOCAL registrar, issue your first passport, verify it, keep the registrar.
issue-first:
	@bash tools/issue-first.sh

# Experiment 1 — the stranger-runnable proof: a local registrar issues a passport, @ainra/edge accepts it, the
# registrar revokes it, the gate refuses it, and the time between is measured on your clock. Loopback only.
switch-off: edge-build
	cargo build --release -q -p ainra-services --bin registrar-box -p ainra-ceremony --bin accredit
	@node examples/switch-off.mjs

# M16 — the MCP server's wrapper-fidelity differential: ainra_verify ≡ @ainra/sdk byte-for-byte over sampled vectors,
# plus safety-annotation + confirm-gate checks. Proves the MCP verify tool stays a thin wrapper, never a fork.
mcp-test: sdk-build
	cd packages/mcp && [ -d node_modules ] || npm install --prefer-offline --no-audit --no-fund --silent
	node --test packages/mcp/test/*.test.mjs

# M16 — the one-verdict-event-shape differential: the `ainra` CLI (Rust), the middleware, and the MCP server all
# serialize the SAME verdict event byte-identically over a seeded registry (docs/PRESENTATION.md). Fails on any drift.
presentation-diff: sdk-build wedge-build
	cargo build --release -q -p ainra-cli-rs
	node tools/presentation-diff.mjs
	node tools/presentation-diff.mjs --negative

# M16 — replay skills.md end to end: prove the agent-onboarding file is executable exactly as written (CI gate).
skills-replay: sdk-build cli-deps
	@bash tools/skills-replay.sh

# M16 — the OPEN registrar console (neutral open-core, D-034): start a registrar-in-a-box and serve its lifecycle UI.
# Also served by every staging registrar at /console. DIR/PORT/ID override; writes need the registrar's token, or AINRA_OPEN_WRITES=1 on loopback only (D-064).
registrar-console:
	cargo build --release -q -p ainra-services --bin registrar-box
	@echo "→ open the registrar console:  http://127.0.0.1:$(or $(PORT),4899)/console   (Ctrl-C to stop)"
	@AINRA_STAGE=1 AINRA_CLOCK=pinned ./target/release/registrar-box 127.0.0.1:$(or $(PORT),4899) $(or $(ID),registrar-07) $(or $(DIR),stage/console-registrar)

# The M4 genesis ceremony rehearsal: FROST 5-of-9 DKG + SLH-DSA dual root → signed directory → mint+verify a real
# passport → revoke the delegate (passport goes checkpoint_invalid) → rotate (VALID again) → replayable transcript.
ceremony:
	cargo run --release -q -p ainra-ceremony --bin ceremony -- ceremony-out

# M5 the wedge: compose the LIVE registrar-box + ceremony `accredit` + the 5-line `ainra-verify` step end to end —
# issue → present bundle → VALID; revoke → INVALID; + verify-latency. Proves local, offline, ~5-line verification.
testbed:
	bash tools/testbed.sh

# M5 build the verifier SDK + middleware packages (the npm wedge a verifier estate installs).
wedge-test: wedge-build
	cd packages/middleware && npm test

# The P0 reference CLI has dependencies of its own (@noble/post-quantum) that NOTHING installed. It ran on any
# machine where someone had once done it by hand, and failed from a cold clone — found by `make succession-drill`.
cli-deps:
	cd apps/cli-node && [ -d node_modules ] || npm install --prefer-offline --no-audit --no-fund --silent

wedge-build: sdk-build
	cd packages/middleware && [ -d node_modules ] || npm install --prefer-offline --no-audit --no-fund --silent
	cd packages/middleware && npm run build

# The billion-device scale proof: builds a REAL 1-billion-lineage status list, 16M-leaf RFC 6962 trees, sharded
# issuance — measures everything and writes the honest report (measured vs structural, labeled).
scale:
	bash tools/scale.sh

# The M2 transparency pipeline end-to-end (logd → witness catches an injected fork → statusd), in-process.
drill:
	cargo run --release -q -p ainra-services --bin pipeline-demo

# Regenerate the illustrative sample passports (real crypto) + render the 3-side book SVGs.
samples:
	cargo run --release -q -p ainra-core --example sample_passport -- valid     > samples/data/sample-valid.json
	cargo run --release -q -p ainra-core --example sample_passport -- delegated > samples/data/sample-delegated.json
	cargo run --release -q -p ainra-core --example sample_passport -- revoked   > samples/data/sample-revoked.json
	node tools/render-samples.mjs

status:
	@cat docs/STATUS.md

# M8 — boot the whole AINRA world on one laptop (MTS §29 / N9): ceremony → 2 registrars → issue+log → external
# verify → revoke → forged rejected → witness-quorum fork caught → transcript. Artifacts land in genesis-out/.
genesis-local:
	bash tools/genesis-local.sh "$(or $(OUT),genesis-out)"

# M9 — External Verifier Kit smoke: a stranger verifies root-dark + rejects revoked/forged with ONLY the
# published @ainra/sdk, and emits a signed attestation we collect without trusting them.
# PLAN-M34 Task 5 / D-068 — the gate at the edge: ainra-core in WebAssembly (--features edge) behind a web-standard
# Request → decision function. edge-test is hermetic; edge-e2e runs the live journey through it (make live-up first).
edge-build:
	bash tools/build-wasm-edge.sh
edge-test: sdk-build edge-build
	cd packages/middleware && { [ -d node_modules ] || npm install --prefer-offline --no-audit --no-fund --silent; } && npm run -s build
	cd packages/edge && node --test test/*.test.mjs
# The claim "runs in Deno, Bun, Node and the workerd runtime" is these four passing — each runtime's own Request, WebAssembly
# and atob, no shims. A runtime not installed here is reported SKIPPED, never counted as passing.
# Node, Deno, Bun, then workerd. REQUIRE_ALL_RUNTIMES=1 (as CI runs it) turns a missing runtime red instead of SKIPPED.
edge-runtimes: sdk-build edge-build
	@bash tools/edge-runtimes.sh
edge-e2e: sdk-build edge-build
	AINRA_REGISTRAR=http://127.0.0.1:4970 node tools/identity-e2e.mjs --edge

# D-128 — an answer still open when its agent is switched off, at the Node gate and the edge gate, with a registrar of its
# own on loopback: revoked while talking, both drop it; a gate without `streams` is the control and keeps talking.
stream-cut: sdk-build edge-build
	cd packages/middleware && { [ -d node_modules ] || npm install --prefer-offline --no-audit --no-fund --silent; } && npm run -s build
	cargo build --release -q -p ainra-services --bin registrar-box -p ainra-ceremony --bin accredit
	@node tools/stream-cut-drill.mjs

# D-130 — a registrar's whole disk is stolen: what the thief can do at the three gates, and what the root's pinned log head
# and pinned status list each stop. docs/drills/REGISTRAR-KEY-THEFT.md
registrar-theft: sdk-build edge-build
	cargo build --release -q -p ainra-services --bin registrar-box
	@node tools/registrar-theft-drill.mjs

# D-073 — every drill that needs a running network, on a network this brings up: the staging network (for the
# published directory) and the wall-clock registrar, if they are not already running; then identity-e2e, edge-e2e,
# signature-agent-e2e, python-agent-e2e, wimse-e2e and gate-parity; one board; it stops only what it started. This is the row CI
# runs, so the drills that found D-072 no longer depend on someone remembering to start two daemons.
live-drills:
	@bash tools/live-drills.sh

# D-072 — any agent, any gate, one answer (needs `make live-up`). Starts the three gates behind real sockets (Node
# middleware, the edge gate, the Python gate), runs the TypeScript agent and the Python agent against each, then sends
# one battery of requests to all three and requires the same status and the same named reason from each — including
# every edit a presenter can make to the status it hands over. BATTERY_ONLY=1 skips the six journeys.
gate-parity: sdk-build edge-build
	cd packages/middleware && { [ -d node_modules ] || npm install --prefer-offline --no-audit --no-fund --silent; } && npm run -s build
	bash tools/gate-parity.sh

# D-071 — an agent written in Python. `py-test`: the Python package's own unit tests, which until now ran nowhere but a
# developer's machine. `sign-diff` (offline): requests signed by the Python package and by @ainra/sdk under keys that
# never existed, accepted by all three verifiers; then one byte flipped in each, refused by all three.
# `python-agent-e2e` (needs `make live-up`): the whole journey in Python against the Node gate and the edge gate.
py-test:
	cd packages/sdk-py && python3 -m unittest discover -s tests
sign-diff: sdk-build
	node tools/sign-diff.mjs && node tools/sign-diff.mjs --negative
python-agent-e2e: sdk-build edge-build
	cd packages/middleware && { [ -d node_modules ] || npm install --prefer-offline --no-audit --no-fund --silent; } && npm run -s build
	bash tools/python-agent-e2e.sh

# D-070 — one request, two readers. `signature-agent-check` (offline, CI): an independent open-source implementation of
# the signature-agent profile (pinned in kits/signature-agent/package-lock.json) verifies the other signer's member of
# every vector that carries both signatures, and AINRA's verdict on the same request stays the recorded one; then the
# negative control flips one byte of each and must see every one refused. `signature-agent-e2e` (needs `make
# live-up`): both signatures on live requests, read by both verifiers, through the Node middleware and the edge gate.
signature-agent-check: sdk-build
	cd kits/signature-agent && { [ -d node_modules ] || npm ci --no-audit --no-fund --silent; } && node check.mjs && node check.mjs --negative
signature-agent-e2e: sdk-build edge-build
	cd packages/middleware && { [ -d node_modules ] || npm install --prefer-offline --no-audit --no-fund --silent; } && npm run -s build
	cd kits/signature-agent && { [ -d node_modules ] || npm ci --no-audit --no-fund --silent; } && node e2e.mjs && node e2e.mjs --edge

# PLAN-M47 step 4 — the pilot, live (needs `make live-up` and `make stage-up`): one command in front of a service, both
# modes. Link: a signature agent's linked key gets through with the operator named, unlinked and revoked keys are
# refused by name. Passport: a signed presentation gets through; unsigned, replayed and revoked ones are refused.
pilot-hostile: sdk-build wedge-build  ## the pilot in front of a service outlives requests it cannot read, and forwards none (hermetic)
	@cd kits/pilot && { [ -d node_modules ] || npm ci --no-audit --no-fund --silent; } && node hostile-check.mjs
pilot-e2e: sdk-build wedge-build
	cd kits/pilot && { [ -d node_modules ] || npm ci --no-audit --no-fund --silent; } && node pilot-e2e.mjs

# D-105, from a fresh clone, in one command: builds what the kit needs and puts the check beside one route; it refuses
# nothing. A registrar is asked only about a request whose signature verifies; `make live-up` runs a local test one at
# the default REGISTRAR, with a directory of its own in live/public/ (PLAN-M53 step R3), and that pair is used when it
# is there. Otherwise the published test directory and roots (site/net/). DIRECTORY= and ROOTS= name any other.
# Report: node kits/pilot/watch-report.mjs watch.jsonl
WATCH_NET := $(if $(wildcard live/public/directory.json),live/public,site/net)
watch: sdk-build wedge-build  ## the check beside one route: make watch UPSTREAM=http://127.0.0.1:3000 [LISTEN=127.0.0.1:8080] [MODE=link|passport] [REGISTRAR=url] [OBS=watch.jsonl]
	@cd kits/pilot && { [ -d node_modules ] || npm ci --no-audit --no-fund --silent; }
	node kits/pilot/pilot.mjs --watch $(if $(UPSTREAM),--upstream $(UPSTREAM),) --listen $(or $(LISTEN),127.0.0.1:8080) \
	  --directory $(or $(DIRECTORY),$(WATCH_NET)/directory.json) --roots $(or $(ROOTS),$(WATCH_NET)/roots.json) --mode $(or $(MODE),link) \
	  --registrar $(or $(REGISTRAR),http://127.0.0.1:4970) --observations $(or $(OBS),watch.jsonl)

# D-079 — online verification, both halves (hermetic): the hosted verifier's signed receipts, no lookup, aggregate
# metrics; the static publisher against a real registrar (content-addressed files that verify wherever served).
online-verifier-check: sdk-build
	cargo build --release -q -p ainra-services --bin registrar-box
	cd services/verify && node --test test/*.test.mjs

# D-078 step 4 — AINRA revocations read by independent IETF Token Status List and JOSE implementations (hermetic).
tsl-check:
	cargo build --release -q -p ainra-cli-rs
	cd kits/tsl && { [ -d node_modules ] || npm ci --no-audit --no-fund --silent; } && node check.mjs

# D-078 — three link gates, one battery (hermetic): every vectors/v1-link entry served to the Node link gate, the edge
# engine (the Rust core in WebAssembly) and the Python link gate, as a registrar serves it. Same status, reason and
# operator from all three, or it fails.
link-parity: sdk-build edge-build wedge-build
	@node tools/link-parity.mjs

# D-078 — AINRA Link, live: the Ed25519 key an agent already signs with as a signature agent, linked to its operator's
# passport with the key's own consent, attributed by an origin, then revoked three ways (needs `make live-up` and
# `make stage-up`). The signature-agent reader keeps accepting throughout; AINRA refuses within the F1 window.
link-e2e: sdk-build
	cd kits/signature-agent && { [ -d node_modules ] || npm ci --no-audit --no-fund --silent; } && node link-e2e.mjs
link-p256-e2e: sdk-build  ## a P-256 key from a platform signer, linked, attributed and revoked, live (D-108)
	@node tools/link-p256-e2e.mjs
issuer-link-e2e: sdk-build  ## a token issuer's key linked once; its tokens attributed, then all refused on one revocation, live (D-110)
	@node kits/issuer-link/e2e.mjs
proposals-check:  ## D-114: the register of AINRA Change Proposals is well formed (form, never merit); --negative plants each fault
	@node tools/proposals-check.mjs && node tools/proposals-check.mjs --negative
monitor-e2e:  ## PLAN-M53 step 11: a registrar's log watched; an unexpected passport, a hidden entry, a rollback and a fork each caught, live
	@cargo build --release -q -p ainra-cli-rs --bin ainra
	@node kits/monitor/e2e.mjs
cert-link-e2e: sdk-build  ## an agent's own certificate (made by openssl): its key read, linked, attributed and revoked, live (PLAN-M55 step 4)
	@node kits/cert-link/e2e.mjs

# D-076 — an AINRA running copy as an IETF WIMSE workload. `wimse-check` (offline, CI): AINRA's Workload Identity Token
# and request signature read by independent open-source JOSE and RFC 9421 implementations (pinned in
# kits/wimse/package-lock.json), and theirs read by AINRA's verifyWimseRequest; then the negative control tampers with
# each in both directions and must see every one refused, and `wrong.mjs` asks both verifiers every wrong token and
# signature it can write: what theirs refuses, ours refuses (INC-2026-020). `wimse-e2e` (needs `make live-up`): live, a WIMSE-only
# verifier beside AINRA's — after revocation AINRA refuses within F1 and the WIMSE-only verifier keeps accepting.
wimse-check: sdk-build
	cd kits/wimse && { [ -d node_modules ] || npm ci --no-audit --no-fund --silent; } && node check.mjs && node check.mjs --negative && node wrong.mjs
wimse-e2e: sdk-build
	cd kits/wimse && { [ -d node_modules ] || npm ci --no-audit --no-fund --silent; } && node e2e.mjs

# D-066 — registrar-side principal proof from an on-chain proof-of-personhood registry (kits/personhood). Offline tests
# check the Ethereum primitives against other implementations' vectors; the live drill reads the real chain.
personhood-test:
	cd kits/personhood && { [ -d node_modules ] || npm install --prefer-offline --no-audit --no-fund --silent; } && node --test test/*.test.mjs
personhood-live:
	cd kits/personhood && { [ -d node_modules ] || npm install --prefer-offline --no-audit --no-fund --silent; } && node live-drill.mjs

# D-147: the verifier kit from end to end. A challenge is minted and answered by @ainra/sdk, the Rust core and the
# Python package with one reason for every case; a verifier with any one check or rule left out, a reader of the
# status bit and wrong, borrowed or edited results are refused; the board and the declaration count one verifier for
# each pair of a key and a challenge. AINRA_REQUIRE_PYTHON=1 fails where Python cannot verify.
verifier-kit-smoke:
	bash tools/verifier-kit-smoke.sh

# D-147: what a guess is worth against a challenge, measured. The case minter draws PLANS plans as it draws a
# challenge's, and the best guess of every way to do less than verify is played against each (about 5 minutes).
verifier-challenge-odds:
	cargo build --release -q -p ainra-vector-gen
	node tools/verifier-challenge-odds.mjs --plans $(or $(PLANS),200000)

# The ONE command a person from outside runs (CHALLENGE=<dir the maintainer sent>, IMPL="<a verifier of their own>").
verify-as-external:
	bash tools/verify-as-external.sh

# The "three external verifiers" flow at smoke scale: 3 challenges, 3 results accepted under 3 keys, a result without
# answers and the answers to another challenge refused. A dry run on one host.
verifier-triple-drill:
	bash tools/verifier-triple-drill.sh

# The OPERATOR's loop for external verifiers: mint for a party, the party answers, check, durable evidence, and
# `make genesis-status` counts it. 3 dry-run parties (not counted). See kits/verifier/OPERATOR.md.
verifier-operator-drill:
	bash tools/verifier-operator-drill.sh

# M9 — Ceremony dry-run: rehearse the operator choreography on N 'machines', run the real dual-root ceremony
# (TEST-ROOT), and an independent witness recomputes the transcript hash + verifies every custodian; fails loud.
ceremony-dry-run:
	bash tools/ceremony-dry-run.sh $(or $(N),5)

# M10 — an outsider recomputes a PUBLISHED ceremony transcript's hash from public bytes alone (TRANSCRIPT=, SHA256=).
verify-transcript:
	node kits/ceremony/verify-transcript.mjs --transcript "$(or $(TRANSCRIPT),transcript.json)" --sha256 "$(or $(SHA256),transcript.sha256)" $(if $(CHECKLIST),--checklist "$(CHECKLIST)",)

# M9 — Soak instrument smoke: real registrar, issue+revoke, measure propagation from 3 vantage points into a
# hash-chained log, signed report + SLO flag (fail closed). Real soak = same instrument, --duration-sec + regions.
soak-smoke:
	bash tools/soak-smoke.sh $(or $(CYCLES),20)

# M10 — re-check a FINISHED soak run's signature + tamper-evident structure (OUT=<dir>). Add SLO=60 CHALLENGE=<n> to gate.
soak-verify:
	bash tools/soak-verify.sh

# M9 — Networked witness quorum (D-021 transport): N witnessd processes over HTTP; relying party collects
# cosignatures + refuses a fork; k stays the relying party's argument.
drill-networked:
	bash tools/drill-networked.sh $(or $(N),5) $(or $(K),3)

# M7 — reproducibility + mirrors + docs freeze.
# Prove the test vectors and samples rebuild byte-for-byte (twice, and == committed); emit MANIFEST.sha256.
repro:
	bash tools/repro.sh

# Assemble a mirror directory from the published artifacts (OUT=dir, default build/mirror).
mirror:
	bash tools/mirror.sh "$(or $(OUT),build/mirror)"

# Byte-verify a mirror directory against MANIFEST.sha256 (MIRROR=dir). Fail-closed on any differing byte.
verify-mirror:
	bash tools/mirror-verify.sh "$(or $(MIRROR),build/mirror)"

# Docs freeze: hash the canonical spec/plan docs into docs/FREEZE.sha256.
freeze:
	bash tools/freeze.sh write

# Fail if any frozen doc drifted from docs/FREEZE.sha256.
check-freeze:
	bash tools/freeze.sh check

# M11 — cut a VERIFIABLE release: refuse a dirty tree / red preflight, re-check reproducibility, build the reference
# CLI, write a signable SHA256SUMS manifest (VERSION=vX.Y.Z). The public counterpart to reproducible builds.
release:
	bash scripts/release.sh

# M10 — the honest DoD board: ingest collected verifier attestations + ceremony transcript + soak reports, verify each,
# render the §29 table (✅ only with a valid artifact). EVIDENCE=<dir> (default genesis-evidence/ — absent = all ⏳).
genesis-status:
	node tools/genesis-board/board.mjs $(if $(EVIDENCE),--evidence "$(EVIDENCE)",)

# M10 — prove the board: real evidence (3 attestations + ceremony + soak) drives rows to ✅, soak stays honest, fakes refused.
genesis-board-demo:
	bash tools/genesis-board/demo.sh

# L3 — the human half. The three real-world DoD rows move only when strangers act; this is the schedule for asking
# them, the tracker (LOCAL — people never enter this repo, D-036), and an honest scoreboard read from the registries.
# It can read every row and move none of them. campaign/README.md.
campaign-status:
	@node tools/campaign.mjs status
campaign-init:
	@node tools/campaign.mjs init
campaign-gates:
	@node tools/campaign.mjs gates
campaign-check:
	@node tools/campaign.mjs check

# L3 — everything that can be checked before the maintainer pastes an npm/PyPI token. Publishes NOTHING, holds no
# credentials: versions agree, each package packs, the packed artifact installs into a throwaway env and verifies a
# real vector, no local file: deps. Prints the exact publish commands when it is green.
publish-preflight:
	@bash tools/publish-preflight.sh

# M11 — check a newcomer's environment against TOOLCHAIN.md before they waste an hour on a cryptic error.
doctor:
	bash tools/doctor.sh

# M11+ — build the public static site (site/): refresh its derived downloads from canonical sources. SERVE=1 to serve.
site:
	bash tools/site.sh
site-up:
	bash tools/site.sh up
site-down:
	bash tools/site.sh down
# The pages as committed are the pages their sources make: `make site` writes them, so whatever it changes was stale. The
# checks come after, because they would find a page right that was only just put right. A page the commit lacks is made
# here too, and is then a file git does not know: `git diff` alone would not say so. The browser engine is left out, for
# its bytes are the toolchain's; `make wasm-diff` holds what it answers.
site-fresh:
	$(MAKE) -s site
	@seen=$$(git status --porcelain --untracked-files=all -- site ':!site/assets/wasm') || exit 1; if printf '%s\n' "$$seen" | grep '^.[^ ]'; then \
	  echo "✗ these pages were not what their sources make, or are not in the commit: run 'make site' and commit them"; exit 1; fi
	$(MAKE) -s site-check
site-check:
	bash tools/sdk-bundle.sh --check
	node tools/site-includes.mjs --check
	node tools/record-stamp.mjs --check
	node tools/nobreak.mjs --check
	node tools/page-dates.mjs --check
	node tools/check-day.mjs
	node tools/check-day.mjs --drill
	node tools/news.mjs --check
	node tools/news.mjs --drill
	node tools/security-txt.mjs
	node tools/security-txt.mjs --drill
	node tools/link-check.mjs
	node tools/site-anchors.mjs
	node tools/site-anchors.mjs --drill

# M17 — the full staging deploy profile: network (registrars + witness + artifacts + console) + site + explorer, one cmd.
stage-all:
	$(MAKE) stage-up
	$(MAKE) site-up
	$(MAKE) explorer-up
	@echo ""
	@echo "  AINRA STAGING · GENESIS ROOT — FULL DEPLOY:"
	@echo "    site        http://127.0.0.1:8088/            (make site-down)"
	@echo "    demo        http://127.0.0.1:8088/demo.html"
	@echo "    public API  http://127.0.0.1:8091/            (CORS · X-AINRA-Network: staging)"
	@echo "    console     http://127.0.0.1:4907/console"
	@echo "    AINRAscan   http://127.0.0.1:8090/?net=http://127.0.0.1:8091"
	@echo "    → make stage-all-down stops everything"
explorer-up:
	bash tools/explorer.sh up
explorer-down:
	bash tools/explorer.sh down
stage-all-down:
	$(MAKE) site-down
	$(MAKE) explorer-down
	$(MAKE) stage-down
	@echo "full staging deploy stopped."

# The independent AINRAscan explorer, built against a real seeded network + the real SDK bundled for the browser.
ainrascan:
	bash tools/ainrascan.sh

# The AINRA STAGING network on one host (real deployment, real crypto, TEST-ROOT, honest labels).
stage-up:
	bash tools/stage.sh up
stage-down:
	bash tools/stage.sh down
stage-status:
	bash tools/stage.sh status
stage-smoke: sdk-build
	bash tools/stage-smoke.sh

# M17 Task 2 — headless full-lifecycle walkthrough against the live public demo door (needs `make stage-up`).
demo-walkthrough:
	node tools/demo-walkthrough.mjs

# M17 Task 4 — prove 'any agent': the full lifecycle through 3 independent clients (HTTP/MCP/curl). Needs stage-up.
three-clients: sdk-build
	node tools/three-clients.mjs

# M19 — prove the LIVE network runs under the real genesis root (root-dark verify against the published
# dual-root-signed directory + roots). Needs `make stage-up`.
genesis-verify: sdk-build
	node tools/genesis-verify.mjs

# Genesis (M15): production≡staging parity gate · the fail-closed founding-declaration pipeline · the dress rehearsal.
config-diff:
	node tools/config-diff.mjs
declaration:
	node tools/declaration.mjs $(if $(EVIDENCE),--evidence "$(EVIDENCE)",)
genesis-rehearsal: sdk-build
	bash tools/genesis-rehearsal.sh

# M10 — the "clone it and it works" promise: run every gate a stranger runs, print a green/red board (QUICK=1 skips repro).
preflight:
	bash tools/preflight.sh

# S7 neutrality: no product impersonation in fixtures/code + no commercial-brand names in public prose or commit messages.
# L5 — exactly ONE Rust path turns external bytes into core verify types (crates/ainra-adapter).
# A duplicate parser is how a verifier quietly stops agreeing with itself; this fails the build if one appears.
one-decode-path:
	@node tools/one-decode-path.mjs

s7:
	node tools/s7-lint.mjs

# Every authored source file carries the dual-license SPDX header.
license:
	node tools/license-check.mjs

# Secret scan over the FULL git history (config .gitleaks.toml allowlists only the CC0 vector public keys). Needs gitleaks.
gitleaks:
	gitleaks detect --source . --config .gitleaks.toml --no-banner --redact

# M10 — publish-readiness audit: neutral + licensed + zero secrets in history. See docs/_archive/PUBLISH-AUDIT.md.
audit: s7 license gitleaks
	@echo "AUDIT OK — neutral, licensed, no secrets in history"

clean:
	cargo clean
	rm -rf packages/sdk-ts/node_modules packages/sdk-ts/dist build/mirror

# M16+ — refresh the public site's in-browser demo assets (the real SDK bundle + a real seeded registry).
# The site is fully static and self-contained; these two derived files make demo.html verify in any browser.
site-demo: ainrascan
	bash tools/sdk-bundle.sh --write
	cargo run --release -q -p ainra-cli-rs -- seed site/data
	@rm -rf site/data/registrar-*
	@echo "stripped site/data/registrar-* — the browser demo reads only registry.json; registrar key-seed material must never ship"
	@echo "site/demo.html is ready — open site/index.html → 'Try it live'"

# ── L5: the browser surface ────────────────────────────────────────────────────────────────────────────────
wasm: ## build the browser verifier into site/assets/wasm (size ceiling enforced)
	@bash tools/build-wasm.sh

wasm-diff: wasm ## run the FULL conformance corpus through the WASM in a headless browser; must be N/N
	@node tools/wasm-differential.mjs

root-dark-drill: sdk-build mirror ## every service unreachable: does an issued credential still verify?
	@node tools/root-dark-drill.mjs

outage-drill: sdk-build ## a registrar goes dark: agents verify until each class's window, then stale_status; revoked never passes
	@node tools/outage-drill.mjs && node tools/outage-drill.mjs --negative

counterfeit-drill: sdk-build ## forged, lookalike, self-certified, unlogged and replayed passports: each refused with its own reason; --witness catches broken verifiers
	@node tools/counterfeit-drill.mjs && node tools/counterfeit-drill.mjs --witness

mirror-sufficiency: mirror ## what a mirror must carry, and what it costs per day (measured + method shown)
	@node tools/mirror-sufficiency.mjs

legibility-drill: ## parse the corpus from WIRE-FORMAT-PRIMER.md alone, importing no AINRA code
	@node tools/legibility-drill.mjs

succession-drill: ## can a stranger with the documented artifacts alone take this over? (times every step)
	@bash tools/succession-drill.sh

staleness-drill: ## fast-forward the clock; the published record must state its own decay (D-058)
	@node tools/staleness-drill.mjs

amendment-check: ## constitutional/normative text may not change without a record (D-056)
	@node tools/amendment-check.mjs

amendment-check-negative: ## prove the amendment gate rejects deletion, softening and unrecorded change
	@bash tools/amendment-negative.sh

doctrine: ## M32: the rules that were enforced only by memory (specimen labels, one-way mark, honest zeroes, DoD rows)
	@node tools/doctrine-check.mjs

doctrine-negative: ## replay the M32 census probes and prove `make doctrine` catches each
	@bash tools/doctrine-negative.sh

number-syntax: wasm sdk-build ## pin the D-054 integer-syntax divergence (expected to differ; must not drift)
	@node tools/number-syntax-check.mjs

engine-parity: wasm sdk-build ## the two engines site/verify.html may load must agree (D-051)
	@node tools/engine-parity.mjs

wasm-diff-negative: wasm ## prove the browser differential can fail (one flipped signature bit)
	@NEGATIVE_CONTROL=1 node tools/wasm-differential.mjs && (echo "NEGATIVE CONTROL DID NOT FAIL"; exit 1) || echo "negative control OK: the harness reports mismatches."


# M26 (d) — freshly-signed material checked by two INDEPENDENT ML-DSA implementations (noble + OpenSSL).
interop: sdk-build ## cross-implementation interop on material that has never existed before
	@node tools/interop-verify.mjs

interop-negative: sdk-build ## prove the interop harness can fail (one corrupted signature byte)
	@NEGATIVE_CONTROL=1 node tools/interop-verify.mjs && (echo "NEGATIVE CONTROL DID NOT FAIL"; exit 1) || echo "negative control OK: corruption is caught."

# M27 — the staging network as a STANDING service: systemd user units, restart-on-failure, start-on-boot,
# journal logging, and a watchdog that probes the public contract. Honest claim: runs whenever this machine is
stranger:        ## walk the DEPLOYED site as a stranger — SITE BROKEN / NETWORK DOWN / ALL UP
	@node tools/stranger-journeys.mjs $(if $(BASE),--base $(BASE),)

lockfile-sync:   ## every committed lockfile must state its package's version
	@node tools/lockfile-sync.mjs

soak-ingest:     ## the declaration must read what kits/soak/soak.mjs actually writes
	@node tools/soak-ingest-check.mjs

outreach-check:  ## packets say only what is true today (LOCAL — outreach/ready/ is gitignored, D-036)
	@node tools/outreach-check.mjs

names-check:     ## no tracked candidate's name may appear in any git-tracked file (LOCAL, D-036)
	@node tools/names-check.mjs

# D-046 — measure a registrar's accreditation invariants from OUTSIDE, holding nothing it issued, and prove the
# instrument can observe a dishonest one (four sabotage controls). Compliance by self-report is compliance until
# the day it isn't.
probe-drill:     ## the compliance probe: passes an honest registrar, catches five dishonest ones
	bash tools/probe-drill.sh

# The same command CI runs. A check only CI can run is a check nobody reads until it has been broken for 40 runs.
miri:            ## undefined behaviour in the byte-handling code (needs nightly + miri)
	bash tools/miri-parsers.sh

# D-044 shipped a 16th reason to four implementations and 48 vectors while every doc went on saying 15. The
# differential could not catch it: the implementations agreed, and only the prose was wrong.
reasons-check:   ## the documented refusal reasons must equal what the implementations can return
	@node tools/reasons-check.mjs

# Same failure, larger blast radius: D-044 added 48 vectors and 40-odd live surfaces went on saying 745 — including
# four pages of the deployed site. The differential proves the impls agree; it has no opinion about prose.
corpus-check:    ## every stated vector count must equal the corpus on disk
	@node tools/corpus-check.mjs

# ADR-019 — "the middleware accepts an instance credential" is easy to believe and easy to have wrong: it needs the
# bundle to decode, the verifier to carry an audience, and the event builder to see the instance fields. Three
# things, any one of which fails silently.
instance-gate: wedge-build  ## the middleware accepts a running copy and refuses an unentitled one BY NAME
	@node tools/instance-gate-check.mjs

# M29 — the claim, not the place, is the unit. Three times a gate checked one location a claim was made and the
# defect lived somewhere else. See docs/CLAIMS.md.
# PLAN-M50 step 6 — the newest tag is recorded everywhere, no tagged version is "unreleased", drill counts agree, and
# every site mirror keeps its headings. Needs the release tags in the clone.
release-state-check: ## release state, drill counts and site mirrors cannot drift from the truth
	@node tools/release-state-check.mjs
leak-ledger: sdk-build ## D-090: what each party learns from one verification, measured and held; --negative plants each leak
	@node tools/leak-ledger.mjs && node tools/leak-ledger.mjs --negative
control-page-drill: sdk-build ## PLAN-M52 step 3: site/control.html shows red for each lie, in a real browser
	@node tools/control-page-drill.mjs
ctl-drill: ## PLAN-M52: the read-only control room alarms, by name, on every way a contract can lie
	@bash tools/ctl-drill.sh
sign-epoch-rehearsal: ## PLAN-M52 steps 5–8: one change, request → proposal → 5-of-9 + SLH → publish, each refusal by name (TEST-ROOT)
	@bash tools/sign-epoch-rehearsal.sh
accreditation-checks: ## PLAN-M52 step 5: docs/ACCREDITATION-CHECKS.md is the code's own list; --negative proves the gate can fail
	@cargo build --release -q -p ainra-cli-rs --bin ainra
	@node tools/accreditation-checks.mjs && node tools/accreditation-checks.mjs --negative
negative-controls: sdk-build ## PLAN-M51 step 4: every gate that was in the baseline proves, offline, that it can fail
	@node tools/s7-lint.mjs --negative
	@node tools/license-check.mjs --negative
	@node tools/reasons-check.mjs --negative
	@node tools/names-check.mjs --negative
	@node tools/lockfile-sync.mjs --negative
	@node tools/soak-ingest-check.mjs --negative
	@node tools/one-decode-path.mjs --negative
	@node tools/outreach-check.mjs --negative
	@node tools/deploy-current.mjs --negative
	@node tools/bench-gate.mjs --negative
	@node tools/ainra-verify.mjs --negative
	@node tools/verify-60s.mjs --negative
	@node tools/demo-walkthrough.mjs --negative
	@node tools/render-samples.mjs --negative
	@echo "NEGATIVE CONTROLS OK — 14 gates each caught every defect planted for them (presentation-diff runs its own in make presentation-diff)"
replay-imports: ## nothing replays a vector through a package root (PLAN-M51 step 2); --negative proves it can fail
	@node tools/replay-import-check.mjs && node tools/replay-import-check.mjs --negative

claims-check:    ## every public claim agrees with its source of truth, everywhere it is asserted
	@node tools/claims.mjs
claims:          ## regenerate docs/CLAIMS.md from the registry
	@node tools/claims.mjs --generate

# claims-check proves the REPO is consistent; it cannot prove the DEPLOYMENT matches. Repo-green and live-wrong
# is exactly what happened in M28 when a footer edit landed in the built page instead of its include.
claims-live:     ## the deployed site must agree with the repo's sources of truth (needs network)
	@node tools/claims-live.mjs $(if $(BASE),--base $(BASE),)

# M30 — the class the corpus structurally cannot reach: API shape and default policy. Vectors pin wire data and
# assert a verdict; this pins WHO DECIDES. Three real defects have lived here. See docs/POLICY-PARITY.md.
policy-parity: sdk-build  ## every implementation decides each security policy identically, and closed
	@# The `mcp` column imports packages/mcp, which resolves @ainra/sdk through its own node_modules. Without this
	@# line the row passed on any machine that had ever run `make mcp-test` and failed on a clean checkout — CI.
	@cd packages/mcp && { [ -d node_modules ] || npm install --prefer-offline --no-audit --no-fund --silent; }
	@node tools/policy-parity.mjs

# claims-live checks the tracked CLAIMS match production; it passed green while the deployment was two
# milestones stale, because those edits touched no tracked claim. Claim parity and deploy currency are
# different properties. This is the second one. Needs network.
deploy-current:  ## production must serve exactly what this repo builds (byte-for-byte)
	@node tools/deploy-current.mjs $(if $(BASE),--base $(BASE),)

site-net:        ## publish the running network's read contract into site/net/ and stamp when
	bash tools/site-net.sh publish
	@node tools/monthly-report.mjs   # the operator report re-reads the record it was just given

site-net-check: sdk-build  ## is the committed site/net/ still what the network serves, and do the registrars agree with it?
	bash tools/site-net.sh check
	@node tools/record-agrees.mjs

record-agrees: sdk-build   ## the published record and every registrar agree on every passport (needs the running network)
	node tools/record-agrees.mjs

record-agrees-drill: sdk-build  ## the witness for record-agrees: nine planted disagreements, each refused by name (offline)
	node tools/record-agrees.mjs --drill

# Two issuers under one TEST root, one verifier the kernel gives no network. Issuer A withdraws its agent: the
# verifier refuses it and still allows issuer B's, from status a courier left as plain files; then how long a
# withdrawn agent lasts when the courier never comes (the verifier's class), what a mirror cannot forge, and a
# signed decision record for every answer. Hermetic, loopback, about fifteen seconds. Witness: --witness-open.
crossed-withdrawal: sdk-build  ## issuer A withdraws; a verifier with no network refuses A's agent and keeps B's (hermetic)
	@cargo build --release -q -p ainra-services --bin registrar-box -p ainra-ceremony --bin accredit
	@node tools/crossed-withdrawal.mjs --witness-open
	@node tools/crossed-withdrawal.mjs

# D-117: the test root's seed sealed at rest, opened only in memory with the passphrase. Hermetic, a throwaway seed.
root-seal-drill:  ## the root seed sealed: opens in memory only, refuses a wrong passphrase, an overwrite, tampering, a disk
	@bash tools/root-seal-drill.sh

# D-117: the home node's watcher (ctl status + a monitor per registrar), on two throwaway networks (spare ports, their
# own roots): one pinned, one keeping real time. The watcher is told no clock and must take each network's own.
home-watch-drill:  ## the home watcher, on both clocks: a planted fork alarms once, is not repeated, and its clearing is reported
	@cargo build --release -q -p ainra-services --bin registrar-box --bin witnessd -p ainra-ceremony --bin accredit -p ainra-cli-rs --bin ainra
	@bash tools/home-watch-drill.sh

# D-120: a registrar the network does not run joins it, on a whole throwaway network (spare ports, its own root).
registrar-join-drill:  ## an outside registrar: wrong fingerprint refused, right one signed in and checked, outage survived
	@cargo build --release -q -p ainra-services --bin registrar-box --bin witnessd -p ainra-ceremony --bin accredit -p ainra-cli-rs --bin ainra
	@bash tools/registrar-join-drill.sh

# A registrar run for an organisation and handed over to it (tools/managed-registrar.sh), on two throwaway networks
# (spare ports, their own roots, a GnuPG home and a passphrase of the drill's own): one keeping real time, one pinned.
managed-registrar-drill: sdk-build  ## a managed registrar: made in seconds, signed in on the right fingerprint only, handed over with its log and keys, the copy here destroyed
	@cargo build --release -q -p ainra-services --bin registrar-box --bin witnessd -p ainra-ceremony --bin accredit -p ainra-cli-rs --bin ainra
	@bash tools/managed-registrar-drill.sh

# D-064: the test network on the wall clock, rehearsed on two throwaway networks (spare ports, their own roots): one
# born keeping real time (its folder's CLOCK file says wall), one born pinned as today and then moved. On both, what
# surrounds a network reads the network's own clock: the installer's settings, the home watch, a copy of the record
# and its check (in a temporary folder), and the four drills that talk to a running network.
stage-wallclock-drill: sdk-build  ## the test network on the wall clock: no stale alarm at the real clock, valid and revoked read right, pinned default unchanged
	@cargo build --release -q -p ainra-services --bin registrar-box --bin witnessd -p ainra-ceremony --bin accredit -p ainra-cli-rs --bin ainra
	@# three-clients' second client is packages/mcp, which resolves @ainra/sdk through its own node_modules (as mcp-test).
	@cd packages/mcp && { [ -d node_modules ] || npm install --prefer-offline --no-audit --no-fund --silent; }
	@bash tools/stage-wallclock-drill.sh

# D-121: a registrar's log cosigned by an independent witness (litewitness, c2sp.org/tlog-witness), all local.
witness-c2sp-drill:  ## an independent witness cosigns our log, follows its growth and a 409, refuses a bad proof and an untrusted key
	@cargo build --release -q -p ainra-services --bin registrar-box -p ainra-cli-rs --bin ainra
	@bash tools/witness-c2sp-drill.sh

published-root-check: sdk-build  ## the public fixed seed cannot sign for the network this site publishes (D-109); with its witness
	@cargo build --release -q -p ainra-ceremony --bin accredit
	@node tools/published-root-check.mjs --drill
	@node tools/published-root-check.mjs

# on — it binds 127.0.0.1, so it is not reachable from the internet.
stage-install:   ## install the staging network as user services (survives logout + reboot)
	@bash tools/stage-install.sh install
stage-uninstall: ## remove the units (state in stage/ is left alone)
	@bash tools/stage-install.sh uninstall
stage-health:    ## probe the public read contract + unit state; exits non-zero when degraded
	@bash tools/stage-install.sh health

# M35 — the network keeps time. `stage-*` runs on the clock the network states (the reproducible world pinned to
# 2026-04-21, unless stage/CLOCK says `wall`); `live-*` is the same registrar on the WALL CLOCK, renewing its
# delegates and presenting against the current checkpoint.
live-up:         ## a wall-clock registrar with the public door open (TEST-ROOT, live/)
	@bash tools/live.sh up
live-down:
	@bash tools/live.sh down
live-status:     ## is a checkpoint issued NOW verifiable NOW?
	@bash tools/live.sh status
identity-e2e: sdk-build wedge-build live-up  ## a stranger's agent, end to end, at the real clock
	@AINRA_REGISTRAR=http://127.0.0.1:4970 node tools/identity-e2e.mjs

# PLAN-M52 step 13 — the operator's monthly report, read only from published artifacts (each figure names its file,
# field and hash); a figure without an artifact is refused, and the report states its own age (D-058).
monthly-report:
	@node tools/monthly-report.mjs
monthly-report-check:
	@node tools/monthly-report.mjs --check
	@node tools/monthly-report.mjs --drill
remote-ceremony-drill: ## PLAN-M53 step 4 (D-101): five offline custodians sign through an untrusted relay, frames only, timed
	@bash tools/remote-ceremony-drill.sh
desk: ## PLAN-M53 step 2 (D-099): the steward's desk on loopback (NET=… ROOTS=… DESK_HOME=…); reads everything, holds no key
	@cargo build --release -q -p ainra-cli-rs --bin ainra
	@node kits/steward/desk.mjs --net "$${NET:-site/net}" --roots "$${ROOTS:-site/net/roots.json}" --home "$${DESK_HOME:-$$HOME/.ainra-desk}"
desk-drill: ## PLAN-M53 step 2 (D-099): the desk against a rehearsal world — the emergency stop it drafts is accepted
	@cargo build --release -q -p ainra-cli-rs --bin ainra
	@node tools/desk-drill.mjs
epoch-log-drill: ## PLAN-M52 step 10 (D-097): a witness refuses a split view of the epochs; ctl alarms on a lying log
	@bash tools/epoch-log-drill.sh
probe-ladder: ## PLAN-M52 step 11 (D-096): the probe subject is a salted commitment; the notice ladder keeps D-094's days
	@node kits/probe/commitment.mjs --drill
	@node kits/probe/notice.mjs --drill
incident-check: ## PLAN-M52 step 13: the public incident log is complete, in order, on time; tabletops name only what exists
	@node tools/incident-check.mjs
	@node tools/incident-check.mjs --drill

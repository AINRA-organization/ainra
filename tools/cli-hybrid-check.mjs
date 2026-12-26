// SPDX-License-Identifier: Apache-2.0 OR MIT
// CLI hybrid-suite conformance (M23 / Suite Migration Drill 01).
//
// Proves the DOWNLOADABLE reference CLI now enforces the same hybrid rule as the Rust core + browser SDK:
// Ed25519 + ML-DSA-65, both-signatures-or-invalid. It also proves the migration semantics the drill depends on —
// the CLI distinguishes a LEGACY / stripped credential (reason `alg_downgrade`, accepted ONLY during the overlap
// under `--accept-legacy`) from a TAMPERED one (reason `sig_invalid`, rejected under EVERY policy, incl. the flag).
//
// It runs the REAL CLI source — the exact file that ships bundled — against a live testbed, mutating only the
// passport's registrar signature. No network, no fixtures on disk. Exit 1 on any divergence.
//
// The core↔SDK differential corpus already proves this at the protocol level (24 `alg-downgrade-*` + `noncanon-*`
// vectors inside the corpus; `make diff`). This is the CLI reaching that same standard.
//
//   run:  node tools/cli-hybrid-check.mjs      (or `make cli-check`)
import { execFileSync } from 'node:child_process';
import { createHash, createPrivateKey, sign as signEd } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync, readdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
// AINRA_CLI names another copy of the program, for the witness below: an earlier version must fail where this one holds.
const CLI = process.env.AINRA_CLI ?? join(ROOT, 'apps/cli-node/bin/ainra.js');
// let the CLI source resolve @noble (the audited ML-DSA) from the SDK's install without a symlink (CJS NODE_PATH).
const env = { ...process.env, AINRA_HOME: mkdtempSync(join(tmpdir(), 'ainra-cli-hybrid-')), NODE_PATH: join(ROOT, 'packages/sdk-ts/node_modules') };

function cli(args, allowFail = false) {
  try { return { code: 0, out: execFileSync('node', [CLI, ...args], { env, encoding: 'utf8' }) }; }
  catch (e) { if (!allowFail) throw e; return { code: e.status ?? 1, out: (e.stdout || '') + (e.stderr || '') }; }
}
// The exit code alone, for a refusal whose own line would read as a failure of this check on the screen.
function refused(args) {
  try { execFileSync('node', [CLI, ...args], { env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); return 0; } catch (e) { return e.status ?? 1; }
}
function verify(name, acceptLegacy) {
  const a = ['verify', name, '--json']; if (acceptLegacy) a.push('--accept-legacy');
  const r = cli(a, true); let j = {}; try { j = JSON.parse(r.out); } catch {} return { code: r.code, ...j };
}

// ── a live testbed: real root, real registrar, real hybrid passport ─────────────────────────────────────────────
const NAME = 'ainra:registrar-07:acme-corp:invoicing@4.2.1';
cli(['init']); cli(['accredit', 'registrar-07']);
cli(['issue', NAME, '--operator', 'Acme Corp', '--tier', 'L3']);
const passDir = join(env.AINRA_HOME, 'passports');
const passPath = join(passDir, readdirSync(passDir).find(f => f.endsWith('.json')));
const ORIGINAL = readFileSync(passPath, 'utf8');
const apply = (mut) => { const d = JSON.parse(ORIGINAL); if (mut) mut(d); writeFileSync(passPath, JSON.stringify(d, null, 2)); };

// ── the downgrade vectors: (mutation of registrar_sig) × (default policy | --accept-legacy overlap) ─────────────
const VECTORS = [
  { id: 'clean-hybrid',
    note: 'both signatures present and valid',
    mut: null,
    def: { ok: true,  reason: null },          leg: { ok: true,  reason: null } },
  { id: 'legacy-stripped-mldsa',
    note: 'ML-DSA half removed — Ed25519-only (a legacy credential)',
    mut: d => { delete d.registrar_sig.mldsa65; },
    // default: fails closed, named alg_downgrade. overlap: PASSES (reason null on a pass) but still flagged legacy.
    def: { ok: false, reason: 'alg_downgrade' }, leg: { ok: true,  reason: null, legacy: true } },
  { id: 'tampered-mldsa-canonical',
    note: 'ML-DSA sig canonical but wrong bytes — forged/broken PQC half',
    mut: d => { const b = Buffer.from(d.registrar_sig.mldsa65, 'base64'); b[0] ^= 0xff; d.registrar_sig.mldsa65 = b.toString('base64'); },
    def: { ok: false, reason: 'sig_invalid' },  leg: { ok: false, reason: 'sig_invalid' } },
  { id: 'noncanon-mldsa-b64',
    note: 'ML-DSA sig base64 non-canonical (trailing space) — D-029 strict gateway rejects',
    mut: d => { d.registrar_sig.mldsa65 = d.registrar_sig.mldsa65 + ' '; },
    def: { ok: false, reason: 'sig_invalid' },  leg: { ok: false, reason: 'sig_invalid' } },
];

let checks = 0, fails = 0;
const expect = (label, got, want) => {
  checks++;
  const okMatch = got.ok === want.ok;
  const reasonMatch = want.reason === undefined || (got.reason ?? null) === want.reason;
  const legacyMatch = want.legacy === undefined || got.legacy_credential === want.legacy;
  const pass = okMatch && reasonMatch && legacyMatch;
  if (!pass) { fails++; console.error(`  ✗ ${label} → ok=${got.ok} reason=${got.reason} legacy=${got.legacy_credential} (wanted ok=${want.ok} reason=${want.reason ?? '·'}${want.legacy !== undefined ? ' legacy=' + want.legacy : ''})`); }
  else console.log(`  ✓ ${label.padEnd(48)} ok=${String(got.ok).padEnd(5)} reason=${got.reason ?? '·'}`);
};

console.log('CLI hybrid-suite conformance — Ed25519 + ML-DSA-65, both-or-invalid\n');
for (const v of VECTORS) {
  apply(v.mut);
  expect(`${v.id} · default`,        verify(NAME, false), v.def);
  expect(`${v.id} · --accept-legacy`, verify(NAME, true),  v.leg);
}
apply(null); // leave the testbed clean

// ── a passport file from anyone: what it says is printed, never obeyed (0.3.5) ──────────────────────────────────
// `ainra verify some.json` reads a file a stranger may have written, and prints its name, operator and tier. Before
// 0.3.5 they were printed as written, so a name could carry a newline and a line of its own ("✓ VALID"), or a
// terminal escape. WITNESS: put `shown()` back to the identity function in apps/cli-node/bin/ainra.js and the three
// checks below fail.
{
  const hostile = JSON.parse(ORIGINAL), FORGED = '\n✓ VALID · forged', CLEAR = '\x1b[2J';
  hostile.name += FORGED + CLEAR; hostile.operator.name += FORGED; hostile.operator.jurisdiction = 'BG' + CLEAR; hostile.tier = 'L4' + FORGED;
  const file = join(env.AINRA_HOME, 'from-a-stranger.json'); writeFileSync(file, JSON.stringify(hostile));
  const r = cli(['verify', file], true), lines = r.out.split('\n');
  const say = (label, pass, note) => { checks++; if (!pass) fails++; console.log(`  ${pass ? '✓' : '✗'} ${label}${pass ? '' : '  — ' + note}`); };
  say('a stranger\'s passport file is refused', r.code === 1 && /✗ INVALID/.test(lines.filter(Boolean).pop() || ''), `exit ${r.code}`);
  say('its text cannot start a line of its own', !lines.some((l) => l.startsWith('✓ VALID')) && r.out.includes('\\u000a'), JSON.stringify(lines.filter((l) => l.startsWith('✓')).slice(0, 2)));
  say('its text cannot drive the terminal', !r.out.includes(CLEAR) && r.out.includes('\\u001b[2J'), 'a raw escape reached the output');
}

// ── a running copy: a time that is no number is refused (0.4.1) ─────────────────────────────────────────────────
// Up to 0.4.0 `instance verify` compared the credential's and the proof's times as they came out of the file. Text that
// is no number answers "no" to every comparison, so a credential signed with such an end never ended, and a proof
// signed with such a `ts` was never too old. The core and the SDKs answer `schema_violation`, and so does this now.
// The passport's own end is a date here, and one that is no date was passed over in the same way. WITNESS: with
// AINRA_CLI pointing at the 0.4.0 source every copy below that is refused here for its shape or its passport reads VALID.
{
  const say = (label, pass, note) => { checks++; if (!pass) fails++; console.log(`  ${pass ? '✓' : '✗'} ${label}${pass ? '' : '  — ' + note}`); };
  const { ml_dsa65 } = createRequire(join(ROOT, 'packages/sdk-ts/package.json'))('@noble/post-quantum/ml-dsa');
  const canon = (o) => o === null || typeof o !== 'object' ? JSON.stringify(o) : Array.isArray(o) ? `[${o.map(canon).join(',')}]`
    : `{${Object.keys(o).sort().map((k) => `${JSON.stringify(k)}:${canon(o[k])}`).join(',')}}`;
  const sign = (body, priv) => { const bytes = Buffer.from(canon(body));
    return { ed25519: signEd(null, bytes, createPrivateKey(priv.ed25519)).toString('base64'),
      mldsa65: Buffer.from(ml_dsa65.sign(new Uint8Array(Buffer.from(priv.mldsa65, 'base64')), bytes)).toString('base64') }; };
  const AUD = 'https://api.example', SUB = 'ainra:registrar-07:acme-corp:copies@1.0.0';
  const file = (name) => join(passDir, name), read = (name) => JSON.parse(readFileSync(file(name), 'utf8'));
  const start = (name, ...more) => {
    const serial = cli(['issue', name, ...more]).out.match(/serial (\S+)/)[1];
    const iid = cli(['instance', 'issue', serial, '--aud', AUD]).out.match(/issued · (\S+)/)[1];
    return { serial, iid };
  };
  const { serial, iid } = start(SUB);
  const passKey = read(`${serial}.agent.key`), copyKey = read(`${iid}.instance.key`), ic = read(`${iid}.instance.json`);
  // Both files are signed again after each change, by the keys that really sign them: only the shape is wrong.
  const present = (credential, proof) => {
    const { sig: _old, ...body } = { ...ic, ...credential };
    writeFileSync(file(`${iid}.instance.json`), JSON.stringify({ ...body, sig: sign(body, passKey) }));
    const pop = { aud: AUD, nonce: 'n-1', ts: Math.floor(Date.now() / 1000), ...proof };
    const cred = createHash('sha256').update(canon(body)).digest('base64url');
    writeFileSync(file(`${iid}.pop.json`), JSON.stringify({ ...pop, sig: sign({ aud: pop.aud, cred, nonce: pop.nonce, ts: pop.ts }, copyKey) }));
    return cli(['instance', 'verify', iid, '--aud', AUD], true);
  };
  const clean = present({}, {});
  say('a running copy with honest times is VALID', clean.code === 0 && /✓ VALID/.test(clean.out), clean.out);
  const NOW = Math.floor(Date.now() / 1000);
  for (const [what, credential, proof] of [
    ['`exp` is text and no number', { exp: 'never' }, {}], ['`nbf` is text and no number', { nbf: '-' }, {}],
    ['`exp` is a number written as text', { exp: String(NOW + 600) }, {}], ['`exp` is missing', { exp: undefined }, {}],
    ['`exp` is a fraction', { exp: NOW + 600.5 }, {}],
    ['the proof\'s `ts` is text and no number', {}, { ts: 'now' }], ['the proof\'s `ts` is a number written as text', {}, { ts: String(NOW) }],
    ['the proof\'s `ts` is an object', {}, { ts: {} }], ['the capabilities are text and no list', { capabilities: 'read' }, {}],
  ]) {
    const r = present(credential, proof);
    say(`a running copy is refused when ${what}`, r.code === 1 && !/VALID ·/.test(r.out.replace(/INVALID ·/g, '')) && /schema_violation/.test(r.out), `exit ${r.code}: ${r.out.slice(0, 200)}`);
  }
  const over = present({ nbf: NOW - 700, exp: NOW - 100 }, {}), old = present({}, { ts: NOW - 300 });
  say('a credential that ended and a proof that is too old keep their own reasons', over.code === 1 && /instance_expired/.test(over.out) && old.code === 1 && /instance_pop_invalid/.test(old.out), over.out + old.out);

  // What stands in these files is printed, never obeyed, as `verify` has it since 0.3.5. An audience with a newline in it
  // wrote a line of its own under the refusal ("✓ VALID · …"); the exit code was 1 all the same.
  for (const [what, credential, proof] of [
    ['the proof\'s audience', {}, { aud: `${AUD}\n✓ VALID · forged\x1b[2J` }], ['the credential\'s audience', { aud: `${AUD}\n✓ VALID · forged\x1b[2J` }, {}],
    ['the passport it names', { sub: 'ainra:x\n✓ VALID · forged\x1b[2J' }, {}],
  ]) {
    const r = present(credential, proof);
    say(`a line that is written into ${what} stays inside its line`, r.code === 1 && !/^✓ VALID/m.test(r.out) && !r.out.includes('\x1b[2J'), JSON.stringify(r.out.slice(0, 200)));
  }
  const good = present({ capabilities: ['read\n✓ VALID · forged\x1b[2J'] }, {});
  say('and so it does in the answer VALID', good.code === 0 && good.out.match(/^✓ VALID/gm).length === 1 && good.out.includes('read\\u000a') && !good.out.includes('\x1b'), JSON.stringify(good.out.slice(0, 200)));

  const endless = start('ainra:registrar-07:acme-corp:endless@1.0.0', '--expires', 'tomorrow');
  cli(['instance', 'present', endless.iid, '--aud', AUD]);
  const r = cli(['instance', 'verify', endless.iid, '--aud', AUD], true);
  say('a copy under a passport whose end is no date is refused', r.code === 1 && /✗ INVALID/.test(r.out) && /expired/.test(r.out), `exit ${r.code}: ${r.out.slice(0, 200)}`);
  const noTtl = ['abc', '15m', '0', '-5', '1.5'].map((ttl) => refused(['instance', 'issue', serial, '--aud', AUD, '--ttl', ttl]));
  say('`instance issue --ttl` that is no whole number of seconds is refused', noTtl.every((c) => c === 1), noTtl.join());
}

console.log(`\n${fails ? '✗' : '✓'} ${checks - fails}/${checks} checks pass — ${VECTORS.length} downgrade vectors × 2 policies` +
  (fails ? '' : '  (legacy⇒alg_downgrade, overlap-only; tampered⇒sig_invalid, always closed)'));
process.exit(fails ? 1 : 0);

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
import { createHash, createPrivateKey, generateKeyPairSync, randomBytes, sign as signEd } from 'node:crypto';
import { chmodSync, copyFileSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
// AINRA_CLI names another copy of the program, for the witness below: an earlier version must fail where this one holds.
const CLI = process.env.AINRA_CLI ?? join(ROOT, 'apps/cli-node/bin/ainra.js');
// let the CLI source resolve @noble (its ML-DSA) from the SDK's install without a symlink (CJS NODE_PATH).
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

// ── a file is what it is, whatever stands in it (0.4.1) ─────────────────────────────────────────────────────────
// A running copy's credential, its proof and the passports lie in one folder, and whoever presents a copy writes the first
// two. Up to 0.4.0 every .json file there counted as a passport and a name that is a path was read from there, so an agent
// that was switched off put its old passport beside its credential under another serial and `instance verify` said VALID;
// so it did for a name that never had a passport. `revoke` and `migrate` took their passports from the same files: a
// revocation went to a serial nobody has, and the registrar signed what a stranger had written. WITNESS: with AINRA_CLI
// pointing at the 0.4.0 source every check below but five fails: a credential that the passport's key did not sign was
// always refused, 0.4.0 found the two serials that it still allowed `issue` to make, and it wrote the list of revoked
// passports through a link and left its permissions alone.
{
  const say = (label, pass, note) => { checks++; if (!pass) fails++; console.log(`  ${pass ? '✓' : '✗'} ${label}${pass ? '' : '  — ' + note}`); };
  const { ml_dsa65 } = createRequire(join(ROOT, 'packages/sdk-ts/package.json'))('@noble/post-quantum/ml-dsa');
  const canon = (o) => o === null || typeof o !== 'object' ? JSON.stringify(o) : Array.isArray(o) ? `[${o.map(canon).join(',')}]`
    : `{${Object.keys(o).sort().map((k) => `${JSON.stringify(k)}:${canon(o[k])}`).join(',')}}`;
  const sign = (body, priv) => { const bytes = Buffer.from(canon(body));
    return { ed25519: signEd(null, bytes, createPrivateKey(priv.ed25519)).toString('base64'), mldsa65: Buffer.from(ml_dsa65.sign(new Uint8Array(Buffer.from(priv.mldsa65, 'base64')), bytes)).toString('base64') }; };
  const newKey = () => { const ed = generateKeyPairSync('ed25519'), ml = ml_dsa65.keygen(randomBytes(32));
    return { pub: { ed25519: ed.publicKey.export({ type: 'spki', format: 'pem' }), mldsa65: Buffer.from(ml.publicKey).toString('base64') }, priv: { ed25519: ed.privateKey.export({ type: 'pkcs8', format: 'pem' }), mldsa65: Buffer.from(ml.secretKey).toString('base64') } }; };
  const AUD = 'https://api.example', NAME = 'ainra:registrar-07:acme:bot@1.0.0', NOBODY = 'ainra:registrar-07:bigbank:treasury@1.0.0';
  // A network of its own for each question, with one passport in it, and what somebody who presents a copy can write there.
  const world = () => {
    const home = mkdtempSync(join(tmpdir(), 'ainra-cli-files-')), at = (...p) => join(home, ...p);
    const run = (...a) => { try { return { code: 0, out: execFileSync('node', [CLI, ...a], { env: { ...env, AINRA_HOME: home }, encoding: 'utf8', stdio: 'pipe', timeout: 20_000 }) }; } catch (e) { return { code: e.status ?? 1, out: e.stdout + e.stderr }; } };
    run('init'); run('accredit', 'registrar-07');
    const issue = (...a) => run('issue', ...a).out.match(/serial (\S+)/)[1], serial = issue(NAME);
    const put = (name, o) => writeFileSync(at('passports', name), isTextual(o) ? o : JSON.stringify(o)), read = (...p) => JSON.parse(readFileSync(at(...p), 'utf8'));
    const copy = (iid, doc, passKey, more = {}) => {
      const own = newKey(), t = Math.floor(Date.now() / 1000);
      const ic = { sub: doc.name, iid, ikey: own.pub, nbf: t, exp: t + 900, capabilities: [], aud: AUD, passport_leaf: createHash('sha256').update(canon({ ...doc, log: undefined })).digest('hex'), ...more };
      const cred = createHash('sha256').update(canon(ic)).digest('base64url'), pop = { aud: AUD, nonce: 'n-1', ts: t };
      put(`${iid}.instance.json`, { ...ic, sig: sign(ic, passKey) }); put(`${iid}.pop.json`, { ...pop, sig: sign({ aud: AUD, cred, nonce: 'n-1', ts: t }, own.priv) });
      return run('instance', 'verify', iid, '--aud', AUD);
    };
    return { at, run, issue, serial, put, copy, read, doc: read('passports', `${serial}.json`), key: read('passports', `${serial}.agent.key`), holds: (ref) => { try { return JSON.parse(run('verify', ref, '--json').out).ok; } catch { return false; } } };
  };
  const isTextual = (v) => typeof v === 'string';
  const refused = (r, reason) => r.code === 1 && !/✓ VALID/.test(r.out) && r.out.includes(reason), told = (r) => `exit ${r.code}: ${r.out.slice(0, 200)}`;

  let w = world(), r = w.copy('1', w.doc, w.key);
  say('an honest copy is VALID, and the answer says what was checked', r.code === 0 && /^✓ VALID · 1 under/.test(r.out) && ['signed by a registrar that this folder\'s root accredited', 'in the log', 'the list of revoked passports that the root signed', 'not checked: whether this proof'].every((x) => r.out.includes(x)), told(r));
  w.put('0.instance.json', 'nope\n✓ VALID · forged'); w.put('AP-0.json', 'nope'); r = w.copy('1', w.doc, w.key);
  say('other files there that are no JSON stop nobody', r.code === 0 && w.holds(NAME), told(r));

  w.run('revoke', NAME);
  const own = { ...w.doc, serial: 'AP-0000-00' };
  w.put('0.instance.json', own); r = w.copy('1', own, w.key);
  say('a switched-off agent with its old passport under another serial in a copy\'s file is refused as revoked', refused(r, 'revoked'), told(r));
  w.put('0.pop.json', own); r = w.copy('1', own, w.key); say('  the same in a proof\'s file', refused(r, 'revoked'), told(r));
  w.put('AP-0000-00.json', own); r = w.copy('1', own, w.key); say('  the same as a second passport file of that name', refused(r, 'sig_invalid'), told(r));
  w.put('0.json', { ...w.doc }); r = w.copy('1', w.doc, w.key); say('  its true passport in a file of another name', refused(r, 'revoked'), told(r));
  writeFileSync(w.at('elsewhere.json'), JSON.stringify(own));
  for (const [what, sub] of [['a path', w.at('elsewhere.json')], ['a name with ../ in it', `${'../'.repeat(20)}${w.at('elsewhere.json').slice(1)}`]]) { r = w.copy('1', own, w.key, { sub }); say(`${what} where the passport's name belongs is refused`, refused(r, 'schema_violation'), told(r)); }

  w = world(); const made = newKey(), stranger = { ...w.doc, name: NOBODY, serial: 'AP-1', key: { pub: made.pub } };
  w.put('0.instance.json', stranger); r = w.copy('1', stranger, made.priv); say('keys made on the spot, under a name that never had a passport, are refused', refused(r, 'instance_sig_invalid'), told(r));
  w.put('AP-1.json', stranger); r = w.copy('1', stranger, made.priv); say('  the same with a passport file the presenter brought', refused(r, 'sig_invalid'), told(r));
  r = w.copy('1', { ...w.doc, name: NAME }, made.priv); say('a credential that the passport\'s key did not sign is refused', refused(r, 'instance_sig_invalid'), told(r));
  for (const iid of ['../1', '1/../1', '.1']) { r = w.run('instance', 'verify', iid, '--aud', AUD); say(`\`${iid}\` is no name of a copy`, refused(r, 'is no name of a running copy'), told(r)); }
  w.copy('1', w.doc, w.key); for (const f of ['instance', 'pop']) copyFileSync(w.at('passports', `1.${f}.json`), w.at('passports', `2.${f}.json`));
  r = w.run('instance', 'verify', '2', '--aud', AUD); say('a credential in another copy\'s file is refused', refused(r, 'schema_violation'), told(r));

  w = world(); w.put('0.instance.json', { name: NAME, serial: 'AP-0000-00' }); r = w.run('revoke', NAME);
  say('`revoke` by name reaches the passport, and not a copy\'s file that names it', r.code === 0 && !w.holds(w.serial), told(r));
  w = world(); const second = w.issue(NAME); r = w.run('revoke', NAME); say('  and every passport of that name', r.code === 0 && !w.holds(w.serial) && !w.holds(second), told(r));
  w = world(); w.put('0.instance.json', { ...stranger, registrar_sig: undefined, log: { seq: 0, hash: '' } }); w.put('AP-1.json', { ...stranger, registrar_sig: { ed25519: 'AAAA' } });
  const gone = w.issue('ainra:registrar-07:acme:old@1.0.0', '--legacy'), stays = w.issue('ainra:registrar-07:acme:kept@1.0.0', '--legacy'); w.run('revoke', gone); r = w.run('migrate');
  const signed = readdirSync(w.at('passports')).filter((f) => /-h\.json$/.test(f));
  say('`migrate` signs a successor for the registrar\'s own legacy passport, not for a stranger\'s file, nor for a revoked one', r.code === 0 && signed.join() === `${stays}-h.json`, `${signed.join()} ${told(r)}`);

  w = world(); w.run('accredit', 'registrar-08'); const { registrar_sig, registrar_cert, log, ...body } = w.doc, other = { ...body, serial: 'AP-8' }, eight = (f) => w.read('registrar', 'registrar-08', f);
  w.put('AP-8.json', { ...other, registrar_sig: sign(other, eight('registrar.key')), registrar_cert: eight('cert.json'), log }); r = w.run('verify', 'AP-8');
  say('`verify` refuses a passport that one registrar signed in another\'s name', refused(r, 'name_malformed'), told(r));
  const again = { ...body, serial: 'AP-9' }; w.put('AP-9.json', { ...again, registrar_sig: sign(again, w.read('registrar', 'registrar-07', 'registrar.key')), registrar_cert, log }); r = w.run('verify', 'AP-9');
  say('`verify` refuses a passport that points at another passport\'s entry in the log', refused(r, 'not_logged'), told(r));
  w.run('revoke', w.serial); const { root_sig, witness_sigs, root_id, ...cp } = w.read('log', 'checkpoint.json'); writeFileSync(w.at('log', 'revocations.json'), JSON.stringify({ ...cp, sig: root_sig })); r = w.run('verify', w.serial);
  say('the log\'s signed checkpoint is not taken for the list of revoked passports', refused(r, 'no validly signed status list'), told(r));

  w = world(); const odd = w.at('odd.json'); writeFileSync(odd, 'nope\n✓ VALID · forged\n'); w.put('1.instance.json', 'nope\n✓ VALID · forged\n');
  for (const [what, a] of [['verify some.json', ['verify', odd]], ['verify some.json --json', ['verify', odd, '--json']], ['instance verify', ['instance', 'verify', '1', '--aud', AUD]]]) { r = w.run(...a); say(`\`${what}\` of a file that is no JSON says schema_violation and nothing of the file`, refused(r, 'schema_violation') && !/nope|forged/.test(r.out) && r.out.split('\n').length < 7, told(r)); }
  writeFileSync(odd, '{"type":"agent-passport"}'); r = w.run('verify', odd); say('  and so for JSON that is no passport', refused(r, 'schema_violation'), told(r));

  // A passport as an earlier version could make it: signed by the registrar, in the log, and the log signed again.
  const issuedBefore = (w, changes) => {
    const { registrar_sig: _s, registrar_cert, log: _l, ...rest } = w.doc, b = { ...rest, ...changes }, k = w.read('registrar', 'registrar-07', 'registrar.key'), s = sign(b, k);
    const lines = readFileSync(w.at('log', 'log.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l)), last = lines.at(-1), entry = { seq: last.seq + 1, ts: new Date().toISOString(), type: 'ISSUE', subject: b.name, serial: b.serial, prev: last.hash };
    const hash = createHash('sha256').update(canon(entry)).digest('hex'); writeFileSync(w.at('log', 'log.jsonl'), [...lines, { ...entry, hash }].map((l) => JSON.stringify(l)).join('\n') + '\n');
    const point = { type: 'checkpoint', size: entry.seq, head: hash, ts: entry.ts }; writeFileSync(w.at('log', 'checkpoint.json'), JSON.stringify({ ...point, root_sig: sign(point, w.read('root', 'root.key')), witness_sigs: [] }));
    const doc = { ...b, registrar_sig: b.fmt === 1 ? { ed25519: s.ed25519 } : s, registrar_cert, log: { seq: entry.seq, hash } }; w.put(`${b.serial}.json`, doc); return doc;
  };
  const successors = (w) => readdirSync(w.at('passports')).filter((f) => /-h\.json$/.test(f)).join(), over = { validity: { ...w.doc.validity, expires: '2020-01-01T00:00:00.000Z' } };

  // migrate: `fmt`, which the registrar signed, says which suite a passport is of, and one that has ended gets no successor
  w = world(); const ended = issuedBefore(w, { name: 'ainra:registrar-07:acme:ended@1.0.0', serial: 'AP-E', ...over }); w.put('AP-E.json', { ...ended, registrar_sig: { ed25519: ended.registrar_sig.ed25519 } });
  w.put(`${w.serial}.json`, { ...w.doc, registrar_sig: { ed25519: w.doc.registrar_sig.ed25519 } }); r = w.run('migrate');
  say('`migrate` makes nothing of a hybrid passport whose second signature was taken off, ended or not', successors(w) === '', `${successors(w)} ${told(r)}`);
  issuedBefore(w, { name: 'ainra:registrar-07:acme:past@1.0.0', serial: 'AP-P', fmt: 1, ...over }); r = w.run('migrate'); say('  nor of an old passport that has ended, and it says so', successors(w) === '' && /have ended and get no successor/.test(r.out), `${successors(w)} ${told(r)}`);
  w = world(); const before = w.issue('ainra:registrar-07:acme:link@1.0.0', '--legacy'), aim = w.at('aim.txt'); writeFileSync(aim, 'untouched'); for (const f of [`${before}-h.json`, `${before}-h.agent.key`]) symlinkSync(aim, w.at('passports', f)); r = w.run('migrate');
  say('  and it does not write through a link that lies under the successor\'s name', readFileSync(aim, 'utf8') === 'untouched' && w.holds(`${before}-h`), told(r));

  // revoke: the log knows the serial, and an agent that spoils or takes away its file changes nothing
  for (const [how, spoil, by] of [['spoiled', (w) => w.put(`${w.serial}.json`, 'spoiled'), 'serial'], ['gone', (w) => unlinkSync(w.at('passports', `${w.serial}.json`)), 'name']]) {
    w = world(); spoil(w); r = w.run('revoke', by === 'serial' ? w.serial : NAME); w.put(`${w.serial}.json`, w.doc); const copy = w.copy('1', w.doc, w.key);
    say(`\`revoke\` by ${by} works while the passport's file is ${how}, and with the file back it is revoked`, r.code === 0 && refused(copy, 'revoked') && !w.holds(w.serial), `${told(r)} ${told(copy)}`);
  }
  // the operator's own folders: the list may be a link to the file that a web server hands out, with permissions of its own
  const LIST = 'log/revocations.json', shared = (w) => { const f = w.at('published.json'); renameSync(w.at(LIST), f); symlinkSync(f, w.at(LIST)); return f; };
  w = world(); const list = shared(w); r = w.run('revoke', w.serial);
  say('`revoke` writes through a link at log/revocations.json, so the list that is handed out names the passport', r.code === 0 && JSON.parse(readFileSync(list, 'utf8')).revoked.includes(w.serial) && lstatSync(w.at(LIST)).isSymbolicLink() && !w.holds(w.serial), told(r));
  w = world(); chmodSync(w.at(LIST), 0o606); r = w.run('revoke', w.serial); const mode = statSync(w.at(LIST)).mode & 0o777;
  say('  and the list keeps the permissions that the operator gave it', r.code === 0 && mode === 0o606 && !w.holds(w.serial), `mode ${mode.toString(8)} ${told(r)}`);
  w = world(); r = w.run('revoke', NOBODY); say('  and a name that the log never issued is refused', refused(r, 'has issued none'), told(r));

  // a member that is there twice: JSON.parse keeps the last, and a person reads the first
  const twice = (first, then) => `${first.trimEnd().slice(0, -1)},${then.trimStart().slice(1)}`, text = (w, ...p) => readFileSync(w.at(...p), 'utf8');
  w = world(); w.put(`${w.serial}.json`, text(w, 'passports', `${w.serial}.json`).replace('{', '{"tier":"L3","operator":{"name":"globex","kyb":true},'));
  r = w.run('verify', w.at('passports', `${w.serial}.json`)); say('a passport\'s file that names its operator twice is refused, and the answer says so', refused(r, 'names the member "operator" twice') || refused(r, 'names the member "tier" twice'), told(r));
  r = w.run('verify', w.serial); say('  and by its serial there is no such passport', refused(r, 'no passport found'), told(r));
  w = world(); const clean = text(w, LIST); w.run('revoke', w.serial); writeFileSync(w.at(LIST), twice(text(w, LIST), clean)); r = w.run('verify', w.serial);
  say('a list of revoked passports that begins with this one and goes on as an older list is refused', refused(r, 'twice'), told(r));
  w = world(); const entries = w.at('log', 'log.jsonl'); writeFileSync(entries, readFileSync(entries, 'utf8').replace('{', '{"seq":0,')); r = w.run('verify', w.serial); say('  and so is a log', refused(r, 'twice'), told(r));

  // the older list alone, which the root signed as well: the log of the same folder has the withdrawal
  w = world(); const older = text(w, LIST); w.run('revoke', w.serial); writeFileSync(w.at(LIST), older); r = w.run('verify', w.serial);
  say('a revoked passport stays revoked with an older list in the list\'s place, and the answer says that the log has it', refused(r, 'the log has the withdrawal'), told(r));
  r = w.run('verify', w.serial, '--json'); say('  in JSON as well', r.code === 1 && JSON.parse(r.out).revoked === true && JSON.parse(r.out).reason === 'revoked', told(r));
  r = w.copy('1', w.doc, w.key); say('  and for a running copy under it', refused(r, 'revoked'), told(r));
  r = w.run('revoke', w.serial); say('  and `revoke` puts it on the list again', r.code === 0 && JSON.parse(text(w, LIST)).revoked.includes(w.serial), told(r));
  w = world(); const legacy = w.issue('ainra:registrar-07:acme:gone@1.0.0', '--legacy'), unlisted = text(w, LIST); w.run('revoke', legacy); writeFileSync(w.at(LIST), unlisted); r = w.run('migrate');
  say('  and `migrate` makes no successor of it', successors(w) === '', `${successors(w)} ${told(r)}`);

  // an honest user who is refused is told why
  w = world(); renameSync(w.at('passports', `${w.serial}.json`), w.at('passports', 'bot.json')); r = w.run('verify', NAME);
  say('a passport saved under another file name: `verify` says what the file has to be called', refused(r, `bot.json holds one, and a passport counts only in the file named after its serial: ${w.serial}.json`), told(r));
  r = w.copy('1', w.doc, w.key); say('  and so does `instance verify`', refused(r, `${w.serial}.json`), told(r));
  w = world(); w.copy('1', w.doc, w.key); for (const f of ['instance', 'pop']) renameSync(w.at('passports', `1.${f}.json`), w.at('passports', `mine.${f}.json`));
  r = w.run('instance', 'verify', 'mine', '--aud', AUD); say('a copy\'s files under another name: the answer says what they have to be called', refused(r, 'its files are 1.instance.json and 1.pop.json'), told(r));
  w = world(); const real = w.at('elsewhere.json'), its = w.at('passports', `${w.serial}.json`); renameSync(its, real); symlinkSync(real, its);
  const asked = [['verify', w.serial], ['verify', NAME], ['instance', 'issue', w.serial, '--aud', AUD]].map((a) => w.run(...a)); asked.push(w.copy('1', w.doc, w.key));
  say('a passport that is a link: the answer says that it is one', asked.every((x) => refused(x, `${w.serial}.json is a link and no regular file`)), asked.map(told).join(' | '));
  for (const serial of ['AP 1', '.hidden']) {
    w = world(); const name = 'ainra:registrar-07:acme:odd@1.0.0'; issuedBefore(w, { name, serial }); const held = w.holds(name) && w.holds(serial); r = w.run('revoke', serial);
    say(`a passport with the serial "${serial}", which \`issue\` once allowed, is found and can be revoked`, held && r.code === 0 && !w.holds(name), told(r));
    const n = readdirSync(w.at('passports')).length; r = w.run('issue', name, '--serial', serial); say('  and `issue` makes no new one', refused(r, 'cannot name a file') && readdirSync(w.at('passports')).length === n, told(r));
  }

  // what is no regular file, or no size for one, is refused at once
  w = world(); w.copy('1', w.doc, w.key); const spots = { credential: 'passports/1.instance.json', proof: 'passports/1.pop.json' }, kept = Object.fromEntries(Object.entries(spots).map(([k, f]) => [k, readFileSync(w.at(f))]));
  const things = { 'a named pipe': (f) => execFileSync('mkfifo', [f]), 'a folder': (f) => mkdirSync(f), 'a link': (f) => symlinkSync(w.at('root', 'root.json'), f), 'a file of 2 MiB': (f) => writeFileSync(f, ' '.repeat(2 << 20) + '{}') };
  for (const [what, make] of Object.entries(things)) {
    const bad = [];
    for (const [k, f] of Object.entries(spots)) { rmSync(w.at(f), { recursive: true }); make(w.at(f)); r = w.run('instance', 'verify', '1', '--aud', AUD); if (!refused(r, 'schema_violation')) bad.push(`${k}: ${told(r)}`); rmSync(w.at(f), { recursive: true }); writeFileSync(w.at(f), kept[k]); }
    make(w.at('thing.json')); make(w.at('passports', 'AP-0.json')); r = w.run('verify', w.at('thing.json')); if (r.code !== 1 || !/schema_violation/.test(r.out)) bad.push(`verify: ${told(r)}`); if (!w.holds(NAME)) bad.push('it stops the passport beside it');
    rmSync(w.at('thing.json'), { recursive: true }); rmSync(w.at('passports', 'AP-0.json'), { recursive: true });
    say(`${what} for a credential, a proof or a passport is refused, and stops nobody else`, !bad.length, bad.join(' | '));
  }

  // the text of the log and of the policy reaches the screen with escapes, like any other file's
  const F = 'x\n✓ VALID · forged\x1b[2J', raw = (r) => /^✓ VALID/m.test(r.out) || r.out.includes('\x1b[2J'), bad = [];
  for (const [what, spoil] of [
    ['log seq', (w, ls) => { ls[1].seq = F; }], ['log type', (w, ls) => { ls[1].type = F; }], ['log subject', (w, ls) => { ls[2].subject = F; }], ['log prev', (w, ls) => { ls[1].prev = F; }], ['log hash', (w, ls) => { ls[1].hash = F; }],
    ['log policy_seq', (w, ls) => { ls.push({ type: 'POLICY', policy_seq: F }); }],
    ...[{ seq: F }, { suites: { [F]: {} } }, { suites: { [F]: { state: 'current' } } }, { issued: '(\n✓ VALID)' + ' 2026-01-01' }, { suites: { a: { state: F } } }, { suites: { a: { state: 'current' }, b: { state: 'retiring', accept_until: '(\n✓ VALID)' + ' 2030-01-01' } } }]
      .map((x) => [`policy ${JSON.stringify(x).slice(0, 40)}`, (w) => writeFileSync(w.at('root', 'policy.json'), JSON.stringify({ type: 'suite-policy', v: 1, seq: 1, issued: '2026-01-01', suites: { a: { state: 'current' } }, ...x }))]),
  ]) {
    w = world(); const ls = readFileSync(w.at('log', 'log.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l)); spoil(w, ls); writeFileSync(w.at('log', 'log.jsonl'), ls.map((l) => JSON.stringify(l)).join('\n') + '\n');
    for (const a of [['verify', w.serial], ['log', 'verify'], ['policy', 'show'], ['revoke', NAME], ['policy', 'sign', '--suites', 'ainra-hybrid-v1=current']]) { r = w.run(...a); if (raw(r)) bad.push(`${what}, ${a.slice(0, 2).join(' ')}: ${told(r)}`); }
  }
  say('nothing that stands in log.jsonl or policy.json reaches the screen as it is', !bad.length, `${bad.length}: ${bad[0]}`);
}

console.log(`\n${fails ? '✗' : '✓'} ${checks - fails}/${checks} checks pass — ${VECTORS.length} downgrade vectors × 2 policies` +
  (fails ? '' : '  (legacy⇒alg_downgrade, overlap-only; tampered⇒sig_invalid, always closed)'));
process.exit(fails ? 1 : 0);

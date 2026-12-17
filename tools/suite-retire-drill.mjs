// SPDX-License-Identifier: Apache-2.0 OR MIT
// Suite Migration Drill 02: retiring a suite (docs/drills/SUITE-MIGRATION-02.md).
//
// SUITE-MIGRATION-01 proved the adding direction (Ed25519 alone → Ed25519 + ML-DSA-65). This drill proves the
// removal direction that docs/CRYPTO-AGILITY.md §5 listed as unproven: the root signs a suite policy object (MTS §14,
// N12), the old suite gets a deprecation window of at least 366 days (a passport's life), credentials are reissued,
// the old suite is retired, and its name stays retired. Real hybrid signatures, a real hash-chained log, no network.
// Every claim is asserted (exit 1 on any failure).
//
//   node tools/suite-retire-drill.mjs           → run and print the transcript
//   node tools/suite-retire-drill.mjs --quiet   → assert only (for CI)
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync, copyFileSync, unlinkSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const CLI = join(ROOT, 'apps/cli-node/bin/ainra.js');
const QUIET = process.argv.includes('--quiet');
const say = (...a) => { if (!QUIET) console.log(...a); };
const strip = s => s.replace(/\x1b\[[0-9;]*m/g, '');
const homes = [];

function network() {
  const HOME = mkdtempSync(join(tmpdir(), 'ainra-retire-drill-'));
  homes.push(HOME);
  const env = { ...process.env, AINRA_HOME: HOME, NODE_PATH: join(ROOT, 'packages/sdk-ts/node_modules') };
  const cli = args => {
    try { return { code: 0, out: strip(execFileSync('node', [CLI, ...args], { env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })) }; }
    catch (e) { return { code: e.status ?? 1, out: strip((e.stdout || '') + (e.stderr || '')) }; }
  };
  const verify = (ref, ...flags) => { const r = cli(['verify', ref, '--json', ...flags]); let j = {}; try { j = JSON.parse(r.out); } catch {} return { code: r.code, out: r.out, ...j }; };
  const serials = () => readdirSync(join(HOME, 'passports')).filter(f => /^AP-.*\.json$/.test(f) && !f.includes('.instance')).map(f => f.replace('.json', ''));
  return { HOME, cli, verify, serials, policyFile: join(HOME, 'root', 'policy.json') };
}

let fails = 0;
const ok = (label, cond) => { if (cond) say(`  \x1b[32m✓\x1b[0m ${label}`); else { fails++; console.error(`  \x1b[31m✗ ${label}\x1b[0m`); } };
const day = d => new Date(Date.now() + d * 864e5).toISOString().slice(0, 10);
const NAME = 'ainra:registrar-07:acme-corp:invoicing@4.2.1';
const HY = 'ainra-hybrid-v1', LG = 'ainra-ed25519-v0';

say('\x1b[1m— Suite Migration Drill 02 — retiring a suite —\x1b[0m\n');

// ── A. a network in use (local, no network traffic) retires the Ed25519-only suite ───────────────────
const A = network();
A.cli(['init']); A.cli(['accredit', 'registrar-07']);
A.cli(['issue', NAME, '--operator', 'Acme Corp', '--tier', 'L3', '--legacy']);
const L = A.serials()[0];
say(`A1. a network with one credential on the old suite (${LG}): ${L}`);
ok('with no policy, the old-suite credential fails closed (alg_downgrade), as before', A.verify(L).reason === 'alg_downgrade');

say('\nA2. the root announces the retirement: a signed policy with a deprecation window');
const direct = A.cli(['policy', 'sign', '--suites', `${HY}=current,${LG}=retired`]);
ok('retiring a suite with no announced window is refused: it must be retiring first', direct.code === 1 && /must be retiring/.test(direct.out));
const future = A.cli(['policy', 'sign', '--suites', `${HY}=current,${LG}=retiring@${day(400)}`, '--as-of', day(30)]);
ok('a rehearsal dated in the future is refused (it would let a window be skipped)', future.code === 1 && /in the future/.test(future.out));
const short = A.cli(['policy', 'sign', '--suites', `${HY}=current,${LG}=retiring@${day(200)}`]);
ok('a 200-day window is refused: at least 366 days, a passport\'s life, so none is stranded', short.code === 1 && /at least 366 days/.test(short.out));
const p1 = A.cli(['policy', 'sign', '--suites', `${HY}=current,${LG}=retiring@${day(400)}`]);
ok('a 400-day window is signed by the root and written to the log as policy #1', p1.code === 0 && /policy #1/.test(p1.out));
const seq1 = readFileSync(A.policyFile, 'utf8');
const v1 = A.verify(L);
ok('inside the window the old-suite credential is accepted with no local flag, and marked legacy', v1.ok === true && v1.legacy_credential === true && v1.policy?.seq === 1);
const shorter = A.cli(['policy', 'sign', '--suites', `${HY}=current,${LG}=retiring@${day(390)}`]);
ok('the window can be lengthened, never shortened', shorter.code === 1 && /never shortened/.test(shorter.out));
const early = A.cli(['policy', 'sign', '--suites', `${HY}=current,${LG}=retired`]);
ok('retiring the suite while its window is open is refused', early.code === 1 && /window is open/.test(early.out));

say('\nA3. credentials move to the new suite: reissue, history kept');
A.cli(['migrate', A.HOME]);
const H = A.serials().find(s => s !== L);
const vh = A.verify(H);
ok(`the reissued credential ${H} verifies on ${HY}`, vh.ok === true && vh.legacy_credential === false);

say('\nA4. an emergency: the root retires the old suite at once (break-glass)');
const bg = A.cli(['policy', 'sign', '--suites', `${HY}=current,${LG}=retired`, '--break-glass']);
ok('break-glass retirement is signed as policy #2', bg.code === 0 && /policy #2/.test(bg.out) && /BREAK-GLASS/.test(bg.out));
const logLines = readFileSync(join(A.HOME, 'log', 'log.jsonl'), 'utf8').trim().split('\n').map(JSON.parse);
ok('the log records it as break-glass, for anyone to see', logLines.some(l => l.type === 'POLICY' && l.policy_seq === 2 && l.break_glass === true));
const vL = A.verify(L), vLflag = A.verify(L, '--accept-legacy'), vLuntil = A.verify(L, '--accept-legacy-until', '2035-01-01');
ok('the old-suite credential is now refused (alg_downgrade)', vL.ok === false && vL.reason === 'alg_downgrade');
ok('a verifier\'s own --accept-legacy cannot reopen what the root retired', vLflag.ok === false && vLuntil.ok === false && vLuntil.reason === 'alg_downgrade');
ok('the reissued credential still verifies', A.verify(H).ok === true);
const unretire = A.cli(['policy', 'sign', '--suites', `${HY}=current,${LG}=current`, '--break-glass']);
ok('a retired suite name can never come back, even with break-glass', unretire.code === 1 && /never reused/.test(unretire.out));
const dropped = A.cli(['policy', 'sign', '--suites', `${HY}=current`]);
ok('a later policy cannot drop the retired name (it would become unknown, not retired)', dropped.code === 1 && /must name it too/.test(dropped.out));

say('\nA5. attacks on the policy itself stop verification');
const seq2 = readFileSync(A.policyFile, 'utf8');
writeFileSync(A.policyFile, seq2.replace('"retired"', '"current"'));
const tampered = A.verify(H);
ok('an edited policy fails its root signature and verify refuses', tampered.code === 1 && /signature does not verify/.test(tampered.out));
writeFileSync(A.policyFile, seq1);
const rolled = A.verify(L);
ok('putting back the older policy #1 is refused: the log names #2', rolled.code === 1 && /not the latest one in the log/.test(rolled.out));
unlinkSync(A.policyFile);
const deleted = A.verify(L);
ok('deleting the policy is refused too: the log still records it', deleted.code === 1 && /deleted policy is a rollback/.test(deleted.out));
writeFileSync(A.policyFile, seq2);
const logFile = join(A.HOME, 'log', 'log.jsonl'), logText = readFileSync(logFile, 'utf8');
writeFileSync(logFile, logText.split('\n').map(l => l.includes('"type":"POLICY"') && l.includes('"policy_seq":2') ? l.replace(/"ts":"[^"]*"/, '"ts":"2031-01-01T00:00:00.000Z"') : l).join('\n'));
const misdated = A.verify(H);
ok('a policy whose date is far from its log entry is refused unless it is a marked rehearsal', misdated.code === 1 && /only a rehearsal may carry another date/.test(misdated.out));
writeFileSync(logFile, logText);
const shown = A.cli(['policy', 'show']);
ok('with policy #2 back in place, `policy show` checks it and lists the old suite as refused', shown.code === 0 && /#2/.test(shown.out) && new RegExp(`${LG}\\s+retired → refused`).test(shown.out));
const rehearsalAfterReal = A.cli(['policy', 'sign', '--suites', `${HY}=current,${LG}=retired`, '--as-of', day(0)]);
ok('a rehearsal cannot follow a real policy in the same log', rehearsalAfterReal.code === 1 && /never mix/.test(rehearsalAfterReal.out));
ok('the log chain is intact', /log intact/.test(A.cli(['log', 'verify']).out));

// ── B. the ordinary path, rehearsed: a whole 366-day window walked with signed dates ───────────────────────────
say('\nB1. the ordinary path, rehearsed with signed dates (no break-glass)');
const B = network();
B.cli(['init']); B.cli(['accredit', 'registrar-07']);
B.cli(['issue', NAME, '--operator', 'Acme Corp', '--tier', 'L3', '--legacy']);
const BL = B.serials()[0];
const b1 = B.cli(['policy', 'sign', '--suites', `${HY}=current,${LG}=retiring@2026-01-02`, '--as-of', '2025-01-01']);
ok('policy #1 dated 1 Jan 2025 opens a 366-day window ending 2 Jan 2026, marked a rehearsal', b1.code === 0 && /REHEARSAL/.test(b1.out));
const bLeaf = readFileSync(join(B.HOME, 'log', 'log.jsonl'), 'utf8').trim().split('\n').map(JSON.parse).filter(l => l.type === 'POLICY');
ok('the log records the rehearsal, and the root signed it as one', bLeaf[0]?.rehearsal === true && JSON.parse(readFileSync(B.policyFile, 'utf8')).rehearsal === true);
const bPlain = B.verify(BL);
ok('a verifier that did not ask for rehearsals refuses to obey one', bPlain.code === 1 && /is a rehearsal/.test(bPlain.out));
const bv = B.verify(BL, '--rehearsal'), bvFlag = B.verify(BL, '--rehearsal', '--accept-legacy');
ok('the window has closed by date: the old-suite credential fails closed', bv.ok === false && bv.reason === 'alg_downgrade');
ok('and a local flag cannot reopen it', bvFlag.ok === false);
const back = B.cli(['policy', 'sign', '--suites', `${HY}=current,${LG}=retired`, '--as-of', '2024-12-01']);
ok('a policy dated before the one it replaces is refused', back.code === 1 && /cannot be dated before/.test(back.out));
const realAfter = B.cli(['policy', 'sign', '--suites', `${HY}=current,${LG}=retired`]);
ok('a real policy cannot follow a rehearsal (it would inherit the rehearsal\'s dates and skip the window)', realAfter.code === 1 && /never mix/.test(realAfter.out));
const realShort = B.cli(['policy', 'sign', '--suites', `${HY}=current,${LG}=retiring@${day(1)}`]);
ok('nor can a real one-day window be signed that way', realShort.code === 1 && /never mix/.test(realShort.out));
const b2 = B.cli(['policy', 'sign', '--suites', `${HY}=current,${LG}=retired`, '--as-of', '2026-01-03']);
ok('after the window, retirement needs no break-glass: policy #2', b2.code === 0 && /policy #2/.test(b2.out) && !/BREAK-GLASS/.test(b2.out));
const bLog = readFileSync(join(B.HOME, 'log', 'log.jsonl'), 'utf8').trim().split('\n').map(JSON.parse);
ok('and the log shows no break-glass on this path', bLog.filter(l => l.type === 'POLICY').every(l => !l.break_glass));
const bLogFile = join(B.HOME, 'log', 'log.jsonl'), bLogText = readFileSync(bLogFile, 'utf8');
writeFileSync(bLogFile, bLogText.split('\n').map(l => l.includes('"type":"POLICY"') && l.includes('"policy_seq":2') ? l.replace(',"rehearsal":true', '') : l).join('\n'));
const disagree = B.verify(BL, '--rehearsal');
ok('a policy and its log entry that disagree on being a rehearsal are refused', disagree.code === 1 && /disagree/.test(disagree.out));
writeFileSync(bLogFile, bLogText);

for (const h of homes) rmSync(h, { recursive: true, force: true });
say(fails ? `\n\x1b[31m✗ ${fails} assertion(s) failed\x1b[0m` : `\n\x1b[32m✓ drill complete — a suite announced, overlapped, retired and kept retired, with real hybrid signatures\x1b[0m`);
process.exit(fails ? 1 : 0);

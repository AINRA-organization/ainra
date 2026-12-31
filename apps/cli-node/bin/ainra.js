#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * AINRA reference implementation — version is read from package.json, never restated here.
 * HYBRID Ed25519 + ML-DSA-65 signatures (both mandatory, both-or-invalid), real chain verification, real
 * revocation, hash-chained log. Parity with the Rust core + browser SDK. Suite-migration ready (Drill 01):
 * legacy Ed25519-only credentials are recognized, named, and fail closed as alg_downgrade under default policy.
 * Honest limits (labeled at runtime): single-key root (threshold ceremony pending), local witness keys
 * (independent witnesses pending). For interop testing, not production. Node >= 18.
 */
'use strict';

// The one place a version number is allowed to live is the package manifest; everything else reads it.
const CLI_VERSION = (() => { try { return require('../package.json').version; } catch { return '0.0.0-unknown'; } })();
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { ml_dsa65 } = require('@noble/post-quantum/ml-dsa'); // ML-DSA from @noble, which has had no outside audit yet; bundled in the distributable

/* ---------- helpers ---------- */
const HOME = process.env.AINRA_HOME || path.join(process.cwd(), '.ainra');
const P = (...s) => path.join(HOME, ...s);
const now = () => new Date().toISOString();
const plusDays = d => new Date(Date.now() + d * 864e5).toISOString();

function cjson(o) { // canonical JSON: sorted keys, no spaces — stable bytes for signing
  if (o === null || typeof o !== 'object') return JSON.stringify(o);
  if (Array.isArray(o)) return '[' + o.map(cjson).join(',') + ']';
  return '{' + Object.keys(o).sort().map(k => JSON.stringify(k) + ':' + cjson(o[k])).join(',') + '}';
}
const sha256 = b => crypto.createHash('sha256').update(b).digest();
const hex = b => b.toString('hex');
const b64 = u => Buffer.from(u).toString('base64');
// base64url, unpadded — what ainra-core's `b64u` emits. Needed wherever this CLI COMPUTES a value that must
// byte-match core (the D-049 `cred` digest), as opposed to passing a wire string straight through.
const b64u = u => Buffer.from(u).toString('base64url');
// one strict canonical decode gateway (D-029): standard base64, canonical round-trip, fail closed on
// trailing-bits / padding / whitespace / alphabet swaps. Every externally-sourced decode routes through here.
function strictB64(s) {
  if (typeof s !== 'string') return null;
  let buf; try { buf = Buffer.from(s, 'base64'); } catch { return null; }
  if (buf.toString('base64') !== s) return null; // non-canonical
  return new Uint8Array(buf);
}
function fingerprint(pub) { // over BOTH keys (canonical), so the fp binds the whole hybrid suite
  const material = typeof pub === 'string' ? pub : cjson(pub);
  const h = hex(sha256(Buffer.from(material))).toUpperCase();
  return [h.slice(0,4), h.slice(4,8), h.slice(8,12), h.slice(12,16)].join(':');
}
function genKey() { // HYBRID keypair: classical Ed25519 + post-quantum ML-DSA-65
  const ed = crypto.generateKeyPairSync('ed25519');
  const ml = ml_dsa65.keygen(crypto.randomBytes(32));
  return {
    alg: 'Ed25519+ML-DSA-65', fmt: 2,
    pub: { ed25519: ed.publicKey.export({ type: 'spki', format: 'pem' }), mldsa65: b64(ml.publicKey) },
    priv: { ed25519: ed.privateKey.export({ type: 'pkcs8', format: 'pem' }), mldsa65: b64(ml.secretKey) },
  };
}
function sign(bytes, priv) { // dual-sign — both signatures always produced
  const mlSec = strictB64(priv.mldsa65);
  if (!mlSec) die('malformed hybrid signing key (missing/!canonical ML-DSA secret) — legacy key? re-init or migrate');
  return {
    ed25519: crypto.sign(null, bytes, crypto.createPrivateKey(priv.ed25519)).toString('base64'),
    mldsa65: b64(ml_dsa65.sign(mlSec, bytes)),
  };
}
// DRILL ONLY (`issue --legacy`): a genuine Ed25519-only signature — no PQC half. Produces a real legacy credential
// to rehearse Suite Migration Drill 01. It is NOT a production issuance path: such a credential fails closed as
// alg_downgrade under the default policy, exactly as an old-suite credential must once the registrar has gone hybrid.
function signLegacy(bytes, priv) {
  return { ed25519: crypto.sign(null, bytes, crypto.createPrivateKey(priv.ed25519)).toString('base64') };
}
// both-or-invalid parity with core/SDK. Returns a named reason (null = valid). Legacy Ed25519-only (string sig
// or missing ML-DSA) → alg_downgrade, fail closed — never silently reinterpreted.
function verifyReason(bytes, sig, pub) {
  // the classical half must always be valid — legacy or hybrid
  const edPub = typeof pub === 'string' ? pub : (pub && pub.ed25519);
  const edSig = typeof sig === 'string' ? sig : (sig && sig.ed25519);
  let edOk = false; try { edOk = edPub && edSig && crypto.verify(null, bytes, crypto.createPublicKey(edPub), Buffer.from(edSig, 'base64')); } catch {}
  if (!edOk) return 'sig_invalid';
  // the post-quantum half. Absent → legacy / stripped: classical is valid but there is no PQC signature.
  const mlPub = (pub && typeof pub === 'object') ? pub.mldsa65 : null;
  const mlSig = (sig && typeof sig === 'object') ? sig.mldsa65 : null;
  if (!mlPub || !mlSig) return 'alg_downgrade'; // Ed25519 alone — accepted only during the migration overlap window
  const mp = strictB64(mlPub), ms = strictB64(mlSig);
  let mlOk = false; try { mlOk = mp && ms && ml_dsa65.verify(mp, bytes, ms); } catch {}
  if (!mlOk) return 'sig_invalid'; // PQC half present but broken / mismatched → tampered, rejected even under --accept-legacy
  return null; // both valid
}
const verify = (bytes, sig, pub) => verifyReason(bytes, sig, pub) === null;

// `mode` matters: without it writeFileSync lands at the umask default (0644 here), which is how M28 measured a
// world-readable agent key on a shared host. Secrets pass 0o600 explicitly.
// In passports/, where somebody else's files can lie, a file is written beside its place and then put there: a link that was
// left under that name is replaced, never written through. The other folders are the operator's. There a link is written
// through and a file keeps its permissions (a key is 0600), for the list of revoked passports may be a link to the file
// that a web server hands out.
const save = (p, o, mode) => {
  const dir = path.dirname(p), text = typeof o === 'string' ? o : JSON.stringify(o, null, 2), how = mode ? { mode } : {};
  fs.mkdirSync(dir, { recursive: true });
  if (dir !== P('passports')) { fs.writeFileSync(p, text, how); if (mode) { try { fs.chmodSync(p, mode); } catch {} } return; }
  const beside = `${p}.${hex(crypto.randomBytes(6))}.tmp`;
  try { fs.writeFileSync(beside, text, { flag: 'wx', ...how }); fs.renameSync(beside, p); }
  catch (e) { try { fs.unlinkSync(beside); } catch {} throw e; }
};
// A file that is no JSON is said to be that, and nothing of it is printed: Node's own error quotes the text as it stands,
// so up to 0.4.0 a line break in it could put a line "✓ VALID" on the screen. `answer()` at the end catches this.
class BadFile extends Error {}
// A file that names a member twice is refused as well. JSON.parse keeps the last one and a person reads the first, so a
// list of revoked passports could begin with the serial of a passport that this tool called VALID. The text is JSON when
// it is looked through: a string that a colon follows is a member's name.
const parse = (text, what) => {
  let value; try { value = JSON.parse(text); } catch { throw new BadFile(`${shown(what)} is not JSON`); }
  const open = [];
  for (const [token, name] of text.matchAll(/("[^"\\]*(?:\\.[^"\\]*)*")\s*:|"[^"\\]*(?:\\.[^"\\]*)*"|[{}]/g)) {
    if (token === '{') open.push(new Set());
    else if (token === '}') open.pop();
    else if (name !== undefined) {
      const names = open[open.length - 1], n = JSON.parse(name);
      if (names.has(n)) throw new BadFile(`${shown(what)} names the member "${shown(n)}" twice`);
      names.add(n);
    }
  }
  return value;
};
const load = p => parse(fs.readFileSync(p, 'utf8'), path.basename(p));
// A file that somebody else may have put there: a passport, a copy's credential or its proof. It is a regular file of a
// size such a file can have. A named pipe is not waited for, and in our folder a link is not followed.
const MAX_FILE = 1 << 20;
function loadTheirs(p, typed = false) { // `typed`: a path the caller wrote, where a link is the caller's own
  const what = shown(path.basename(p)), { O_RDONLY, O_NONBLOCK = 0, O_NOFOLLOW = 0 } = fs.constants;
  if (!typed && fs.lstatSync(p).isSymbolicLink()) throw new BadFile(`${what} is a link and no regular file`);
  const fd = fs.openSync(p, O_RDONLY | O_NONBLOCK | (typed ? 0 : O_NOFOLLOW));
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new BadFile(`${what} is no regular file`);
    const buf = Buffer.alloc(Math.min(st.size, MAX_FILE) + 1);
    let n = 0; for (let got; n < buf.length && (got = fs.readSync(fd, buf, n, buf.length - n, null)) > 0;) n += got;
    if (st.size > MAX_FILE || n > st.size) throw new BadFile(`${what} is larger than the 1 MiB such a file may have`);
    return parse(buf.toString('utf8', 0, n), path.basename(p));
  } finally { fs.closeSync(fd); }
}
const exists = p => fs.existsSync(p);
const die = m => { console.error('✗ ' + m); process.exit(1); };
// Text out of a passport file, as it may be printed. A passport can come from anyone (`ainra verify some.json`), and
// before 0.3.5 its name, operator and other fields were printed as written: a newline could put a line of its own under
// the checks ("✓ VALID"), and a terminal escape could recolour or move what was shown. Every character outside
// printable ASCII is printed as its \uXXXX escape. The verdict and the exit code never depended on this.
const shown = v => String(v).replace(/[^\x20-\x7e]/gu, c => c.split('').map(h => '\\u' + h.charCodeAt(0).toString(16).padStart(4, '0')).join(''));

// The same for an answer in JSON: the value is unchanged, and what a file wrote is in it with its \uXXXX escapes.
const asJson = o => JSON.stringify(o, null, 2).replace(/[^\n\x20-\x7e]/gu, shown);

/* ---------- what a file must look like before anything in it is used ---------- */
const NAME = /^ainra:([a-z0-9-]+):([a-z0-9-]+):([a-z0-9-]+)@([0-9]+(?:\.[0-9]+){0,2})$/;
const isText = v => typeof v === 'string';
const isObj = v => !!v && typeof v === 'object' && !Array.isArray(v);
const isName = v => isText(v) && NAME.test(v);
// The name of a file in a folder of ours, and never a path: no slash, and no dot at the front.
const isFileName = v => isText(v) && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(v);
const isKey = v => isText(v) || isObj(v); // text is a key or a signature from before the hybrid suite
const missing = (o, want) => !isObj(o) ? 'its content' : Object.keys(want).find(k => !want[k](o[k])) || null;
const passportProblem = doc => missing(doc, { type: v => v === 'agent-passport', name: isText, serial: isText, registrar: isText, tier: isText,
  operator: v => isObj(v) && isText(v.name), authority: isObj, validity: isObj, key: v => isObj(v) && isKey(v.pub), registrar_sig: isKey,
  registrar_cert: v => isObj(v) && v.type === 'registrar-cert' && isText(v.registrar) && isKey(v.pub),
  log: v => isObj(v) && Number.isSafeInteger(v.seq) && isText(v.hash) });

/* ---------- name grammar: ainra:registrar:operator:lineage@version ---------- */
function parseName(n) {
  const m = NAME.exec(n);
  if (!m) die(`invalid name "${n}" — expected ainra:registrar:operator:lineage@version`);
  return { registrar: m[1], operator: m[2], lineage: m[3], version: m[4] };
}

/* ---------- transparency log: append-only hash chain + signed, witness-cosigned checkpoints ---------- */
function logAppend(type, subject, extra = {}) {
  const logPath = P('log', 'log.jsonl');
  let seq = 0, prev = '0'.repeat(64);
  if (exists(logPath)) {
    const lines = fs.readFileSync(logPath, 'utf8').trim().split('\n');
    const last = parse(lines[lines.length - 1], 'log.jsonl');
    seq = last.seq + 1; prev = last.hash;
  }
  const body = { seq, ts: now(), type, subject, ...extra, prev };
  const hash = hex(sha256(Buffer.from(cjson(body))));
  const leaf = { ...body, hash };
  fs.mkdirSync(P('log'), { recursive: true });
  fs.appendFileSync(logPath, JSON.stringify(leaf) + '\n');
  checkpoint(seq, hash);
  return leaf;
}
function checkpoint(size, head) {
  const root = load(P('root', 'root.json'));
  const body = { type: 'checkpoint', size, head, ts: now() };
  const bytes = Buffer.from(cjson(body));
  const rootSig = sign(bytes, load(P('root', 'root.key')));
  const witnessSigs = [];
  for (const wf of fs.readdirSync(P('witness')).filter(f => f.endsWith('.key'))) {
    const wname = wf.replace('.key', '');
    witnessSigs.push({ witness: wname, sig: sign(bytes, load(P('witness', wf))) });
  }
  save(P('log', 'checkpoint.json'), { ...body, root_id: root.id, root_sig: rootSig, witness_sigs: witnessSigs });
}
const readLog = () => fs.readFileSync(P('log', 'log.jsonl'), 'utf8').trim().split('\n').map(l => parse(l, 'log.jsonl'));
function logVerify(quiet = false) {
  const logPath = P('log', 'log.jsonl');
  if (!exists(logPath)) die('no log yet');
  const lines = readLog();
  let prev = '0'.repeat(64);
  for (const leaf of lines) {
    const { hash, ...body } = leaf;
    if (body.prev !== prev) die(`log broken at seq ${shown(leaf.seq)}: prev mismatch`);
    if (hex(sha256(Buffer.from(cjson(body)))) !== hash) die(`log broken at seq ${shown(leaf.seq)}: hash mismatch`);
    prev = hash;
  }
  const cp = load(P('log', 'checkpoint.json'));
  const bytes = Buffer.from(cjson({ type: 'checkpoint', size: cp.size, head: cp.head, ts: cp.ts }));
  const root = load(P('root', 'root.json'));
  if (cp.head !== prev || cp.size !== lines[lines.length - 1].seq) die('checkpoint stale');
  if (!verify(bytes, cp.root_sig, root.pub)) die('checkpoint root signature invalid (or Ed25519-only — alg_downgrade)');
  let okW = 0;
  // The names stand in a file and are no part of what is signed: each is a witness's plain name, and counts one time.
  for (const [i, w] of cp.witness_sigs.entries()) {
    if (!isFileName(w.witness) || cp.witness_sigs.findIndex(x => x.witness === w.witness) !== i || !exists(P('witness', w.witness + '.pub'))) continue;
    if (verify(bytes, w.sig, load(P('witness', w.witness + '.pub')))) okW++;
  }
  if (!quiet) console.log(`✓ log intact — ${lines.length} entries · head ${prev.slice(0,12)}… · checkpoint signed by root · witnesses ${okW}/${cp.witness_sigs.length} ✓ (local)`);
  return { entries: lines.length, witnessesOk: okW, witnesses: cp.witness_sigs.length, head: prev };
}

/* ---------- revocation: signed status list ---------- */
function statusList() {
  return exists(P('log', 'revocations.json')) ? load(P('log', 'revocations.json')) : { type: 'status-list', revoked: [], ts: null, sig: null };
}
function saveStatusList(revoked) {
  const body = { type: 'status-list', revoked: revoked.sort(), ts: now() };
  const sig = sign(Buffer.from(cjson(body)), load(P('root', 'root.key')));
  save(P('log', 'revocations.json'), { ...body, sig });
}
// The root signs other things as well: a checkpoint of the log in this file's place names nobody, so the type is asked.
function statusValid(sl, rootPub) {
  if (!isObj(sl) || sl.type !== 'status-list' || !Array.isArray(sl.revoked)) return false;
  const { sig, ...body } = sl;
  return !!sig && verify(Buffer.from(cjson(body)), sig, rootPub);
}

/* ---------- commands ---------- */
function cmdInit() {
  if (exists(P('root', 'root.json'))) die('root already initialized at ' + HOME);
  const k = genKey();
  const root = { id: 'ainra-root-1', type: 'root', alg: k.alg, fmt: k.fmt, pub: k.pub, fp: fingerprint(k.pub), created: now(),
    note: 'single-key root — threshold ceremony pending (v0.2)' };
  save(P('root', 'root.json'), root);
  save(P('root', 'root.key'), k.priv, 0o600);
  for (const w of ['witness-a', 'witness-b', 'witness-c']) {
    const wk = genKey();
    save(P('witness', w + '.pub'), wk.pub);
    save(P('witness', w + '.key'), wk.priv, 0o600);
  }
  saveStatusList([]);
  logAppend('ROOT-INIT', root.id, { fp: root.fp });
  console.log(`✓ root initialized · ${root.id} · FP ${root.fp}`);
  console.log(`  home: ${HOME}`);
  console.log(`  keys: hybrid Ed25519 + ML-DSA-65 (both mandatory) · single-key root, 3 local witness keys — labeled`);
}
function cmdAccredit(name) {
  if (!name) die('usage: ainra accredit <registrar-name>');
  if (!/^[a-z0-9-]+$/.test(name)) die('registrar name: lowercase letters, digits, hyphens');
  const root = load(P('root', 'root.json'));
  const k = genKey();
  const cert = { type: 'registrar-cert', registrar: name, alg: k.alg, fmt: k.fmt, pub: k.pub, fp: fingerprint(k.pub),
    issued: now(), expires: plusDays(365), root_id: root.id };
  const sig = sign(Buffer.from(cjson(cert)), load(P('root', 'root.key')));
  save(P('registrar', name, 'cert.json'), { ...cert, root_sig: sig });
  save(P('registrar', name, 'registrar.key'), k.priv, 0o600);
  const leaf = logAppend('ACCREDIT', name, { fp: cert.fp });
  console.log(`✓ registrar accredited · ${name} · FP ${cert.fp} · log #${String(leaf.seq).padStart(6,'0')}`);
}
function cmdIssue(name, opts) {
  const n = parseName(name || '');
  const regDir = P('registrar', n.registrar);
  if (!exists(path.join(regDir, 'cert.json'))) die(`registrar "${n.registrar}" not accredited — run: ainra accredit ${n.registrar}`);
  const regCert = load(path.join(regDir, 'cert.json'));
  const agentKey = genKey();
  const serial = opts.serial || ('AP-' + hex(crypto.randomBytes(3)).toUpperCase().replace(/^(.{4})/, '$1-'));
  // A successor takes its serial from the passport before it, which may be an odd one from before this rule, but never a path.
  if (opts.reissue ? /[\/\\\0]/.test(serial) : !isFileName(serial) || isCopysFile(serial + '.json')) die(`serial "${shown(serial)}" cannot name a file: letters, digits, ".", "_" and "-", no dot in front, and not .instance or .pop at the end`);
  const passport = {
    type: 'agent-passport', v: 1, fmt: opts.legacy ? 1 : 2, serial, name, // fmt 1 = legacy Ed25519-only (drill), fmt 2 = hybrid
    lineage: n.lineage, version: n.version,
    operator: { name: opts.operator || n.operator, kyb: opts.kyb !== 'false', jurisdiction: opts.jurisdiction || 'US-DE' },
    registrar: n.registrar,
    authority: { class: opts.class || 'A1', proof: (opts.class || 'A1') === 'A1' ? 'zk:commitment:' + hex(crypto.randomBytes(8)) : 'org:attest' },
    tier: opts.tier || 'L3',
    validity: { issued: opts.issued || now(), expires: opts.expires || plusDays(366), renewable: true }, // ADR-017: 366-day passport default
    key: { alg: agentKey.alg, pub: agentKey.pub, fp: fingerprint(agentKey.pub) },
    ...(opts.prev_leaf ? { prev_leaf: opts.prev_leaf } : {}), // ADR-017 continuity link on REISSUE
  };
  const regKey = load(path.join(regDir, 'registrar.key'));
  const sig = opts.legacy ? signLegacy(Buffer.from(cjson(passport)), regKey) : sign(Buffer.from(cjson(passport)), regKey);
  const leaf = logAppend(opts.reissue ? 'REISSUE' : 'ISSUE', name, { serial, tier: passport.tier, class: passport.authority.class, ...(opts.prev_leaf ? { prev_leaf: opts.prev_leaf } : {}) });
  const doc = { ...passport, registrar_sig: sig, registrar_cert: regCert, log: { seq: leaf.seq, hash: leaf.hash } };
  save(P('passports', serial + '.json'), doc);
  save(P('passports', serial + '.agent.key'), agentKey.priv, 0o600);
  console.log(`✓ passport ${opts.reissue ? 'reissued' : 'issued'} · ${name}`);
  console.log(`  serial ${serial} · tier ${passport.tier} · class ${passport.authority.class} · key FP ${passport.key.fp}${opts.prev_leaf ? ' · prev_leaf #' + opts.prev_leaf : ''}`);
  console.log(`  registered in root log #${String(leaf.seq).padStart(6,'0')} · file ${P('passports', serial + '.json')}`);
  return doc;
}
/* ---------- which passports this folder holds, and which of them are its own ----------
   Up to 0.4.0 every .json file under passports/ was taken for a passport, and one whose name is a path was read from
   there. A copy's credential and its proof lie in the same folder, and whoever presents them writes what stands in them:
   an agent that was switched off put its old passport there under another serial, and `instance verify` found that one.
   `revoke` and `migrate` looked for passports in the same way. Now a passport is what lies in <its own serial>.json. */
const isCopysFile = f => /\.(instance|pop)\.json$/i.test(f);
function passportsHere() {
  return passportFiles().flatMap(([f, d]) => f === d.serial + '.json' && !isCopysFile(f) ? [d] : []);
}
// Every file there that has the form of a passport, by whatever name. One that cannot be read is none, and stops nobody.
function passportFiles() {
  const dir = P('passports');
  return !exists(dir) ? [] : fs.readdirSync(dir).filter(f => f.endsWith('.json')).sort().flatMap(f => {
    try { const d = loadTheirs(path.join(dir, f)); return passportProblem(d) === null ? [[f, d]] : []; } catch { return []; }
  });
}
// Why an honest passport is passed over: its file is a link, or a registrar of this folder signed it and the file has another
// name. What a link leads to is not read, so for a name the answer is only that there is a link.
function passedOver(ref) {
  const links = !exists(P('passports')) ? [] : fs.readdirSync(P('passports'), { withFileTypes: true }).filter(e => e.isSymbolicLink() && e.name.endsWith('.json') && !isCopysFile(e.name)).map(e => e.name).sort();
  const isLink = f => `. ${shown(f)} is a link and no regular file`;
  if (links.includes(ref + '.json')) return isLink(ref + '.json');
  const root = rootHere(), at = passportFiles().find(([f, d]) => (d.name === ref || d.serial === ref) && (f !== d.serial + '.json' || isCopysFile(f)) && isOurs(d, root));
  if (!at) return links.length ? isLink(links[0]) : '';
  const [f, d] = at;
  return f === d.serial + '.json' ? `. Its serial "${shown(d.serial)}" ends like the name of a running copy's file, so ${shown(f)} is not read as a passport: issue it again under another serial`
    : `. The file ${shown(f)} holds one, and a passport counts only in the file named after its serial: ${shown(d.serial)}.json`;
}
// Signed by a registrar that this folder's root accredited, in that registrar's own name? The signatures are asked as they
// are, whatever suite is still accepted. The dates, the log and the revocation list are for `checkPassport`.
function signedHere(doc, root) {
  const { root_sig, ...certBody } = doc.registrar_cert;
  const { registrar_sig, registrar_cert, log, ...passBody } = doc;
  const certReason = verifyReason(Buffer.from(cjson(certBody)), root_sig, root.pub), passReason = verifyReason(Buffer.from(cjson(passBody)), registrar_sig, registrar_cert.pub);
  const m = isName(doc.name) && NAME.exec(doc.name);
  const nameOk = !!m && m[1] === doc.registrar && m[1] === registrar_cert.registrar; // up to 0.4.0 nobody asked: any accredited registrar could sign for another
  const genuine = why => why === null || why === 'alg_downgrade';
  return { certReason, passReason, nameOk, ours: genuine(certReason) && genuine(passReason) && nameOk };
}
function rootHere() {
  if (!exists(P('root', 'root.json'))) die(`no network at ${HOME}: there is no root here to check anything against (set AINRA_HOME)`);
  return load(P('root', 'root.json'));
}
// The passports by that name or serial. Those that a registrar of this folder signed come first; `ours` is only they. A
// file that cannot even be put into the bytes a signature covers (nested without end, say) is nobody's, and stops nobody.
const isOurs = (d, root) => { try { return signedHere(d, root).ours; } catch { return false; } };
function passportsBy(ref) {
  const root = rootHere(), found = passportsHere().filter(d => d.name === ref || d.serial === ref);
  const ours = found.filter(d => isOurs(d, root));
  return { found: [...ours, ...found.filter(d => !ours.includes(d))], ours };
}
function findPassport(ref) {
  const { found } = passportsBy(ref);
  return found.length ? found[0] : die(`no passport found for "${shown(ref)}"${passedOver(ref)}`);
}
// The log's entry that this passport was issued by: its place and hash, the name and the serial. Without the serial an entry
// of another passport of the same name would do.
const logEntry = (doc, lines) => lines.some(l => (l.type === 'ISSUE' || l.type === 'REISSUE') && l.seq === doc.log.seq && l.hash === doc.log.hash
  && l.subject === doc.name && l.serial === doc.serial);
/* ---------- the suite policy object (MTS §14, N12): root-signed, logged, windows of at least 366 days ----------
   One signed record from the root says which signature suites verifiers accept, replacing a flag each verifier sets for
   itself. A suite is `current` or `successor` (accepted), `retiring` (accepted until `accept_until`, then refused), or
   `retired` (refused, and its name is never reused). The policy is written to the log, and a verifier accepts only the
   policy the log names last, so an older or deleted policy cannot quietly reopen a window. Refusals of a credential use
   the frozen reason alg_downgrade (docs/CRYPTO-AGILITY.md §2); a bad, older or missing policy stops `verify` outright,
   the way a broken log does. Drilled by tools/suite-retire-drill.mjs (docs/drills/SUITE-MIGRATION-02.md). */
const SUITE_HYBRID = 'ainra-hybrid-v1';   // Ed25519 + ML-DSA-65, both mandatory (SIG_ALG in the SDK)
const SUITE_LEGACY = 'ainra-ed25519-v0';  // Ed25519 alone: what credentials carried before SUITE-MIGRATION-01
const POLICY_STATES = ['current', 'successor', 'retiring', 'retired'];
// A window is never shorter than N12's 180 days, nor than a passport's life (366 days, ADR-017): a shorter one would
// strand passports issued just before it was announced (docs/CRYPTO-AGILITY.md §3).
const POLICY_MIN_WINDOW_DAYS = 366;
const dayText = s => shown(String(s).slice(0, 10)); // a date's text may hold more than a date: "2030 (…)" is one to JavaScript
const dayOf = s => { const t = Date.parse(s); return Number.isNaN(t) ? null : t; };
const policyHash = pol => hex(sha256(Buffer.from(cjson(pol))));
function lastPolicyLeaf() {
  const logPath = P('log', 'log.jsonl');
  if (!exists(logPath)) return null;
  const leaves = readLog().filter(l => l.type === 'POLICY');
  return leaves.length ? leaves[leaves.length - 1] : null;
}
function policyShapeProblem(pol) {
  if (!pol || pol.type !== 'suite-policy' || pol.v !== 1) return 'not a suite policy (type suite-policy, v 1)';
  if (!Number.isInteger(pol.seq) || pol.seq < 1) return 'seq must be a whole number from 1';
  if (dayOf(pol.issued) === null) return 'issued is not a date';
  if (!pol.suites || typeof pol.suites !== 'object' || Array.isArray(pol.suites)) return 'suites must be an object';
  const names = Object.keys(pol.suites);
  if (!names.length) return 'no suites';
  for (const n of names) {
    const s = pol.suites[n];
    if (!/^[a-z0-9-]+$/.test(n)) return `suite name "${shown(n)}" is not lowercase letters, digits and hyphens`;
    if (!s || !POLICY_STATES.includes(s.state)) return `suite ${n}: state must be one of ${POLICY_STATES.join(', ')}`;
    if (s.state === 'retiring' && dayOf(s.accept_until) === null) return `suite ${n}: a retiring suite needs an accept_until date`;
  }
  if (!names.some(n => pol.suites[n].state === 'current')) return 'no suite is current';
  if ('rehearsal' in pol && pol.rehearsal !== true) return 'rehearsal, when present, must be true';
  return null;
}
// The policy in force, checked, or null when the root has never signed one. Never returns a policy it could not check.
// A rehearsal policy (signed with --as-of) is obeyed only by a caller that asks for rehearsals: a past date can close a
// window at once, so a real verifier must never obey one by accident.
function loadPolicy(root, allowRehearsal = false) {
  const file = P('root', 'policy.json');
  const leaf = lastPolicyLeaf();
  if (!exists(file)) {
    if (leaf) die(`suite policy refused: the log records policy #${shown(leaf.policy_seq)} but no policy file is present (a deleted policy is a rollback)`);
    return null;
  }
  const pol = load(file);
  const shape = policyShapeProblem(pol);
  if (shape) die('suite policy refused: ' + shape);
  const { root_sig, ...body } = pol;
  const why = verifyReason(Buffer.from(cjson(body)), root_sig, root.pub);
  if (why !== null) die(`suite policy refused: the root signature does not verify (${why})`);
  if (!leaf || leaf.policy_seq !== pol.seq || leaf.policy_hash !== policyHash(pol))
    die(`suite policy refused: policy #${pol.seq} is not the latest one in the log${leaf ? ` (the log names #${shown(leaf.policy_seq)})` : ''} — an older policy cannot reopen a window`);
  if (pol.rehearsal || leaf.rehearsal) {
    if (!(pol.rehearsal && leaf.rehearsal)) die(`suite policy refused: policy #${pol.seq} and its log entry disagree on whether it is a rehearsal`);
    if (!allowRehearsal) die(`suite policy refused: policy #${pol.seq} is a rehearsal, dated ${dayText(pol.issued)} with --as-of; a verifier obeys it only with --rehearsal`);
  } else if (Math.abs(dayOf(pol.issued) - dayOf(leaf.ts)) > 864e5) {
    die(`suite policy refused: policy #${pol.seq} is dated ${dayText(pol.issued)} but was written to the log on ${dayText(leaf.ts)}; only a rehearsal may carry another date`);
  }
  return pol;
}
function suiteAccepted(pol, suite, at = Date.now()) {
  const s = pol.suites[suite];
  if (!s) return false; // a suite the root never named is refused, not guessed at
  if (s.state === 'current' || s.state === 'successor') return true;
  if (s.state === 'retiring') return dayOf(s.accept_until) > at;
  return false;
}
function cmdPolicy(sub, opts) {
  if (!exists(P('root', 'root.json'))) die(`no network at ${HOME}: run \`ainra init\` first (or set AINRA_HOME)`);
  const root = load(P('root', 'root.json'));
  if (sub === 'show') {
    const pol = loadPolicy(root, true);
    if (!pol) { console.log('no suite policy signed yet: verifiers fall back to their own --accept-legacy-until window'); return; }
    console.log(`✓ suite policy #${pol.seq} · issued ${dayText(pol.issued)} · root signature ✓ · latest in the log ✓${pol.rehearsal ? ' · REHEARSAL (dated with --as-of; verify obeys it only with --rehearsal)' : ''}`);
    for (const [n, s] of Object.entries(pol.suites)) console.log(`  ${n.padEnd(18)} ${s.state}${s.accept_until ? ' until ' + dayText(s.accept_until) : ''} → ${suiteAccepted(pol, n) ? 'accepted today' : 'refused'}`);
    return;
  }
  if (sub !== 'sign') die('usage: ainra policy sign --suites name=state[@date],... [--break-glass] [--as-of <date>] | ainra policy show');
  if (!opts.suites || opts.suites === 'true') die('--suites is required, e.g. --suites ainra-hybrid-v1=current,ainra-ed25519-v0=retiring@<a date at least 366 days away>');
  const suites = {};
  for (const part of opts.suites.split(',').map(s => s.trim()).filter(Boolean)) {
    const m = /^([a-z0-9-]+)=([a-z]+)(?:@(.+))?$/.exec(part);
    if (!m) die(`cannot read "${part}": expected name=state or name=retiring@YYYY-MM-DD`);
    if (suites[m[1]]) die(`suite ${m[1]} named twice`);
    suites[m[1]] = { state: m[2], ...(m[3] ? { accept_until: m[3] } : {}) };
    if (m[3] && m[2] !== 'retiring') die(`suite ${m[1]}: only a retiring suite carries a date`);
  }
  const prev = loadPolicy(root, true);
  const breakGlass = opts['break-glass'] === 'true';
  // --as-of is for rehearsals: the root signs as if on an earlier date, so a drill can walk a whole 366-day window
  // in seconds. Such a policy is marked a rehearsal in what the root signs and in its log entry, `verify` refuses it
  // unless asked for rehearsals, and a date in the future is refused: it would let a window be skipped quietly.
  const rehearsal = !!opts['as-of'];
  const asOf = rehearsal ? dayOf(opts['as-of']) : Date.now();
  if (asOf === null) die('--as-of is not a date');
  if (rehearsal && asOf > Date.now()) die(`refused: --as-of ${opts['as-of']} is in the future; a rehearsal may only be dated in the past`);
  // Rehearsals and real policies never mix in one log: a real policy after a backdated rehearsal could take the
  // rehearsal's dates as its own and skip a window without break-glass (found by the verifier, second round).
  if (prev && !!prev.rehearsal !== rehearsal)
    die(`refused: policy #${prev.seq} is ${prev.rehearsal ? 'a rehearsal' : 'real'}, and rehearsals and real policies never mix in one log (start a rehearsal in its own home)`);
  const issued = new Date(asOf).toISOString();
  if (prev && asOf < dayOf(prev.issued)) die(`--as-of ${issued.slice(0, 10)} is before policy #${prev.seq} (${dayText(prev.issued)}): a policy cannot be dated before the one it replaces`);
  const body = { type: 'suite-policy', v: 1, seq: prev ? prev.seq + 1 : 1, issued, root_id: root.id, suites, ...(rehearsal ? { rehearsal: true } : {}) };
  const shape = policyShapeProblem(body);
  if (shape) die('refused: ' + shape);
  const minUntil = asOf + POLICY_MIN_WINDOW_DAYS * 864e5;
  for (const [n, s] of Object.entries(suites)) {
    const was = prev && prev.suites[n];
    if (s.state === 'retiring') {
      const until = dayOf(s.accept_until);
      if (was && was.state === 'retiring' && until < dayOf(was.accept_until) && !breakGlass)
        die(`refused: ${n}'s window ends ${dayText(was.accept_until)} under policy #${prev.seq}; it can be lengthened, never shortened (except with --break-glass)`);
      if (!(was && was.state === 'retiring') && until < minUntil && !breakGlass)
        die(`refused: ${n}'s window must last at least ${POLICY_MIN_WINDOW_DAYS} days, so until ${new Date(minUntil).toISOString().slice(0, 10)} or later (a passport's life, ADR-017; N12)`);
    }
    if (s.state === 'retired' && !(was && was.state === 'retired') && !breakGlass) {
      if (!was || was.state !== 'retiring') die(`refused: ${n} must be retiring, with its window announced, before it is retired (or use --break-glass)`);
      if (dayOf(was.accept_until) > asOf) die(`refused: ${n}'s window is open until ${dayText(was.accept_until)}; it can be retired after that (or now, with --break-glass)`);
    }
  }
  if (prev) for (const [n, s] of Object.entries(prev.suites)) {
    if (!suites[n]) die(`refused: policy #${prev.seq} names ${n}; every later policy must name it too (a dropped suite would be unknown, not retired)`);
    if (s.state === 'retired' && suites[n].state !== 'retired') die(`refused: ${n} is retired; a retired name stays retired and is never reused`);
  }
  const pol = { ...body, root_sig: sign(Buffer.from(cjson(body)), load(P('root', 'root.key'))) };
  const leaf = logAppend('POLICY', 'suite-policy', { policy_seq: pol.seq, policy_hash: policyHash(pol), ...(breakGlass ? { break_glass: true } : {}), ...(rehearsal ? { rehearsal: true } : {}) });
  save(P('root', 'policy.json'), pol);
  console.log(`✓ suite policy #${pol.seq} signed by the root · log #${String(leaf.seq).padStart(6, '0')}${breakGlass ? ' · BREAK-GLASS (written to the log as such)' : ''}${rehearsal ? ' · REHEARSAL (written to the log as such; verify obeys it only with --rehearsal)' : ''}`);
  for (const [n, s] of Object.entries(suites)) console.log(`  ${n.padEnd(18)} ${s.state}${s.accept_until ? ' until ' + dayText(s.accept_until) : ''}`);
}

/* ---------- does this passport hold? ----------
   The one answer to that question, for `verify` and for the passport under a running copy. Whom it trusts: the root in
   this folder (root/root.json) and nobody else. A registrar counts by the certificate that root signed, and signs in its own
   name alone. The log and the revocation list are this folder's, and count when the root signed them. */
function checkPassport(doc, opts) {
  const root = rootHere();
  // Which suites are accepted. When the root has signed a suite policy, it decides, and a verifier's own flags can
  // neither reopen a window it closed nor keep a suite it retired. Without one, the local policy epoch (D-037) applies:
  // default OFF (fail closed); `--accept-legacy` grants the migration overlap indefinitely (testing);
  // `--accept-legacy-until <date>` grants it ONLY until that date, then AUTO-EXPIRES to fail-closed. A past/invalid
  // date → NaN > now → false → closed, even though the flag is present.
  const pol = loadPolicy(root, opts.rehearsal === 'true');
  const until = opts['accept-legacy-until'];
  const acceptLegacy = pol ? suiteAccepted(pol, SUITE_LEGACY) : (until ? (Date.parse(until) > Date.now()) : (opts['accept-legacy'] === 'true'));
  const acceptHybrid = pol ? suiteAccepted(pol, SUITE_HYBRID) : true;
  // a signature's reason → accepted under the policy in force (null = both halves valid; alg_downgrade = Ed25519 alone)
  const suiteOk = why => why === null ? acceptHybrid : (why === 'alg_downgrade' && acceptLegacy);
  // 1. the registrar's certificate chains to the root, 2. the registrar signed the passport, in its own name
  const { certReason, passReason, nameOk } = signedHere(doc, root);
  const certDated = new Date(doc.registrar_cert.expires) > new Date();
  const certOk = suiteOk(certReason) && certDated, passOk = suiteOk(passReason);
  // the named reason when the failure is suite-level; a retired hybrid suite refuses with alg_downgrade too
  const suiteReason = passReason || certReason || (!acceptHybrid ? 'alg_downgrade' : !certDated ? 'expired' : null);
  const legacyCred = passReason === 'alg_downgrade' || certReason === 'alg_downgrade';
  // 3. the passport has not ended
  const dateOk = new Date(doc.validity.expires) > new Date();
  // 4. revocation status (signed list)
  const sl = statusList(), slSigned = statusValid(sl, root.pub), listed = isRevoked(doc, sl);
  // 5. log inclusion + chain integrity. The log has every withdrawal as well, and nothing here takes one back: with an older
  // list in the list's place, which the root signed too, the log still says it.
  const lv = logVerify(true), lines = readLog(), inLog = logEntry(doc, lines);
  const onlyLog = !listed && withdrawnInLog(doc, lines), revoked = listed || onlyLog;
  const ok = certOk && passOk && nameOk && dateOk && slSigned && !revoked && inLog;
  const reason = ok ? null : revoked ? 'revoked' : !passOk || !certOk ? suiteReason : !nameOk ? 'name_malformed' : !dateOk ? 'expired' : !inLog ? 'not_logged' : 'invalid';
  return { pol, acceptLegacy, acceptHybrid, certReason, passReason, nameOk, certOk, passOk, legacyCred, dateOk, slSigned, revoked, onlyLog, lv, inLog, ok, reason };
}
const withdrawnInLog = (doc, lines) => lines.some(l => l.type === 'REVOKE' && l.serial === doc.serial);
const isRevoked = (doc, sl) => isObj(sl) && Array.isArray(sl.revoked) && (sl.revoked.includes(doc.serial) || sl.revoked.includes(doc.name));

function cmdVerify(ref, opts) {
  const t0 = process.hrtime.bigint();
  // This command alone takes a path, the one its caller typed.
  const file = ref.endsWith('.json') && exists(ref), doc = file ? loadTheirs(ref, true) : findPassport(ref);
  const odd = passportProblem(doc);
  if (odd) throw new BadFile(`${file ? shown(path.basename(ref)) : 'it'} is no passport: ${odd} is missing or is not what it must be`);
  const { pol, acceptLegacy, acceptHybrid, certReason, passReason, nameOk, certOk, passOk, legacyCred, dateOk, slSigned, revoked, onlyLog, lv, inLog, ok, reason } = checkPassport(doc, opts);
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  if (opts.json) { console.log(asJson({ ok, name: doc.name, serial: doc.serial, suite: doc.registrar_cert.alg || 'legacy-Ed25519', reason, revoked, legacy_credential: legacyCred, policy: pol ? { seq: pol.seq, rehearsal: !!pol.rehearsal, legacy: pol.suites[SUITE_LEGACY] || null, hybrid: pol.suites[SUITE_HYBRID] || null } : null, checks: { chain: certOk && passOk && nameOk, dates: dateOk, status: slSigned && !revoked, log: inLog }, ms: +ms.toFixed(1) })); process.exit(ok ? 0 : 1); }
  const g = s => '\x1b[32m' + s + '\x1b[0m', r = s => '\x1b[31m' + s + '\x1b[0m', d = s => '\x1b[2m' + s + '\x1b[0m';
  console.log(d('$ ainra verify ') + shown(doc.name));
  // Each line claims only what this command checked. The suite is named from the signatures that verified, not from
  // the alg string the registrar's cert declares: that string printed "Ed25519 + ML-DSA-65 ✓" for an Ed25519-only
  // credential under --accept-legacy, and for a tampered one. Operator, authority and tier are fields the registrar
  // signed. They are shown as the registrar's only when the whole chain verified: a registrar ✓ under a cert that does
  // not chain to this root is anyone's signature. What they assert is never checked here. The authority line used to
  // print a green check and "(zk-commitment)" for class A1, whose proof `issue` fills with random bytes; "version ✓"
  // and "PII: none" were printed with nothing behind them.
  const hybridOk = certReason === null && passReason === null;
  const chainOk = certOk && passOk && nameOk;
  const signed = s => chainOk ? `${s}, not checked by this tool` : r('not authenticated: the chain failed');
  console.log(`→ suite      ${hybridOk ? g('Ed25519 + ML-DSA-65 ✓') : legacyCred ? r('legacy Ed25519-only') : r('Ed25519 + ML-DSA-65 ✗')} ${legacyCred && !acceptLegacy ? r('· alg_downgrade (fail closed)') : ''}`);
  console.log(`→ chain      root ${certOk ? g('✓') : r('✗')} · registrar ${passOk && nameOk ? g('✓') : r('✗')}${nameOk ? '' : r(' · the name is not one this registrar signs for')}`);
  if (pol) console.log(`→ policy     suite policy #${pol.seq} (root-signed, latest in the log) · ${SUITE_HYBRID} ${acceptHybrid ? g('accepted') : r('refused')} · ${SUITE_LEGACY} ${acceptLegacy ? 'accepted' + (pol.suites[SUITE_LEGACY] && pol.suites[SUITE_LEGACY].accept_until ? ' until ' + dayText(pol.suites[SUITE_LEGACY].accept_until) : '') : r('refused')}`);
  console.log(`→ operator   ${shown(doc.operator.name)} (${shown(doc.operator.jurisdiction)}) — ${signed(doc.operator.kyb ? 'KYB claimed by the registrar' : 'self-declared')}`);
  console.log(`→ authority  ${shown(doc.authority.class)}${doc.authority.class === 'A1' ? ' human-delegated' : ''} — ${signed(doc.authority.proof ? 'proof present' : 'no proof')}`);
  // Only the end of the window is checked here (check 3 above); a start date in the future is not refused.
  console.log(`→ validity   ${shown(String(doc.validity.issued).slice(0,10))} → ${shown(String(doc.validity.expires).slice(0,10))} ${dateOk ? g('not expired ✓') : r('EXPIRED')} · start not checked by this tool${doc.prev_leaf ? d(' · prev_leaf #' + shown(doc.prev_leaf)) : ''}`);
  // A status list that is missing or fails its signature cannot show the passport ACTIVE, so revocation reads unknown.
  const revocation = !slSigned ? r(`unknown: no validly signed status list ✗${onlyLog ? ' (the log has the withdrawal of this passport)' : revoked ? ' (the list names this passport)' : ''}`) : onlyLog ? r('REVOKED ✗ · the log has the withdrawal, and the list here does not name this passport: it is an older one') : revoked ? r('REVOKED ✗') : g('ACTIVE ✓');
  console.log(`→ status     tier ${chainOk ? g(shown(doc.tier)) : r(shown(doc.tier) + ' (not authenticated)')} · revocation ${revocation}`);
  console.log(`→ log        entry #${shown(String(doc.log.seq).padStart(6,'0'))} ${inLog ? g('✓ included') : r('✗ absent')} · chain of ${lv.entries} intact · witnesses ${lv.witnessesOk}/${lv.witnesses} ${d('(local)')}`);
  const same = file ? [] : passportsBy(ref).found;
  if (same.length > 1) console.log(d(`  ${same.length} passports here go by that name. This is about serial ${shown(doc.serial)}; ask about another by its serial.`));
  console.log(ok ? g(`✓ VALID`) + d(` · verified in ${ms.toFixed(1)} ms`) : r(`✗ INVALID`) + d(` · ${reason} · verified in ${ms.toFixed(1)} ms`));
  process.exit(ok ? 0 : 1);
}
// The list that the root is about to sign again, or to go by. What the root did not sign is not carried on.
function signedList(root) {
  const sl = statusList();
  return statusValid(sl, root.pub) ? sl : die('the list of revoked passports here (log/revocations.json) is missing, or this root did not sign it: nothing was changed');
}
// The log says which passports there are, and no file is asked: one whose file is gone, spoiled or never was here is switched
// off all the same. By a name it is every passport that was issued under it, by a serial that one.
function cmdRevoke(ref, opts) {
  const issued = readLog().filter(l => (l.type === 'ISSUE' || l.type === 'REISSUE') && isText(l.serial) && (l.subject === ref || l.serial === ref));
  const all = [...new Map(issued.map(l => [l.serial, l.subject]))];
  if (!all.length) die(`no passport found for "${shown(ref)}": this folder's log has issued none by that name or serial`);
  const before = signedList(rootHere()).revoked, now = all.filter(([serial]) => !before.includes(serial));
  if (!now.length) die('already revoked');
  saveStatusList([...before, ...now.map(([serial]) => serial)]);
  for (const [serial, name] of now) {
    const leaf = logAppend('REVOKE', name, { serial, reason: opts.reason || 'operator-request' });
    console.log(`✓ revoked · ${shown(name)}${now.length > 1 ? ` (${shown(serial)})` : ''} · reason: ${opts.reason || 'operator-request'} · log #${String(leaf.seq).padStart(6,'0')}`);
  }
  console.log(`  every verifier reading this status list now rejects it — that is the whole switch.`);
}
/* ---------- Suite Migration Drill 01: REISSUE every credential to hybrid, prev_leaf continuity, nothing deleted ---------- */
function cmdMigrate(dir, opts) {
  const passDir = P('passports');
  if (!exists(passDir)) die('no passports to migrate in ' + HOME);
  // A registrar signs the successor, so only a passport it signed itself has one, that is in the log and not revoked. Up to
  // 0.4.0 any file here without an ML-DSA half counted, a running copy's own among them, and the registrar signed what stood in it.
  const root = rootHere(), sl = signedList(root), lines = readLog(), files = passportsHere().filter(d => isOurs(d, root) && logEntry(d, lines));
  // Whether a credential is of the old suite says `fmt`, which its registrar signed: 2 is hybrid, 1 or none is not. Up to
  // 0.4.0 a missing ML-DSA half said so, and that half is not covered by the other: whoever held a hybrid passport that had
  // ended took it off, and got a new passport for 366 days. One that has ended or is revoked gets no successor.
  const old = files.filter(d => d.fmt !== 2), alive = old.filter(d => !isRevoked(d, sl) && !withdrawnInLog(d, lines)), legacy = alive.filter(d => new Date(d.validity.expires) > new Date());
  const dry = opts['dry-run'] === 'true' || opts.plan === 'true';
  console.log(`\x1b[1m— Suite Migration Drill: Ed25519 → Ed25519+ML-DSA-65 —\x1b[0m`);
  console.log(`  ${files.length} credential(s) present · ${legacy.length} legacy (Ed25519-only) to REISSUE · ${files.length - old.length} already hybrid`);
  if (old.length > alive.length) console.log(`  ${old.length - alive.length} legacy credential(s) are revoked and get no successor`);
  if (alive.length > legacy.length) console.log(`  ${alive.length - legacy.length} legacy credential(s) have ended and get no successor: issue a new passport instead`);
  if (!legacy.length) { console.log('  ✓ nothing to migrate.'); return; }
  if (dry) { console.log('  (dry-run) plan:'); legacy.forEach(d => console.log(`    REISSUE ${d.name} — new hybrid key, fresh window, prev_leaf → log #${d.log.seq} (legacy leaf kept)`)); console.log('  run without --dry-run to execute. Nothing is deleted; history only grows.'); return; }
  const overlapEnd = new Date(Date.now() + 30 * 864e5).toISOString().slice(0, 10); // policy-epoch guidance, not a cred window
  for (const d of legacy) {
    const nn = d.name; // ADR-017 REISSUE: fresh FULL validity window, new hybrid key, prev_leaf continuity to the legacy leaf
    console.log(`  → migrating ${nn} (legacy leaf #${d.log.seq}) …`);
    cmdIssue(nn, { operator: d.operator.name, tier: d.tier, class: d.authority.class, jurisdiction: d.operator.jurisdiction,
      reissue: true, prev_leaf: d.log.seq, serial: d.serial + '-h', issued: now() }); // fresh 366-day window (no expires override)
  }
  console.log(`\n  ✓ migrated ${legacy.length} credential(s) to hybrid. Legacy leaves preserved; each hybrid successor links back via prev_leaf.`);
  console.log(`  Flip the policy: with the default (no --accept-legacy) the legacy credential now fails closed as alg_downgrade,`);
  console.log(`  while its hybrid successor verifies. Grant the overlap ONLY with --accept-legacy-until ${overlapEnd} (auto-expires);`);
  console.log(`  after that date, a legacy credential fails closed even with the flag. Nothing was deleted; history only grows.`);
}
function cmdDemo() {
  if (exists(HOME)) die(`${HOME} exists — run demo in a clean directory or set AINRA_HOME`);
  console.log('\x1b[1m— AINRA reference lifecycle demo (hybrid Ed25519 + ML-DSA-65) —\x1b[0m\n');
  cmdInit(); console.log('');
  cmdAccredit('registrar-07'); console.log('');
  cmdIssue('ainra:registrar-07:acme-corp:invoicing@4.2.1', { operator: 'Acme Corp', tier: 'L3', class: 'A1' }); console.log('');
  try { cmdVerifyNoExit('ainra:registrar-07:acme-corp:invoicing@4.2.1'); } catch {}
  console.log('');
  cmdRevoke('ainra:registrar-07:acme-corp:invoicing@4.2.1', { reason: 'key-compromise' }); console.log('');
  try { cmdVerifyNoExit('ainra:registrar-07:acme-corp:invoicing@4.2.1'); } catch {}
  console.log('');
  logVerify();
  console.log('\n\x1b[1mdone.\x1b[0m every signature above is real hybrid Ed25519 + ML-DSA-65; strip the ML-DSA half and it fails closed (alg_downgrade). Tamper with any file in ' + HOME + ' and verification fails.');
}
function cmdVerifyNoExit(ref, opts) { // demo helper: same as verify but doesn't kill the process
  const realExit = process.exit; process.exit = () => {}; try { cmdVerify(ref, opts || {}); } finally { process.exit = realExit; }
}
function usage() {
  console.log(`ainra — reference implementation v${CLI_VERSION} (hybrid Ed25519 + ML-DSA-65; interop testing; single-key root, local witnesses — labeled)
usage:
  ainra init                                   initialize root, witnesses, log (hybrid keys)
  ainra accredit <registrar>                   root accredits an independent registrar
  ainra issue <ainra:reg:op:lineage@ver> [--operator "Name"] [--tier L3] [--class A1]
  ainra verify <name|serial|file> [--json] [--accept-legacy]   full chain + status + log (exit 0/1)
  ainra revoke <name|serial> [--reason r]      append revocation; verifiers reject immediately. A name is every passport by it
  ainra migrate [--dry-run]                    Suite Migration Drill: REISSUE legacy creds to hybrid, prev_leaf continuity
  ainra policy sign --suites n=state[@date],… [--break-glass] [--as-of <past date>]   root signs the suite policy (MTS §14; windows ≥ 366 days; --as-of marks a rehearsal)
  ainra policy show                            the suite policy in force, checked against the root and the log
  ainra log verify                             verify the whole hash chain + checkpoint
  ainra instance issue <serial> --aud <a> [--caps a,b] [--ttl 900]   ADR-019: mint a credential for ONE running copy
  ainra instance present <iid> --aud <a>       IN the container: prove possession of the instance key
  ainra instance verify <iid> --aud <a>        verify a running copy: its passport as \`verify\` does, its credential, its proof
  ainra demo                                   run the full lifecycle end to end
home: ${HOME}  (override with AINRA_HOME)`);
}

/* ---------- ADR-019: the instance rung (D-047) ----------
   The passport's key mints a short, narrowed, holder-bound credential for ONE running copy, and never travels
   with it. `instance issue` runs where the passport key lives; the container gets `<iid>.instance.json` plus
   `<iid>.instance.key` and nothing else. `instance verify` is what a receiving service does.

   The passport key file is written 0600 as of this milestone — it was 0644, world-readable, which is how the
   before-state of M28 was measured. Instance material is written 0600 from the start. */
const CRED_MAX_SECS = 3600;        // ADR-019 ceiling — mirrors ainra_core::consts::INSTANCE_CRED_DEFAULT_SECS
const POP_MAX_SKEW_SECS = 30;      // mirrors ainra_core::instance::POP_MAX_SKEW_SECS — max AGE
const POP_MAX_FUTURE_SECS = 5;     // mirrors ainra_core::instance::POP_MAX_FUTURE_SECS — clock skew only (D-050)

function icSigningBytes(ic) {      // MUST byte-match InstanceCredential::signing_bytes in ainra-core
  return Buffer.from(cjson({
    aud: ic.aud, capabilities: ic.capabilities, exp: ic.exp, iid: ic.iid,
    ikey: { ed25519: ic.ikey.ed25519, mldsa65: ic.ikey.mldsa65 },
    nbf: ic.nbf, passport_leaf: ic.passport_leaf, sub: ic.sub,
  }));
}
// D-049: the PoP names the credential it accompanies. Without `cred`, a captured PoP could be forwarded with a
// DIFFERENT credential minted to the same instance key at the same audience — a wider one, or one from another
// lineage — and a nonce cache would not fire, because the forwarded PoP is fresh.
function popSigningBytes(pop, ic) {
  return Buffer.from(cjson({ aud: pop.aud, cred: b64u(sha256(icSigningBytes(ic))), nonce: pop.nonce, ts: pop.ts }));
}

const leafOf = doc => hex(sha256(Buffer.from(cjson({ ...doc, log: undefined })))); // what a credential is bound to: the passport, whole
function cmdInstanceIssue(ref, opts) {
  const { found, ours: [doc] } = passportsBy(ref || die('usage: ainra instance issue <serial|name> --aud <audience> [--caps a,b] [--ttl 900]'));
  if (!doc) die(found.length ? `no registrar of this folder signed the passport "${shown(ref)}"` : `no passport found for "${shown(ref)}"${passedOver(ref)}`);
  const aud = opts.aud || die('--aud is required: a credential with no audience can be presented anywhere');
  const asked = opts.ttl === undefined ? '900' : opts.ttl;
  if (!/^[1-9][0-9]*$/.test(asked)) die(`--ttl must be a whole number of seconds, 1 or more (at most ${CRED_MAX_SECS} are given), not "${shown(asked)}"`);
  const ttl = Math.min(Number(asked), CRED_MAX_SECS);
  const caps = (opts.caps ? opts.caps.split(',') : []).map(c => c.trim()).filter(Boolean);
  const keyFile = P('passports', doc.serial + '.agent.key');
  if (!exists(keyFile)) die(`no control key for ${doc.serial} — this command must run where the passport key lives, never in the container`);
  const ctrl = load(keyFile);
  const inst = genKey();
  const iid = 'i-' + hex(crypto.randomBytes(4));
  const t = Math.floor(Date.now() / 1000);
  const ic = {
    sub: doc.name, iid, ikey: inst.pub, nbf: t, exp: t + ttl,
    capabilities: caps, aud,
    passport_leaf: leafOf(doc),
  };
  ic.sig = sign(icSigningBytes(ic), ctrl);
  save(P('passports', iid + '.instance.json'), ic, 0o600);
  save(P('passports', iid + '.instance.key'), inst.priv, 0o600);
  console.log(`✓ instance credential issued · ${iid}`);
  console.log(`  under ${doc.name} (${doc.serial}) · expires in ${ttl}s · capabilities ${caps.length ? caps.join(',') : '(none — narrowest possible)'}`);
  console.log(`  audience ${aud}`);
  console.log(`  container gets: ${iid}.instance.json + ${iid}.instance.key (0600). The passport key stays here.`);
  return ic;
}

// What a credential and a proof must look like before a line below compares anything in them. A time is a whole number
// of seconds. Text that is no number answers "no" to every comparison, so up to 0.4.0 a credential signed with such an
// `exp` never ended and a proof with such a `ts` was never too old. The core and the SDKs refuse both as
// `schema_violation` when they read the bundle, before the passport, and so does this command.
const isSecs = v => Number.isSafeInteger(v) && v >= 0;
const isPair = v => isObj(v) && isText(v.ed25519) && isText(v.mldsa65);
const credentialProblem = ic => missing(ic, { sub: isName, iid: isText, aud: isText, passport_leaf: isText, nbf: isSecs, exp: isSecs,
  capabilities: v => Array.isArray(v) && v.every(isText), ikey: isPair, sig: isPair });
const popProblem = pop => missing(pop, { aud: isText, nonce: isText, ts: isSecs, sig: isPair });

// A copy's name becomes the name of its files, and a service may have it from the copy itself.
const copyName = (iid, usage) => iid ? (isFileName(iid) ? iid : die(`"${shown(iid)}" is no name of a running copy: letters, digits, ".", "_" and "-"`)) : die(usage);

function cmdInstancePresent(iid, opts) {
  const f = P('passports', copyName(iid, 'usage: ainra instance present <iid> --aud <audience>') + '.instance.json');
  if (!exists(f)) die(`no credential of a copy ${iid}: there is no file passports/${iid}.instance.json`);
  const keyFile = P('passports', iid + '.instance.key');
  if (!exists(keyFile)) die(`no instance key for ${iid} — this command runs INSIDE the container`);
  const aud = opts.aud || die('--aud is required: a proof-of-possession is bound to one audience');
  // D-049: the proof names the credential, so the container must read the credential it is proving possession of.
  const ic = loadTheirs(f), odd = credentialProblem(ic);
  if (odd) die(`${iid}.instance.json is no credential of a running copy: ${odd} is missing or is not what it must be`);
  if (ic.aud !== aud) die(`this credential is addressed to ${shown(ic.aud)}, not ${aud} — a PoP for a different audience would be refused`);
  const pop = { aud, nonce: 'n-' + hex(crypto.randomBytes(8)), ts: Math.floor(Date.now() / 1000) };
  pop.sig = sign(popSigningBytes(pop, ic), load(keyFile));
  const out = P('passports', iid + '.pop.json');
  save(out, pop, 0o600);
  console.log(`✓ proof-of-possession produced · ${iid}`);
  console.log(`  nonce ${pop.nonce} · ts ${pop.ts} · audience ${aud}`);
  console.log(`  send this WITH the credential; it is what makes the presentation holder-bound rather than bearer.`);
  console.log(`  file ${out}`);
  return pop;
}

function cmdInstanceVerify(iid, opts) {
  const f = P('passports', copyName(iid, 'usage: ainra instance verify <iid> --aud <audience>') + '.instance.json');
  if (!exists(f)) die(`no credential of a copy ${iid}: there is no file passports/${iid}.instance.json`);
  const aud = opts.aud || die('--aud is required: a verifier that has not said who it is is nobody\'s audience');
  const refuse = (...why) => { console.log(`✗ INVALID · ${iid}`); why.forEach(x => console.log(`  ${x}`)); process.exit(1); };
  const ic = loadTheirs(f);
  const popFile = opts.pop || P('passports', iid + '.pop.json');
  const pop = exists(popFile) ? loadTheirs(popFile, !!opts.pop) : undefined;
  const inCred = credentialProblem(ic), inPop = pop === undefined ? null : popProblem(pop);
  if (inCred) refuse(`schema_violation (the credential: ${inCred} is missing or is not what it must be)`);
  if (inPop) refuse(`schema_violation (the proof-of-possession: ${inPop} is missing or is not what it must be)`);
  if (ic.iid !== iid) refuse(`schema_violation (the credential is for the copy ${shown(ic.iid)}, and its file says ${iid}${isFileName(ic.iid) ? `: its files are ${ic.iid}.instance.json and ${ic.iid}.pop.json` : ''})`);
  // THE PASSPORT FIRST, and all that `ainra verify` asks of it, before anything about the container. This mirrors core's
  // step order (nine steps, then step 10): an instance credential under a revoked passport must die, and it must die saying
  // `revoked` — the lineage failed, not the copy. The passport that vouches is the one the credential is bound to, among
  // those by the name it gives; without one, the answer is about the passport of that name that a registrar here signed.
  const { found } = passportsBy(ic.sub), bound = found.find(d => { try { return leafOf(d) === ic.passport_leaf; } catch { return false; } }), doc = bound || found[0];
  if (!doc) refuse(`instance_sig_invalid (no passport ${ic.sub} is in this folder, so nothing vouches for this copy${passedOver(ic.sub)})`);
  const c = checkPassport(doc, opts);
  if (!c.ok) refuse({
    revoked: `revoked (the PASSPORT under this copy is revoked — every live instance dies with it)`,
    expired: c.dateOk ? 'expired (the certificate of the registrar that signed the passport has ended)' : `expired (the passport's own window closed; the copy's credential cannot outlive it)`,
  }[c.reason] || `${c.reason} (the passport under this copy does not hold: ainra verify ${shown(doc.serial)} says why)`);
  const t = Math.floor(Date.now() / 1000);
  const fails = [];
  if (!bound) fails.push('instance_sig_invalid (not bound to this passport)');
  if (ic.exp <= ic.nbf || ic.exp - ic.nbf > CRED_MAX_SECS) fails.push('instance_expired (lifetime exceeds the 1h ceiling)');
  else if (t < ic.nbf || t >= ic.exp) fails.push(`instance_expired (window ${ic.nbf}..${ic.exp}, now ${t})`);
  if (ic.aud !== aud) fails.push(`instance_pop_invalid (addressed to ${shown(ic.aud)}, not ${aud})`);
  // The CLI's fmt-2 passport carries tier + authority class, not a capabilities array, so the ∩ rule cannot be
  // checked here. Saying so is better than a check that silently passes: the core/SDK path enforces it, and the
  // conformance corpus pins it (instance-scope-exceeds-*).
  const held = Array.isArray(doc.capabilities) ? doc.capabilities : null;
  if (held) {
    const over = ic.capabilities.filter(c => !held.includes(c));
    if (over.length) fails.push(`instance_scope_exceeds (${shown(over.join(','))})`);
  }
  const okSig = verify(icSigningBytes(ic), ic.sig, doc.key.pub);
  if (!okSig) fails.push('instance_sig_invalid (not minted by this passport control key)');
  // PROOF-OF-POSSESSION. Without this the command is a bearer check, and it printed "✓ VALID" for one whole
  // milestone while `popSigningBytes` and POP_MAX_SKEW_SECS sat unreferenced two hundred lines above — the dead
  // constants were the tell. A receiving service that does not demand a PoP is not doing what ADR-019 describes,
  // and this command is advertised as "what a receiving service does". Found by the M30 adversarial review.
  if (pop === undefined) {
    fails.push(`instance_pop_invalid (no proof-of-possession in passports/${iid}.pop.json — the container must run: ainra instance present ${iid} --aud ${aud})`);
  } else {
    if (pop.aud !== aud) fails.push(`instance_pop_invalid (PoP addressed to ${shown(pop.aud)}, not ${aud})`);
    else if (t - pop.ts > POP_MAX_SKEW_SECS) fails.push(`instance_pop_invalid (PoP is ${t - pop.ts}s old, max age ${POP_MAX_SKEW_SECS}s)`);
    else if (pop.ts - t > POP_MAX_FUTURE_SECS) fails.push(`instance_pop_invalid (PoP is dated ${pop.ts - t}s into the future, max skew ${POP_MAX_FUTURE_SECS}s)`);
    else if (!verify(popSigningBytes(pop, ic), pop.sig, ic.ikey)) fails.push('instance_pop_invalid (not signed by this credential instance key or over a different credential)');
  }
  if (fails.length) refuse(...fails);
  console.log(`✓ VALID · ${iid} under ${shown(ic.sub)}`);
  console.log(`  ${ic.exp - t}s of life left · capabilities ${ic.capabilities.length ? shown(ic.capabilities.join(',')) : '(none)'} · audience ${shown(ic.aud)}`);
  // What was checked, and no more.
  console.log(`  checked: the passport ${shown(doc.serial)}, as \`ainra verify\` does: signed by a registrar that this folder's root accredited, not ended, in the log, and not on the list of revoked passports that the root signed`);
  console.log(`  checked: the credential, signed with that passport's key for that passport, this audience and an hour at most; and the proof, signed with the copy's key for this credential, ${POP_MAX_SKEW_SECS} s old at most`);
  console.log(`  not checked: whether this proof (nonce ${shown(pop.nonce)}) was shown before, and whether the passport has begun`);
  if (!held) console.log(`  note: this passport format carries no capabilities array, so the ∩ rule is not checked here`);
}

/* ---------- argv ---------- */
const [,, cmd, ...rest] = process.argv;
const args = rest.filter(a => !a.startsWith('--'));
const opts = {}; rest.forEach((a, i) => { if (a.startsWith('--')) opts[a.slice(2)] = (rest[i+1] && !rest[i+1].startsWith('--')) ? rest[i+1] : 'true'; });
// Whatever goes wrong while a file is read ends in one line that holds nothing of the file. For the two commands that give a
// verdict the line is the verdict: a file that cannot be read is no passport and no credential.
function answer(run) {
  try { run(); } catch (e) {
    const why = e instanceof BadFile ? e.message : e.code ? `${e.code} ${shown(e.path ? path.basename(String(e.path)) : '')}`.trim() : 'something in a file is not what it must be';
    const verdict = cmd === 'verify' || (cmd === 'instance' && args[0] === 'verify');
    if (!verdict) die(why);
    if (opts.json && cmd === 'verify') console.log(asJson({ ok: false, reason: 'schema_violation', detail: why }));
    else console.log(`✗ INVALID · schema_violation (${why})`);
    process.exit(1);
  }
}
answer(() => { switch (cmd) {
  case 'init': cmdInit(); break;
  case 'accredit': cmdAccredit(args[0]); break;
  case 'issue': cmdIssue(args[0], opts); break;
  case 'verify': cmdVerify(args[0] || die('usage: ainra verify <name|serial|file>'), opts); break;
  case 'revoke': cmdRevoke(args[0] || die('usage: ainra revoke <name|serial>'), opts); break;
  case 'migrate': cmdMigrate(args[0], opts); break;
  case 'policy': cmdPolicy(args[0], opts); break;
  case 'log': args[0] === 'verify' ? logVerify() : usage(); break;
  case 'instance':
    if (args[0] === 'issue') cmdInstanceIssue(args[1], opts);
    else if (args[0] === 'present') cmdInstancePresent(args[1], opts);
    else if (args[0] === 'verify') cmdInstanceVerify(args[1], opts);
    else usage();
    break;
  case 'demo': cmdDemo(); break;
  default: usage();
} });

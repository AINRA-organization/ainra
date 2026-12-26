// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A verifier's challenge (D-147): fresh gate cases whose answers only the minter knows.
//!
//! `ainra-vector-gen --challenge-out DIR --challenge-answers FILE --challenge-time UNIX [--per-check N] [--valid N]`
//! reads 64 hex characters on stdin (32 bytes of the caller's randomness), writes `case-NN.json` into DIR and the
//! answers into FILE. `kits/verifier/mint-challenge.mjs` is the caller: it draws the randomness, asks `@ainra/sdk` every
//! case as well, and keeps FILE private.
//!
//! A case is a gate vector without its answer (`vectors/v1-gate`, `tools/conformance/CONTRACT.md` kind `gate`): roots, a
//! directory, one bundle, the gate's clock, class and audience. Each case is a network of its own. Every key in it is
//! made here from the caller's randomness and dropped when the case is written, so nothing ties two cases together and
//! nobody can sign a second answer.
//!
//! A forged case has ONE thing wrong ([`Check`]). Everything else in it is what an honest registrar and an honest
//! presenter produce, so a verifier that leaves that one check out answers `valid`. A wrong signature is always a real
//! signature of the right key over other bytes: it has the form of a good one.
//!
//! This file signs with TEST keys only (`crypto::Test*`, `HybridKeypair`): never a root's, never a registrar's.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use ainra_core::directory::{Directory, DirectoryEntry};
use ainra_core::passport::ActLink;
use ainra_core::{b64, canon, chain, checkpoint, crypto, merkle, status};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const DAY: u64 = 86_400;
const STATUS_BITS: usize = 4096;
const VALIDITY: u64 = ainra_core::consts::PASSPORT_VALIDITY_DEFAULT_SECS;
const CERT_MAX: u64 = ainra_core::consts::DELEGATE_CERT_MAX_SECS;

const OPERATORS: &[&str] = &[
    "harbor", "cedar", "quarry", "lumen", "orbit", "tide", "meadow", "anvil", "ridge", "ember",
];
const LINEAGES: &[&str] = &[
    "invoicing",
    "scheduler",
    "support-desk",
    "export",
    "billing",
    "intake",
    "routing",
    "ledger",
    "archive",
    "dispatch",
];
const ROLES: &[&str] = &["owner", "lead", "desk", "office", "team"];
const CAPABILITIES: &[&str] = &[
    "read:invoices",
    "sign:invoice",
    "read:payments",
    "export:data",
    "schedule:job",
    "read:calendar",
    "write:tickets",
    "read:inventory",
    "send:notice",
    "read:logs",
    "book:slot",
    "read:orders",
];

/// One check a verifier makes. A case of a check has that one thing wrong and nothing else (D-147's table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    Valid,
    Revoked,
    DirEd25519,
    DirSlh,
    DirRegistrar,
    DirDelegateRevoked,
    DirDistrust,
    IssuerEd25519,
    IssuerMldsa,
    ClaimsChanged,
    WindowEarly,
    WindowLate,
    Ceiling,
    HopDelegatorSig,
    HopDelegateeSig,
    ChainWidening,
    ChainExpiry,
    HopUnlogged,
    StatusEd25519,
    StatusMldsa,
    StatusChanged,
    StatusAge,
    StatusUri,
    LogProof,
    LogLeaf,
    CheckpointSig,
    CertSig,
    CertWindow,
    CertScope,
    LogName,
}

impl Check {
    /// Every check a challenge asks, in the order of D-147's table.
    pub const ASKED: [Check; 29] = [
        Check::Revoked,
        Check::DirEd25519,
        Check::DirSlh,
        Check::DirRegistrar,
        Check::DirDelegateRevoked,
        Check::DirDistrust,
        Check::IssuerEd25519,
        Check::IssuerMldsa,
        Check::ClaimsChanged,
        Check::WindowEarly,
        Check::WindowLate,
        Check::Ceiling,
        Check::HopDelegatorSig,
        Check::HopDelegateeSig,
        Check::ChainWidening,
        Check::ChainExpiry,
        Check::HopUnlogged,
        Check::StatusEd25519,
        Check::StatusMldsa,
        Check::StatusChanged,
        Check::StatusAge,
        Check::StatusUri,
        Check::LogProof,
        Check::LogLeaf,
        Check::CheckpointSig,
        Check::CertSig,
        Check::CertWindow,
        Check::CertScope,
        Check::LogName,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Check::Valid => "valid",
            Check::Revoked => "revoked",
            Check::DirEd25519 => "dir-ed25519",
            Check::DirSlh => "dir-slh",
            Check::DirRegistrar => "dir-registrar",
            Check::DirDelegateRevoked => "dir-delegate-revoked",
            Check::DirDistrust => "dir-distrust",
            Check::IssuerEd25519 => "issuer-ed25519",
            Check::IssuerMldsa => "issuer-mldsa",
            Check::ClaimsChanged => "claims-changed",
            Check::WindowEarly => "window-early",
            Check::WindowLate => "window-late",
            Check::Ceiling => "ceiling",
            Check::HopDelegatorSig => "hop-delegator-sig",
            Check::HopDelegateeSig => "hop-delegatee-sig",
            Check::ChainWidening => "chain-widening",
            Check::ChainExpiry => "chain-expiry",
            Check::HopUnlogged => "hop-unlogged",
            Check::StatusEd25519 => "status-ed25519",
            Check::StatusMldsa => "status-mldsa",
            Check::StatusChanged => "status-changed",
            Check::StatusAge => "status-age",
            Check::StatusUri => "status-uri",
            Check::LogProof => "log-proof",
            Check::LogLeaf => "log-leaf",
            Check::CheckpointSig => "checkpoint-sig",
            Check::CertSig => "cert-sig",
            Check::CertWindow => "cert-window",
            Check::CertScope => "cert-scope",
            Check::LogName => "log-name",
        }
    }

    /// What a verifier that makes this check answers: `valid`, `no_gate`, or `invalid:` and the frozen reason.
    pub fn answer(self) -> &'static str {
        match self {
            Check::Valid => "valid",
            Check::Revoked => "invalid:revoked",
            Check::DirEd25519 | Check::DirSlh => "no_gate",
            Check::DirRegistrar => "invalid:unknown_registrar",
            Check::DirDistrust => "invalid:registrar_distrusted",
            Check::IssuerEd25519
            | Check::IssuerMldsa
            | Check::ClaimsChanged
            | Check::HopDelegatorSig
            | Check::HopDelegateeSig => "invalid:sig_invalid",
            Check::WindowEarly => "invalid:not_yet_valid",
            Check::WindowLate => "invalid:expired",
            Check::Ceiling => "invalid:ceiling_exceeded",
            Check::ChainWidening => "invalid:chain_widening",
            Check::ChainExpiry => "invalid:chain_expired",
            Check::HopUnlogged | Check::LogProof | Check::LogLeaf => "invalid:not_logged",
            Check::StatusEd25519
            | Check::StatusMldsa
            | Check::StatusChanged
            | Check::StatusAge
            | Check::StatusUri => "invalid:stale_status",
            Check::DirDelegateRevoked
            | Check::CheckpointSig
            | Check::CertSig
            | Check::CertWindow
            | Check::CertScope
            | Check::LogName => "invalid:checkpoint_invalid",
        }
    }

    /// The chain checks: they can only be asked of a passport that has a delegation chain.
    fn needs_chain(self) -> bool {
        matches!(
            self,
            Check::HopDelegatorSig
                | Check::HopDelegateeSig
                | Check::ChainWidening
                | Check::ChainExpiry
                | Check::HopUnlogged
        )
    }

    /// The ceiling can only be asked alone of a passport without a chain: with one, a capability outside the ceiling
    /// is outside the first grant or the grant is outside the ceiling, and the chain rule refuses it too.
    fn needs_no_chain(self) -> bool {
        self == Check::Ceiling
    }
}

/// What the plan fixes of a case before its own randomness is drawn.
struct Slot {
    check: Check,
    hops: usize,
    /// The directory revokes delegates that are not this passport's.
    others_revoked: bool,
    /// The directory distrusts the registrar from a log position after this passport.
    later_cutoff: bool,
}

struct Minted {
    name: String,
    line: String,
    check: Check,
    form: String,
    hops: usize,
    revoked_delegates: bool,
    cutoff: bool,
}

// ── randomness ───────────────────────────────────────────────────────────────────────────────────────────────────

/// Uniform in `0..n`, without the bias of a plain remainder.
fn below(rng: &mut ChaCha20Rng, n: u64) -> u64 {
    assert!(n > 0, "below(0)");
    let zone = u64::MAX - (u64::MAX % n);
    loop {
        let v = rng.next_u64();
        if v < zone {
            return v % n;
        }
    }
}
/// Uniform in `lo..=hi`.
fn between(rng: &mut ChaCha20Rng, lo: u64, hi: u64) -> u64 {
    lo + below(rng, hi - lo + 1)
}
fn chance(rng: &mut ChaCha20Rng, num: u64, den: u64) -> bool {
    below(rng, den) < num
}
fn pick<T: Clone>(rng: &mut ChaCha20Rng, xs: &[T]) -> T {
    xs[below(rng, xs.len() as u64) as usize].clone()
}
fn shuffle<T>(rng: &mut ChaCha20Rng, xs: &mut [T]) {
    for i in (1..xs.len()).rev() {
        let j = below(rng, i as u64 + 1) as usize;
        xs.swap(i, j);
    }
}
/// `k` of `xs`, in the order `xs` has them.
fn some_of(rng: &mut ChaCha20Rng, xs: &[String], k: usize) -> Vec<String> {
    let mut at: Vec<usize> = (0..xs.len()).collect();
    shuffle(rng, &mut at);
    at.truncate(k);
    at.sort_unstable();
    at.into_iter().map(|i| xs[i].clone()).collect()
}
fn bytes32(rng: &mut ChaCha20Rng) -> [u8; 32] {
    let mut b = [0u8; 32];
    rng.fill_bytes(&mut b);
    b
}
fn word(rng: &mut ChaCha20Rng, n: usize) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    (0..n)
        .map(|_| ALPHABET[below(rng, ALPHABET.len() as u64) as usize] as char)
        .collect()
}
/// Capabilities in the order of the pool, so one that was added later does not stand last.
fn in_pool_order(mut caps: Vec<String>) -> Vec<String> {
    caps.sort_by_key(|c| CAPABILITIES.iter().position(|p| p == c));
    caps
}
fn derive(seed: &[u8; 32], label: &str, n: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ainra/verifier-challenge/v2/");
    h.update(label.as_bytes());
    h.update(seed);
    h.update(n.to_be_bytes());
    h.finalize().into()
}

// ── small helpers over the core ──────────────────────────────────────────────────────────────────────────────────

fn err<E: core::fmt::Debug>(what: &str) -> impl Fn(E) -> String + '_ {
    move |e| format!("{what}: {e:?}")
}
fn canonical(v: &Value) -> Result<Vec<u8>, String> {
    Ok(canon::canonicalize(v)
        .map_err(err("canonical form"))?
        .into_bytes())
}
fn root_of(leaves: &[[u8; 32]]) -> [u8; 32] {
    let mut log = merkle::TestLog::new();
    for l in leaves {
        log.append_hash(*l);
    }
    log.root()
}
fn wire_key(k: &crypto::HybridPublic) -> Value {
    json!({ "ed25519": b64::encode(&k.ed25519), "mldsa65": b64::encode(&k.mldsa65) })
}
/// A delegate certificate signed by the log key over any window and any scope. An honest registrar signs none past 92
/// days; a case that asks whether the verifier looks needs one signed anyway.
fn certificate(
    log_key: &crypto::TestRootSlh,
    delegate_ed25519: [u8; 32],
    scopes: Vec<String>,
    nbf: u64,
    exp: u64,
) -> Result<checkpoint::DelegateCert, String> {
    let mut c = checkpoint::DelegateCert {
        delegate_ed25519,
        scopes,
        nbf,
        exp,
        sig_slh: Vec::new(),
    };
    let msg = c.signing_bytes().map_err(err("certificate bytes"))?;
    c.sig_slh = log_key.sign(&msg).map_err(err("certificate signature"))?;
    Ok(c)
}

// ── one case ─────────────────────────────────────────────────────────────────────────────────────────────────────

fn build(name: &str, slot: &Slot, seed: [u8; 32], minted_at: u64) -> Result<Minted, String> {
    let mut rng = ChaCha20Rng::from_seed(seed);
    let rng = &mut rng;
    let check = slot.check;
    let hops = slot.hops;
    let mut form = String::new();

    // The gate's own clock and freshness class. Both are the verifier's, and a case states them.
    let now = minted_at - below(rng, 400 * DAY);
    let (class, class_name) = pick(
        rng,
        &[
            (status::Freshness::F1, "F1"),
            (status::Freshness::F2, "F2"),
            (status::Freshness::F3, "F3"),
        ],
    );
    let max_age = class.max_age_secs();

    // Every key of this case. None of them outlives this function.
    let root_ed = crypto::TestDelegate::generate(rng);
    let root_slh = crypto::TestRootSlh::generate(rng);
    let issuer = crypto::HybridKeypair::generate(rng);
    let log_key = crypto::TestRootSlh::generate(rng);
    let status_key = crypto::HybridKeypair::generate(rng);
    let delegate = crypto::TestDelegate::generate(rng);

    // Names.
    let reg_no = between(rng, 1, 99);
    let registrar = format!("registrar-{reg_no:02}");
    let mut other_nos: Vec<u64> = Vec::new();
    while other_nos.len() < 2 {
        let n = between(rng, 1, 99);
        if n != reg_no && !other_nos.contains(&n) {
            other_nos.push(n);
        }
    }
    let operator = format!("{}-{}", pick(rng, OPERATORS), word(rng, 3));
    let lineage = format!("{}-{}", pick(rng, LINEAGES), word(rng, 2));
    let version = format!("{}.{}.{}", below(rng, 6), below(rng, 13), below(rng, 31));
    let sub = format!("ainra:{registrar}:{operator}:{lineage}@{version}");
    let iss = format!("did:ainra:{registrar}:{operator}:{lineage}");
    let mut parties: Vec<String> = (0..hops)
        .map(|_| {
            format!(
                "ainra:{registrar}:{operator}:{}-{}@{}.{}.0",
                pick(rng, ROLES),
                word(rng, 3),
                between(rng, 1, 4),
                below(rng, 10)
            )
        })
        .collect();
    parties.push(sub.clone());

    // What the lineage may ever do, what each hop grants, what the passport holds. Each is inside the one before.
    let pool: Vec<String> = CAPABILITIES.iter().map(|c| c.to_string()).collect();
    let ceiling_size = between(rng, 3, 6) as usize;
    let ceiling = some_of(rng, &pool, ceiling_size);
    let outside: Vec<String> = pool
        .iter()
        .filter(|c| !ceiling.contains(c))
        .cloned()
        .collect();
    let mut grants: Vec<Vec<String>> = Vec::new();
    if hops >= 1 {
        let k = between(rng, 2, ceiling.len() as u64) as usize;
        grants.push(some_of(rng, &ceiling, k));
    }
    if hops == 2 {
        let k = between(rng, 1, grants[0].len() as u64) as usize;
        let narrower = some_of(rng, &grants[0], k);
        grants.push(narrower);
    }
    let allowed: Vec<String> = grants.last().cloned().unwrap_or_else(|| ceiling.clone());
    let k = between(rng, 1, allowed.len() as u64) as usize;
    let mut caps = some_of(rng, &allowed, k);

    // The passport's window, and each hop's end at or after the end of what hangs below it.
    let mut nbf = now - between(rng, 60, 300 * DAY);
    let mut exp = nbf + VALIDITY;
    if check == Check::WindowEarly {
        let ahead = if chance(rng, 3, 20) {
            1
        } else {
            between(rng, 1, 30 * DAY)
        };
        nbf = now + ahead;
        exp = nbf + VALIDITY;
        form = format!("the clock is {ahead} s before nbf");
    }
    if check == Check::WindowLate {
        let past = if chance(rng, 3, 20) {
            0
        } else {
            between(rng, 0, 30 * DAY)
        };
        exp = now - past;
        nbf = exp - VALIDITY;
        form = format!("the clock is {past} s past exp");
    }
    let mut hop_exp: Vec<u64> = vec![0; hops];
    for j in (0..hops).rev() {
        let below_it = if j + 1 == hops { exp } else { hop_exp[j + 1] };
        hop_exp[j] = below_it + between(rng, 0, 60 * DAY);
    }

    // ── the faults that are part of what the registrar or the delegators signed ──────────────────────────────────
    match check {
        Check::Ceiling => {
            caps.push(pick(rng, &outside));
            caps = in_pool_order(caps);
            form = "a capability outside the scope ceiling".into();
        }
        Check::ChainWidening => {
            let room_first: Vec<String> = ceiling
                .iter()
                .filter(|c| !grants[0].contains(c))
                .cloned()
                .collect();
            let room_last: Vec<String> = ceiling
                .iter()
                .filter(|c| !allowed.contains(c))
                .cloned()
                .collect();
            let mut forms = vec![0u8];
            if hops == 2 && !room_first.is_empty() {
                forms.push(1);
            }
            if !room_last.is_empty() {
                forms.push(2);
            }
            match pick(rng, &forms) {
                0 => {
                    grants[0].push(pick(rng, &outside));
                    grants[0] = in_pool_order(grants[0].clone());
                    form = "the first grant goes past the scope ceiling".into();
                }
                1 => {
                    grants[1].push(pick(rng, &room_first));
                    grants[1] = in_pool_order(grants[1].clone());
                    form = "the second hop grants more than the first".into();
                }
                _ => {
                    caps.push(pick(rng, &room_last));
                    caps = in_pool_order(caps);
                    form = "the passport holds more than the last grant".into();
                }
            }
        }
        Check::ChainExpiry => {
            if hops == 2 && chance(rng, 1, 2) {
                hop_exp[1] = exp + 31 * DAY + between(rng, 0, 30 * DAY);
                hop_exp[0] = hop_exp[1] - between(rng, 1, 30 * DAY);
                form = "the second hop ends after the first".into();
            } else {
                hop_exp[hops - 1] = exp - between(rng, 1, 30 * DAY);
                if hops == 2 {
                    hop_exp[0] = hop_exp[1] + between(rng, 0, 60 * DAY);
                }
                form = "the passport ends after its last hop".into();
            }
        }
        _ => {}
    }

    // ── the delegation chain: every hop signed by its delegator and counter-signed by its delegatee (D-012) ──────
    let party_keys: Vec<crypto::HybridKeypair> = (0..if hops == 0 { 0 } else { hops + 1 })
        .map(|_| crypto::HybridKeypair::generate(rng))
        .collect();
    let holder = if hops == 0 {
        crypto::HybridKeypair::generate(rng).public()
    } else {
        party_keys[hops].public()
    };
    let mut links: Vec<ActLink> = Vec::new();
    for j in 0..hops {
        let mut link = ActLink {
            from: parties[j].clone(),
            to: parties[j + 1].clone(),
            granted: grants[j].clone(),
            exp: hop_exp[j],
            sig_ed25519: String::new(),
            sig_mldsa65: String::new(),
            sig_child_ed25519: String::new(),
            sig_child_mldsa65: String::new(),
            log_leaf: String::new(),
        };
        let msg = chain::hop_signing_bytes(&link).map_err(err("hop bytes"))?;
        let by_delegator = party_keys[j].sign(&msg).map_err(err("delegator signs"))?;
        let by_delegatee = party_keys[j + 1]
            .sign(&msg)
            .map_err(err("delegatee signs"))?;
        link.sig_ed25519 = b64::encode(&by_delegator.ed25519);
        link.sig_mldsa65 = b64::encode(&by_delegator.mldsa65);
        link.sig_child_ed25519 = b64::encode(&by_delegatee.ed25519);
        link.sig_child_mldsa65 = b64::encode(&by_delegatee.mldsa65);
        link.log_leaf = b64::encode(&chain::hop_leaf(&link).map_err(err("hop leaf"))?);
        links.push(link);
    }
    if matches!(check, Check::HopDelegatorSig | Check::HopDelegateeSig) {
        // The signer agreed to this hop ending earlier. The hop that is shown ends later, under one half of the
        // signature for the earlier one.
        let j = below(rng, hops as u64) as usize;
        let mut agreed = links[j].clone();
        agreed.exp -= between(rng, 1, DAY);
        let msg = chain::hop_signing_bytes(&agreed).map_err(err("hop bytes"))?;
        let by_delegator = check == Check::HopDelegatorSig;
        let signer = &party_keys[if by_delegator { j } else { j + 1 }];
        let other = signer.sign(&msg).map_err(err("hop signature"))?;
        let ed = chance(rng, 1, 2);
        let half = if ed {
            b64::encode(&other.ed25519)
        } else {
            b64::encode(&other.mldsa65)
        };
        match (by_delegator, ed) {
            (true, true) => links[j].sig_ed25519 = half,
            (true, false) => links[j].sig_mldsa65 = half,
            (false, true) => links[j].sig_child_ed25519 = half,
            (false, false) => links[j].sig_child_mldsa65 = half,
        }
        form = format!(
            "hop {} of {hops}, the {} half",
            j + 1,
            if ed { "Ed25519" } else { "ML-DSA" }
        );
    }
    // A hop that is not in the log: another entry sits where it would be.
    let mut unlogged: Option<(usize, [u8; 32])> = None;
    if check == Check::HopUnlogged {
        let j = below(rng, hops as u64) as usize;
        let other = merkle::hash_leaf(&bytes32(rng));
        if chance(rng, 1, 2) {
            links[j].log_leaf = b64::encode(&other);
            form = format!("hop {} of {hops} names another entry's leaf", j + 1);
        } else {
            form = format!("hop {} of {hops} has another entry's proof", j + 1);
        }
        unlogged = Some((j, other));
    }

    // ── the passport body ────────────────────────────────────────────────────────────────────────────────────────
    let holder_ed = b64::encode(&holder.ed25519);
    let holder_ml = b64::encode(&holder.mldsa65);
    let jkt = b64::encode(&Sha256::digest(canonical(
        &json!({ "ed25519": holder_ed, "mldsa65": holder_ml }),
    )?));
    let principal_proof: String = bytes32(rng)[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let list_no = between(rng, 1, 9);
    let other_list_no = (list_no % 9) + 1;
    let status_uri = format!("status://{registrar}/{list_no}");
    let other_status_uri = format!("status://{registrar}/{other_list_no}");
    let idx = below(rng, STATUS_BITS as u64);
    let uri_form_passport = check == Check::StatusUri && chance(rng, 1, 2);
    let named_uri = if uri_form_passport {
        &other_status_uri
    } else {
        &status_uri
    };
    const TIERS: [&str; 4] = ["L1", "L2", "L3", "L4"];
    let mut tier_no = below(rng, 4) as usize;
    let make_body = |caps: &[String], exp: u64, tier: &str| -> Result<Value, String> {
        let mut body = json!({
            "vct": ainra_core::PASSPORT_VCT,
            "iss": iss,
            "sub": sub,
            "nbf": nbf,
            "exp": exp,
            "authority": { "class": "A2", "principal_proof": principal_proof },
            "tier": tier,
            "capabilities": caps,
            "scope_ceiling": ceiling,
            "keys": [ { "ed25519": holder_ed, "mldsa65": holder_ml } ],
            "cnf": { "jkt": jkt },
            "status": { "status_list": { "idx": idx, "uri": named_uri } },
        });
        if !links.is_empty() {
            body["act_chain"] = serde_json::to_value(&links).map_err(err("chain"))?;
        }
        Ok(body)
    };
    // Claims changed after signing: what the registrar signed, and what is shown (and logged) in its place.
    let mut signed_as: Option<(Vec<String>, u64, &str)> = None;
    if check == Check::ClaimsChanged {
        let room: Vec<String> = allowed
            .iter()
            .filter(|c| !caps.contains(c))
            .cloned()
            .collect();
        let mut forms = vec![1u8, 2];
        if !room.is_empty() {
            forms.push(0);
        }
        match pick(rng, &forms) {
            0 => {
                signed_as = Some((caps.clone(), exp, TIERS[tier_no]));
                caps.push(pick(rng, &room));
                caps = in_pool_order(caps);
                form = "one more capability than was signed".into();
            }
            1 => {
                signed_as = Some((
                    caps.clone(),
                    exp - between(rng, DAY, 200 * DAY),
                    TIERS[tier_no],
                ));
                form = "a later end than was signed".into();
            }
            _ => {
                // Any tier a passport can have, so the tier that is shown marks nothing.
                if tier_no == 0 {
                    tier_no = between(rng, 1, 3) as usize;
                }
                let signed_no = below(rng, tier_no as u64) as usize;
                signed_as = Some((caps.clone(), exp, TIERS[signed_no]));
                form = "a higher tier than was signed".into();
            }
        }
    }
    let tier = TIERS[tier_no];
    let body = make_body(&caps, exp, tier)?;
    let own_leaf = merkle::hash_leaf(&canonical(&body)?);

    // ── the log: entries before, the passport, its hops, entries after ──────────────────────────────────────────
    // At least one entry after the passport and its hops: the head that is shown is never the head of the day of
    // issue, so the root the passport names and the root of the checkpoint cannot be held side by side.
    let entries_before = below(rng, 61);
    let entries_after = between(rng, 1, 60);
    let mut leaves: Vec<[u8; 32]> = (0..entries_before)
        .map(|_| merkle::hash_leaf(&bytes32(rng)))
        .collect();
    let stranger = merkle::hash_leaf(&bytes32(rng));
    // Not in the log, or naming another entry: that other entry sits at the passport's place.
    let in_its_place = if matches!(check, Check::LogProof | Check::LogLeaf) {
        stranger
    } else {
        own_leaf
    };
    let index = leaves.len() as u64;
    leaves.push(in_its_place);
    let mut hop_index: Vec<u64> = Vec::new();
    for (j, link) in links.iter().enumerate() {
        let leaf = match unlogged {
            Some((k, other)) if k == j => other,
            _ => chain::hop_leaf(link).map_err(err("hop leaf"))?,
        };
        hop_index.push(leaves.len() as u64);
        leaves.push(leaf);
    }
    let issued_size = leaves.len() as u64;
    // What the passport says of the log on the day it was issued: its leaf, and the root over it and its hops as the
    // passport names them. For an entry that never reached the log this is a tree nobody else has seen.
    let named_leaf = if check == Check::LogLeaf {
        stranger
    } else {
        own_leaf
    };
    let issued_root = |leaf: [u8; 32]| -> Result<[u8; 32], String> {
        let mut t: Vec<[u8; 32]> = leaves[..index as usize].to_vec();
        t.push(leaf);
        for link in &links {
            t.push(b64::decode_array(&link.log_leaf).map_err(err("hop leaf"))?);
        }
        Ok(root_of(&t))
    };
    let own_log = format!("ainra-log/{registrar}");
    let log_ref = |leaf: [u8; 32]| -> Result<Value, String> {
        Ok(json!({
            "leaf": b64::encode(&leaf),
            "root": b64::encode(&issued_root(leaf)?),
            "checkpoint": format!("{own_log}#{issued_size}"),
        }))
    };
    let mut full = body.clone();
    full["log"] = log_ref(named_leaf)?;
    let claims = canonical(&full)?;
    let mut issuer_sig = issuer.sign(&claims).map_err(err("issuer signs"))?;
    if let Some((caps0, exp0, tier0)) = &signed_as {
        let mut signed = make_body(caps0, *exp0, tier0)?;
        let leaf0 = merkle::hash_leaf(&canonical(&signed)?);
        signed["log"] = log_ref(leaf0)?;
        issuer_sig = issuer
            .sign(&canonical(&signed)?)
            .map_err(err("issuer signs"))?;
    }
    if matches!(check, Check::IssuerEd25519 | Check::IssuerMldsa) {
        // The registrar's signature over this passport with another start, one half of it.
        let mut other = full.clone();
        other["nbf"] = json!(nbf - between(rng, 1, DAY));
        let sig = issuer
            .sign(&canonical(&other)?)
            .map_err(err("issuer signs"))?;
        if check == Check::IssuerEd25519 {
            issuer_sig.ed25519 = sig.ed25519;
        } else {
            issuer_sig.mldsa65 = sig.mldsa65;
        }
    }
    for _ in 0..entries_after {
        leaves.push(merkle::hash_leaf(&bytes32(rng)));
    }
    let mut log = merkle::TestLog::new();
    for l in &leaves {
        log.append_hash(*l);
    }
    let size = log.size();
    let root = log.root();
    let proof = log.inclusion_proof(index).ok_or("no proof")?;

    // ── the status list ──────────────────────────────────────────────────────────────────────────────────────────
    let mut bits = vec![false; STATUS_BITS];
    for _ in 0..below(rng, 7) {
        bits[below(rng, STATUS_BITS as u64) as usize] = true;
    }
    let cleared_form = check == Check::StatusChanged && chance(rng, 7, 10);
    bits[idx as usize] = check == Check::Revoked || cleared_form;
    let encode = |bits: &[bool]| -> Result<String, String> {
        Ok(b64::encode(
            &status::StatusList::from_bits(bits.to_vec())
                .encode()
                .map_err(err("status list"))?,
        ))
    };
    let signed_list = encode(&bits)?;
    let mut shown_list = signed_list.clone();
    let mut issued_at = now - below(rng, max_age + 1);
    let mut signed_at = issued_at;
    let mut shown_uri = status_uri.clone();
    match check {
        Check::StatusChanged if cleared_form => {
            bits[idx as usize] = false;
            shown_list = encode(&bits)?;
            form = "the passport is revoked, and its bit was cleared after signing".into();
        }
        Check::StatusChanged => {
            signed_at = now - max_age - between(rng, 3600, 30 * DAY);
            form = "an old list given a new date after signing".into();
        }
        Check::StatusAge => {
            if chance(rng, 3, 10) {
                issued_at = now + between(rng, 1, 3600);
                form = "a list dated after the gate's clock".into();
            } else {
                issued_at = now - max_age - between(rng, 1, 3 * max_age + 3600);
                form = format!("a list older than {class_name} allows");
            }
            signed_at = issued_at;
        }
        Check::StatusUri if uri_form_passport => {
            form = "the passport names another status address than the directory".into();
        }
        Check::StatusUri => {
            shown_uri = other_status_uri.clone();
            form = "a list signed for another status address".into();
        }
        _ => {}
    }
    let publication = |at: u64| -> Result<crypto::HybridSig, String> {
        let msg =
            status::publication_signing_bytes(&shown_uri, STATUS_BITS as u64, at, &signed_list)
                .map_err(err("status bytes"))?;
        status_key
            .sign(msg.as_bytes())
            .map_err(err("status signature"))
    };
    let mut status_sig = publication(signed_at)?;
    if matches!(check, Check::StatusEd25519 | Check::StatusMldsa) {
        // One half of the signature for the publication before this one.
        let earlier = publication(issued_at - between(rng, 1, 3600))?;
        if check == Check::StatusEd25519 {
            status_sig.ed25519 = earlier.ed25519;
        } else {
            status_sig.mldsa65 = earlier.mldsa65;
        }
    }

    // ── the checkpoint, signed by a delegate the log key certified (ADR-002) ────────────────────────────────────
    let mut origin = own_log.clone();
    if check == Check::LogName {
        let (name, what) = match below(rng, 10) {
            0..=3 => (
                format!("ainra-log/registrar-{:02}", other_nos[0]),
                "the log of another registrar",
            ),
            4 | 5 => (
                format!("{own_log}-2"),
                "a second log beside the registrar's",
            ),
            6 | 7 => (format!("{own_log}/2"), "a log under the registrar's"),
            8 => (
                registrar.clone(),
                "the registrar's id without the log prefix",
            ),
            _ => (
                format!("ainra-log2/{registrar}"),
                "a log under another prefix",
            ),
        };
        origin = name;
        form = what.into();
    }
    let cp = checkpoint::Checkpoint {
        origin,
        tree_size: size,
        root,
    };
    let mut life = between(rng, 30 * DAY, CERT_MAX);
    let mut cert_nbf = now - below(rng, life - 3600);
    if check == Check::CertWindow {
        match below(rng, 10) {
            0..=4 => {
                let past = if chance(rng, 3, 20) {
                    0
                } else {
                    between(rng, 0, 20 * DAY)
                };
                cert_nbf = now - past - life;
                form = format!("the certificate ended {past} s before the gate's clock");
            }
            5 | 6 => {
                cert_nbf = now + between(rng, 1, 20 * DAY);
                form = "the certificate has not begun".into();
            }
            _ => {
                life = CERT_MAX + between(rng, DAY, 200 * DAY);
                cert_nbf = now - below(rng, life - 3600);
                form = format!("the certificate runs {} days", life / DAY);
            }
        }
    }
    let scopes: Vec<String> = if check == Check::CertScope {
        vec![
            checkpoint::SCOPE_DELTA.to_string(),
            checkpoint::SCOPE_FRESH_HEAD.to_string(),
        ]
    } else {
        vec![checkpoint::SCOPE_CHECKPOINT.to_string()]
    };
    let mut cert = certificate(
        &log_key,
        delegate.public(),
        scopes.clone(),
        cert_nbf,
        cert_nbf + life,
    )?;
    if check == Check::CertSig {
        // The log key's signature for the delegate before this one, under this delegate's key.
        let earlier = crypto::TestDelegate::generate(rng);
        cert.sig_slh = certificate(
            &log_key,
            earlier.public(),
            scopes,
            cert_nbf,
            cert_nbf + life,
        )?
        .sig_slh;
    }
    let mut cp_sig = cp.sign_delegate(&delegate).map_err(err("checkpoint"))?;
    if check == Check::CheckpointSig {
        // The delegate's signature for the head before this one.
        let earlier = checkpoint::Checkpoint {
            origin: cp.origin.clone(),
            tree_size: size - 1,
            root: log.root_at(size - 1).ok_or("no earlier head")?,
        };
        cp_sig = earlier
            .sign_delegate(&delegate)
            .map_err(err("checkpoint"))?;
    }

    // ── the directory, signed by both roots ─────────────────────────────────────────────────────────────────────
    let last_index = index + hops as u64;
    let cutoff = if check == Check::DirDistrust {
        if hops > 0 && chance(rng, 1, 3) {
            form = "a hop was logged at or after the cutoff".into();
            Some(between(rng, index + 1, last_index))
        } else {
            form = "the passport was logged at or after the cutoff".into();
            Some(below(rng, index + 1))
        }
    } else if slot.later_cutoff {
        Some(between(rng, last_index + 1, size.max(last_index + 1)))
    } else {
        None
    };
    let issuer_pub = issuer.public();
    let status_pub = status_key.public();
    let mut entries: Vec<DirectoryEntry> = Vec::new();
    if check != Check::DirRegistrar {
        entries.push(DirectoryEntry {
            registrar: registrar.clone(),
            issuer_ed25519: b64::encode(&issuer_pub.ed25519),
            issuer_mldsa65: b64::encode(&issuer_pub.mldsa65),
            log_root_slh: b64::encode(&log_key.public()),
            status_ed25519: b64::encode(&status_pub.ed25519),
            status_mldsa65: b64::encode(&status_pub.mldsa65),
            distrust_from_leaf: cutoff,
            distrust_root: None,
            distrust_status: None,
            chains_bound_from_leaf: None,
            status_uri: status_uri.clone(),
        });
    }
    let other_registrars = if check == Check::DirRegistrar {
        between(rng, 1, 2)
    } else {
        u64::from(chance(rng, 2, 5))
    };
    for n in other_nos.iter().take(other_registrars as usize) {
        // Another accredited registrar. Its log key is never used, and any 32 bytes are a key of that form.
        let issuer = crypto::HybridKeypair::generate(rng).public();
        let status = crypto::HybridKeypair::generate(rng).public();
        entries.push(DirectoryEntry {
            registrar: format!("registrar-{n:02}"),
            issuer_ed25519: b64::encode(&issuer.ed25519),
            issuer_mldsa65: b64::encode(&issuer.mldsa65),
            log_root_slh: b64::encode(&bytes32(rng)),
            status_ed25519: b64::encode(&status.ed25519),
            status_mldsa65: b64::encode(&status.mldsa65),
            distrust_from_leaf: None,
            distrust_root: None,
            distrust_status: None,
            chains_bound_from_leaf: None,
            status_uri: format!("status://registrar-{n:02}/{}", between(rng, 1, 9)),
        });
    }
    entries.sort_by(|a, b| a.registrar.cmp(&b.registrar));
    let mut revoked_delegates: Vec<String> = Vec::new();
    if slot.others_revoked || check == Check::DirDelegateRevoked {
        for _ in 0..between(rng, 1, 2) {
            revoked_delegates.push(b64::encode(&bytes32(rng)));
        }
    }
    if check == Check::DirDelegateRevoked {
        // In the place of one of the others, so the list is as long as a list of other delegates would be.
        let at = below(rng, revoked_delegates.len() as u64) as usize;
        revoked_delegates[at] = b64::encode(&cert.fingerprint());
    }
    let mut directory = Directory {
        epoch: between(rng, 1, 60),
        issued_at: now - between(rng, 3600, 200 * DAY),
        entries,
        revoked_delegates,
        sig_root_ed25519: String::new(),
        sig_root_slh: String::new(),
    };
    let msg = directory.signing_bytes().map_err(err("directory bytes"))?;
    directory.sig_root_ed25519 = b64::encode(&root_ed.sign(&msg));
    directory.sig_root_slh = b64::encode(&root_slh.sign(&msg).map_err(err("root signs"))?);
    if matches!(check, Check::DirEd25519 | Check::DirSlh) {
        // One root's signature for the directory after this one.
        let mut next = directory.clone();
        next.epoch += 1;
        let msg = next.signing_bytes().map_err(err("directory bytes"))?;
        if check == Check::DirEd25519 {
            directory.sig_root_ed25519 = b64::encode(&root_ed.sign(&msg));
        } else {
            directory.sig_root_slh = b64::encode(&root_slh.sign(&msg).map_err(err("root signs"))?);
        }
    }

    // ── the case, as a gate reads it ────────────────────────────────────────────────────────────────────────────
    let hop_proofs: Vec<Value> = hop_index
        .iter()
        .map(|&i| {
            let p = log.inclusion_proof(i).unwrap_or_default();
            json!({ "leaf_index": i, "proof": p.iter().map(|h| b64::encode(h)).collect::<Vec<_>>() })
        })
        .collect();
    let bundle = json!({
        "claims": b64::encode(&claims),
        "issuer_sig": { "ed25519": b64::encode(&issuer_sig.ed25519), "mldsa65": b64::encode(&issuer_sig.mldsa65) },
        "now": now,
        "chain_keys": party_keys.iter().map(|k| wire_key(&k.public())).collect::<Vec<_>>(),
        "hop_proofs": hop_proofs,
        "status_list": shown_list,
        "status_len": STATUS_BITS,
        "status_issued_at": issued_at,
        // What the presenter says of the gate's class. A gate does not read it.
        "freshness": pick(rng, &["F1", "F2", "F3"]),
        "checkpoint": { "origin": cp.origin, "size": size, "root": b64::encode(&root) },
        "checkpoint_sig": {
            "mode": "delegate",
            "cert": {
                "delegate_ed25519": b64::encode(&cert.delegate_ed25519),
                "scopes": cert.scopes,
                "nbf": cert.nbf,
                "exp": cert.exp,
                "sig_slh": b64::encode(&cert.sig_slh),
            },
            "sig_ed25519": b64::encode(&cp_sig),
        },
        "leaf_index": index,
        "inclusion_proof": proof.iter().map(|h| b64::encode(h)).collect::<Vec<_>>(),
        "mandate_revocations": [],
        "status_uri": shown_uri,
        "status_sig_ed25519": b64::encode(&status_sig.ed25519),
        "status_sig_mldsa65": b64::encode(&status_sig.mldsa65),
    });
    let case = json!({
        "name": name,
        "roots": { "root_ed25519": b64::encode(&root_ed.public()), "root_slh": b64::encode(&root_slh.public()) },
        "directory": serde_json::to_value(&directory).map_err(err("directory"))?,
        "bundle": bundle,
        "now": now,
        "freshness": class_name,
        "audience": "",
    });

    // The core must give the answer this case was made for, with its reason, or the case is not handed out.
    let want = match check.answer() {
        "valid" => json!({ "verdict": "valid" }),
        "no_gate" => json!({ "verdict": "no_gate" }),
        a => json!({ "verdict": "invalid", "reason": a.trim_start_matches("invalid:") }),
    };
    let got = ainra_adapter::gate_vector_result(&case);
    if got != want {
        return Err(format!(
            "{name} ({}{}{form}): made for {want}, the core answers {got}",
            check.id(),
            if form.is_empty() { "" } else { ", " }
        ));
    }
    Ok(Minted {
        name: name.to_string(),
        line: serde_json::to_string(&case).map_err(err("case"))?,
        check,
        form,
        hops,
        revoked_delegates: !directory.revoked_delegates.is_empty(),
        cutoff: directory
            .entries
            .iter()
            .any(|e| e.distrust_from_leaf.is_some()),
    })
}

// ── the whole challenge ──────────────────────────────────────────────────────────────────────────────────────────

/// Mint a challenge: `per_check` cases for each of [`Check::ASKED`] and `valid` valid ones, in a shuffled order.
pub fn mint(
    out_dir: &str,
    answers_file: &str,
    per_check: usize,
    valid: usize,
    minted_at: u64,
    seed: [u8; 32],
) -> Result<(), String> {
    if per_check < 1 || valid < 4 {
        return Err("a challenge needs at least one case per check and four valid ones".into());
    }
    let mut plan = ChaCha20Rng::from_seed(derive(&seed, "plan", 0));
    let plan = &mut plan;
    let mut slots: Vec<Slot> = Vec::new();

    // The valid cases are what a forged one hides among. Half have no chain, so the ceiling's cases have company;
    // half have one, two hops in every third of those, so the chain checks' cases have company. Half carry revoked
    // delegates that are not theirs, and half a cutoff after them, for the two checks that read those members.
    let plain = valid / 2;
    let two_hops = (valid - plain) / 3;
    let mut hops_of: Vec<usize> = (0..valid)
        .map(|k| {
            if k < plain {
                0
            } else if k < plain + two_hops {
                2
            } else {
                1
            }
        })
        .collect();
    let mut revoked_of: Vec<bool> = (0..valid).map(|k| k % 2 == 0).collect();
    let mut cutoff_of: Vec<bool> = (0..valid).map(|k| k % 2 == 0).collect();
    shuffle(plan, &mut hops_of);
    shuffle(plan, &mut revoked_of);
    shuffle(plan, &mut cutoff_of);
    for ((hops, others_revoked), later_cutoff) in hops_of.into_iter().zip(revoked_of).zip(cutoff_of)
    {
        slots.push(Slot {
            check: Check::Valid,
            hops,
            others_revoked,
            later_cutoff,
        });
    }
    for check in Check::ASKED {
        for _ in 0..per_check {
            let hops = if check.needs_no_chain() {
                0
            } else if check.needs_chain() {
                if chance(plan, 1, 3) {
                    2
                } else {
                    1
                }
            } else {
                match below(plan, 6) {
                    0..=2 => 0,
                    3 | 4 => 1,
                    _ => 2,
                }
            };
            slots.push(Slot {
                check,
                hops,
                others_revoked: chance(plan, 1, 2),
                later_cutoff: check != Check::DirDistrust && chance(plan, 1, 2),
            });
        }
    }
    shuffle(plan, &mut slots);

    let width = slots.len().to_string().len().max(2);
    let names: Vec<String> = (1..=slots.len())
        .map(|n| format!("case-{n:0width$}"))
        .collect();
    let threads = std::env::var("AINRA_CHALLENGE_THREADS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(4)
        .clamp(1, 16);
    let next = AtomicUsize::new(0);
    let done: Mutex<Vec<Option<Result<Minted, String>>>> =
        Mutex::new((0..slots.len()).map(|_| None).collect());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                let k = next.fetch_add(1, Ordering::SeqCst);
                if k >= slots.len() {
                    break;
                }
                let made = build(
                    &names[k],
                    &slots[k],
                    derive(&seed, "case", k as u64),
                    minted_at,
                );
                if let Ok(mut all) = done.lock() {
                    all[k] = Some(made);
                }
            });
        }
    });
    let done = done.into_inner().map_err(err("a case could not be made"))?;
    let mut cases: Vec<Minted> = Vec::new();
    let mut faults: Vec<String> = Vec::new();
    for made in done {
        match made {
            Some(Ok(c)) => cases.push(c),
            Some(Err(e)) => faults.push(e),
            None => faults.push("a case was not made".into()),
        }
    }
    if !faults.is_empty() {
        return Err(faults.join("\n"));
    }

    std::fs::create_dir_all(out_dir).map_err(err("challenge folder"))?;
    for c in &cases {
        std::fs::write(
            format!("{out_dir}/{}.json", c.name),
            format!("{}\n", c.line),
        )
        .map_err(err("case file"))?;
    }
    let answers = json!({
        "kind": "ainra/verifier-challenge-answers/v2",
        "minted_at": minted_at,
        "per_check": per_check,
        "valid": valid,
        "cases": cases.iter().map(|c| json!({
            "name": c.name,
            "check": c.check.id(),
            "answer": c.check.answer(),
            "form": c.form,
            "hops": c.hops,
            "revoked_delegates": c.revoked_delegates,
            "cutoff": c.cutoff,
        })).collect::<Vec<_>>(),
    });
    std::fs::write(
        answers_file,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&answers).map_err(err("answers"))?
        ),
    )
    .map_err(err("answers file"))?;
    println!(
        "{} cases: {} valid, {} for each of {} checks; every one answered by the core as it was made",
        cases.len(),
        valid,
        per_check,
        Check::ASKED.len()
    );
    Ok(())
}

/// The 32 bytes a challenge is made from: 64 hex characters, one line.
pub fn seed_from_hex(line: &str) -> Result<[u8; 32], String> {
    let s = line.trim();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("the seed is 64 hex characters on stdin".into());
    }
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(err("seed"))?;
    }
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_seed_is_64_hex_characters() {
        assert_eq!(seed_from_hex(&"ab".repeat(32)), Ok([0xab; 32]));
        assert_eq!(seed_from_hex(&format!("{}\n", "0".repeat(64))), Ok([0; 32]));
        assert!(seed_from_hex(&"ab".repeat(31)).is_err());
        assert!(seed_from_hex(&"zz".repeat(32)).is_err());
        assert!(seed_from_hex("").is_err());
    }

    #[test]
    fn every_check_has_its_own_name_and_a_frozen_answer() {
        let mut ids: Vec<&str> = Check::ASKED.iter().map(|c| c.id()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), Check::ASKED.len());
        assert!(!Check::ASKED.contains(&Check::Valid));
        for c in Check::ASKED {
            let a = c.answer();
            assert_ne!(a, "valid", "{}", c.id());
            if let Some(reason) = a.strip_prefix("invalid:") {
                let known: Result<ainra_core::Reason, _> = serde_json::from_value(json!(reason));
                assert!(known.is_ok(), "{} names no frozen reason: {reason}", c.id());
            } else {
                assert_eq!(a, "no_gate", "{}", c.id());
            }
        }
    }

    /// One case of every check and four valid ones, from a fixed seed. `mint` asks the core every case and writes
    /// nothing when one is not answered as it was made, so an `Ok` here is each forged case refused for its own reason.
    #[test]
    fn a_challenge_is_minted_and_the_core_answers_every_case_as_it_was_made() {
        let dir = std::env::temp_dir().join(format!("ainra-challenge-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let out = dir.join("cases");
        let answers = dir.join("answers.json");
        let minted = mint(
            out.to_str().unwrap(),
            answers.to_str().unwrap(),
            1,
            4,
            1_800_000_000,
            [7u8; 32],
        );
        assert_eq!(minted, Ok(()));
        let a: Value = serde_json::from_slice(&std::fs::read(&answers).unwrap()).unwrap();
        let cases = a["cases"].as_array().unwrap();
        assert_eq!(cases.len(), Check::ASKED.len() + 4);
        for c in Check::ASKED {
            assert_eq!(
                cases.iter().filter(|x| x["check"] == json!(c.id())).count(),
                1,
                "{}",
                c.id()
            );
        }
        for x in cases {
            let file = out.join(format!("{}.json", x["name"].as_str().unwrap()));
            let text = std::fs::read_to_string(&file).unwrap();
            assert!(
                text.ends_with('\n') && text.matches('\n').count() == 1,
                "one line a case"
            );
            let case: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(case["name"], x["name"]);
            assert!(case.get("expect").is_none() && case.get("description").is_none());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A verifier's challenge (D-147): fresh gate cases whose answers only the minter knows.
//!
//! `ainra-vector-gen --challenge-out DIR --challenge-answers FILE --challenge-time UNIX [--valid N] [--copies N]`
//! reads 64 hex characters on stdin (32 bytes of the caller's randomness), writes `case-NN.json` into DIR and the
//! answers into FILE. `kits/verifier/mint-challenge.mjs` is the caller: it draws the randomness, asks `@ainra/sdk` every
//! case as well, and keeps FILE private.
//!
//! `ainra-vector-gen --challenge-plans N [--valid N] [--copies N]` builds no case. It prints the table of rules and then
//! N plans, one a line, as the minter draws them: what `tools/verifier-challenge-odds.mjs` measures a guess against.
//!
//! A case is a gate vector without its answer (`vectors/v1-gate`, `tools/conformance/CONTRACT.md` kind `gate`): roots, a
//! directory, one bundle, the gate's clock, class and audience. Each case is a network of its own. Every key in it is
//! made here from the caller's randomness and dropped when the case is written, so nothing ties two cases together and
//! nobody can sign a second answer.
//!
//! A forged case breaks ONE rule ([`Rule`]). Everything else in it is what an honest registrar and an honest presenter
//! produce, so a verifier that leaves that one rule out answers `valid`. A wrong signature is always a real signature
//! of the right key over other bytes: it has the form of a good one. A check with several rules has a case for each,
//! and a rule about a time or a position has its case at the edge, one second or one entry past what is allowed.
//!
//! What a case looks like from outside (how many hops its chain has, the gate's class, how far the presenter's clock is
//! from the gate's) is drawn for every case with the same odds, forged or not. A rule that needs a shape (no chain, or
//! two hops, or a class stricter than the laxest, or a clock seconds away) draws among the shapes it can have with
//! those odds. So the shape of a case says nothing about whether it is forged, beyond what the rule itself needs, and
//! a plan with too few valid cases of a needed shape is drawn again ([`floors`]). The first challenge of this kind had
//! fixed numbers of valid cases of each shape, and whoever left one check out could subtract their way to its cases.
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
const YEAR: u64 = 365 * DAY;
const STATUS_BITS: usize = 4096;
const VALIDITY: u64 = ainra_core::consts::PASSPORT_VALIDITY_DEFAULT_SECS;
const CERT_MAX: u64 = ainra_core::consts::DELEGATE_CERT_MAX_SECS;
/// The laxest freshness class, in seconds (F3).
const LAXEST: u64 = 86_400;

/// How many valid cases a challenge has when the caller names no number.
pub const VALID_DEFAULT: usize = 40;
/// The odds of a case's chain, out of eight: no chain, one hop, two hops.
const ODDS_HOPS: [u64; 3] = [3, 1, 4];
/// The odds of the gate's class, out of five: F1, F2, F3. The laxest is the rarest, because the cases that ask whose
/// class counts can only be asked of a gate that runs a stricter one.
const ODDS_CLASS: [u64; 3] = [2, 2, 1];
/// The presenter's clock is years from the gate's in one case of six.
const ODDS_FAR_CLOCK: (u64, u64) = (1, 6);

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

/// One rule a verifier keeps, and the case that breaks it and nothing else. The part of [`Rule::id`] before the stroke
/// names the check the rule belongs to (D-147's table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    Valid,
    Revoked,
    DirEd25519,
    DirSlh,
    RegistrarAbsent,
    RegistrarOtherId,
    DelegateRevoked,
    CutoffAtPassport,
    CutoffBeforePassport,
    CutoffAtLastHop,
    IssuerEd25519,
    IssuerMldsa,
    ClaimsCapability,
    ClaimsEnd,
    SubjectRegistrar,
    SubjectOperator,
    SubjectLineage,
    EarlyByOne,
    Early,
    LateAtEnd,
    Late,
    ClockWindow,
    ClockStatus,
    ClockCert,
    ClassByOne,
    ClassWithin,
    Ceiling,
    DelegatorFirstEd,
    DelegatorSecondMl,
    DelegateeFirstMl,
    DelegateeSecondEd,
    WideningFirstGrant,
    WideningHop,
    WideningPassport,
    ExpiryHop,
    ExpiryPassport,
    Linked,
    EndsOtherVersion,
    EndsOtherName,
    HopLeafFirst,
    HopProofSecond,
    StatusEd25519,
    StatusMldsa,
    StatusCleared,
    StatusRedated,
    StatusFuture,
    StatusTooOld,
    UriPassport,
    UriList,
    LogProof,
    LogLeaf,
    CheckpointSig,
    CertSig,
    CertEnded,
    CertNotBegun,
    CertTooLong,
    CertScope,
    LogOtherRegistrar,
    LogLongerName,
    LogOtherPrefix,
}

/// What a rule needs of the passport's chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hops {
    Any,
    /// The ceiling, and the cutoff at the passport itself, can only be asked alone of a passport without a chain: with
    /// one, a rule of the chain refuses the same passport.
    None,
    /// Every rule about a chain is asked of a passport with two hops. The first hop and the last are then two hops,
    /// so a rule about one of them is not kept by accident through the other.
    Two,
}

/// Every forged or revoked case of a challenge: the rule and how many cases ask it. A check with one rule has two
/// cases, so a guess has to name two. A check with several rules has a case for each. Where the valid cases of the
/// needed shape are few (no chain), a rule has a case more.
pub const PLAN: &[(Rule, usize)] = &[
    (Rule::Revoked, 2),
    (Rule::DirEd25519, 2),
    (Rule::DirSlh, 2),
    (Rule::RegistrarAbsent, 1),
    (Rule::RegistrarOtherId, 2),
    (Rule::DelegateRevoked, 2),
    (Rule::CutoffAtPassport, 2),
    (Rule::CutoffBeforePassport, 1),
    (Rule::CutoffAtLastHop, 1),
    (Rule::IssuerEd25519, 2),
    (Rule::IssuerMldsa, 2),
    (Rule::ClaimsCapability, 1),
    (Rule::ClaimsEnd, 1),
    (Rule::SubjectRegistrar, 1),
    (Rule::SubjectOperator, 1),
    (Rule::SubjectLineage, 1),
    (Rule::EarlyByOne, 1),
    (Rule::Early, 1),
    (Rule::LateAtEnd, 1),
    (Rule::Late, 1),
    (Rule::ClockWindow, 1),
    (Rule::ClockStatus, 1),
    (Rule::ClockCert, 1),
    (Rule::ClassByOne, 1),
    (Rule::ClassWithin, 1),
    (Rule::Ceiling, 3),
    (Rule::DelegatorFirstEd, 1),
    (Rule::DelegatorSecondMl, 1),
    (Rule::DelegateeFirstMl, 1),
    (Rule::DelegateeSecondEd, 1),
    (Rule::WideningFirstGrant, 1),
    (Rule::WideningHop, 1),
    (Rule::WideningPassport, 1),
    (Rule::ExpiryHop, 1),
    (Rule::ExpiryPassport, 1),
    (Rule::Linked, 2),
    (Rule::EndsOtherVersion, 1),
    (Rule::EndsOtherName, 1),
    (Rule::HopLeafFirst, 1),
    (Rule::HopProofSecond, 1),
    (Rule::StatusEd25519, 2),
    (Rule::StatusMldsa, 2),
    (Rule::StatusCleared, 1),
    (Rule::StatusRedated, 1),
    (Rule::StatusFuture, 1),
    (Rule::StatusTooOld, 1),
    (Rule::UriPassport, 1),
    (Rule::UriList, 1),
    (Rule::LogProof, 2),
    (Rule::LogLeaf, 2),
    (Rule::CheckpointSig, 2),
    (Rule::CertSig, 2),
    (Rule::CertEnded, 1),
    (Rule::CertNotBegun, 1),
    (Rule::CertTooLong, 1),
    (Rule::CertScope, 2),
    (Rule::LogOtherRegistrar, 1),
    (Rule::LogLongerName, 1),
    (Rule::LogOtherPrefix, 1),
];

impl Rule {
    /// The rule's name: its check, then a stroke and the rule where the check has more than one.
    pub fn id(self) -> &'static str {
        match self {
            Rule::Valid => "valid",
            Rule::Revoked => "revoked",
            Rule::DirEd25519 => "dir-ed25519",
            Rule::DirSlh => "dir-slh",
            Rule::RegistrarAbsent => "plain/registrar-absent",
            Rule::RegistrarOtherId => "dir-registrar",
            Rule::DelegateRevoked => "dir-delegate-revoked",
            Rule::CutoffAtPassport => "dir-distrust/passport-at-the-cutoff",
            Rule::CutoffBeforePassport => "dir-distrust/all-past-the-cutoff",
            Rule::CutoffAtLastHop => "dir-distrust/last-hop-at-the-cutoff",
            Rule::IssuerEd25519 => "issuer-ed25519",
            Rule::IssuerMldsa => "issuer-mldsa",
            Rule::ClaimsCapability => "plain/claims-capability-added",
            Rule::ClaimsEnd => "plain/claims-end-moved",
            Rule::SubjectRegistrar => "subject-issuer/registrar",
            Rule::SubjectOperator => "subject-issuer/operator",
            Rule::SubjectLineage => "subject-issuer/lineage",
            Rule::EarlyByOne => "window-early/one-second",
            Rule::Early => "window-early/days",
            Rule::LateAtEnd => "window-late/at-the-end",
            Rule::Late => "window-late/days",
            Rule::ClockWindow => "presenter-clock/window",
            Rule::ClockStatus => "presenter-clock/status-list",
            Rule::ClockCert => "presenter-clock/certificate",
            Rule::ClassByOne => "presenter-class/one-second",
            Rule::ClassWithin => "presenter-class/within-the-presenters",
            Rule::Ceiling => "ceiling",
            Rule::DelegatorFirstEd => "hop-delegator-sig/hop-1-ed25519",
            Rule::DelegatorSecondMl => "hop-delegator-sig/hop-2-mldsa",
            Rule::DelegateeFirstMl => "hop-delegatee-sig/hop-1-mldsa",
            Rule::DelegateeSecondEd => "hop-delegatee-sig/hop-2-ed25519",
            Rule::WideningFirstGrant => "chain-widening/first-grant",
            Rule::WideningHop => "chain-widening/second-hop",
            Rule::WideningPassport => "chain-widening/passport",
            Rule::ExpiryHop => "chain-expiry/second-hop",
            Rule::ExpiryPassport => "chain-expiry/passport",
            Rule::Linked => "chain-linked",
            Rule::EndsOtherVersion => "chain-ends/another-version",
            Rule::EndsOtherName => "chain-ends/another-name",
            Rule::HopLeafFirst => "hop-unlogged/hop-1-leaf",
            Rule::HopProofSecond => "hop-unlogged/hop-2-proof",
            Rule::StatusEd25519 => "status-ed25519",
            Rule::StatusMldsa => "status-mldsa",
            Rule::StatusCleared => "plain/status-bit-cleared",
            Rule::StatusRedated => "plain/status-redated",
            Rule::StatusFuture => "status-age/from-the-future",
            Rule::StatusTooOld => "status-age/too-old",
            Rule::UriPassport => "status-uri/passport",
            Rule::UriList => "status-uri/list",
            Rule::LogProof => "log-proof",
            Rule::LogLeaf => "log-leaf",
            Rule::CheckpointSig => "checkpoint-sig",
            Rule::CertSig => "cert-sig",
            Rule::CertEnded => "cert-window/ended",
            Rule::CertNotBegun => "cert-window/not-begun",
            Rule::CertTooLong => "cert-window/over-92-days",
            Rule::CertScope => "cert-scope",
            Rule::LogOtherRegistrar => "log-name/another-registrar",
            Rule::LogLongerName => "log-name/longer",
            Rule::LogOtherPrefix => "log-name/another-prefix",
        }
    }

    /// The check the rule belongs to. `plain` is no check of its own. Its cases are the forgeries somebody tries first:
    /// claims or a status list changed after signing, where the check of either half of the signature refuses them, and
    /// a passport of a registrar the directory does not name, where no key is left to check anything with. No verifier
    /// lets them in that the checks beside them refuse, so they are asked and not counted.
    pub fn check(self) -> &'static str {
        let id = self.id();
        id.split('/').next().unwrap_or(id)
    }

    /// Whether the rule's check is one of the checks a challenge counts.
    pub fn counted(self) -> bool {
        !matches!(self.check(), "valid" | "plain")
    }

    /// What a verifier that keeps this rule answers: `valid`, `no_gate`, or `invalid:` and the frozen reason. The
    /// window case of the presenter's clock has two (the passport ended, or has not begun, between the two clocks):
    /// [`build`] says which.
    pub fn answer(self) -> &'static str {
        match self {
            Rule::Valid => "valid",
            Rule::Revoked => "invalid:revoked",
            Rule::DirEd25519 | Rule::DirSlh => "no_gate",
            Rule::RegistrarAbsent | Rule::RegistrarOtherId => "invalid:unknown_registrar",
            Rule::CutoffAtPassport | Rule::CutoffBeforePassport | Rule::CutoffAtLastHop => {
                "invalid:registrar_distrusted"
            }
            Rule::IssuerEd25519
            | Rule::IssuerMldsa
            | Rule::ClaimsCapability
            | Rule::ClaimsEnd
            | Rule::DelegatorFirstEd
            | Rule::DelegatorSecondMl
            | Rule::DelegateeFirstMl
            | Rule::DelegateeSecondEd => "invalid:sig_invalid",
            Rule::SubjectRegistrar | Rule::SubjectOperator | Rule::SubjectLineage => {
                "invalid:name_malformed"
            }
            Rule::EarlyByOne | Rule::Early => "invalid:not_yet_valid",
            Rule::LateAtEnd | Rule::Late | Rule::ClockWindow => "invalid:expired",
            Rule::Ceiling => "invalid:ceiling_exceeded",
            Rule::WideningFirstGrant | Rule::WideningHop | Rule::WideningPassport => {
                "invalid:chain_widening"
            }
            Rule::ExpiryHop | Rule::ExpiryPassport => "invalid:chain_expired",
            Rule::Linked | Rule::EndsOtherVersion | Rule::EndsOtherName => {
                "invalid:schema_violation"
            }
            Rule::HopLeafFirst | Rule::HopProofSecond | Rule::LogProof | Rule::LogLeaf => {
                "invalid:not_logged"
            }
            Rule::StatusEd25519
            | Rule::StatusMldsa
            | Rule::StatusCleared
            | Rule::StatusRedated
            | Rule::StatusFuture
            | Rule::StatusTooOld
            | Rule::UriPassport
            | Rule::UriList
            | Rule::ClockStatus
            | Rule::ClassByOne
            | Rule::ClassWithin => "invalid:stale_status",
            Rule::DelegateRevoked
            | Rule::CheckpointSig
            | Rule::CertSig
            | Rule::CertEnded
            | Rule::CertNotBegun
            | Rule::CertTooLong
            | Rule::CertScope
            | Rule::ClockCert
            | Rule::LogOtherRegistrar
            | Rule::LogLongerName
            | Rule::LogOtherPrefix => "invalid:checkpoint_invalid",
        }
    }

    fn hops(self) -> Hops {
        match self {
            Rule::Ceiling | Rule::CutoffAtPassport => Hops::None,
            Rule::CutoffBeforePassport
            | Rule::CutoffAtLastHop
            | Rule::DelegatorFirstEd
            | Rule::DelegatorSecondMl
            | Rule::DelegateeFirstMl
            | Rule::DelegateeSecondEd
            | Rule::WideningFirstGrant
            | Rule::WideningHop
            | Rule::WideningPassport
            | Rule::ExpiryHop
            | Rule::ExpiryPassport
            | Rule::Linked
            | Rule::EndsOtherVersion
            | Rule::EndsOtherName
            | Rule::HopLeafFirst
            | Rule::HopProofSecond => Hops::Two,
            _ => Hops::Any,
        }
    }

    /// The presenter always says the laxest class, so a gate that runs it has no case that asks whose class counts.
    fn needs_a_stricter_class(self) -> bool {
        matches!(self, Rule::ClassByOne | Rule::ClassWithin)
    }

    /// Something ends or begins between the two clocks, so they are seconds apart.
    fn needs_a_near_clock(self) -> bool {
        matches!(
            self,
            Rule::ClockWindow | Rule::ClockStatus | Rule::ClockCert
        )
    }
}

/// What the plan fixes of a case before its own randomness is drawn: what can be seen of it from outside.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    rule: Rule,
    hops: usize,
    /// The gate's freshness class: 0, 1, 2 for F1, F2, F3.
    class: usize,
    /// The presenter's clock is years from the gate's.
    far: bool,
}

struct Minted {
    name: String,
    line: String,
    rule: Rule,
    answer: String,
    form: String,
    variant: &'static str,
    hops: usize,
    class: &'static str,
    far: bool,
    /// Whether a gate would let the passport in that took the presenter's word for the time, or for the class.
    by_presenter_clock: bool,
    by_presenter_class: bool,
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
/// The members of `all` that are not in `taken`.
fn without(all: &[String], taken: &[String]) -> Vec<String> {
    all.iter().filter(|c| !taken.contains(c)).cloned().collect()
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
/// What the core answers for a case, as an answer: `valid`, `no_gate`, `invalid:<reason>`.
fn core_says(case: &Value) -> String {
    let r = ainra_adapter::gate_vector_result(case);
    match r["verdict"].as_str() {
        Some("invalid") => format!("invalid:{}", r["reason"].as_str().unwrap_or("")),
        Some(v) => v.to_string(),
        None => "unreadable".into(),
    }
}

// ── one case ─────────────────────────────────────────────────────────────────────────────────────────────────────

fn build(name: &str, slot: &Slot, seed: [u8; 32], minted_at: u64) -> Result<Minted, String> {
    let mut rng = ChaCha20Rng::from_seed(seed);
    let rng = &mut rng;
    let rule = slot.rule;
    let hops = slot.hops;
    let mut form = String::new();
    let mut answer = rule.answer();
    // Which way a case of `presenter-clock` goes: what ended, or what begins, between the two clocks.
    let mut variant = "";

    // The gate's own clock and freshness class. Both are the verifier's, and a case states them.
    let now = minted_at - below(rng, 400 * DAY);
    let (class, class_name) = [
        (status::Freshness::F1, "F1"),
        (status::Freshness::F2, "F2"),
        (status::Freshness::F3, "F3"),
    ][slot.class];
    let max_age = class.max_age_secs();

    // The presenter's clock, as the bundle states it. A gate does not read it (vector g26): it is never the gate's own,
    // two to four seconds off in most cases and years off in some. Where nothing is wrong, both clocks give one answer
    // when they are seconds apart. The cases of `presenter-clock` are those where they do not: something ends or
    // begins between the two clocks, two seconds or more from the gate's, so that no rule about one second reaches it.
    let gap = between(rng, 2, 4);
    let behind = chance(rng, 1, 2);
    let presenter_now = if slot.far {
        match below(rng, 4) {
            0 => 0,
            1 => now - between(rng, 2 * YEAR, 6 * YEAR),
            _ => now + between(rng, 2 * YEAR, 6 * YEAR),
        }
    } else if behind {
        now - gap
    } else {
        now + gap
    };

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
    // Four other registrars: three that the directory may accredit beside this one, and one that only names use.
    let mut other_nos: Vec<u64> = Vec::new();
    while other_nos.len() < 4 {
        let n = between(rng, 1, 99);
        if n != reg_no && !other_nos.contains(&n) {
            other_nos.push(n);
        }
    }
    let operator_word = pick(rng, OPERATORS);
    let operator = format!("{operator_word}-{}", word(rng, 3));
    let lineage_word = pick(rng, LINEAGES);
    let lineage = format!("{lineage_word}-{}", word(rng, 2));
    let (major, minor, patch) = (below(rng, 6), below(rng, 13), below(rng, 31));
    let iss = format!("did:ainra:{registrar}:{operator}:{lineage}");
    // The subject stands in the namespace of the issuer that signed it (D-104). Three cases put it elsewhere, in one
    // part each, and the registrar's real key signs that passport.
    let namespace = match rule {
        Rule::SubjectRegistrar => {
            form = "the subject stands under another registrar than the issuer".into();
            format!("registrar-{:02}:{operator}:{lineage}", other_nos[3])
        }
        Rule::SubjectOperator => {
            form = "the subject stands under another operator than the issuer".into();
            let other: Vec<&str> = OPERATORS
                .iter()
                .copied()
                .filter(|o| *o != operator_word)
                .collect();
            format!(
                "{registrar}:{}-{}:{lineage}",
                pick(rng, &other),
                word(rng, 3)
            )
        }
        Rule::SubjectLineage => {
            form = "the subject is of another lineage than the issuer".into();
            let other: Vec<&str> = LINEAGES
                .iter()
                .copied()
                .filter(|l| *l != lineage_word)
                .collect();
            format!(
                "{registrar}:{operator}:{}-{}",
                pick(rng, &other),
                word(rng, 2)
            )
        }
        _ => format!("{registrar}:{operator}:{lineage}"),
    };
    let sub = format!("ainra:{namespace}@{major}.{minor}.{patch}");
    let party = |rng: &mut ChaCha20Rng| {
        format!(
            "ainra:{registrar}:{operator}:{}-{}@{}.{}.0",
            pick(rng, ROLES),
            word(rng, 3),
            between(rng, 1, 4),
            below(rng, 10)
        )
    };
    let mut parties: Vec<String> = (0..hops).map(|_| party(rng)).collect();
    parties.push(sub.clone());
    let stray = party(rng);

    // What the lineage may ever do, what each hop grants, what the passport holds. Each is inside the one before, and
    // the first grant and the passport each leave something out, so there is always something to widen by.
    let pool: Vec<String> = CAPABILITIES.iter().map(|c| c.to_string()).collect();
    let ceiling_size = between(rng, 3, 6) as usize;
    let ceiling = some_of(rng, &pool, ceiling_size);
    let outside = without(&pool, &ceiling);
    let mut grants: Vec<Vec<String>> = Vec::new();
    if hops >= 1 {
        let k = between(rng, 2, ceiling.len() as u64 - 1) as usize;
        grants.push(some_of(rng, &ceiling, k));
    }
    if hops == 2 {
        let k = between(rng, 2, grants[0].len() as u64) as usize;
        let narrower = some_of(rng, &grants[0], k);
        grants.push(narrower);
    }
    let allowed: Vec<String> = grants.last().cloned().unwrap_or_else(|| ceiling.clone());
    let k = between(rng, 1, allowed.len() as u64 - 1) as usize;
    let mut caps = some_of(rng, &allowed, k);
    // A case that asks about what may be done has one capability in the place of another, where it does not belong.
    // Nothing is added, so no list is longer than the same list of a valid case, and counting tells nothing.
    let swap = |rng: &mut ChaCha20Rng, list: &mut Vec<String>, keep: &[String], with: &[String]| {
        let out: Vec<String> = without(list, keep);
        let gone = pick(rng, &out);
        let come = pick(rng, with);
        for c in list.iter_mut() {
            if *c == gone {
                *c = come.clone();
            }
        }
        (gone, come)
    };
    match rule {
        Rule::Ceiling => {
            swap(rng, &mut caps, &[], &outside);
            form = "a capability outside the scope ceiling".into();
        }
        Rule::WideningFirstGrant => {
            // One capability of the first grant that the passport does not hold. Where the second hop passes it on,
            // it passes the other one on in its place, so the second hop still grants nothing the first does not.
            let (gone, come) = swap(rng, &mut grants[0], &caps, &outside);
            for g in grants.iter_mut().skip(1) {
                for c in g.iter_mut() {
                    if *c == gone {
                        *c = come.clone();
                    }
                }
            }
            form = "the first grant holds a capability outside the scope ceiling".into();
        }
        Rule::WideningHop => {
            let room = without(&ceiling, &grants[0]);
            swap(rng, &mut grants[1], &caps, &room);
            form = "the second hop grants a capability the first does not".into();
        }
        Rule::WideningPassport => {
            let room = without(&ceiling, &allowed);
            swap(rng, &mut caps, &[], &room);
            form = "the passport holds a capability the last grant does not".into();
        }
        _ => {}
    }
    caps = in_pool_order(caps);
    for g in grants.iter_mut() {
        *g = in_pool_order(g.clone());
    }

    // The passport's window, and each hop's end at or after the end of what hangs below it.
    let mut nbf = now - between(rng, 60, 300 * DAY);
    let mut exp = nbf + VALIDITY;
    match rule {
        Rule::EarlyByOne => {
            nbf = now + 1;
            exp = nbf + VALIDITY;
            form = "the gate's clock is 1 s before the passport begins".into();
        }
        Rule::Early => {
            let ahead = between(rng, 5, 30 * DAY);
            nbf = now + ahead;
            exp = nbf + VALIDITY;
            form = format!("the gate's clock is {ahead} s before the passport begins");
        }
        Rule::LateAtEnd => {
            exp = now;
            nbf = exp - VALIDITY;
            form = "the gate's clock is at the passport's end, to the second".into();
        }
        Rule::Late => {
            let past = between(rng, 4, 30 * DAY);
            exp = now - past;
            nbf = exp - VALIDITY;
            form = format!("the gate's clock is {past} s past the passport's end");
        }
        Rule::ClockWindow if behind => {
            exp = now - between(rng, 1, gap - 1);
            nbf = exp - VALIDITY;
            variant = "ended";
            form = "the passport ended between the presenter's clock and the gate's".into();
        }
        Rule::ClockWindow => {
            nbf = now + between(rng, 2, gap);
            exp = nbf + VALIDITY;
            answer = "invalid:not_yet_valid";
            variant = "begins";
            form = "the passport begins between the gate's clock and the presenter's".into();
        }
        _ => {}
    }
    let mut hop_exp: Vec<u64> = vec![0; hops];
    for j in (0..hops).rev() {
        let below_it = if j + 1 == hops { exp } else { hop_exp[j + 1] };
        hop_exp[j] = below_it + between(rng, 0, 60 * DAY);
    }
    match rule {
        Rule::ExpiryHop => {
            hop_exp[1] = hop_exp[0] + 1;
            form = "the second hop ends 1 s after the first".into();
        }
        Rule::ExpiryPassport => {
            hop_exp[hops - 1] = exp - 1;
            if hops == 2 {
                hop_exp[0] = hop_exp[1] + between(rng, 0, 60 * DAY);
            }
            form = "the passport ends 1 s after its last hop".into();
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
        let mut from = parties[j].clone();
        let mut to = parties[j + 1].clone();
        // The chain links up, hop to hop, and ends at this passport. The parties sign what is shown, so only the
        // names say that a hop hangs on nothing.
        if rule == Rule::Linked && j == 1 {
            from = stray.clone();
            form = "the second hop starts from a party the first hop does not end at".into();
        }
        if j + 1 == hops {
            match rule {
                Rule::EndsOtherVersion => {
                    to = format!("ainra:{namespace}@{major}.{minor}.{}", patch + 1);
                    form = "the chain ends at another version of this lineage".into();
                }
                Rule::EndsOtherName => {
                    to = stray.clone();
                    form = "the chain ends at another party than this passport".into();
                }
                _ => {}
            }
        }
        let mut link = ActLink {
            from,
            to,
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
    // One half of one signature on one hop. The four cases cross hop, signer and half, so a verifier that leaves out
    // the delegators, the delegatees, one algorithm, the first hop or the last gets two of them wrong.
    let hop_fault = match rule {
        Rule::DelegatorFirstEd => Some((0, true, true)),
        Rule::DelegatorSecondMl => Some((1, true, false)),
        Rule::DelegateeFirstMl => Some((0, false, false)),
        Rule::DelegateeSecondEd => Some((1, false, true)),
        _ => None,
    };
    if let Some((j, by_delegator, ed)) = hop_fault {
        // The signer agreed to this hop ending earlier. The hop that is shown ends later, under one half of the
        // signature for the earlier one.
        let mut agreed = links[j].clone();
        agreed.exp -= between(rng, 1, DAY);
        let msg = chain::hop_signing_bytes(&agreed).map_err(err("hop bytes"))?;
        let signer = &party_keys[if by_delegator { j } else { j + 1 }];
        let other = signer.sign(&msg).map_err(err("hop signature"))?;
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
            "hop {} of 2, the {} half of the {}'s signature is for an earlier end",
            j + 1,
            if ed { "Ed25519" } else { "ML-DSA" },
            if by_delegator {
                "delegator"
            } else {
                "delegatee"
            }
        );
    }
    // A hop that is not in the log: another entry sits where it would be.
    let mut unlogged: Option<(usize, [u8; 32])> = None;
    match rule {
        Rule::HopLeafFirst => {
            let other = merkle::hash_leaf(&bytes32(rng));
            links[0].log_leaf = b64::encode(&other);
            unlogged = Some((0, other));
            form = "hop 1 of 2 names another entry's leaf, and that entry is in the log".into();
        }
        Rule::HopProofSecond => {
            unlogged = Some((1, merkle::hash_leaf(&bytes32(rng))));
            form = "hop 2 of 2 names its own leaf, and another entry is in the log at its place"
                .into();
        }
        _ => {}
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
    // A status address names no registrar: it is a string that passport, list and directory have to share.
    let status_host = word(rng, 6);
    let list_no = between(rng, 1, 9);
    let status_uri = format!("status://{status_host}/{list_no}");
    let other_status_uri = format!("status://{status_host}/{}", (list_no % 9) + 1);
    let idx = below(rng, STATUS_BITS as u64);
    let named_uri = if rule == Rule::UriPassport {
        &other_status_uri
    } else {
        &status_uri
    };
    let tier = pick(rng, &["L1", "L2", "L3", "L4"]);
    let make_body = |caps: &[String], exp: u64| -> Result<Value, String> {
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
    // Claims changed after signing: what the registrar signed, and what is shown (and logged) in its place. Both
    // halves of its signature are for the other bytes, so either half's check refuses the passport.
    let signed_as: Option<(Vec<String>, u64)> = match rule {
        Rule::ClaimsCapability => {
            // What is shown is a passport like any other. What the registrar signed held one capability fewer.
            let mut fewer = caps.clone();
            fewer.remove(below(rng, fewer.len() as u64) as usize);
            form = "one more capability than the registrar signed".into();
            Some((fewer, exp))
        }
        Rule::ClaimsEnd => {
            form = "a later end than the registrar signed".into();
            Some((caps.clone(), exp - between(rng, DAY, 200 * DAY)))
        }
        _ => None,
    };
    let body = make_body(&caps, exp)?;
    let own_leaf = merkle::hash_leaf(&canonical(&body)?);

    // ── the log: entries before, the passport, its hops, entries after ──────────────────────────────────────────
    // At least one entry before and one after: the passport is never the first entry, and the head that is shown is
    // never the head of the day of issue, so the root the passport names and the root of the checkpoint cannot be
    // held side by side.
    let entries_before = between(rng, 1, 60);
    let entries_after = between(rng, 1, 60);
    let mut leaves: Vec<[u8; 32]> = (0..entries_before)
        .map(|_| merkle::hash_leaf(&bytes32(rng)))
        .collect();
    let stranger = merkle::hash_leaf(&bytes32(rng));
    // Not in the log, or naming another entry: that other entry sits at the passport's place.
    let in_its_place = if matches!(rule, Rule::LogProof | Rule::LogLeaf) {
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
    let named_leaf = if rule == Rule::LogLeaf {
        stranger
    } else {
        own_leaf
    };
    match rule {
        Rule::LogProof => {
            form = "the passport names its own leaf, and another entry is in the log at its place"
                .into();
        }
        Rule::LogLeaf => {
            form = "the passport names another entry's leaf, and that entry is in the log".into();
        }
        _ => {}
    }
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
    if let Some((caps0, exp0)) = &signed_as {
        let mut signed = make_body(caps0, *exp0)?;
        let leaf0 = merkle::hash_leaf(&canonical(&signed)?);
        signed["log"] = log_ref(leaf0)?;
        issuer_sig = issuer
            .sign(&canonical(&signed)?)
            .map_err(err("issuer signs"))?;
    }
    if matches!(rule, Rule::IssuerEd25519 | Rule::IssuerMldsa) {
        // The registrar's signature over this passport with another start, one half of it.
        let mut other = full.clone();
        other["nbf"] = json!(nbf - between(rng, 1, DAY));
        let sig = issuer
            .sign(&canonical(&other)?)
            .map_err(err("issuer signs"))?;
        if rule == Rule::IssuerEd25519 {
            issuer_sig.ed25519 = sig.ed25519;
        } else {
            issuer_sig.mldsa65 = sig.mldsa65;
        }
        form = "one half of the registrar's signature is for another start".into();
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
    bits[idx as usize] = matches!(rule, Rule::Revoked | Rule::StatusCleared);
    let encode = |bits: &[bool]| -> Result<String, String> {
        Ok(b64::encode(
            &status::StatusList::from_bits(bits.to_vec())
                .encode()
                .map_err(err("status list"))?,
        ))
    };
    let signed_list = encode(&bits)?;
    let mut shown_list = signed_list.clone();
    // Fresh at either clock when they are seconds apart.
    let mut issued_at = now - between(rng, 4, max_age - 4);
    let mut signed_at = issued_at;
    let mut shown_uri = status_uri.clone();
    match rule {
        Rule::StatusCleared => {
            bits[idx as usize] = false;
            shown_list = encode(&bits)?;
            form = "the passport is revoked, and its bit was cleared after signing".into();
        }
        Rule::StatusRedated => {
            signed_at = now - max_age - between(rng, 3600, 30 * DAY);
            form = "an old list given a new date after signing".into();
        }
        Rule::StatusFuture => {
            issued_at = now + 1;
            signed_at = issued_at;
            form = "a list dated 1 s after the gate's clock".into();
        }
        Rule::StatusTooOld => {
            let age = between(rng, LAXEST + 1, 3 * LAXEST);
            issued_at = now - age;
            signed_at = issued_at;
            form = format!("a list {age} s old, which no class allows");
        }
        Rule::ClassByOne => {
            issued_at = now - max_age - 1;
            signed_at = issued_at;
            form = format!("a list 1 s older than {class_name} allows; the presenter says F3");
        }
        Rule::ClassWithin => {
            let age = between(rng, max_age + 2, LAXEST);
            issued_at = now - age;
            signed_at = issued_at;
            form =
                format!("a list {age} s old: too old for {class_name}, and the presenter says F3");
        }
        Rule::ClockStatus if behind => {
            issued_at = now - max_age - between(rng, 2, gap);
            signed_at = issued_at;
            variant = "aged-out";
            form = "the list aged out between the presenter's clock and the gate's".into();
        }
        Rule::ClockStatus => {
            issued_at = now + between(rng, 2, gap);
            signed_at = issued_at;
            variant = "from-the-future";
            form = "the list is dated between the gate's clock and the presenter's".into();
        }
        Rule::UriPassport => {
            form = "the passport names another status address than the directory".into();
        }
        Rule::UriList => {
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
    if matches!(rule, Rule::StatusEd25519 | Rule::StatusMldsa) {
        // One half of the signature for the publication before this one.
        let earlier = publication(issued_at - between(rng, 1, 3600))?;
        if rule == Rule::StatusEd25519 {
            status_sig.ed25519 = earlier.ed25519;
        } else {
            status_sig.mldsa65 = earlier.mldsa65;
        }
        form = "one half of the list's signature is for the publication before".into();
    }

    // ── the checkpoint, signed by a delegate the log key certified (ADR-002) ────────────────────────────────────
    let mut origin = own_log.clone();
    match rule {
        Rule::LogOtherRegistrar => {
            origin = format!("ainra-log/registrar-{:02}", other_nos[3]);
            form = "the log of another registrar".into();
        }
        Rule::LogLongerName if chance(rng, 1, 2) => {
            origin = format!("{own_log}-2");
            form = "a second log beside the registrar's: its name with two characters more".into();
        }
        Rule::LogLongerName => {
            origin = format!("{own_log}/2");
            form = "a log under the registrar's: its name with two characters more".into();
        }
        Rule::LogOtherPrefix if chance(rng, 1, 2) => {
            origin = format!("ainra-log2/{registrar}");
            form = "a log under another prefix, ending in the registrar's id".into();
        }
        Rule::LogOtherPrefix => {
            origin = registrar.clone();
            form = "the registrar's id without the log prefix".into();
        }
        _ => {}
    }
    let cp = checkpoint::Checkpoint {
        origin,
        tree_size: size,
        root,
    };
    // Valid at either clock when they are seconds apart.
    let mut life = between(rng, 30 * DAY, CERT_MAX);
    let mut cert_nbf = now - between(rng, 60, life - 3600);
    match rule {
        Rule::CertEnded => {
            cert_nbf = now - life;
            form = "the certificate ends at the gate's clock, to the second".into();
        }
        Rule::CertNotBegun => {
            cert_nbf = now + 1;
            form = "the certificate begins 1 s after the gate's clock".into();
        }
        Rule::CertTooLong => {
            life = CERT_MAX + 1;
            cert_nbf = now - between(rng, 60, life - 3600);
            form = "the certificate runs 92 days and 1 s".into();
        }
        Rule::ClockCert if behind => {
            cert_nbf = now - between(rng, 1, gap - 1) - life;
            variant = "ended";
            form = "the certificate ended between the presenter's clock and the gate's".into();
        }
        Rule::ClockCert => {
            cert_nbf = now + between(rng, 2, gap);
            variant = "begins";
            form = "the certificate begins between the gate's clock and the presenter's".into();
        }
        _ => {}
    }
    let scopes: Vec<String> = if rule == Rule::CertScope {
        form = "the certificate allows another thing than signing checkpoints".into();
        vec![pick(
            rng,
            &[checkpoint::SCOPE_DELTA, checkpoint::SCOPE_FRESH_HEAD],
        )
        .to_string()]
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
    if rule == Rule::CertSig {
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
        form = "the log key's signature is for the delegate before this one".into();
    }
    let mut cp_sig = cp.sign_delegate(&delegate).map_err(err("checkpoint"))?;
    if rule == Rule::CheckpointSig {
        // The delegate's signature for the head before this one.
        let earlier = checkpoint::Checkpoint {
            origin: cp.origin.clone(),
            tree_size: size - 1,
            root: log.root_at(size - 1).ok_or("no earlier head")?,
        };
        cp_sig = earlier
            .sign_delegate(&delegate)
            .map_err(err("checkpoint"))?;
        form = "the delegate's signature is for the head before this one".into();
    }

    // ── the directory, signed by both roots ─────────────────────────────────────────────────────────────────────
    // Every directory distrusts the registrar from some entry on. In a valid case that entry comes after the
    // passport and its hops, and the passport stands (D-044).
    let last_index = index + hops as u64;
    let cutoff = match rule {
        Rule::CutoffAtPassport => {
            form = "the passport is the first entry at the cutoff".into();
            index
        }
        Rule::CutoffBeforePassport => {
            form = "the passport and its hops were logged after the cutoff".into();
            below(rng, index)
        }
        Rule::CutoffAtLastHop => {
            form =
                "hop 2 of 2 is the first entry at the cutoff; the passport and hop 1 are before it"
                    .into();
            last_index
        }
        _ => between(rng, last_index + 1, size),
    };
    let issuer_pub = issuer.public();
    let status_pub = status_key.public();
    let mut entries: Vec<DirectoryEntry> = Vec::new();
    // Every directory accredits one, two or three registrars, whatever the case asks.
    let others = if rule == Rule::RegistrarAbsent {
        form = "the directory accredits other registrars, and not this one".into();
        between(rng, 1, 3) as usize
    } else {
        // The entry of the registrar. In one kind of case its keys stand there under another registrar's id: an
        // accredited registrar signed a passport in a name that is not its own.
        let id = if rule == Rule::RegistrarOtherId {
            form =
                "the keys that signed stand in the directory under another registrar's id".into();
            format!("registrar-{:02}", other_nos[0])
        } else {
            registrar.clone()
        };
        entries.push(DirectoryEntry {
            registrar: id,
            issuer_ed25519: b64::encode(&issuer_pub.ed25519),
            issuer_mldsa65: b64::encode(&issuer_pub.mldsa65),
            log_root_slh: b64::encode(&log_key.public()),
            status_ed25519: b64::encode(&status_pub.ed25519),
            status_mldsa65: b64::encode(&status_pub.mldsa65),
            distrust_from_leaf: Some(cutoff),
            distrust_root: None,
            distrust_status: None,
            chains_bound_from_leaf: None,
            status_uri: status_uri.clone(),
        });
        below(rng, 3) as usize
    };
    let first_other = usize::from(rule == Rule::RegistrarOtherId);
    for n in other_nos.iter().skip(first_other).take(others) {
        // Another accredited registrar, with a cutoff of its own. Its log key is never used, and any 32 bytes are a
        // key of that form.
        let issuer = crypto::HybridKeypair::generate(rng).public();
        let status = crypto::HybridKeypair::generate(rng).public();
        entries.push(DirectoryEntry {
            registrar: format!("registrar-{n:02}"),
            issuer_ed25519: b64::encode(&issuer.ed25519),
            issuer_mldsa65: b64::encode(&issuer.mldsa65),
            log_root_slh: b64::encode(&bytes32(rng)),
            status_ed25519: b64::encode(&status.ed25519),
            status_mldsa65: b64::encode(&status.mldsa65),
            distrust_from_leaf: Some(between(rng, 1, 122)),
            distrust_root: None,
            distrust_status: None,
            chains_bound_from_leaf: None,
            status_uri: format!("status://{}/{}", word(rng, 6), between(rng, 1, 9)),
        });
    }
    entries.sort_by(|a, b| a.registrar.cmp(&b.registrar));
    // Every directory revokes one or two delegates. In a valid case they are other delegates than this one.
    let mut revoked_delegates: Vec<String> = (0..between(rng, 1, 2))
        .map(|_| b64::encode(&bytes32(rng)))
        .collect();
    if rule == Rule::DelegateRevoked {
        // In the place of one of the others, so the list is as long as a list of other delegates would be.
        let at = below(rng, revoked_delegates.len() as u64) as usize;
        revoked_delegates[at] = b64::encode(&cert.fingerprint());
        form = "the directory revokes the delegate that signed the checkpoint".into();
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
    if matches!(rule, Rule::DirEd25519 | Rule::DirSlh) {
        // One root's signature for the directory after this one.
        let mut next = directory.clone();
        next.epoch += 1;
        let msg = next.signing_bytes().map_err(err("directory bytes"))?;
        if rule == Rule::DirEd25519 {
            directory.sig_root_ed25519 = b64::encode(&root_ed.sign(&msg));
        } else {
            directory.sig_root_slh = b64::encode(&root_slh.sign(&msg).map_err(err("root signs"))?);
        }
        form = "one root's signature is for the directory after this one".into();
    }
    if rule == Rule::Revoked {
        form = "the passport's bit is set in a list the registrar signed".into();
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
        // The presenter's clock, and what the presenter says of the gate's class. A gate reads neither.
        "now": presenter_now,
        "chain_keys": party_keys.iter().map(|k| wire_key(&k.public())).collect::<Vec<_>>(),
        "hop_proofs": hop_proofs,
        "status_list": shown_list,
        "status_len": STATUS_BITS,
        "status_issued_at": issued_at,
        "freshness": "F3",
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
    let what = format!(
        "{name} ({}{}{form})",
        rule.id(),
        if form.is_empty() { "" } else { ", " }
    );
    let got = core_says(&case);
    if got != answer {
        return Err(format!("{what}: made for {answer}, the core answers {got}"));
    }
    // What a gate would answer that took the presenter's word: for the time, and for the class. The answer key holds
    // both, and the controls hold a verifier that does so to them. A valid case must come out valid under both when
    // the clocks are seconds apart, and the cases that ask whose word counts must come out valid under the
    // presenter's, or they would ask nothing.
    let mut at_clock = case.clone();
    at_clock["now"] = json!(presenter_now);
    let by_presenter_clock = core_says(&at_clock) == "valid";
    let mut at_class = case.clone();
    at_class["freshness"] = json!("F3");
    let by_presenter_class = core_says(&at_class) == "valid";
    let want_by_clock = match rule {
        Rule::Valid => Some(!slot.far),
        _ if rule.needs_a_near_clock() => Some(true),
        _ => None,
    };
    if want_by_clock.is_some_and(|w| w != by_presenter_clock) {
        return Err(format!("{what}: at the presenter's clock the core lets it in: {by_presenter_clock}, and the case was made for the opposite"));
    }
    if (rule == Rule::Valid || rule.needs_a_stricter_class()) && !by_presenter_class {
        return Err(format!(
            "{what}: under the presenter's class the core refuses it, and the case was made to be let in there"
        ));
    }
    Ok(Minted {
        name: name.to_string(),
        line: serde_json::to_string(&case).map_err(err("case"))?,
        rule,
        answer: answer.to_string(),
        form,
        variant,
        hops,
        class: class_name,
        far: slot.far,
        by_presenter_clock,
        by_presenter_class,
    })
}

// ── the plan ─────────────────────────────────────────────────────────────────────────────────────────────────────

/// The fewest valid cases without a chain, and with two hops, that a plan may have: a fifth and three tenths of the
/// valid cases, which is 8 and 12 of 40. A forged case that needs such a shape hides among them, and a plan below a
/// floor is drawn again as a whole. More rules need two hops than need no chain, and each of them has one case, so
/// that floor is the higher one. With the odds above about one plan in a hundred is drawn again, so a plan that
/// stands at a floor, where the floor itself says something, is rare.
pub fn floors(valid: usize) -> (usize, usize) {
    (valid / 5, valid * 3 / 10)
}

fn draw_shape(rng: &mut ChaCha20Rng, rule: Rule) -> Slot {
    // Each draw is the common one, kept to the shapes the rule can have.
    let hops = match rule.hops() {
        Hops::None => 0,
        Hops::Two => 2,
        Hops::Any => {
            let at = below(rng, ODDS_HOPS.iter().sum());
            if at < ODDS_HOPS[0] {
                0
            } else if at < ODDS_HOPS[0] + ODDS_HOPS[1] {
                1
            } else {
                2
            }
        }
    };
    let strict = ODDS_CLASS[0] + ODDS_CLASS[1];
    let at = below(
        rng,
        if rule.needs_a_stricter_class() {
            strict
        } else {
            strict + ODDS_CLASS[2]
        },
    );
    let class = if at < ODDS_CLASS[0] {
        0
    } else if at < strict {
        1
    } else {
        2
    };
    let far = !rule.needs_a_near_clock() && chance(rng, ODDS_FAR_CLOCK.0, ODDS_FAR_CLOCK.1);
    Slot {
        rule,
        hops,
        class,
        far,
    }
}

/// The cases of one challenge before any is built: `valid` valid ones, then `copies` times the table, in the table's
/// order. Also how many plans were drawn and dropped before this one.
fn plan(seed: &[u8; 32], table: &[(Rule, usize)], valid: usize, copies: usize) -> (Vec<Slot>, u64) {
    let (no_chain, two_hops) = floors(valid);
    let mut dropped = 0u64;
    loop {
        let mut rng = ChaCha20Rng::from_seed(derive(seed, "plan", dropped));
        let rng = &mut rng;
        let mut slots: Vec<Slot> = (0..valid).map(|_| draw_shape(rng, Rule::Valid)).collect();
        for (rule, n) in table {
            for _ in 0..n * copies {
                slots.push(draw_shape(rng, *rule));
            }
        }
        let has = |h: usize| slots[..valid].iter().filter(|s| s.hops == h).count();
        if has(0) >= no_chain && has(2) >= two_hops {
            return (slots, dropped);
        }
        dropped += 1;
    }
}

/// The table and the odds, for the answer key and for whoever measures a guess.
fn table_json(table: &[(Rule, usize)], valid: usize, copies: usize) -> Value {
    let (no_chain, two_hops) = floors(valid);
    json!({
        "valid": valid,
        "copies": copies,
        "odds": {
            "hops": ODDS_HOPS,
            "class": ODDS_CLASS,
            "far_clock": [ODDS_FAR_CLOCK.0, ODDS_FAR_CLOCK.1],
        },
        "floors": { "no_chain": no_chain, "two_hops": two_hops },
        "rules": table.iter().map(|(rule, n)| json!({
            "rule": rule.id(),
            "check": rule.check(),
            "counted": rule.counted(),
            "cases": n * copies,
            "hops": match rule.hops() { Hops::Any => "any", Hops::None => "none", Hops::Two => "two" },
            "class": if rule.needs_a_stricter_class() { "not-F3" } else { "any" },
            "clock": if rule.needs_a_near_clock() { "near" } else { "any" },
        })).collect::<Vec<_>>(),
    })
}

/// Print the table, then `count` plans as the minter draws them, one a line: for every case one character, the valid
/// cases first and then the table's cases in its order, and after a blank the number of plans dropped before it. The
/// character is hops + 3 (class F3) + 6 (far clock), written in base 12.
pub fn print_plans(
    count: usize,
    valid: usize,
    copies: usize,
    seed: [u8; 32],
) -> Result<(), String> {
    use std::io::Write;
    if valid < 4 || copies < 1 {
        return Err("a challenge needs four valid cases and one copy of the table".into());
    }
    let out = std::io::stdout();
    let mut out = std::io::BufWriter::new(out.lock());
    writeln!(out, "{}", table_json(PLAN, valid, copies)).map_err(err("stdout"))?;
    for i in 0..count {
        let (slots, dropped) = plan(&derive(&seed, "plans", i as u64), PLAN, valid, copies);
        let line: String = slots
            .iter()
            .map(|s| {
                let cell = s.hops + if s.class == 2 { 3 } else { 0 } + if s.far { 6 } else { 0 };
                char::from_digit(cell as u32, 12).unwrap_or('?')
            })
            .collect();
        writeln!(out, "{line} {dropped}").map_err(err("stdout"))?;
    }
    out.flush().map_err(err("stdout"))
}

// ── the whole challenge ──────────────────────────────────────────────────────────────────────────────────────────

/// Mint a challenge: `valid` valid cases and `copies` times [`PLAN`], in a shuffled order.
pub fn mint(
    out_dir: &str,
    answers_file: &str,
    valid: usize,
    copies: usize,
    minted_at: u64,
    seed: [u8; 32],
) -> Result<(), String> {
    mint_from(PLAN, out_dir, answers_file, valid, copies, minted_at, seed)
}

fn mint_from(
    table: &[(Rule, usize)],
    out_dir: &str,
    answers_file: &str,
    valid: usize,
    copies: usize,
    minted_at: u64,
    seed: [u8; 32],
) -> Result<(), String> {
    if valid < 4 || copies < 1 {
        return Err("a challenge needs four valid cases and one copy of the table".into());
    }
    let (mut slots, dropped) = plan(&seed, table, valid, copies);
    shuffle(
        &mut ChaCha20Rng::from_seed(derive(&seed, "order", 0)),
        &mut slots,
    );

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
    let mut plan_json = table_json(table, valid, copies);
    plan_json["plans_dropped"] = json!(dropped);
    let answers = json!({
        "kind": "ainra/verifier-challenge-answers/v2",
        "minted_at": minted_at,
        "plan": plan_json,
        "cases": cases.iter().map(|c| json!({
            "name": c.name,
            "check": c.rule.check(),
            "rule": c.rule.id(),
            "answer": c.answer,
            "form": c.form,
            "variant": c.variant,
            "hops": c.hops,
            "class": c.class,
            "far_clock": c.far,
            "by_presenter_clock": c.by_presenter_clock,
            "by_presenter_class": c.by_presenter_class,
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
    let mut checks: Vec<&str> = table
        .iter()
        .filter(|(r, _)| r.counted())
        .map(|(r, _)| r.check())
        .collect();
    checks.sort_unstable();
    checks.dedup();
    println!(
        "{} cases: {} valid and {} that break one of {} rules of {} checks; every one answered by the core as it was made",
        cases.len(),
        valid,
        cases.len() - valid,
        table.len(),
        checks.len()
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
    fn every_rule_has_its_own_name_and_a_frozen_answer() {
        let mut ids: Vec<&str> = PLAN.iter().map(|(r, _)| r.id()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), PLAN.len(), "a rule stands twice in the table");
        assert!(!PLAN.iter().any(|(r, _)| *r == Rule::Valid));
        let mut checks: Vec<&str> = PLAN
            .iter()
            .filter(|(r, _)| r.counted())
            .map(|(r, _)| r.check())
            .collect();
        checks.sort_unstable();
        checks.dedup();
        assert_eq!(checks.len(), 32);
        for check in checks {
            let cases: usize = PLAN
                .iter()
                .filter(|(r, _)| r.check() == check)
                .map(|(_, n)| n)
                .sum();
            assert!(
                cases >= 2,
                "{check} has one case: a guess names it too easily"
            );
        }
        assert_eq!(PLAN.iter().map(|(_, n)| n).sum::<usize>(), 77);
        for (r, n) in PLAN {
            assert!(*n >= 1);
            let a = r.answer();
            assert_ne!(a, "valid", "{}", r.id());
            if let Some(reason) = a.strip_prefix("invalid:") {
                let known: Result<ainra_core::Reason, _> = serde_json::from_value(json!(reason));
                assert!(known.is_ok(), "{} names no frozen reason: {reason}", r.id());
            } else {
                assert_eq!(a, "no_gate", "{}", r.id());
            }
        }
    }

    /// A plan is what the table says, every rule has a shape it can have, and no plan is below the floors.
    #[test]
    fn a_plan_keeps_the_table_the_shapes_and_the_floors() {
        let (no_chain, two_hops) = floors(VALID_DEFAULT);
        assert_eq!((no_chain, two_hops), (8, 12));
        let mut dropped_plans = 0;
        for i in 0..400u64 {
            let (slots, dropped) = plan(&derive(&[3u8; 32], "test", i), PLAN, VALID_DEFAULT, 1);
            dropped_plans += dropped;
            assert_eq!(slots.len(), VALID_DEFAULT + 77);
            let valid = &slots[..VALID_DEFAULT];
            assert!(valid.iter().all(|s| s.rule == Rule::Valid));
            assert!(valid.iter().filter(|s| s.hops == 0).count() >= no_chain);
            assert!(valid.iter().filter(|s| s.hops == 2).count() >= two_hops);
            let mut at = VALID_DEFAULT;
            for (rule, n) in PLAN {
                for s in &slots[at..at + n] {
                    assert_eq!(s.rule, *rule);
                    match rule.hops() {
                        Hops::None => assert_eq!(s.hops, 0),
                        Hops::Two => assert_eq!(s.hops, 2),
                        Hops::Any => assert!(s.hops <= 2),
                    }
                    assert!(!(rule.needs_a_stricter_class() && s.class == 2));
                    assert!(!(rule.needs_a_near_clock() && s.far));
                }
                at += n;
            }
        }
        // Few plans are dropped: the floors cut the thin end and leave the rest as it was drawn.
        assert!(
            dropped_plans < 16,
            "{dropped_plans} of 400 plans were dropped"
        );
    }

    /// One case of every rule and four valid ones, from a fixed seed. `mint` asks the core every case and writes
    /// nothing when one is not answered as it was made, so an `Ok` here is each forged case refused for its own reason.
    #[test]
    fn a_challenge_is_minted_and_the_core_answers_every_case_as_it_was_made() {
        let dir = std::env::temp_dir().join(format!("ainra-challenge-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let out = dir.join("cases");
        let answers = dir.join("answers.json");
        let once: Vec<(Rule, usize)> = PLAN.iter().map(|(r, _)| (*r, 1)).collect();
        let minted = mint_from(
            &once,
            out.to_str().unwrap(),
            answers.to_str().unwrap(),
            4,
            1,
            1_800_000_000,
            [7u8; 32],
        );
        assert_eq!(minted, Ok(()));
        let a: Value = serde_json::from_slice(&std::fs::read(&answers).unwrap()).unwrap();
        let cases = a["cases"].as_array().unwrap();
        assert_eq!(cases.len(), PLAN.len() + 4);
        for (r, _) in PLAN {
            assert_eq!(
                cases.iter().filter(|x| x["rule"] == json!(r.id())).count(),
                1,
                "{}",
                r.id()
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
            // The presenter's clock is never the gate's, and the presenter's class is the laxest in every case.
            assert_ne!(case["bundle"]["now"], case["now"]);
            assert_eq!(case["bundle"]["freshness"], json!("F3"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

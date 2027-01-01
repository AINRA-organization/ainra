// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Conformance-vector generator + replay checker.
//!
//! `ainra-vector-gen --out DIR --min N` writes ≥N CC0 conformance vectors to DIR. Each vector is a REAL signed
//! credential presentation plus the expected [`Verdict`] — no mocked crypto, no invented outcomes (brief §0). The
//! corpus covers a VALID credential (many parameter variants) and every closed [`Reason`], so any implementation
//! (this core, the TS SDK, the P0 CLI) can be checked against the exact same bytes (property P-5 / the diff-harness).
//!
//! `ainra-vector-gen --check DIR` reloads every vector, reconstructs the presentation, runs [`verify`], and asserts
//! the produced verdict equals the recorded one. This is the generator holding ITSELF honest: a drift between the
//! signed bytes and the recorded verdict fails the build.
//!
//! Determinism: keys come from a seeded ChaCha CSPRNG (seed = fixed constant ⊕ index). No wall-clock, no OS entropy,
//! so `make vectors` is byte-reproducible. The seeds are public and labeled TEST — never production keys.

use std::collections::BTreeMap;
use std::path::Path;

mod challenge;
mod rsa_sign;
mod rsa_test_keys;

// L5: every bytes → core-types conversion moved to ainra-adapter. This binary keeps only binary concerns
// (argv, file I/O, printing) and calls the ONE decode path for everything else.
use ainra_adapter::*;
use ainra_core::passport::ActLink;
use ainra_core::verdict::{Reason, Verdict};
use ainra_core::{b64, canon, chain, checkpoint, crypto, merkle, status, verify};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde_json::{json, Value};

// ── Credential construction (issuer side, full control incl. secret keys) ──────────────────────────────────────

/// A delegation hop to bake into `act_chain`.
struct HopSpec {
    from: String,
    to: String,
    granted: Vec<String>,
    exp: u64,
}

struct CredParams {
    seed: u64,
    registrar: String,
    operator: String,
    lineage: String,
    version: String,
    nbf: u64,
    exp: u64,
    capabilities: Vec<String>,
    scope_ceiling: Vec<String>,
    status_idx: u64,
    status_len: usize,
    status_revoked: bool,
    /// ADR-019: a REAL hybrid control key in `keys[0]`, baked into the body BEFORE it is canonicalised and
    /// logged. It cannot go through `build_mut`'s `mutate` hook — that runs after the leaf is computed (it exists
    /// for tamper tests), so a key planted there would not be the key that was logged, and every instance vector
    /// would fail at step 9 with `not_logged`. Which is exactly what happened on the first attempt.
    control_key: Option<crypto::HybridPublic>,
    chain: Vec<HopSpec>,
    /// Operative mandate path (id, parent) baked into the signed body. Empty = no mandate gate.
    mandates: Vec<(String, Option<String>)>,
    /// Sign the checkpoint via the ADR-002 delegate (root-certified Ed25519) instead of the root directly.
    delegate_checkpoint: bool,
    /// Override the delegate cert window `[0, exp]` (properly signed). Used to build a GENUINELY-expired cert so the
    /// expiry branch of `verify_sig_mode` actually fires (not a signature mismatch). `None` = the default long window.
    delegate_cert_exp: Option<u64>,
    /// ADR-017 renewal: the leaf of the generation this passport supersedes, baked into the signed body as
    /// `prev_leaf`. `None` = a first-generation passport, which is what every vector was until M31.
    prev_leaf: Option<[u8; 32]>,
    /// D-145: what the checkpoint calls its log, signed by the registrar's own log key whatever it says. `None` = the
    /// registrar's own log, `ainra-log/<registrar>`, which is what every vector was until then.
    log_name: Option<String>,
}

/// Everything needed to emit a wire vector AND to run verify locally.
struct Built {
    claims: Vec<u8>,
    issuer_pub: crypto::HybridPublic,
    issuer_sig: crypto::HybridSig,
    root_pub: Vec<u8>,
    registrar: String,
    cp: checkpoint::Checkpoint,
    cp_sig: WireCheckpointSig,
    proof: Vec<[u8; 32]>,
    leaf_index: u64,
    status_list: status::StatusList,
    status_len: usize,
    /// Chain PARTIES (hops + 1): [delegator_0, delegatee_0, …, subject]. Empty for a root-issued passport.
    chain_keys: Vec<crypto::HybridPublic>,
    /// Per-hop inclusion evidence, hop-aligned.
    hop_proofs: Vec<(u64, Vec<[u8; 32]>)>,
    nbf: u64,
    exp: u64,
}

/// Sign a checkpoint in root mode, or (if `delegate`) via a root-certified ADR-002 delegate valid over [nbf, exp].
fn checkpoint_sig(
    cp: &checkpoint::Checkpoint,
    root: &crypto::TestRootSlh,
    rng: &mut ChaCha20Rng,
    delegate: bool,
    cert_exp: Option<u64>,
) -> WireCheckpointSig {
    if !delegate {
        return WireCheckpointSig {
            mode: "root".into(),
            slh: Some(b64::encode(&cp.sign_test_root(root).expect("cp sig"))),
            cert: None,
            sig_ed25519: None,
        };
    }
    let del = crypto::TestDelegate::generate(rng);
    // Default window covers any verify `now` (0 .. 92 days), lifetime exactly at the ADR-002 cap; `cert_exp`
    // overrides it (properly SIGNED over the shorter window) to build a genuinely-expired cert.
    let cert = checkpoint::DelegateCert::issue_test_root(
        root,
        del.public(),
        vec![checkpoint::SCOPE_CHECKPOINT.to_string()],
        0,
        cert_exp.unwrap_or(checkpoint::DELEGATE_CERT_MAX_SECS),
    )
    .expect("delegate cert");
    WireCheckpointSig {
        mode: "delegate".into(),
        slh: None,
        cert: Some(WireDelegateCert {
            delegate_ed25519: b64::encode(&cert.delegate_ed25519),
            scopes: cert.scopes.clone(),
            nbf: cert.nbf,
            exp: cert.exp,
            sig_slh: b64::encode(&cert.sig_slh),
        }),
        sig_ed25519: Some(b64::encode(&cp.sign_delegate(&del).expect("delegate sign"))),
    }
}

/// D-145: `logged` (a presentation, a link, or a receipt for a decision log's head) with its checkpoint called `name`, and
/// signed as that by the registrar's own log key. Everything else in it stays as it was.
fn under_log_name(
    logged: &Value,
    name: &str,
    log_key: &crypto::TestRootSlh,
    rng: &mut ChaCha20Rng,
) -> Value {
    let mut v = logged.clone();
    let cp = checkpoint::Checkpoint {
        origin: name.to_string(),
        tree_size: v["checkpoint"]["size"].as_u64().expect("size"),
        root: b64::decode_array(v["checkpoint"]["root"].as_str().expect("root")).expect("32 bytes"),
    };
    v["checkpoint"]["origin"] = json!(name);
    v["checkpoint_sig"] = serde_json::to_value(checkpoint_sig(&cp, log_key, rng, true, None))
        .expect("ser checkpoint signature");
    v
}

fn build(p: &CredParams) -> Built {
    build_mut(p, |_| {})
}

const B64URL_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// A non-canonical-encoding transform (D-029 canonical-encoding sweep vectors).
type NcFn = fn(&str) -> String;

/// Turn a CANONICAL 32-byte (43-char) base64url string into a NON-canonical one with nonzero trailing bits: the
/// last char of a 43-char string has value ≡ 0 mod 4 (its 2 excess bits are zero), so `+1` keeps the same 4 data
/// bits but sets a trailing bit — still a valid alphabet char, but base64ct (and the SDK round-trip) reject it.
fn nc_trailing_bits(s: &str) -> String {
    let mut b = s.as_bytes().to_vec();
    let last = *b.last().expect("non-empty");
    let idx = B64URL_ALPHABET
        .iter()
        .position(|&c| c == last)
        .expect("alphabet char");
    assert_eq!(
        idx % 4,
        0,
        "expected a 32-byte canonical last char (value ≡ 0 mod 4)"
    );
    *b.last_mut().unwrap() = B64URL_ALPHABET[idx + 1];
    String::from_utf8(b).unwrap()
}
/// Embed whitespace (base64ct rejects it; Node's lenient decoder would strip it).
fn nc_whitespace(s: &str) -> String {
    format!("{} {}", &s[..4], &s[4..])
}
/// Add base64 padding (both implementations decode UNPADDED base64url; `=` is rejected).
fn nc_padding(s: &str) -> String {
    format!("{s}=")
}

/// D-029 non-canonical-encoding vectors: build a credential exactly like [`build`], but apply `mutate` to the full
/// claim body **before it is signed**, so a field carrying a non-canonical base64url encoding is genuinely part of
/// the issuer-signed credential (a mutate-after-sign would just fail the issuer signature at step 4, never reaching
/// the field's own decode). The issuer signature is valid; only the field's ENCODING is non-canonical, so core
/// rejects it at that field's decode (base64ct) and the SDK must reject identically via the one strict gateway.
fn build_mut(p: &CredParams, mutate: impl FnOnce(&mut Value)) -> Built {
    let mut rng = ChaCha20Rng::seed_from_u64(0x4149_4E52_4100_0000 ^ p.seed); // "AINRA" ⊕ seed
    let issuer = crypto::HybridKeypair::generate(&mut rng);
    let root = crypto::TestRootSlh::generate(&mut rng);

    // One keypair per chain PARTY (hops + 1): party[i] delegates hop i, party[i+1] counter-signs (D-012).
    let n_parties = if p.chain.is_empty() {
        0
    } else {
        p.chain.len() + 1
    };
    let party_keys: Vec<crypto::HybridKeypair> = (0..n_parties)
        .map(|_| crypto::HybridKeypair::generate(&mut rng))
        .collect();

    // Build + DUAL-sign each hop, computing its log_leaf.
    let mut act_chain: Vec<ActLink> = Vec::new();
    for (i, hop) in p.chain.iter().enumerate() {
        let mut link = ActLink {
            from: hop.from.clone(),
            to: hop.to.clone(),
            granted: hop.granted.clone(),
            exp: hop.exp,
            sig_ed25519: String::new(),
            sig_mldsa65: String::new(),
            sig_child_ed25519: String::new(),
            sig_child_mldsa65: String::new(),
            log_leaf: String::new(),
        };
        let msg = chain::hop_signing_bytes(&link).expect("hop signing bytes");
        let ps = party_keys[i].sign(&msg).expect("delegator sign");
        link.sig_ed25519 = b64::encode(&ps.ed25519);
        link.sig_mldsa65 = b64::encode(&ps.mldsa65);
        let cs = party_keys[i + 1].sign(&msg).expect("delegatee sign");
        link.sig_child_ed25519 = b64::encode(&cs.ed25519);
        link.sig_child_mldsa65 = b64::encode(&cs.mldsa65);
        link.log_leaf = b64::encode(&chain::hop_leaf(&link).expect("hop leaf"));
        act_chain.push(link);
    }

    // Pre-log credential body (no `log` object).
    let mut body = json!({
        "vct": ainra_core::PASSPORT_VCT,
        "iss": format!("did:ainra:{}:{}:{}", p.registrar, p.operator, p.lineage),
        "sub": format!("ainra:{}:{}:{}@{}", p.registrar, p.operator, p.lineage, p.version),
        "nbf": p.nbf,
        "exp": p.exp,
        "authority": { "class": "A2", "principal_proof": "deadbeef" },
        "tier": "L1",
        "capabilities": p.capabilities.clone(),
        "scope_ceiling": p.scope_ceiling.clone(),
        "keys": [ match &p.control_key {
            Some(k) => json!({ "ed25519": b64::encode(&k.ed25519), "mldsa65": b64::encode(&k.mldsa65) }),
            None => json!({ "ed25519": "AAAA", "mldsa65": "BBBB" }),
        } ],
        "cnf": { "jkt": "thumb" },
        "status": { "status_list": { "idx": p.status_idx, "uri": format!("status://{}/1", p.registrar) } },
        "act_chain": serde_json::to_value(&act_chain).expect("act_chain")
    });
    if let Some(pl) = &p.prev_leaf {
        // ADR-017 continuity. Emitted ONLY when set: adding a null here would change the canonical bytes of every
        // pre-existing vector and break `make repro` for no gain — the same discipline the wire `instance` field
        // follows.
        body["prev_leaf"] = json!(b64::encode(pl));
    }
    if !p.mandates.is_empty() {
        let arr: Vec<Value> = p
            .mandates
            .iter()
            .map(|(id, parent)| json!({ "id": id, "parent": parent }))
            .collect();
        body["mandates"] = Value::Array(arr); // authenticated by the issuer signature below
    }
    let body_bytes = canon::canonicalize(&body).expect("canon body").into_bytes();
    let leaf = merkle::hash_leaf(&body_bytes);

    // ONE log commits the credential body AND every hop leaf, under one signed checkpoint.
    let mut log = merkle::TestLog::new();
    for k in 0..3u8 {
        log.append(&[k]);
    }
    let leaf_index = log.append(&body_bytes);
    let hop_indices: Vec<u64> = act_chain
        .iter()
        .map(|h| log.append(&chain::hop_signing_bytes(h).expect("hop bytes")))
        .collect();
    let cp = checkpoint::Checkpoint {
        origin: p
            .log_name
            .clone()
            .unwrap_or_else(|| format!("ainra-log/{}", p.registrar)),
        tree_size: log.size(),
        root: log.root(),
    };
    let cp_sig = checkpoint_sig(
        &cp,
        &root,
        &mut rng,
        p.delegate_checkpoint,
        p.delegate_cert_exp,
    );
    let proof = log.inclusion_proof(leaf_index).expect("proof");
    let hop_proofs: Vec<(u64, Vec<[u8; 32]>)> = hop_indices
        .iter()
        .map(|&i| (i, log.inclusion_proof(i).expect("hop proof")))
        .collect();

    // Attach the log back-reference, apply any non-canonical-field mutation, then sign the full claims.
    let mut full = body;
    full["log"] =
        json!({ "leaf": b64::encode(&leaf), "root": b64::encode(&cp.root), "checkpoint": "cp-1" });
    mutate(&mut full);
    let claims = canon::canonicalize(&full).expect("canon full").into_bytes();
    let issuer_sig = issuer.sign(&claims).expect("sign claims");

    // Status list of `status_len` bits; set the lineage bit iff revoked.
    let mut bits = vec![false; p.status_len];
    if p.status_revoked && (p.status_idx as usize) < bits.len() {
        bits[p.status_idx as usize] = true;
    }
    let status_list = status::StatusList::from_bits(bits);

    Built {
        claims,
        issuer_pub: issuer.public(),
        issuer_sig,
        root_pub: root.public(),
        registrar: p.registrar.clone(),
        cp,
        cp_sig,
        proof,
        leaf_index,
        status_list,
        status_len: p.status_len,
        chain_keys: party_keys.iter().map(|k| k.public()).collect(),
        hop_proofs,
        nbf: p.nbf,
        exp: p.exp,
    }
}

/// ADR-017: one lineage, two generations in ONE log — a first-issuance credential and its REISSUE (fresh
/// overlapping window, new status index, `prev_leaf` = the old body's RFC 6962 leaf). Both share the registrar,
/// the log, and one signed checkpoint, so each is independently verifiable and the continuity link in the new
/// body points at a leaf genuinely committed by the same log. Validity spans: old `[1000, 2000)`, new `[1600, 3200)` —
/// overlap `[1600, 2000)`.
fn build_renewal_pair(seed: u64) -> (Built, Built) {
    let mut rng = ChaCha20Rng::seed_from_u64(0x4149_4E52_4100_0000 ^ seed);
    let issuer = crypto::HybridKeypair::generate(&mut rng);
    let root = crypto::TestRootSlh::generate(&mut rng);
    let registrar = "registrar-01".to_string();

    let mk_body = |idx: u64, nbf: u64, exp: u64, prev: Option<String>| {
        let mut b = json!({
            "vct": ainra_core::PASSPORT_VCT,
            "iss": format!("did:ainra:{registrar}:acme:invoicing"),
            "sub": format!("ainra:{registrar}:acme:invoicing@1.0.0"),
            "nbf": nbf,
            "exp": exp,
            "authority": { "class": "A2", "principal_proof": "deadbeef" },
            "tier": "L1",
            "capabilities": ["read:invoices"],
            "scope_ceiling": ["read:invoices"],
            "keys": [ { "ed25519": "AAAA", "mldsa65": "BBBB" } ],
            "cnf": { "jkt": "thumb" },
            "status": { "status_list": { "idx": idx, "uri": format!("status://{registrar}/1") } },
            "act_chain": json!([])
        });
        if let Some(p) = prev {
            b["prev_leaf"] = json!(p);
        }
        b
    };

    let old_body = mk_body(3, 1_000, 2_000, None);
    let old_bytes = canon::canonicalize(&old_body)
        .expect("canon old")
        .into_bytes();
    let old_leaf = merkle::hash_leaf(&old_bytes);
    let new_body = mk_body(4, 1_600, 3_200, Some(b64::encode(&old_leaf)));
    let new_bytes = canon::canonicalize(&new_body)
        .expect("canon new")
        .into_bytes();
    let new_leaf = merkle::hash_leaf(&new_bytes);

    let mut log = merkle::TestLog::new();
    for k in 0..3u8 {
        log.append(&[k]);
    }
    let old_index = log.append(&old_bytes);
    let new_index = log.append(&new_bytes);
    let cp = checkpoint::Checkpoint {
        origin: format!("ainra-log/{registrar}"),
        tree_size: log.size(),
        root: log.root(),
    };
    let cp_sig = checkpoint_sig(&cp, &root, &mut rng, false, None);
    let status_list = status::StatusList::from_bits(vec![false; 16]);

    let finish = |body: Value, leaf: [u8; 32], index: u64| -> Built {
        let mut full = body;
        full["log"] = json!({ "leaf": b64::encode(&leaf), "root": b64::encode(&cp.root), "checkpoint": "cp-1" });
        let claims = canon::canonicalize(&full).expect("canon full").into_bytes();
        debug_assert_eq!(verify::prelog_leaf(&claims).expect("prelog"), leaf);
        let issuer_sig = issuer.sign(&claims).expect("sign claims");
        let (nbf, exp) = (
            full["nbf"].as_u64().expect("nbf"),
            full["exp"].as_u64().expect("exp"),
        );
        Built {
            claims,
            issuer_pub: issuer.public(),
            issuer_sig,
            root_pub: root.public(),
            registrar: registrar.clone(),
            cp: cp.clone(),
            cp_sig: cp_sig.clone(),
            proof: log.inclusion_proof(index).expect("proof"),
            leaf_index: index,
            status_list: status_list.clone(),
            status_len: 16,
            chain_keys: Vec::new(),
            hop_proofs: Vec::new(),
            nbf,
            exp,
        }
    };
    let old = finish(old_body, old_leaf, old_index);
    let new = finish(new_body, new_leaf, new_index);
    (old, new)
}

/// A fully valid credential whose signed body carries `"prev_leaf": null`. ADR-017 parity guard: Rust's
/// `Option<String>` maps a JSON null to `None` (= absent, a first issuance), so this credential must VERIFY;
/// the SDK must treat null identically to a missing field. Signed properly (not mutated post-sign) so the
/// expected verdict is VALID, not a signature error.
fn build_prevleaf_null(seed: u64) -> Built {
    let mut rng = ChaCha20Rng::seed_from_u64(0x4149_4E52_4143_0000 ^ seed);
    let issuer = crypto::HybridKeypair::generate(&mut rng);
    let root = crypto::TestRootSlh::generate(&mut rng);
    let p = valid_params(seed as usize);
    let body = json!({
        "vct": ainra_core::PASSPORT_VCT,
        "iss": format!("did:ainra:{}:{}:{}", p.registrar, p.operator, p.lineage),
        "sub": format!("ainra:{}:{}:{}@{}", p.registrar, p.operator, p.lineage, p.version),
        "nbf": p.nbf, "exp": p.exp,
        "authority": { "class": "A2", "principal_proof": "deadbeef" },
        "tier": "L1",
        "capabilities": p.capabilities.clone(),
        "scope_ceiling": p.scope_ceiling.clone(),
        "keys": [ { "ed25519": "AAAA", "mldsa65": "BBBB" } ],
        "cnf": { "jkt": "thumb" },
        "status": { "status_list": { "idx": p.status_idx, "uri": format!("status://{}/1", p.registrar) } },
        "act_chain": [],
        "prev_leaf": Value::Null
    });
    let body_bytes = canon::canonicalize(&body).expect("canon").into_bytes();
    let leaf = merkle::hash_leaf(&body_bytes);
    let mut log = merkle::TestLog::new();
    for k in 0..3u8 {
        log.append(&[k]);
    }
    let leaf_index = log.append(&body_bytes);
    let cp = checkpoint::Checkpoint {
        origin: format!("ainra-log/{}", p.registrar),
        tree_size: log.size(),
        root: log.root(),
    };
    let cp_sig = checkpoint_sig(&cp, &root, &mut rng, false, None);
    let proof = log.inclusion_proof(leaf_index).expect("proof");
    let mut full = body;
    full["log"] =
        json!({ "leaf": b64::encode(&leaf), "root": b64::encode(&cp.root), "checkpoint": "cp-1" });
    let claims = canon::canonicalize(&full).expect("canon").into_bytes();
    let issuer_sig = issuer.sign(&claims).expect("sign");
    Built {
        claims,
        issuer_pub: issuer.public(),
        issuer_sig,
        root_pub: root.public(),
        registrar: p.registrar.clone(),
        cp,
        cp_sig,
        proof,
        leaf_index,
        status_list: status::StatusList::from_bits(vec![false; p.status_len]),
        status_len: p.status_len,
        chain_keys: Vec::new(),
        hop_proofs: Vec::new(),
        nbf: p.nbf,
        exp: p.exp,
    }
}

/// A fully valid credential whose signed (and logged) body carries `extra` top-level claims — `transfer_history` for a
/// lineage that moved registrars (D-102), or a nested key the denylist must find. Signed properly, with the extra
/// claims inside the pre-log body, so the leaf binding holds and the expected verdict is whatever the schema gate says.
fn build_with_claims(seed: u64, extra: Value) -> Built {
    build_with(seed, false, |body| {
        for (k, v) in extra.as_object().expect("extra claims are an object") {
            body[k] = v.clone();
        }
    })
}

/// [`build_with_claims`], general: `edit` changes the pre-log body however a vector needs (set, remove, rename), and
/// `newer_checkpoint` appends more entries after the credential, so the presented checkpoint is NEWER than the
/// `log.root` the claims carry — exactly how a registrar presents a passport against its current checkpoint (M35).
fn build_with(seed: u64, newer_checkpoint: bool, edit: impl FnOnce(&mut Value)) -> Built {
    build_with_log(seed, newer_checkpoint, None, edit)
}

/// [`build_with`], and what the checkpoint calls its log (D-145, as [`CredParams::log_name`]).
fn build_with_log(
    seed: u64,
    newer_checkpoint: bool,
    log_name: Option<String>,
    edit: impl FnOnce(&mut Value),
) -> Built {
    let mut rng = ChaCha20Rng::seed_from_u64(0x4149_4E52_4154_0000 ^ seed);
    let issuer = crypto::HybridKeypair::generate(&mut rng);
    let root = crypto::TestRootSlh::generate(&mut rng);
    let p = valid_params(seed as usize);
    let mut body = json!({
        "vct": ainra_core::PASSPORT_VCT,
        "iss": format!("did:ainra:{}:{}:{}", p.registrar, p.operator, p.lineage),
        "sub": format!("ainra:{}:{}:{}@{}", p.registrar, p.operator, p.lineage, p.version),
        "nbf": p.nbf, "exp": p.exp,
        "authority": { "class": "A2", "principal_proof": "deadbeef" },
        "tier": "L1",
        "capabilities": p.capabilities.clone(),
        "scope_ceiling": p.scope_ceiling.clone(),
        "keys": [ { "ed25519": "AAAA", "mldsa65": "BBBB" } ],
        "cnf": { "jkt": "thumb" },
        "status": { "status_list": { "idx": p.status_idx, "uri": format!("status://{}/1", p.registrar) } },
        "act_chain": []
    });
    edit(&mut body);
    let body_bytes = canon::canonicalize(&body).expect("canon").into_bytes();
    let leaf = merkle::hash_leaf(&body_bytes);
    let mut log = merkle::TestLog::new();
    for k in 0..3u8 {
        log.append(&[k]);
    }
    let leaf_index = log.append(&body_bytes);
    // The claims commit to the root at issuance; a newer checkpoint is cut after more entries.
    let issued_root = log.root();
    if newer_checkpoint {
        for k in 10..14u8 {
            log.append(&[k]);
        }
    }
    let cp = checkpoint::Checkpoint {
        origin: log_name.unwrap_or_else(|| format!("ainra-log/{}", p.registrar)),
        tree_size: log.size(),
        root: log.root(),
    };
    let cp_sig = checkpoint_sig(&cp, &root, &mut rng, false, None);
    let proof = log.inclusion_proof(leaf_index).expect("proof");
    let mut full = body;
    full["log"] = json!({ "leaf": b64::encode(&leaf), "root": b64::encode(&issued_root), "checkpoint": "cp-1" });
    let claims = canon::canonicalize(&full).expect("canon").into_bytes();
    let issuer_sig = issuer.sign(&claims).expect("sign");
    Built {
        claims,
        issuer_pub: issuer.public(),
        issuer_sig,
        root_pub: root.public(),
        registrar: p.registrar.clone(),
        cp,
        cp_sig,
        proof,
        leaf_index,
        status_list: status::StatusList::from_bits(vec![false; p.status_len]),
        status_len: p.status_len,
        chain_keys: Vec::new(),
        hop_proofs: Vec::new(),
        nbf: p.nbf,
        exp: p.exp,
    }
}

/// D-118: a credential whose SIGNED claim bytes repeat a key. `edit` adds extra claims to the body (as
/// [`build_with_claims`]); `dup` then rewrites the canonical claim text before the issuer signs it, inserting a second
/// member with a key that is already there. The logged body is the canonical body WITHOUT the repetition, which is what
/// a last-value-wins parser rebuilds, so a lax verifier passes every later step and only the repetition can stop it.
fn build_dup(seed: u64, extra: Value, dup: impl FnOnce(&str) -> String) -> Built {
    let mut b = build_with_claims(seed, extra);
    let text = String::from_utf8(b.claims.clone()).expect("claims are UTF-8");
    let edited = dup(&text);
    assert_ne!(edited, text, "the duplicate-key edit found nothing to edit");
    let mut rng = ChaCha20Rng::seed_from_u64(0x4149_4E52_4154_0000 ^ seed);
    let issuer = crypto::HybridKeypair::generate(&mut rng); // the same issuer build_with made from this seed
    assert_eq!(
        issuer.public().ed25519,
        b.issuer_pub.ed25519,
        "issuer key re-derivation"
    );
    b.claims = edited.into_bytes();
    b.issuer_sig = issuer.sign(&b.claims).expect("sign");
    b
}

/// A validly-signed credential whose `log.leaf` references a REAL in-tree leaf that is NOT its own body. Every check
/// through step 8 passes and the inclusion proof is genuinely valid — only the body↔leaf binding stops it, so the
/// expected verdict is NotLogged. Guards the binding across implementations (review finding #4).
fn build_binding_mismatch(seed: u64) -> Built {
    let mut rng = ChaCha20Rng::seed_from_u64(0x4149_4E52_4142_0000 ^ seed);
    let issuer = crypto::HybridKeypair::generate(&mut rng);
    let root = crypto::TestRootSlh::generate(&mut rng);
    let p = valid_params(seed as usize);
    let body = json!({
        "vct": ainra_core::PASSPORT_VCT,
        "iss": format!("did:ainra:{}:{}:{}", p.registrar, p.operator, p.lineage),
        "sub": format!("ainra:{}:{}:{}@{}", p.registrar, p.operator, p.lineage, p.version),
        "nbf": p.nbf, "exp": p.exp,
        "authority": { "class": "A2", "principal_proof": "deadbeef" },
        "tier": "L1",
        "capabilities": p.capabilities.clone(),
        "scope_ceiling": p.scope_ceiling.clone(),
        "keys": [ { "ed25519": "AAAA", "mldsa65": "BBBB" } ],
        "cnf": { "jkt": "thumb" },
        "status": { "status_list": { "idx": p.status_idx, "uri": format!("status://{}/1", p.registrar) } },
        "act_chain": []
    });
    let body_bytes = canon::canonicalize(&body).expect("canon").into_bytes();
    let mut log = merkle::TestLog::new();
    for k in 0..3u8 {
        log.append(&[k]);
    }
    log.append(&body_bytes); // real body leaf at index 3
    let cp = checkpoint::Checkpoint {
        origin: format!("ainra-log/{}", p.registrar),
        tree_size: log.size(),
        root: log.root(),
    };
    let cp_sig = checkpoint_sig(&cp, &root, &mut rng, false, None);
    // Present filler #0 (genuinely in-tree, valid proof) as the log.leaf — mismatched to the body.
    let filler0 = merkle::hash_leaf(&[0u8]);
    let proof = log.inclusion_proof(0).expect("proof");
    let mut full = body;
    full["log"] = json!({ "leaf": b64::encode(&filler0), "root": b64::encode(&cp.root), "checkpoint": "cp-1" });
    let claims = canon::canonicalize(&full).expect("canon").into_bytes();
    let issuer_sig = issuer.sign(&claims).expect("sign");
    Built {
        claims,
        issuer_pub: issuer.public(),
        issuer_sig,
        root_pub: root.public(),
        registrar: p.registrar.clone(),
        cp,
        cp_sig,
        proof,
        leaf_index: 0,
        status_list: status::StatusList::from_bits(vec![false; p.status_len]),
        status_len: p.status_len,
        chain_keys: Vec::new(),
        hop_proofs: Vec::new(),
        nbf: p.nbf,
        exp: p.exp,
    }
}

// ── Wire assembly ──────────────────────────────────────────────────────────────────────────────────────────────

fn wire_key(k: &crypto::HybridPublic) -> WireKey {
    WireKey {
        ed25519: b64::encode(&k.ed25519),
        mldsa65: b64::encode(&k.mldsa65),
    }
}

// ── D-113 (PLAN-M53 R2): delegation parties bound to their own passports ─────────────────────────────────────────

/// What to break in a bound-chain credential. `Ok` builds a genuinely bound chain.
#[derive(Clone, Copy, PartialEq)]
enum BoundTweak {
    Ok,
    /// Hop 0's delegator signs with a key that is not in the owner's passport (the R2 witness).
    RogueDelegator,
    /// The last hop is counter-signed by a key that is not the subject passport's own.
    RogueSubjectKey,
    /// The agent is named under another registrar, in its hops and its passport alike (signed by this registrar's
    /// key): only the same-registrar rule refuses it.
    PartyOtherRegistrar,
    /// The owner's passport carries the owner's key under another name: only the name rule refuses it.
    PartyWrongName,
    /// The owner's passport has closed by `now`.
    PartyExpired,
    /// The agent's passport is logged after the subject and its hops, so a cutoff can fall between them.
    AgentLoggedLast,
}

/// A bound chain owner → agent → subject: both delegators hold passports from the same registrar, logged under the
/// same checkpoint as the subject, and every hop is signed by the keys those passports name. Returns the credential
/// and the two party passports as a presentation carries them.
fn build_bound(seed: u64, tweak: BoundTweak) -> (Built, Vec<WireParty>) {
    let mut rng = ChaCha20Rng::seed_from_u64(0x4149_4E52_4100_D113 ^ seed);
    let issuer = crypto::HybridKeypair::generate(&mut rng);
    let root = crypto::TestRootSlh::generate(&mut rng);
    let (reg, op) = ("registrar-03", "acme");
    let (nbf, exp) = (1_000u64, 3_000u64);
    let owner_kp = crypto::HybridKeypair::generate(&mut rng);
    let agent_kp = crypto::HybridKeypair::generate(&mut rng);
    let subject_kp = crypto::HybridKeypair::generate(&mut rng);
    let rogue_kp = crypto::HybridKeypair::generate(&mut rng);
    let agent_reg = if tweak == BoundTweak::PartyOtherRegistrar {
        "registrar-04"
    } else {
        reg
    };
    let name = |l: &str| {
        let r = if l == "agent" { agent_reg } else { reg };
        format!("ainra:{r}:{op}:{l}@1.0.0")
    };
    let key_json = |k: &crypto::HybridPublic| json!({ "ed25519": b64::encode(&k.ed25519), "mldsa65": b64::encode(&k.mldsa65) });
    let body_for =
        |lineage: &str, iss_reg: &str, key: &crypto::HybridPublic, idx: u64, win: (u64, u64)| {
            json!({
                "vct": ainra_core::PASSPORT_VCT,
                "iss": format!("did:ainra:{iss_reg}:{op}:{lineage}"),
                "sub": format!("ainra:{iss_reg}:{op}:{lineage}@1.0.0"),
                "nbf": win.0, "exp": win.1,
                "authority": { "class": "A2", "principal_proof": "deadbeef" },
                "tier": "L1",
                "capabilities": caps(&["read:tickets", "reply:ticket"]),
                "scope_ceiling": caps(&["read:tickets", "reply:ticket"]),
                "keys": [ key_json(key) ],
                "cnf": { "jkt": "thumb" },
                "status": { "status_list": { "idx": idx, "uri": format!("status://{reg}/1") } },
            })
        };
    let owner_win = if tweak == BoundTweak::PartyExpired {
        (nbf, 1_500)
    } else {
        (nbf, exp)
    };
    let owner_lineage = if tweak == BoundTweak::PartyWrongName {
        "deputy"
    } else {
        "owner"
    };
    let owner_body = body_for(owner_lineage, reg, &owner_kp.public(), 1, owner_win);
    let agent_body = body_for("agent", agent_reg, &agent_kp.public(), 2, (nbf, exp));

    // The hops, signed by the parties' own keys unless the tweak says otherwise.
    let hop_signers: [(&crypto::HybridKeypair, &crypto::HybridKeypair); 2] = [
        (
            if tweak == BoundTweak::RogueDelegator {
                &rogue_kp
            } else {
                &owner_kp
            },
            &agent_kp,
        ),
        (
            &agent_kp,
            if tweak == BoundTweak::RogueSubjectKey {
                &rogue_kp
            } else {
                &subject_kp
            },
        ),
    ];
    let hops = [
        (
            name("owner"),
            name("agent"),
            caps(&["read:tickets", "reply:ticket"]),
        ),
        (name("agent"), name("support-bot"), caps(&["read:tickets"])),
    ];
    let mut act_chain: Vec<ActLink> = Vec::new();
    for (i, (from, to, granted)) in hops.iter().enumerate() {
        let mut link = ActLink {
            from: from.clone(),
            to: to.clone(),
            granted: granted.clone(),
            exp,
            sig_ed25519: String::new(),
            sig_mldsa65: String::new(),
            sig_child_ed25519: String::new(),
            sig_child_mldsa65: String::new(),
            log_leaf: String::new(),
        };
        let msg = chain::hop_signing_bytes(&link).expect("hop signing bytes");
        let ps = hop_signers[i].0.sign(&msg).expect("delegator sign");
        link.sig_ed25519 = b64::encode(&ps.ed25519);
        link.sig_mldsa65 = b64::encode(&ps.mldsa65);
        let cs = hop_signers[i].1.sign(&msg).expect("delegatee sign");
        link.sig_child_ed25519 = b64::encode(&cs.ed25519);
        link.sig_child_mldsa65 = b64::encode(&cs.mldsa65);
        link.log_leaf = b64::encode(&chain::hop_leaf(&link).expect("hop leaf"));
        act_chain.push(link);
    }
    let mut body = body_for("support-bot", reg, &subject_kp.public(), 3, (nbf, exp));
    body["capabilities"] = json!(caps(&["read:tickets"]));
    body["act_chain"] = serde_json::to_value(&act_chain).expect("act_chain");

    // One log: three fillers, the owner's passport, the agent's (or later), the subject, its hops.
    let canon_bytes = |v: &Value| canon::canonicalize(v).expect("canon").into_bytes();
    let mut log = merkle::TestLog::new();
    for k in 0..3u8 {
        log.append(&[k]);
    }
    let owner_index = log.append(&canon_bytes(&owner_body));
    let mut agent_index = if tweak == BoundTweak::AgentLoggedLast {
        0
    } else {
        log.append(&canon_bytes(&agent_body))
    };
    let leaf_index = log.append(&canon_bytes(&body));
    let hop_indices: Vec<u64> = act_chain
        .iter()
        .map(|h| log.append(&chain::hop_signing_bytes(h).expect("hop bytes")))
        .collect();
    if tweak == BoundTweak::AgentLoggedLast {
        agent_index = log.append(&canon_bytes(&agent_body));
    }
    let cp = checkpoint::Checkpoint {
        origin: format!("ainra-log/{reg}"),
        tree_size: log.size(),
        root: log.root(),
    };
    let cp_sig = checkpoint_sig(&cp, &root, &mut rng, false, None);

    // Each passport gets its `log` back-reference and the issuer's signature over the whole.
    let sign_full = |mut b: Value| -> (Vec<u8>, crypto::HybridSig) {
        let leaf = merkle::hash_leaf(&canon_bytes(&b));
        b["log"] = json!({ "leaf": b64::encode(&leaf), "root": b64::encode(&cp.root), "checkpoint": "cp-1" });
        let claims = canon_bytes(&b);
        let sig = issuer.sign(&claims).expect("sign claims");
        (claims, sig)
    };
    let party = |b: &Value, index: u64| {
        let (claims, sig) = sign_full(b.clone());
        WireParty {
            claims: b64::encode(&claims),
            issuer_sig: WireSig {
                ed25519: b64::encode(&sig.ed25519),
                mldsa65: b64::encode(&sig.mldsa65),
            },
            leaf_index: index,
            inclusion_proof: log
                .inclusion_proof(index)
                .expect("party proof")
                .iter()
                .map(|h| b64::encode(h))
                .collect(),
        }
    };
    let parties = vec![
        party(&owner_body, owner_index),
        party(&agent_body, agent_index),
    ];
    let (claims, issuer_sig) = sign_full(body);
    let bits = vec![false; 16];
    let built = Built {
        claims,
        issuer_pub: issuer.public(),
        issuer_sig,
        root_pub: root.public(),
        registrar: reg.to_string(),
        proof: log.inclusion_proof(leaf_index).expect("proof"),
        cp,
        cp_sig,
        leaf_index,
        status_list: status::StatusList::from_bits(bits),
        status_len: 16,
        chain_keys: vec![
            hop_signers[0].0.public(),
            agent_kp.public(),
            hop_signers[1].1.public(),
        ],
        hop_proofs: hop_indices
            .iter()
            .map(|&i| (i, log.inclusion_proof(i).expect("hop proof")))
            .collect(),
        nbf,
        exp,
    };
    (built, parties)
}

/// A bound-chain vector: the directory binds chains from `from_leaf`, and the presentation carries `parties`.
fn bound_vector(
    name: &str,
    built: &Built,
    parties: Vec<WireParty>,
    from_leaf: Option<u64>,
) -> Vector {
    let mut v = wire_valid(name, "", built);
    v.anchors
        .get_mut(&built.registrar)
        .expect("anchor")
        .chains_bound_from_leaf = from_leaf;
    v.presentation.chain_parties = parties;
    v
}

/// Assemble a wire vector for a HAPPY-PATH presentation over `built`. Failure variants clone this and tweak.
fn wire_valid(name: &str, description: &str, built: &Built) -> Vector {
    let mut anchors = BTreeMap::new();
    anchors.insert(
        built.registrar.clone(),
        WireRegistrar {
            issuer_key: wire_key(&built.issuer_pub),
            log_root_key: b64::encode(&built.root_pub),
            distrust_from_leaf: None,
            distrust_root: None,
            chains_bound_from_leaf: None,
        },
    );
    let now = built.nbf + (built.exp - built.nbf) / 2;
    let pres = WirePresentation {
        claims: b64::encode(&built.claims),
        issuer_sig: WireSig {
            ed25519: b64::encode(&built.issuer_sig.ed25519),
            mldsa65: b64::encode(&built.issuer_sig.mldsa65),
        },
        now,
        chain_keys: built.chain_keys.iter().map(wire_key).collect(),
        chain_parties: Vec::new(),
        hop_proofs: built
            .hop_proofs
            .iter()
            .map(|(i, p)| WireHopProof {
                leaf_index: *i,
                proof: p.iter().map(|h| b64::encode(h)).collect(),
            })
            .collect(),
        status_list: b64::encode(&built.status_list.encode().expect("encode status")),
        status_len: built.status_len as u64,
        status_issued_at: now - 10,
        freshness: "F2".to_string(),
        checkpoint: WireCheckpoint {
            origin: built.cp.origin.clone(),
            size: built.cp.tree_size,
            root: b64::encode(&built.cp.root),
        },
        checkpoint_sig: built.cp_sig.clone(),
        leaf_index: built.leaf_index,
        inclusion_proof: built.proof.iter().map(|h| b64::encode(h)).collect(),
        mandate_revocations: Vec::new(),
        revoked_delegates: Default::default(),
        instance: None,
        audience: String::new(),
        // A vector's status is a fixture input: no publication signature (gates require one — D-072).
        status_uri: None,
        status_sig_ed25519: None,
        status_sig_mldsa65: None,
        fresh_head: None,
        status_delegate_cert: None,
    };
    Vector {
        name: name.to_string(),
        description: description.to_string(),
        expect: WireExpect {
            verdict: "valid".to_string(),
            reason: None,
        },
        anchors,
        presentation: pres,
    }
}

/// The base64url SHA-256 fingerprint of a wire delegate cert — the value a directory lists to revoke it. Computed
/// via the real core `DelegateCert::fingerprint`, so the vector's revoked-fingerprint matches exactly what a
/// verifier recomputes from the presented cert.
fn wire_cert_fingerprint(c: &WireDelegateCert) -> String {
    let core = checkpoint::DelegateCert {
        delegate_ed25519: b64::decode_array::<32>(&c.delegate_ed25519).expect("delegate pk"),
        scopes: c.scopes.clone(),
        nbf: c.nbf,
        exp: c.exp,
        sig_slh: b64::decode(&c.sig_slh).expect("cert sig"),
    };
    b64::encode(&core.fingerprint())
}

fn invalid(mut v: Vector, reason: Reason, description: &str) -> Vector {
    v.expect = WireExpect {
        verdict: "invalid".to_string(),
        reason: Some(reason.as_str().to_string()),
    };
    v.description = description.to_string();
    v
}

// ── Replay (the --check path) ──────────────────────────────────────────────────────────────────────────────────

fn expected(v: &Vector) -> Verdict {
    if v.expect.verdict == "valid" {
        Verdict::Valid
    } else {
        let r = v.expect.reason.as_deref().expect("invalid needs reason");
        let reason: Reason =
            serde_json::from_value(Value::String(r.to_string())).expect("parse reason");
        Verdict::invalid(reason)
    }
}

// ── Generation ─────────────────────────────────────────────────────────────────────────────────────────────────

const OPERATORS: &[&str] = &[
    "acme",
    "globex",
    "operator-03",
    "operator-04",
    "operator-05",
];
const LINEAGES: &[&str] = &[
    "invoicing",
    "payments-read",
    "support-bot",
    "data-export",
    "scheduler",
];
const VERSIONS: &[&str] = &["1.0.0", "1.2.0", "2.0.1", "0.9.0", "3.1.4"];
const CAP_POOL: &[&str] = &[
    "read:invoices",
    "sign:invoice",
    "read:payments",
    "export:data",
    "schedule:job",
];

fn caps(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn valid_params(i: usize) -> CredParams {
    let registrar = format!("registrar-{:02}", (i % 5) + 1);
    let operator = OPERATORS[i % OPERATORS.len()].to_string();
    let lineage = LINEAGES[(i / 5) % LINEAGES.len()].to_string();
    let version = VERSIONS[(i / 3) % VERSIONS.len()].to_string();
    let n_caps = 1 + (i % CAP_POOL.len());
    let capabilities: Vec<String> = CAP_POOL[..n_caps].iter().map(|s| s.to_string()).collect();
    let scope_ceiling = caps(CAP_POOL);
    let nbf = 1_000 + (i as u64 % 7) * 100;
    let exp = nbf + 1_000 + (i as u64 % 5) * 200;
    CredParams {
        seed: i as u64,
        registrar,
        operator,
        lineage,
        version,
        nbf,
        exp,
        capabilities,
        scope_ceiling,
        status_idx: (i % 12) as u64,
        status_len: 16,
        status_revoked: false,
        control_key: None,
        chain: Vec::new(),
        mandates: Vec::new(),
        // Every 4th credential exercises the ADR-002 delegate checkpoint-signing path (still VALID).
        delegate_checkpoint: i % 4 == 3,
        delegate_cert_exp: None,
        prev_leaf: None,
        log_name: None,
    }
}

/// A valid credential that carries a genuine narrowing delegation chain (exercises the happy chain path).
fn valid_chain_params(i: usize) -> CredParams {
    let mut p = valid_params(i);
    p.seed = 100_000 + i as u64;
    let owner = format!("ainra:{}:{}:owner@1.0.0", p.registrar, p.operator);
    let agent = format!("ainra:{}:{}:agent@1.0.0", p.registrar, p.operator);
    let sub = format!(
        "ainra:{}:{}:{}@{}",
        p.registrar, p.operator, p.lineage, p.version
    );
    p.capabilities = caps(&["read:invoices"]);
    p.scope_ceiling = caps(&["read:invoices", "sign:invoice"]);
    p.chain = vec![
        HopSpec {
            from: owner,
            to: agent.clone(),
            granted: caps(&["read:invoices", "sign:invoice"]),
            exp: p.exp,
        },
        HopSpec {
            from: agent,
            to: sub,
            granted: caps(&["read:invoices"]),
            exp: p.exp,
        },
    ];
    p
}

fn generate() -> Vec<Vector> {
    let mut out: Vec<Vector> = Vec::new();

    // ── VALID: plain (150) + with-chain (30) ──
    for i in 0..150 {
        let b = build(&valid_params(i));
        out.push(wire_valid(
            &format!("valid-{:04}", i),
            "valid credential, all nine checks pass",
            &b,
        ));
    }
    for i in 0..30 {
        let b = build(&valid_chain_params(i));
        out.push(wire_valid(
            &format!("valid-chain-{:04}", i),
            "valid credential with a narrowing delegation chain",
            &b,
        ));
    }

    // ── INVALID: ~24 of each reason (verifier-side tweaks over a fresh valid build) ──
    let per = 24usize;

    // time
    for i in 0..per {
        let b = build(&valid_params(200 + i));
        let mut v = wire_valid(&format!("expired-{:04}", i), "", &b);
        v.presentation.now = b.exp + 50;
        out.push(invalid(v, Reason::Expired, "now is past exp"));
    }
    for i in 0..per {
        let b = build(&valid_params(300 + i));
        let mut v = wire_valid(&format!("not-yet-valid-{:04}", i), "", &b);
        v.presentation.now = b.nbf.saturating_sub(50);
        out.push(invalid(v, Reason::NotYetValid, "now is before nbf"));
    }

    // ── ADR-017 exact window boundaries: nbf INCLUSIVE, exp EXCLUSIVE. ADR-016's ±30 s skew tolerance applies
    //    to freshness-layer signed timestamps (heads/checkpoints), NEVER to the passport window — a skewed
    //    window would be a fail-open grace period, which ADR-017 forbids: expiry is expiry. ──
    let bper = 6usize;
    for i in 0..bper {
        let b = build(&valid_params(2_000 + i));
        let mut v = wire_valid(
            &format!("boundary-nbf-valid-{:04}", i),
            "now == nbf: the window is nbf-inclusive (ADR-017 exact comparison, no skew on the window)",
            &b,
        );
        v.presentation.now = b.nbf;
        v.presentation.status_issued_at = b.nbf.saturating_sub(10);
        out.push(v);
    }
    for i in 0..bper {
        let b = build(&valid_params(2_100 + i));
        let mut v = wire_valid(&format!("boundary-exp-expired-{:04}", i), "", &b);
        v.presentation.now = b.exp;
        v.presentation.status_issued_at = b.exp.saturating_sub(10);
        out.push(invalid(
            v,
            Reason::Expired,
            "now == exp: exp is exclusive — expiry is expiry, no grace period (ADR-017)",
        ));
    }
    for i in 0..bper {
        let b = build(&valid_params(2_200 + i));
        let mut v = wire_valid(
            &format!("boundary-exp-last-second-{:04}", i),
            "now == exp − 1: the last second inside the window still verifies",
            &b,
        );
        v.presentation.now = b.exp - 1;
        v.presentation.status_issued_at = b.exp.saturating_sub(11);
        out.push(v);
    }
    for i in 0..bper {
        let b = build(&valid_params(2_300 + i));
        let mut v = wire_valid(&format!("boundary-nbf-early-{:04}", i), "", &b);
        v.presentation.now = b.nbf - 1;
        v.presentation.status_issued_at = b.nbf.saturating_sub(11);
        out.push(invalid(
            v,
            Reason::NotYetValid,
            "now == nbf − 1: one second early is not yet valid (exact comparison, no skew)",
        ));
    }

    // ── ADR-017 renewal (REISSUE): one lineage, two generations in one log; the new body carries `prev_leaf`.
    //    Overlap [new.nbf, old.exp): BOTH verify. At old.exp the old fails closed; the new continues. ──
    for i in 0..bper {
        let (old_gen, new_gen) = build_renewal_pair(3_000 + i as u64);
        let inside = 1_800u64; // within the overlap [1600, 2000)
        let after = 2_000u64; // == old.exp — the overlap's hard edge
        let mut v = wire_valid(
            &format!("renewal-old-overlap-{:04}", i),
            "ADR-017 overlap: the renewed-away generation, still inside its own window, verifies",
            &old_gen,
        );
        v.presentation.now = inside;
        v.presentation.status_issued_at = inside - 10;
        out.push(v);
        let mut v = wire_valid(
            &format!("renewal-new-overlap-{:04}", i),
            "ADR-017 overlap: the REISSUE (with its prev_leaf continuity link) verifies alongside its predecessor",
            &new_gen,
        );
        v.presentation.now = inside;
        v.presentation.status_issued_at = inside - 10;
        out.push(v);
        let mut v = wire_valid(&format!("renewal-old-expired-{:04}", i), "", &old_gen);
        v.presentation.now = after;
        v.presentation.status_issued_at = after - 10;
        out.push(invalid(
            v,
            Reason::Expired,
            "after the overlap the old generation fails closed — expiry is expiry (ADR-017, no grace)",
        ));
        let mut v = wire_valid(
            &format!("renewal-new-survives-{:04}", i),
            "the reissued generation continues past its predecessor's exp",
            &new_gen,
        );
        v.presentation.now = after;
        v.presentation.status_issued_at = after - 10;
        out.push(v);
    }
    // A REISSUE whose continuity link is structurally malformed fails closed at the schema gate — a renewal that
    // LOOKS like a renewal but cannot be walked is refused, never ignored. The last case is the SUBTLE one that
    // guards cross-impl parity: a 43-char alphabet-valid but NON-CANONICAL base64url string (nonzero trailing
    // bits). Rust's base64ct decoder rejects it; Node's lenient Buffer.from would silently accept 32 bytes — so
    // the SDK must apply a canonical round-trip or it fails OPEN where Rust fails closed (M12 review finding).
    let noncanonical = "A".repeat(42) + "B"; // 43 base64url chars, last char carries nonzero trailing bits
    let nc_pad = "A".repeat(43) + "="; // padding on an otherwise-canonical 32-byte encoding
    let nc_ws = "A".repeat(21) + " " + &"A".repeat(21); // embedded whitespace
    let nc_alpha = "A".repeat(42) + "+"; // a standard-alphabet char ('+') — not valid unpadded base64url
    let bad_links: [&str; 7] = [
        "AAAA",                // wrong length (decodes to 3 bytes)
        "not!!b64",            // non-alphabet
        "",                    // empty
        noncanonical.as_str(), // nonzero trailing bits
        nc_pad.as_str(),       // padding
        nc_ws.as_str(),        // whitespace
        nc_alpha.as_str(),     // standard-alphabet swap
    ];
    for (i, bad) in bad_links.iter().enumerate() {
        let (_, new_gen) = build_renewal_pair(3_100 + i as u64);
        let mut v = wire_valid(&format!("renewal-invalid-prevleaf-{:04}", i), "", &new_gen);
        let mut claims: Value =
            serde_json::from_slice(&b64::decode(&v.presentation.claims).unwrap()).unwrap();
        claims["prev_leaf"] = json!(bad);
        v.presentation.claims = b64::encode(canon::canonicalize(&claims).unwrap().as_bytes());
        v.presentation.now = 1_800;
        v.presentation.status_issued_at = 1_790;
        out.push(invalid(
            v,
            Reason::SchemaViolation,
            "prev_leaf is not a canonical 32-byte base64url leaf hash — an unwalkable renewal link fails closed",
        ));
    }
    // A JSON `null` prev_leaf is NOT a renewal marker: Rust's `Option<String>` maps null → None (first issuance),
    // so it must VERIFY, and the SDK must treat null identically to a missing field (parity guard). Signed with
    // null in the body (not mutated post-sign), so the expected verdict is genuinely VALID.
    out.push(wire_valid(
        "renewal-null-prevleaf-0000",
        "prev_leaf: null is treated as absent (first issuance) by both implementations — verifies",
        &build_prevleaf_null(3_120),
    ));

    // ── D-102: a lineage that moved registrars carries `transfer_history`, signed and logged. Every implementation
    //    must accept it, and must find a forbidden key inside it, in any ASCII case — the field is free-form and
    //    denylist-scanned. ──
    let moved = json!({ "transfer_history": [ {
        "from": "ainra:registrar-07:acme:billing@1.0.0", "log_origin": "ainra-log/registrar-07",
        "leaf_index": 41, "checkpoint_size": 44, "checkpoint_root": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "transfer": "00112233445566778899aabbccddeeff", "at": 1_776_384_000u64,
    } ] });
    out.push(wire_valid(
        "transfer-history-valid-0000",
        "a passport that moved registrars (D-102): transfer_history is signed and logged, and verifies everywhere",
        &build_with_claims(3_130, moved.clone()),
    ));
    let mut fee = moved.clone();
    fee["transfer_history"][0]["fee"] = json!(5);
    out.push(invalid(
        wire_valid(
            "transfer-history-forbidden-0000",
            "",
            &build_with_claims(3_131, fee),
        ),
        Reason::SchemaViolation,
        "a forbidden key (fee) inside transfer_history — the denylist scans every nested object",
    ));
    let mut wallet = moved;
    wallet["transfer_history"][0]["Wallet"] = json!("x");
    out.push(invalid(
        wire_valid(
            "transfer-history-forbidden-0001",
            "",
            &build_with_claims(3_132, wallet),
        ),
        Reason::SchemaViolation,
        "a forbidden key in another case (Wallet) — the denylist match is ASCII case-insensitive",
    ));

    // ── D-118: a signed passport whose claim bytes repeat a key. JSON parsers disagree on which copy counts (last,
    //    first, or refuse), so a repeated key is a way to show two verifiers two different passports under one
    //    signature. Every implementation refuses it, at any depth, typed field or free-form. ──
    out.push(invalid(
        wire_valid("duplicate-key-0000", "", &build_dup(3_140, json!({}), |t| t.replacen("{", "{\"tier\":\"L3\",", 1))),
        Reason::SchemaViolation,
        "the signed claims say tier twice (L3, then L1): a last-wins parser sees L1, a first-wins parser L3 — refused",
    ));
    out.push(invalid(
        wire_valid(
            "duplicate-key-0001",
            "",
            &build_dup(3_141, json!({}), |t| {
                t.replacen("\"authority\":{", "\"authority\":{\"class\":\"A1\",", 1)
            }),
        ),
        Reason::SchemaViolation,
        "authority.class twice (A1, then A2) inside a nested object — refused",
    ));
    let moved = json!({ "transfer_history": [ {
        "from": "ainra:registrar-07:acme:billing@1.0.0", "log_origin": "ainra-log/registrar-07",
        "leaf_index": 41, "checkpoint_size": 44, "checkpoint_root": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "transfer": "00112233445566778899aabbccddeeff", "at": 1_776_384_000u64,
    } ] });
    out.push(invalid(
        wire_valid(
            "duplicate-key-0002",
            "",
            &build_dup(3_142, moved, |t| {
                t.replacen(
                    "\"from\":",
                    "\"from\":\"ainra:registrar-11:other:billing@1.0.0\",\"from\":",
                    1,
                )
            }),
        ),
        Reason::SchemaViolation,
        "transfer_history[0].from twice inside a free-form object — refused there too",
    ));

    // ── D-104: the 2026-11-07 AI review of our own code. Each vector holds all three implementations to one answer on a
    //    rule one of them had wrong. ──
    // The subject names the registrar that signed it. Trust is the issuer's alone, so a subject in another registrar's
    // namespace let any registrar mint names in a competitor's (and slip past a gate's deny on its own id).
    out.push(invalid(
        wire_valid(
            "name-iss-mismatch-0000",
            "",
            &build_with(3_140, false, |b| {
                b["sub"] = json!("ainra:registrar-01:bigco:payments@1.0.0");
            }),
        ),
        Reason::NameMalformed,
        "the subject names another registrar's namespace than the issuer that signed it",
    ));
    out.push(invalid(
        wire_valid(
            "name-iss-mismatch-0001",
            "",
            &build_with(3_141, false, |b| {
                let sub = b["sub"].as_str().unwrap().to_string();
                let (head, ver) = sub.rsplit_once('@').unwrap();
                let mut parts: Vec<&str> = head.split(':').collect();
                parts[2] = "someone-else";
                b["sub"] = json!(format!("{}@{}", parts.join(":"), ver));
            }),
        ),
        Reason::NameMalformed,
        "the subject names another operator than the issuer's",
    ));
    // The name grammar, exactly as name.rs: the Python verifier accepted each of these.
    let renamed = |label: &'static str, version: &'static str| {
        move |b: &mut Value| {
            let parts: Vec<String> = b["iss"]
                .as_str()
                .unwrap()
                .split(':')
                .map(String::from)
                .collect();
            let (reg, op) = (parts[2].clone(), parts[3].clone());
            b["iss"] = json!(format!("did:ainra:{reg}:{op}:{label}"));
            b["sub"] = json!(format!("ainra:{reg}:{op}:{label}@{version}"));
        }
    };
    out.push(invalid(
        wire_valid(
            "name-grammar-hyphen-0000",
            "",
            &build_with(3_142, false, renamed("agent-", "1.0.0")),
        ),
        Reason::NameMalformed,
        "a label may not end with a hyphen",
    ));
    out.push(invalid(
        wire_valid(
            "name-grammar-long-label-0000",
            "",
            &build_with(
                3_143,
                false,
                renamed(
                    "a123456789b123456789c123456789d123456789e123456789f123456789xyzw",
                    "1.0.0",
                ),
            ),
        ),
        Reason::NameMalformed,
        "a label may not exceed 63 characters",
    ));
    out.push(invalid(
        wire_valid(
            "name-grammar-leading-zero-0000",
            "",
            &build_with(3_144, false, renamed("agent", "01.0.0")),
        ),
        Reason::NameMalformed,
        "a version field may not have a leading zero",
    ));
    out.push(invalid(
        wire_valid(
            "name-grammar-newline-0000",
            "",
            &build_with(3_145, false, |b| {
                let s = b["sub"].as_str().unwrap().to_string();
                b["sub"] = json!(format!("{s}\n"));
            }),
        ),
        Reason::NameMalformed,
        "a name with a trailing newline is not a name",
    ));
    // The schema, exactly as passport.rs: the TypeScript verifier accepted each of these.
    out.push(invalid(
        wire_valid(
            "schema-tier-unknown-0000",
            "",
            &build_with(3_146, false, |b| b["tier"] = json!("L5")),
        ),
        Reason::SchemaViolation,
        "the tier vocabulary is closed: L0..L4",
    ));
    out.push(invalid(
        wire_valid(
            "schema-class-unknown-0000",
            "",
            &build_with(3_147, false, |b| {
                b["authority"]["class"] = json!("A9");
            }),
        ),
        Reason::SchemaViolation,
        "the authority-class vocabulary is closed: A1..A4",
    ));
    out.push(invalid(
        wire_valid(
            "schema-cnf-missing-0000",
            "",
            &build_with(3_148, false, |b| {
                b.as_object_mut().unwrap().remove("cnf");
            }),
        ),
        Reason::SchemaViolation,
        "cnf is a required claim",
    ));
    out.push(invalid(
        wire_valid(
            "schema-nbf-negative-0000",
            "",
            &build_with(3_149, false, |b| b["nbf"] = json!(-1)),
        ),
        Reason::SchemaViolation,
        "nbf is an unsigned integer",
    ));
    // log.root is the issuance-time root; inclusion is proven against the presented, signed checkpoint, which may
    // be newer. The Python verifier refused this, so it refused every bundle a registrar presents against its
    // current checkpoint.
    out.push(wire_valid(
        "log-newer-checkpoint-0000",
        "presented against a checkpoint newer than the issuance-time log.root — verifies everywhere",
        &build_with(3_150, true, |_| {}),
    ));
    // The first grant narrows within the scope ceiling, like every grant after it (Rust and TS did not check).
    {
        let mut p = valid_chain_params(60);
        p.chain[0].granted = caps(&["read:invoices", "sign:invoice", "pay:invoice"]);
        out.push(invalid(
            wire_valid("chain-widening-ceiling-0000", "", &build(&p)),
            Reason::ChainWidening,
            "the first hop grants a capability outside the lineage's scope ceiling",
        ));
    }
    // The chain is linked: the last hop's delegate is this subject (the Python verifier did not check).
    out.push(invalid(
        wire_valid(
            "chain-unlinked-0000",
            "",
            &build_mut(&valid_chain_params(61), |full| {
                let n = full["act_chain"].as_array().unwrap().len();
                let sub = full["sub"]
                    .as_str()
                    .unwrap()
                    .replace("@1.0.0", "-other@1.0.0");
                full["act_chain"][n - 1]["to"] = json!(sub);
            }),
        ),
        Reason::SchemaViolation,
        "the last hop delegates to someone other than this subject",
    ));

    // ── D-029 canonical-encoding sweep: a non-canonical base64url encoding of a CLAIMS-INTERNAL decoded field
    //    (signed IN the body via build_mut, so the issuer signature is valid and the field's OWN decode is what
    //    fails). Core rejects at that field's decode (base64ct is strict); the SDK must reject IDENTICALLY via its
    //    one strict gateway (strictB64u round-trip). Presentation-level fields are the trusted boundary (the
    //    reference `run()` decodes them out-of-band), so the differential covers the claims-internal fields;
    //    per-variant exhaustiveness is locked by the b64/strictB64u unit tests. ──
    // log.leaf (decoded at step 9 → not_logged): the `log` object is stripped from the pre-log body, so mutating
    // its ENCODING isolates the decode cleanly. 32-byte field → all three variant shapes apply.
    let logleaf_variants: [(&str, NcFn); 3] = [
        ("trailingbits", nc_trailing_bits),
        ("whitespace", nc_whitespace),
        ("padding", nc_padding),
    ];
    for (i, (kind, tf)) in logleaf_variants.iter().enumerate() {
        let b = build_mut(&valid_params(4_000 + i), |full| {
            let s = full["log"]["leaf"].as_str().unwrap().to_string();
            full["log"]["leaf"] = json!(tf(&s));
        });
        let v = wire_valid(&format!("noncanon-logleaf-{kind}-{:04}", 0), "", &b);
        out.push(invalid(
            v,
            Reason::NotLogged,
            "non-canonical base64url log.leaf — core rejects at decode, the SDK rejects identically",
        ));
    }
    // hop sig (decoded at step 6 → alg_downgrade, BEFORE the log step): a chained credential with one hop
    // signature re-encoded non-canonically. 64/3309-byte fields → use the length-agnostic whitespace/padding.
    let hopsig_variants: [(&str, &str, NcFn); 2] = [
        ("sig_ed25519", "whitespace", nc_whitespace),
        ("sig_mldsa65", "padding", nc_padding),
    ];
    for (i, (field, kind, tf)) in hopsig_variants.iter().enumerate() {
        let b = build_mut(&valid_chain_params(50 + i), |full| {
            let s = full["act_chain"][0][field].as_str().unwrap().to_string();
            full["act_chain"][0][*field] = json!(tf(&s));
        });
        let v = wire_valid(&format!("noncanon-hopsig-{kind}-{:04}", 0), "", &b);
        out.push(invalid(
            v,
            Reason::AlgDowngrade,
            "non-canonical base64url hop signature — core rejects at decode, the SDK rejects identically",
        ));
    }

    // registrar
    for i in 0..per {
        let b = build(&valid_params(400 + i));
        let mut v = wire_valid(&format!("unknown-registrar-{:04}", i), "", &b);
        // replace the (correct) anchor with a stranger registrar id → issuer's registrar is not accredited
        let stranger = WireRegistrar {
            issuer_key: v.anchors.values().next().unwrap().issuer_key.clone(),
            log_root_key: v.anchors.values().next().unwrap().log_root_key.clone(),
            distrust_from_leaf: None,
            distrust_root: None,
            chains_bound_from_leaf: None,
        };
        v.anchors.clear();
        v.anchors.insert("registrar-99".to_string(), stranger);
        out.push(invalid(
            v,
            Reason::UnknownRegistrar,
            "issuer registrar absent from anchors",
        ));
    }

    // signatures
    for i in 0..per {
        let b = build(&valid_params(500 + i));
        let mut v = wire_valid(&format!("sig-invalid-{:04}", i), "", &b);
        // corrupt one byte of the classical signature but keep it 64 bytes (so it's not a downgrade)
        let mut raw = b64::decode(&v.presentation.issuer_sig.ed25519).unwrap();
        raw[0] ^= 0xff;
        v.presentation.issuer_sig.ed25519 = b64::encode(&raw);
        out.push(invalid(
            v,
            Reason::SigInvalid,
            "issuer Ed25519 signature corrupted",
        ));
    }
    for i in 0..per {
        let b = build(&valid_params(600 + i));
        let mut v = wire_valid(&format!("alg-downgrade-{:04}", i), "", &b);
        v.presentation.issuer_sig.mldsa65 = String::new(); // strip the PQ signature entirely
        out.push(invalid(
            v,
            Reason::AlgDowngrade,
            "ML-DSA-65 signature missing (hybrid means both)",
        ));
    }

    // status
    for i in 0..per {
        let mut p = valid_params(700 + i);
        p.status_revoked = true;
        let b = build(&p);
        let v = wire_valid(&format!("revoked-{:04}", i), "", &b);
        out.push(invalid(v, Reason::Revoked, "lineage status bit is set"));
    }
    for i in 0..per {
        let b = build(&valid_params(800 + i));
        let mut v = wire_valid(&format!("stale-status-{:04}", i), "", &b);
        v.presentation.status_issued_at = v.presentation.now.saturating_sub(10_000); // >> F2's 300s
        out.push(invalid(
            v,
            Reason::StaleStatus,
            "status material older than F2 allows",
        ));
    }

    // ceiling (baked: capabilities ⊄ scope_ceiling, still validly signed)
    for i in 0..per {
        let mut p = valid_params(900 + i);
        p.capabilities = caps(&["read:invoices", "admin:everything"]);
        p.scope_ceiling = caps(&["read:invoices"]);
        let b = build(&p);
        let v = wire_valid(&format!("ceiling-exceeded-{:04}", i), "", &b);
        out.push(invalid(
            v,
            Reason::CeilingExceeded,
            "capability outside scope_ceiling",
        ));
    }

    // chain (baked, validly-signed hops that violate narrowing)
    for i in 0..per {
        let mut p = valid_params(1000 + i);
        let owner = format!("ainra:{}:{}:owner@1.0.0", p.registrar, p.operator);
        let agent = format!("ainra:{}:{}:agent@1.0.0", p.registrar, p.operator);
        let sub = format!(
            "ainra:{}:{}:{}@{}",
            p.registrar, p.operator, p.lineage, p.version
        );
        p.capabilities = caps(&["read:invoices"]);
        p.scope_ceiling = caps(&["read:invoices", "sign:invoice"]);
        // hop 2 grants MORE than hop 1 held → widening inside the chain
        p.chain = vec![
            HopSpec {
                from: owner,
                to: agent.clone(),
                granted: caps(&["read:invoices"]),
                exp: p.exp,
            },
            HopSpec {
                from: agent,
                to: sub,
                granted: caps(&["read:invoices", "sign:invoice"]),
                exp: p.exp,
            },
        ];
        let b = build(&p);
        let v = wire_valid(&format!("chain-widening-{:04}", i), "", &b);
        out.push(invalid(
            v,
            Reason::ChainWidening,
            "delegation hop grants more than its delegator held",
        ));
    }
    for i in 0..per {
        let mut p = valid_params(1100 + i);
        let owner = format!("ainra:{}:{}:owner@1.0.0", p.registrar, p.operator);
        let agent = format!("ainra:{}:{}:agent@1.0.0", p.registrar, p.operator);
        let sub = format!(
            "ainra:{}:{}:{}@{}",
            p.registrar, p.operator, p.lineage, p.version
        );
        p.capabilities = caps(&["read:invoices"]);
        p.scope_ceiling = caps(&["read:invoices"]);
        // hop 2 expires AFTER hop 1 → expiry extension
        p.chain = vec![
            HopSpec {
                from: owner,
                to: agent.clone(),
                granted: caps(&["read:invoices"]),
                exp: p.nbf + 500,
            },
            HopSpec {
                from: agent,
                to: sub,
                granted: caps(&["read:invoices"]),
                exp: p.nbf + 900,
            },
        ];
        let b = build(&p);
        let v = wire_valid(&format!("chain-expired-{:04}", i), "", &b);
        out.push(invalid(
            v,
            Reason::ChainExpired,
            "delegation hop expiry exceeds its delegator's",
        ));
    }

    // The passport outliving its own delegation (D-052). Every hop here narrows correctly — hop 2 expires no later
    // than hop 1 — so `chain-expired` above cannot be the reason. What fails is the PASSPORT: it claims a window
    // that runs past the grant authorising it.
    //
    // This family exists because no vector could see the case. The generator sets every hop's `exp` EQUAL to the
    // passport's, and at equality the Python SDK's (inverted) rule and the Rust/TS rule agree — so a 1009-vector
    // four-way differential reported total agreement while the implementations disagreed about which direction
    // the inequality ran. Vectors prove agreement on the bytes they contain and nothing about the bytes nobody
    // generated; this is what closing that looks like.
    for i in 0..per {
        let mut p = valid_chain_params(1300 + i);
        let hop_exp = p.exp - 100;
        for hop in p.chain.iter_mut() {
            hop.exp = hop_exp;
        }
        let b = build(&p);
        let v = wire_valid(&format!("chain-hop-outlived-by-passport-{:04}", i), "", &b);
        out.push(invalid(
            v,
            Reason::ChainExpired,
            "the passport expires after the delegation hop that authorises it",
        ));
    }

    // mandate (path is AUTHENTICATED in the signed body; presenter supplies only the revocation set)
    for i in 0..per {
        let mut p = valid_params(1200 + i);
        p.mandates = vec![
            ("m-root".to_string(), None),
            ("m-op".to_string(), Some("m-root".to_string())),
        ];
        let b = build(&p);
        let mut v = wire_valid(&format!("mandate-revoked-{:04}", i), "", &b);
        v.presentation.mandate_revocations = vec!["m-root".to_string()];
        out.push(invalid(
            v,
            Reason::MandateRevoked,
            "an ancestor mandate is revoked (kills subtree)",
        ));
    }

    // M2 dual-signed-chain failures (review finding #6): the corpus must exercise a broken hop signature so a
    // regression in either implementation's dual-sig verification is caught. All are verifier-side tweaks over a
    // valid chain — the delegator's + delegatee's signatures live in the (issuer-signed) claims and are left intact,
    // so the failure surfaces at step 6, not step 4.
    for i in 0..per {
        let b = build(&valid_chain_params(300 + i));
        let mut v = wire_valid(&format!("hop-sig-invalid-{:04}", i), "", &b);
        // corrupt the SECOND party key so hop-1's counter-signature no longer verifies against it
        if v.presentation.chain_keys.len() >= 2 {
            let mut raw = b64::decode(&v.presentation.chain_keys[1].ed25519).unwrap();
            raw[0] ^= 0xff;
            v.presentation.chain_keys[1].ed25519 = b64::encode(&raw);
        }
        out.push(invalid(
            v,
            Reason::SigInvalid,
            "a delegation hop's counter-signature key is wrong",
        ));
    }
    for i in 0..per {
        let b = build(&valid_chain_params(400 + i));
        let mut v = wire_valid(&format!("hop-key-count-{:04}", i), "", &b);
        v.presentation.chain_keys.pop(); // one fewer key than parties (hops + 1) → schema_violation
        out.push(invalid(
            v,
            Reason::SchemaViolation,
            "delegator/delegatee key count != chain parties",
        ));
    }

    // log — two distinct NotLogged causes: a broken inclusion proof, and a body↔leaf binding mismatch (finding #4)
    for i in 0..per {
        let b = build(&valid_params(1300 + i));
        let mut v = wire_valid(&format!("not-logged-{:04}", i), "", &b);
        v.presentation.inclusion_proof = Vec::new(); // empty proof cannot justify a multi-leaf tree
        out.push(invalid(
            v,
            Reason::NotLogged,
            "inclusion proof does not reconstruct the checkpoint root",
        ));
    }
    for i in 0..per {
        let b = build_binding_mismatch(1700 + i as u64);
        let v = wire_valid(&format!("not-logged-binding-{:04}", i), "", &b);
        out.push(invalid(
            v,
            Reason::NotLogged,
            "log.leaf references a real in-tree leaf that is not this credential's body",
        ));
    }
    // D-044 graduated distrust. TWO cases, and the second is what makes the first mean anything: a cutoff ABOVE
    // the credential's leaf must leave it VALID. Without that positive control, "graduated" would be indis-
    // tinguishable from "removed", which is the whole distinction the feature exists to draw.
    for i in 0..per {
        let b = build(&valid_params(2100 + i));
        let mut v = wire_valid(&format!("registrar-distrusted-{:04}", i), "", &b);
        let cut = v.presentation.leaf_index;
        for r in v.anchors.values_mut() {
            r.distrust_from_leaf = Some(cut);
        }
        out.push(invalid(
            v,
            Reason::RegistrarDistrusted,
            "credential logged at/after the registrar's distrust cutoff",
        ));
    }
    for i in 0..per {
        let b = build(&valid_params(2200 + i));
        let mut v = wire_valid(
            &format!("distrust-below-cutoff-{:04}", i),
            "cutoff sits above this credential's leaf — graduated distrust must not invalidate earlier work",
            &b,
        );
        let cut = v.presentation.leaf_index + 1;
        for r in v.anchors.values_mut() {
            r.distrust_from_leaf = Some(cut);
        }
        out.push(v);
    }

    // ── ADR-019 / D-047 — the instance rung ──────────────────────────────────────────────────────────────────────
    // EIGHT families. As with D-044's pair, the rejection families mean nothing without the acceptance family:
    // `instance-valid-*` proves the rung does not over-refuse, and every other family is that same fixture with
    // exactly one thing changed, so a failure names the field that caused it.
    //
    // WITNESS for this whole block: could these vectors have failed? Yes, and they did while being written — the
    // first `instance-valid` set came back `instance_pop_invalid` because the PoP was signed at the fixture's `nbf`
    // while the vector's `now` sits mid-window, which is a true answer to a question the vector was not asking.
    {
        const AUD: &str = "https://api.example";
        // A helper that plants a REAL control key in the passport (the existing corpus uses "AAAA"/"BBBB"
        // placeholders, which is fine only while nothing verifies against keys[0] — ADR-019 does).
        fn instance_fixture(
            seed: usize,
            caps: &[&str],
            revoked: bool,
        ) -> (Built, crypto::HybridKeypair, crypto::HybridKeypair, u64) {
            instance_fixture_with(seed, caps, revoked, |_| {})
        }

        /// The same fixture, with the passport's own parameters open to adjustment first.
        ///
        /// M30 recorded two coverage gaps by name: an instance credential under a DELEGATE-signed checkpoint, and
        /// one under a RENEWED passport. Both are combinations, not new features — the instance rung and each of
        /// those was covered alone, and nothing exercised them together. That is the shape of gap a corpus grown
        /// family-by-family tends to leave.
        fn instance_fixture_with(
            seed: usize,
            caps: &[&str],
            revoked: bool,
            adjust: impl FnOnce(&mut CredParams),
        ) -> (Built, crypto::HybridKeypair, crypto::HybridKeypair, u64) {
            let mut rng = ChaCha20Rng::seed_from_u64(0x494E_5354_0000_0000 ^ seed as u64);
            let ctrl = crypto::HybridKeypair::generate(&mut rng);
            let inst = crypto::HybridKeypair::generate(&mut rng);
            let mut p = valid_params(seed);
            p.status_revoked = revoked;
            p.capabilities = caps.iter().map(|s| s.to_string()).collect();
            p.control_key = Some(ctrl.public());
            adjust(&mut p);
            let b = build(&p);
            let now = b.nbf + (b.exp - b.nbf) / 2;
            (b, ctrl, inst, now)
        }

        /// Named rather than positional: eleven positional arguments is the same readability trap the repo
        /// already fixed once for `Decoded`, and one transposed keypair here would silently produce a vector
        /// that asserts the wrong thing while still looking plausible.
        struct Mint<'a> {
            b: &'a Built,
            inst: &'a crypto::HybridKeypair,
            caps: &'a [&'a str],
            nbf: u64,
            exp: u64,
            aud: &'a str,
            pop_aud: &'a str,
            pop_ts: u64,
            signer: &'a crypto::HybridKeypair,
            pop_signer: &'a crypto::HybridKeypair,
            /// D-053: overridden only by the bound-probing families below; None gives the derived default.
            iid: Option<String>,
        }
        fn mint(m: Mint<'_>) -> WireInstance {
            let Mint {
                b,
                inst,
                caps,
                nbf,
                exp,
                aud,
                pop_aud,
                pop_ts,
                signer,
                pop_signer,
                iid: m_iid,
            } = m;
            let leaf = ainra_core::verify::prelog_leaf(&b.claims).expect("prelog leaf");
            let ik = inst.public();
            let sub = serde_json::from_slice::<Value>(&b.claims).expect("claims")["sub"]
                .as_str()
                .expect("sub")
                .to_string();
            let ic = ainra_core::instance::InstanceCredential {
                sub: sub.clone(),
                iid: m_iid.unwrap_or_else(|| format!("i-{:04x}", nbf % 0xffff)),
                ikey: ik.clone(),
                nbf,
                exp,
                capabilities: caps.iter().map(|s| s.to_string()).collect(),
                aud: aud.to_string(),
                passport_leaf: leaf,
                sig: crypto::HybridSig {
                    ed25519: Vec::new(),
                    mldsa65: Vec::new(),
                },
            };
            let sig = signer
                .sign(&ic.signing_bytes().expect("ic bytes"))
                .expect("sign ic");
            let pop = ainra_core::instance::InstancePop {
                aud: pop_aud.to_string(),
                nonce: "n-0001".to_string(),
                ts: pop_ts,
                sig: crypto::HybridSig {
                    ed25519: Vec::new(),
                    mldsa65: Vec::new(),
                },
            };
            // D-049: the PoP is signed over the credential it accompanies. `ic` here carries exactly the field
            // values that go onto the wire below, so the digest the verifier recomputes matches.
            let psig = pop_signer
                .sign(&pop.signing_bytes(&ic).expect("pop bytes"))
                .expect("sign pop");
            WireInstance {
                sub,
                iid: ic.iid.clone(),
                ikey: wire_key(&ik),
                nbf,
                exp,
                capabilities: ic.capabilities.clone(),
                aud: aud.to_string(),
                passport_leaf: b64::encode(&leaf),
                sig: WireSig {
                    ed25519: b64::encode(&sig.ed25519),
                    mldsa65: b64::encode(&sig.mldsa65),
                },
                pop: WirePop {
                    aud: pop_aud.to_string(),
                    nonce: "n-0001".to_string(),
                    ts: pop_ts,
                    sig: WireSig {
                        ed25519: b64::encode(&psig.ed25519),
                        mldsa65: b64::encode(&psig.mldsa65),
                    },
                },
            }
        }

        // (1) ACCEPTANCE — the control that makes every rejection below meaningful.
        for i in 0..per {
            let caps = ["read:invoices"];
            let (b, ctrl, inst, now) = instance_fixture(4100 + i, &caps, false);
            let mut v = wire_valid(
            &format!("instance-valid-{:04}", i),
            "a running copy presenting a short, narrowed, holder-bound credential under its passport",
            &b,
        );
            v.presentation.instance = Some(mint(Mint {
                b: &b,
                inst: &inst,
                caps: &["read:invoices"],
                nbf: now - 60,
                exp: now + 600,
                aud: AUD,
                pop_aud: AUD,
                pop_ts: now,
                signer: &ctrl,
                pop_signer: &inst,
                iid: None,
            }));
            v.presentation.audience = AUD.to_string();
            out.push(v);
        }

        // (2) EXPIRED — window closed, and the boundary (exp is exclusive).
        for i in 0..per {
            let caps = ["read:invoices"];
            let (b, ctrl, inst, now) = instance_fixture(4200 + i, &caps, false);
            let mut v = wire_valid(&format!("instance-expired-{:04}", i), "", &b);
            v.presentation.instance = Some(mint(Mint {
                b: &b,
                inst: &inst,
                caps: &["read:invoices"],
                nbf: now - 600,
                exp: now,
                aud: AUD,
                pop_aud: AUD,
                pop_ts: now,
                signer: &ctrl,
                pop_signer: &inst,
                iid: None,
            }));
            v.presentation.audience = AUD.to_string();
            out.push(invalid(
                v,
                Reason::InstanceExpired,
                "instance window closed — exp is exclusive, so now == exp is expired",
            ));
        }

        // (3) LIFETIME CEILING — a validly signed credential whose window exceeds the ADR-019 hour.
        for i in 0..per {
            let caps = ["read:invoices"];
            let (b, ctrl, inst, now) = instance_fixture(4300 + i, &caps, false);
            let mut v = wire_valid(&format!("instance-too-long-{:04}", i), "", &b);
            v.presentation.instance = Some(mint(Mint {
                b: &b,
                inst: &inst,
                caps: &["read:invoices"],
                nbf: now - 60,
                exp: now + 3600,
                aud: AUD,
                pop_aud: AUD,
                pop_ts: now,
                signer: &ctrl,
                pop_signer: &inst,
                iid: None,
            }));
            v.presentation.audience = AUD.to_string();
            out.push(invalid(
                v,
                Reason::InstanceExpired,
                "lifetime exceeds the 1 h ceiling — enforced at verify, not only at issuance",
            ));
        }

        // (2b) THE TWO COMBINATIONS M30 RECORDED AS UNCOVERED.
        //
        // Both are ACCEPTANCE vectors, and that is deliberate: the risk in a combination is not that it is wrongly
        // refused but that one layer quietly stops applying in the presence of the other. A rejection family here
        // would pass even if the instance rung were skipped entirely.
        for i in 0..per {
            let caps = ["read:invoices"];
            let (b, ctrl, inst, now) =
                instance_fixture_with(5200 + i, &caps, false, |p| p.delegate_checkpoint = true);
            let mut v = wire_valid(&format!("instance-delegate-checkpoint-{:04}", i), "", &b);
            v.presentation.instance = Some(mint(Mint {
                b: &b,
                inst: &inst,
                caps: &["read:invoices"],
                nbf: now - 60,
                exp: now + 600,
                aud: AUD,
                pop_aud: AUD,
                pop_ts: now,
                signer: &ctrl,
                pop_signer: &inst,
                iid: None,
            }));
            v.presentation.audience = AUD.to_string();
            out.push(v);
        }
        for i in 0..per {
            let caps = ["read:invoices"];
            // A renewed passport: same lineage, new window, `prev_leaf` naming the generation it supersedes.
            let (b, ctrl, inst, now) =
                instance_fixture_with(5300 + i, &caps, false, |p| p.prev_leaf = Some([0x5Au8; 32]));
            let mut v = wire_valid(&format!("instance-under-renewal-{:04}", i), "", &b);
            v.presentation.instance = Some(mint(Mint {
                b: &b,
                inst: &inst,
                caps: &["read:invoices"],
                nbf: now - 60,
                exp: now + 600,
                aud: AUD,
                pop_aud: AUD,
                pop_ts: now,
                signer: &ctrl,
                pop_signer: &inst,
                iid: None,
            }));
            v.presentation.audience = AUD.to_string();
            out.push(v);
        }

        // (3a) POP BOUND TO ITS CREDENTIAL (D-049) — the substitution attack, as bytes.
        //
        // The operator mints TWO credentials to the SAME instance key at the SAME audience: a narrow one the
        // container presents honestly, and a wider one. Both are genuinely signed by the passport control key,
        // and both name the same lineage leaf. The vector presents the WIDE credential carrying the PoP that was
        // produced for the NARROW one.
        //
        // Everything the old `{aud, nonce, ts}` PoP body named is identical between the two, so that body could
        // not tell them apart: a PoP captured off an honest presentation verified against a credential it had
        // never seen. Nothing about the forwarded PoP is stale or replayed — it is fresh, its nonce is unused, and
        // its signature is genuine — so a nonce cache, which is the mitigation ADR-019 originally recommended,
        // does not fire. Only binding the credential's digest into the signed body refuses it.
        for i in 0..per {
            let caps = ["read:invoices", "sign:invoice"];
            let (b, ctrl, inst, now) = instance_fixture(4700 + i, &caps, false);
            let mut v = wire_valid(&format!("instance-pop-other-credential-{:04}", i), "", &b);
            // The honest, NARROW credential — and the PoP the container legitimately produced for it.
            let narrow = mint(Mint {
                b: &b,
                inst: &inst,
                caps: &["read:invoices"],
                nbf: now - 60,
                exp: now + 600,
                aud: AUD,
                pop_aud: AUD,
                pop_ts: now,
                signer: &ctrl,
                pop_signer: &inst,
                iid: None,
            });
            // The WIDER credential the attacker also holds: same instance key, same audience, same leaf.
            let mut wide = mint(Mint {
                b: &b,
                inst: &inst,
                caps: &["read:invoices", "sign:invoice"],
                nbf: now - 60,
                exp: now + 600,
                aud: AUD,
                pop_aud: AUD,
                pop_ts: now,
                signer: &ctrl,
                pop_signer: &inst,
                iid: None,
            });
            wide.pop = narrow.pop.clone(); // ← the forward
            v.presentation.instance = Some(wide);
            v.presentation.audience = AUD.to_string();
            out.push(invalid(
                v,
                Reason::InstancePopInvalid,
                "a PoP captured from one credential, forwarded with a wider one minted to the same instance key",
            ));
        }

        // (3b) SHAPE BOUNDS (D-053) — a VALIDLY SIGNED credential is still refused when a field is oversized.
        //
        // Both families sign correctly, so nothing here is a signature failure: what is being pinned is that the
        // verifier bounds attacker-chosen fields BEFORE it spends anything on them. The `iid` reaches the verdict
        // event (and therefore the operator's log) even for a bundle that is about to be refused; the capability
        // arrays reach an O(n×m) subset test on both sides.
        for i in 0..per {
            let caps = ["read:invoices"];
            let (b, ctrl, inst, now) = instance_fixture(5000 + i, &caps, false);
            let mut v = wire_valid(&format!("instance-iid-too-long-{:04}", i), "", &b);
            v.presentation.instance = Some(mint(Mint {
                b: &b,
                inst: &inst,
                caps: &["read:invoices"],
                nbf: now - 60,
                exp: now + 600,
                aud: AUD,
                pop_aud: AUD,
                pop_ts: now,
                signer: &ctrl,
                pop_signer: &inst,
                iid: Some("i-".to_string() + &"A".repeat(ainra_core::instance::MAX_IID_LEN)),
            }));
            v.presentation.audience = AUD.to_string();
            out.push(invalid(
                v,
                Reason::SchemaViolation,
                "iid past MAX_IID_LEN — refused before it can be read or logged",
            ));
        }
        for i in 0..per {
            let caps = ["read:invoices"];
            let (b, ctrl, inst, now) = instance_fixture(5100 + i, &caps, false);
            let mut v = wire_valid(&format!("instance-caps-too-many-{:04}", i), "", &b);
            let many: Vec<String> = (0..=ainra_core::instance::MAX_CAPABILITIES)
                .map(|n| format!("read:c{n}"))
                .collect();
            let many_refs: Vec<&str> = many.iter().map(String::as_str).collect();
            v.presentation.instance = Some(mint(Mint {
                b: &b,
                inst: &inst,
                caps: &many_refs,
                nbf: now - 60,
                exp: now + 600,
                aud: AUD,
                pop_aud: AUD,
                pop_ts: now,
                signer: &ctrl,
                pop_signer: &inst,
                iid: None,
            }));
            v.presentation.audience = AUD.to_string();
            out.push(invalid(
                v,
                Reason::SchemaViolation,
                "capability array past MAX_CAPABILITIES — bounded before the O(n×m) subset test",
            ));
        }

        // (4) SCOPE EXCEEDS — narrowing only; a properly signed widening is still refused.
        for i in 0..per {
            let caps = ["read:invoices"];
            let (b, ctrl, inst, now) = instance_fixture(4400 + i, &caps, false);
            let mut v = wire_valid(&format!("instance-scope-exceeds-{:04}", i), "", &b);
            v.presentation.instance = Some(mint(Mint {
                b: &b,
                inst: &inst,
                caps: &["read:invoices", "admin:all"],
                nbf: now - 60,
                exp: now + 600,
                aud: AUD,
                pop_aud: AUD,
                pop_ts: now,
                signer: &ctrl,
                pop_signer: &inst,
                iid: None,
            }));
            v.presentation.audience = AUD.to_string();
            out.push(invalid(
                v,
                Reason::InstanceScopeExceeds,
                "instance asks for a capability its passport does not hold",
            ));
        }

        // (5) WRONG SIGNER — a real signature by a key that is not the passport's control key.
        for i in 0..per {
            let caps = ["read:invoices"];
            let (b, _ctrl, inst, now) = instance_fixture(4500 + i, &caps, false);
            let mut rng = ChaCha20Rng::seed_from_u64(0xBAD5_1611_0000_0000 ^ i as u64);
            let impostor = crypto::HybridKeypair::generate(&mut rng);
            let mut v = wire_valid(&format!("instance-wrong-signer-{:04}", i), "", &b);
            v.presentation.instance = Some(mint(Mint {
                b: &b,
                inst: &inst,
                caps: &["read:invoices"],
                nbf: now - 60,
                exp: now + 600,
                aud: AUD,
                pop_aud: AUD,
                pop_ts: now,
                signer: &impostor,
                pop_signer: &inst,
                iid: None,
            }));
            v.presentation.audience = AUD.to_string();
            out.push(invalid(
                v,
                Reason::InstanceSigInvalid,
                "minted by a key that is not this passport's control key",
            ));
        }

        // (6) POP — the check that makes the credential holder-bound rather than bearer. Two shapes: a PoP signed by
        //     the wrong key, and a PoP for a different audience.
        for i in 0..per {
            let caps = ["read:invoices"];
            let (b, ctrl, inst, now) = instance_fixture(4600 + i, &caps, false);
            let mut rng = ChaCha20Rng::seed_from_u64(0x5701_1E00_0000_0000u64 ^ i as u64);
            let thief = crypto::HybridKeypair::generate(&mut rng);
            let mut v = wire_valid(&format!("instance-pop-wrong-key-{:04}", i), "", &b);
            v.presentation.instance = Some(mint(Mint {
                b: &b,
                inst: &inst,
                caps: &["read:invoices"],
                nbf: now - 60,
                exp: now + 600,
                aud: AUD,
                pop_aud: AUD,
                pop_ts: now,
                signer: &ctrl,
                pop_signer: &thief,
                iid: None,
            }));
            v.presentation.audience = AUD.to_string();
            out.push(invalid(
                v,
                Reason::InstancePopInvalid,
                "proof-of-possession signed by a key that is not the credential's instance key",
            ));
        }
        for i in 0..per {
            let caps = ["read:invoices"];
            let (b, ctrl, inst, now) = instance_fixture(4700 + i, &caps, false);
            let mut v = wire_valid(&format!("instance-replay-elsewhere-{:04}", i), "", &b);
            v.presentation.instance = Some(mint(Mint {
                b: &b,
                inst: &inst,
                caps: &["read:invoices"],
                nbf: now - 60,
                exp: now + 600,
                aud: "https://elsewhere.example",
                pop_aud: "https://elsewhere.example",
                pop_ts: now,
                signer: &ctrl,
                pop_signer: &inst,
                iid: None,
            }));
            v.presentation.audience = AUD.to_string();
            out.push(invalid(
                v,
                Reason::InstancePopInvalid,
                "a credential addressed to a different audience, replayed here",
            ));
        }

        // (7) THE R1 PAYOFF — revoke the passport, and every instance under it dies. The verdict is `revoked` from
        //     step 7, NOT an instance reason: the container is fine, the lineage is not, and the reason must say so.
        for i in 0..per {
            let caps = ["read:invoices"];
            let (b, ctrl, inst, now) = instance_fixture(4800 + i, &caps, true);
            let mut v = wire_valid(&format!("instance-passport-revoked-{:04}", i), "", &b);
            v.presentation.instance = Some(mint(Mint {
                b: &b,
                inst: &inst,
                caps: &["read:invoices"],
                nbf: now - 60,
                exp: now + 600,
                aud: AUD,
                pop_aud: AUD,
                pop_ts: now,
                signer: &ctrl,
                pop_signer: &inst,
                iid: None,
            }));
            v.presentation.audience = AUD.to_string();
            out.push(invalid(
                v,
                Reason::Revoked,
                "the passport under this instance is revoked — every live instance dies with it",
            ));
        }

        // (8) NON-CANONICAL — D-029 discipline reaches this rung too.
        for i in 0..per {
            let caps = ["read:invoices"];
            let (b, ctrl, inst, now) = instance_fixture(4900 + i, &caps, false);
            let mut v = wire_valid(&format!("instance-noncanon-{:04}", i), "", &b);
            let mut wi = mint(Mint {
                b: &b,
                inst: &inst,
                caps: &["read:invoices"],
                nbf: now - 60,
                exp: now + 600,
                aud: AUD,
                pop_aud: AUD,
                pop_ts: now,
                signer: &ctrl,
                pop_signer: &inst,
                iid: None,
            });
            // a non-canonical base64url tail on the bound leaf: the strict decoder must refuse it outright
            wi.passport_leaf = format!("{}=", &wi.passport_leaf);
            v.presentation.instance = Some(wi);
            v.presentation.audience = AUD.to_string();
            out.push(invalid(v, Reason::SchemaViolation, "non-canonical base64url in the instance layer — the strict gateway refuses it (D-029)"));
        }
    }

    for i in 0..per {
        let b = build(&valid_params(1400 + i));
        let mut v = wire_valid(&format!("checkpoint-invalid-{:04}", i), "", &b);
        v.presentation.checkpoint.size += 1; // checkpoint no longer matches its signature
        out.push(invalid(
            v,
            Reason::CheckpointInvalid,
            "checkpoint contents changed after signing",
        ));
    }

    // M2: a delegation hop whose `log_leaf` is not actually logged → not_logged (drop the last hop's proof).
    for i in 0..per {
        let b = build(&valid_chain_params(200 + i));
        let mut v = wire_valid(&format!("chain-hop-not-logged-{:04}", i), "", &b);
        if let Some(last) = v.presentation.hop_proofs.last_mut() {
            last.proof = Vec::new(); // empty proof cannot justify the hop leaf
        }
        out.push(invalid(
            v,
            Reason::NotLogged,
            "a delegation hop's log_leaf does not prove inclusion under the checkpoint",
        ));
    }

    // M2: an ADR-002 delegate certificate that has EXPIRED before the verify time → checkpoint_invalid.
    for i in 0..per {
        let mut p = valid_params(1800 + i);
        p.delegate_checkpoint = true;
        // A cert PROPERLY SIGNED over a short window `[0, 100]` — genuinely expired at the verify `now`
        // (~mid the passport's [~1000, ~2000] window), so `verify_sig_mode`'s EXPIRY branch fires (not a signature
        // mismatch). Review finding: mutating `exp` after signing would fail the SLH-sig check first, never the
        // expiry branch it claims to test.
        p.delegate_cert_exp = Some(100);
        let b = build(&p);
        let v = wire_valid(
            &format!("checkpoint-invalid-delegate-expired-{:04}", i),
            "",
            &b,
        );
        out.push(invalid(
            v,
            Reason::CheckpointInvalid,
            "delegate certificate expired before verification (ADR-002)",
        ));
    }

    // M4: a valid delegate-signed checkpoint whose delegate cert is REVOKED in the dual-root-signed directory →
    // checkpoint_invalid. The cert + delegate signature still verify; the fingerprint being in `revoked_delegates`
    // (a trusted verifier input from the directory) is what kills it. Exercises the M4 delegate-revocation path.
    for i in 0..per {
        let mut p = valid_params(1900 + i);
        p.delegate_checkpoint = true;
        let b = build(&p);
        let mut v = wire_valid(
            &format!("checkpoint-invalid-delegate-revoked-{:04}", i),
            "",
            &b,
        );
        if let Some(cert) = v.presentation.checkpoint_sig.cert.as_ref() {
            v.presentation.revoked_delegates = vec![wire_cert_fingerprint(cert)];
        }
        out.push(invalid(
            v,
            Reason::CheckpointInvalid,
            "checkpoint delegate cert revoked in the signed directory (M4, ADR-002)",
        ));
    }

    // schema + name (mutate claims after signing; caught before the signature is ever checked)
    for i in 0..per {
        let b = build(&valid_params(1500 + i));
        let mut v = wire_valid(&format!("schema-violation-{:04}", i), "", &b);
        let mut claims: Value =
            serde_json::from_slice(&b64::decode(&v.presentation.claims).unwrap()).unwrap();
        claims
            .as_object_mut()
            .unwrap()
            .insert("score".to_string(), json!(99)); // forbidden field
        v.presentation.claims = b64::encode(canon::canonicalize(&claims).unwrap().as_bytes());
        out.push(invalid(
            v,
            Reason::SchemaViolation,
            "forbidden field present (score)",
        ));
    }
    for i in 0..per {
        let b = build(&valid_params(1600 + i));
        let mut v = wire_valid(&format!("name-malformed-{:04}", i), "", &b);
        let mut claims: Value =
            serde_json::from_slice(&b64::decode(&v.presentation.claims).unwrap()).unwrap();
        claims["sub"] = json!("ainra:REGISTRAR:acme:x@1.0.0"); // uppercase label → malformed
        v.presentation.claims = b64::encode(canon::canonicalize(&claims).unwrap().as_bytes());
        out.push(invalid(
            v,
            Reason::NameMalformed,
            "subject name violates the grammar",
        ));
    }

    // ── D-113 (PLAN-M53 R2): a chain's parties bound to their own passports, where the directory says so. Each vector
    //    holds the three implementations to one answer; every earlier vector keeps its verdict because its directory
    //    entry does not carry the rule. ──
    {
        let ok = |n: &str, seed: u64, from: Option<u64>| {
            let (b, parties) = build_bound(seed, BoundTweak::Ok);
            bound_vector(n, &b, parties, from)
        };
        let mut v = ok("chain-bound-0000", 1, Some(0));
        v.description =
            "a chain whose two delegators present their own passports, and whose keys are theirs"
                .into();
        out.push(v);
        let mut v = ok("chain-bound-0001", 2, Some(0));
        v.description = "the same, another seed".into();
        out.push(v);
        // The rule is keyed on the log position: a passport logged before it is checked as before D-113.
        let (b, _) = build_bound(3, BoundTweak::Ok);
        let mut v = bound_vector("chain-bound-0002", &b, Vec::new(), Some(b.leaf_index + 1));
        v.description =
            "an unbound chain logged before the registrar's rule began: checked as before D-113"
                .into();
        out.push(v);
        // The witness R2 names: hop 0 signed and presented under a key the owner's passport does not carry.
        let (b, parties) = build_bound(6, BoundTweak::RogueDelegator);
        out.push(invalid(
            bound_vector("chain-party-unbound-0000", &b, parties, Some(0)),
            Reason::ChainPartyUnbound,
            "a hop is signed by a key that is not in the passport of the party it names (D-113, the R2 witness)",
        ));
        let (b, parties) = build_bound(7, BoundTweak::RogueSubjectKey);
        out.push(invalid(
            bound_vector("chain-party-unbound-0001", &b, parties, Some(0)),
            Reason::ChainPartyUnbound,
            "the last hop is counter-signed by a key that is not the subject passport's own",
        ));
        let (b, mut parties) = build_bound(8, BoundTweak::Ok);
        parties.swap(0, 1);
        out.push(invalid(
            bound_vector("chain-party-unbound-0002", &b, parties, Some(0)),
            Reason::ChainPartyUnbound,
            "the party passports are presented in the wrong order: each names another party than its hop",
        ));
        let (b, parties) = build_bound(9, BoundTweak::PartyOtherRegistrar);
        out.push(invalid(
            bound_vector("chain-party-unbound-0003", &b, parties, Some(0)),
            Reason::ChainPartyUnbound,
            "a party is named under another registrar than the passport it delegates to, in its hops and its passport",
        ));
        let (b, parties) = build_bound(17, BoundTweak::PartyWrongName);
        out.push(invalid(
            bound_vector("chain-party-unbound-0007", &b, parties, Some(0)),
            Reason::ChainPartyUnbound,
            "a party passport carries the right key under another name than the hop gives",
        ));
        let (b, mut parties) = build_bound(10, BoundTweak::Ok);
        let mut sig = b64::decode(&parties[0].issuer_sig.ed25519).unwrap();
        sig[0] ^= 1;
        parties[0].issuer_sig.ed25519 = b64::encode(&sig);
        out.push(invalid(
            bound_vector("chain-party-unbound-0004", &b, parties, Some(0)),
            Reason::ChainPartyUnbound,
            "a party passport's issuer signature does not verify",
        ));
        let (b, parties) = build_bound(11, BoundTweak::PartyExpired);
        out.push(invalid(
            bound_vector("chain-party-unbound-0005", &b, parties, Some(0)),
            Reason::ChainPartyUnbound,
            "a party passport has closed by the time of the check",
        ));
        let (b, mut parties) = build_bound(12, BoundTweak::Ok);
        parties[1].leaf_index = parties[0].leaf_index;
        out.push(invalid(
            bound_vector("chain-party-unbound-0006", &b, parties, Some(0)),
            Reason::ChainPartyUnbound,
            "a party passport is not in the log at the position the presentation gives",
        ));
        // Shape: the rule asks for one passport per delegator, and none where it does not apply.
        let (b, _) = build_bound(13, BoundTweak::Ok);
        out.push(invalid(
            bound_vector("chain-parties-shape-0000", &b, Vec::new(), Some(0)),
            Reason::SchemaViolation,
            "the directory binds this chain and the presentation carries no party passports",
        ));
        let (b, mut parties) = build_bound(14, BoundTweak::Ok);
        parties.pop();
        out.push(invalid(
            bound_vector("chain-parties-shape-0001", &b, parties, Some(0)),
            Reason::SchemaViolation,
            "one party passport fewer than the chain has delegators",
        ));
        let (b, parties) = build_bound(15, BoundTweak::Ok);
        out.push(invalid(
            bound_vector("chain-parties-shape-0002", &b, parties, None),
            Reason::SchemaViolation,
            "party passports presented where the directory does not bind chains",
        ));
        // The distrust cutoff reaches party passports as it reaches hops.
        let (b, parties) = build_bound(16, BoundTweak::AgentLoggedLast);
        let mut v = bound_vector("chain-party-distrusted-0000", &b, parties.clone(), Some(0));
        v.anchors
            .get_mut(&b.registrar)
            .expect("anchor")
            .distrust_from_leaf = Some(parties[1].leaf_index);
        out.push(invalid(
            v,
            Reason::RegistrarDistrusted,
            "a party passport logged at or after its registrar's distrust cutoff, though the passport and its hops are before it",
        ));
    }

    // ── D-145: the checkpoint is of the registrar's own log. In most of these the passport is good, really in the tree,
    //    and under a checkpoint the registrar's own log key signed; only the name says that the tree is another log than
    //    the one the monitor, the witnesses and the root's door know. Up to 0.11.0 all three implementations took 25 of
    //    the ones they had to refuse for valid, and no vector asked. Seeds of their own, so every earlier vector keeps its
    //    bytes. ──
    {
        // The same passport each time (seed, keys, log and proof), so that the name is all that differs.
        let named = |delegate: bool, name: Option<String>| {
            let mut p = valid_params(145_000);
            p.delegate_checkpoint = delegate;
            p.log_name = name;
            build(&p)
        };
        let reg = valid_params(145_000).registrar;
        let own = format!("ainra-log/{reg}");
        let neighbour = "ainra-log/registrar-04".to_string();
        assert_ne!(own, neighbour);
        out.push(wire_valid(
            "log-name-own-0000",
            "control: the passport proven to its registrar's own log, ainra-log/<registrar>, by a checkpoint the log key signed itself",
            &named(false, None),
        ));
        out.push(wire_valid(
            "log-name-own-0001",
            "control: the same, signed by the log key's delegate, as a registrar signs every day",
            &named(true, None),
        ));
        let other_names: Vec<(&str, bool, String, &str)> = vec![
            ("invented-0000", false, "x".into(), "the checkpoint is of a log called \"x\": the registrar signed it, and nobody watches a log of that name"),
            ("invented-0001", true, "x".into(), "the same, signed by the log key's delegate"),
            ("invented-0002", true, "log.example/hidden".into(), "a log name of the registrar's own making, in the shape of an address"),
            ("neighbour-0000", true, neighbour.clone(), "the registrar signed its own checkpoint under another registrar's log name"),
            ("empty-0000", true, String::new(), "a checkpoint that names no log"),
            ("bare-0000", true, reg.clone(), "the registrar's id alone, without ainra-log/ before it"),
            ("bare-0001", true, "ainra-log/".into(), "ainra-log/ with no registrar after it"),
            ("shorter-0000", true, own[..own.len() - 1].into(), "the right name without its last character"),
            ("longer-0000", true, format!("{own}1"), "the right name with a digit more: another registrar's, and it begins with this one's"),
            ("case-0000", true, own.replace("registrar", "Registrar"), "the right name with a capital in the registrar's id: names are compared to the byte"),
            ("case-0001", true, own.replace("ainra-log", "AINRA-LOG"), "the right name with a prefix in capitals"),
            ("space-0000", true, format!("{own} "), "the right name and a space after it"),
            ("space-0001", true, format!(" {own}"), "a space, then the right name"),
            ("space-0002", true, format!("{own}\n"), "the right name and a line feed after it, as a checkpoint note writes its first line"),
            ("path-0000", true, format!("log.example/{own}"), "the right name at the end of a longer path"),
            ("path-0001", true, format!("/{own}"), "the right name with a slash before it"),
            ("path-0002", true, format!("{own}/"), "the right name with a slash after it"),
            ("path-0003", true, format!("{own}/2026"), "a second log of the same registrar, named under the first"),
            ("lookalike-0000", true, own.replace("registrar-0", "registrar-\u{ff10}"), "the right name with a full-width zero, which a reader that normalises text would take for the plain one"),
            ("nul-0000", true, format!("{own}\0x"), "the right name, a zero byte and more after it, which a reader that stops at a zero byte would take for the right one"),
            ("percent-0000", true, own.replace("registrar-", "registrar%2D"), "the right name with its hyphen percent-encoded, which a reader that decodes it like an address would take for the right one"),
            ("zero-width-0000", true, own.replace("registrar-", "registrar-\u{200b}"), "the right name with a zero-width space in it, which no screen shows and a reader that drops such characters would take for the right one"),
        ];
        for (tag, delegate, name, what) in other_names {
            assert_ne!(name, own, "{tag} must not be the right name");
            out.push(invalid(
                wire_valid(&format!("log-name-{tag}"), "", &named(delegate, Some(name))),
                Reason::CheckpointInvalid,
                what,
            ));
        }
        // An outsider without the key: the name is inside what the registrar signs, so writing the right one over the
        // wrong one breaks the signature.
        let mut v = wire_valid(
            "log-name-corrected-0000",
            "",
            &named(true, Some("x".into())),
        );
        v.presentation.checkpoint.origin = own.clone();
        out.push(invalid(
            v,
            Reason::CheckpointInvalid,
            "the registrar signed the log name \"x\", and whoever presents the passport wrote the right name over it",
        ));

        // Among the other questions: the name belongs to the checkpoint, so it is asked after status and before the proof.
        let mut p = valid_params(145_000);
        p.log_name = Some("x".into());
        p.status_revoked = true;
        out.push(invalid(
            wire_valid("log-name-order-0000", "", &build(&p)),
            Reason::Revoked,
            "a revoked passport under another log's name: refused as revoked, as before",
        ));
        let mut v = wire_valid("log-name-order-0001", "", &named(true, Some("x".into())));
        v.presentation.leaf_index = 0;
        out.push(invalid(
            v,
            Reason::CheckpointInvalid,
            "another log's name and a proof that does not hold: which log it is comes before what is in it",
        ));

        // A passport that moved here from another registrar (D-102). Its history names the log it came from; its own
        // proof is to the log of the registrar that issued it, and no other.
        let moved = |name: Option<String>| {
            build_with_log(145_001, false, name, |body| {
                body["transfer_history"] = json!([{
                    "kind": "registrar", "from": "ainra:registrar-04:acme:billing@1.0.0",
                    "log_origin": "ainra-log/registrar-04", "leaf_index": 7, "checkpoint_size": 19,
                    "checkpoint_root": b64::encode(&[9u8; 32]), "transfer": "0f1e2d3c4b5a6978", "at": 900
                }]);
            })
        };
        out.push(wire_valid(
            "log-name-moved-0000",
            "control: a passport that moved here from another registrar, proven to the log of the registrar it moved to",
            &moved(None),
        ));
        out.push(invalid(
            wire_valid("log-name-moved-0001", "", &moved(Some(neighbour.clone()))),
            Reason::CheckpointInvalid,
            "the same passport under the name of the log it came from, which its own history gives",
        ));

        // Delegation: a hop has no checkpoint of its own. It is logged where the passport is (D-012), whoever delegated.
        let delegated = |name: Option<String>| {
            let mut p = valid_chain_params(145_002);
            for hop in &mut p.chain {
                hop.from = hop.from.replace(&p.registrar, "registrar-04");
            }
            p.chain[0].to = p.chain[1].from.clone();
            p.log_name = name;
            build(&p)
        };
        out.push(wire_valid(
            "log-name-chain-0000",
            "control: both delegators are named at another registrar, and the passport and its hops are in the log of the registrar that issued it",
            &delegated(None),
        ));
        out.push(invalid(
            wire_valid(
                "log-name-chain-0001",
                "",
                &delegated(Some(neighbour.clone())),
            ),
            Reason::CheckpointInvalid,
            "the same chain, its hops proven under the delegators' registrar's log name",
        ));

        // D-111: the root pinned the head, so nobody asks for the registrar's signature, and the name is asked all the same.
        let pinned = |name: &str, tag: &str, root: Option<[u8; 32]>| {
            let mut v = wire_valid(&format!("log-name-pinned-{tag}"), "", &named(true, None));
            v.presentation.checkpoint.origin = name.to_string();
            let head = root.map_or(v.presentation.checkpoint.root.clone(), |r| b64::encode(&r));
            let a = v.anchors.get_mut(&reg).expect("anchor");
            a.distrust_from_leaf = Some(v.presentation.checkpoint.size);
            a.distrust_root = Some(head);
            v
        };
        let mut v = pinned(&own, "0000", None);
        v.description =
            "control: a distrusted registrar's earlier passport, proven to the head the root pinned"
                .into();
        out.push(v);
        out.push(invalid(
            pinned(&neighbour, "0001", None),
            Reason::CheckpointInvalid,
            "the pinned head, size and root, under another registrar's log name: under a pin no signature covers the name, and this rule does",
        ));
        out.push(invalid(
            pinned(&neighbour, "0002", Some([7u8; 32])),
            Reason::RegistrarDistrusted,
            "another name and another history than the pinned one: the pin is asked first, as before",
        ));
    }

    out
}

// ── main ───────────────────────────────────────────────────────────────────────────────────────────────────────

// ── Delta / fresh-head conformance vectors (M3, MTS §16) ───────────────────────────────────────────────────────
//
// A SECOND small corpus (`vectors/v1-delta/`) exercising the signed status delta stream + fresh head. Each vector
// is real crypto (Ed25519 + ML-DSA-65 + SLH-DSA delegate cert), and its expected accept/reject + reason is computed
// by the REAL core (`StatusDelta::verify` / `FreshHead::verify`) — never hand-written. The sdk-ts `runDeltaVector`
// re-derives the same accept/reason; the diff harness compares (a core↔sdk cross-check on the delta codec).

fn generate_delta_vectors() -> Vec<WireDeltaVector> {
    let mut rng = ChaCha20Rng::seed_from_u64(0x00DE_17A0);
    let registrar = crypto::HybridKeypair::generate(&mut rng);
    let reg_pub = registrar.public();
    let root = crypto::TestRootSlh::generate(&mut rng);
    let root_pub = root.public();
    let delegate = crypto::TestDelegate::generate(&mut rng);
    let now = 1_000_000u64;
    let uri = "status://registrar-07/1";

    let cert_delta = checkpoint::DelegateCert::issue_test_root(
        &root,
        delegate.public(),
        vec![checkpoint::SCOPE_DELTA.into()],
        now - 100,
        now + 86_400,
    )
    .expect("delta cert");
    let cert_fresh = checkpoint::DelegateCert::issue_test_root(
        &root,
        delegate.public(),
        vec![checkpoint::SCOPE_FRESH_HEAD.into()],
        now - 100,
        now + 86_400,
    )
    .expect("fresh cert");

    let mut out = Vec::new();

    // A tiny helper closure to build + record a delta vector, with the expected outcome computed by the core.
    let mut push_delta = |name: &str,
                          mut d: status::StatusDelta,
                          cert: &checkpoint::DelegateCert,
                          at: u64,
                          resign: bool| {
        if resign {
            // rebuild both signatures over the (possibly mutated) canonical body
            let msg = d.signing_bytes().expect("delta bytes");
            d.sig_registrar = registrar.sign(&msg).expect("reg sign");
            d.countersig_delegate = delegate.sign(&msg);
        }
        let res = d.verify(&reg_pub, &root_pub, cert, at);
        out.push(WireDeltaVector {
            name: name.into(),
            kind: "delta".into(),
            expect: WireDeltaExpect {
                accept: res.is_ok(),
                reason: res.err().map(reason_str),
            },
            root_pub_slh: b64::encode(&root_pub),
            cert: cert_wire(cert),
            now: at,
            registrar_pub: Some(WireKey {
                ed25519: b64::encode(&reg_pub.ed25519),
                mldsa65: b64::encode(&reg_pub.mldsa65),
            }),
            uri: Some(d.uri.clone()),
            from_seq: Some(d.from_seq),
            seq: Some(d.seq),
            ts: Some(d.ts),
            idx: Some(d.idx.clone()),
            new_status: Some(d.new_status),
            sig_registrar: Some(WireKey {
                ed25519: b64::encode(&d.sig_registrar.ed25519),
                mldsa65: b64::encode(&d.sig_registrar.mldsa65),
            }),
            countersig_delegate: Some(b64::encode(&d.countersig_delegate)),
            status_hash: None,
            sig_delegate: None,
            freshness: None,
        });
    };

    let mk = |from_seq, idx: Vec<u64>| {
        status::StatusDelta::build(uri, from_seq, now, idx, true, &registrar, &delegate)
            .expect("build delta")
    };

    // 1. valid delta
    push_delta(
        "delta-valid-single",
        mk(0, vec![2]),
        &cert_delta,
        now,
        false,
    );
    push_delta(
        "delta-valid-batch",
        mk(0, vec![1, 4, 9]),
        &cert_delta,
        now,
        false,
    );
    // 2. wrong-scope cert (fresh-head cert cannot authorize a delta) → checkpoint_invalid
    push_delta(
        "delta-wrong-scope-cert",
        mk(0, vec![3]),
        &cert_fresh,
        now,
        false,
    );
    // 3. expired cert → checkpoint_invalid
    push_delta(
        "delta-expired-cert",
        mk(0, vec![3]),
        &cert_delta,
        cert_delta.exp + 1,
        false,
    );
    // 4. corrupted countersignature → checkpoint_invalid
    {
        let mut d = mk(0, vec![3]);
        d.countersig_delegate[0] ^= 0xff;
        push_delta("delta-bad-countersig", d, &cert_delta, now, false);
    }
    // 5. stripped ML-DSA half of the registrar sig → alg_downgrade
    {
        let mut d = mk(0, vec![3]);
        d.sig_registrar.mldsa65.clear();
        push_delta("delta-downgrade", d, &cert_delta, now, false);
    }
    // 6. tampered index after signing (idx moved, signature no longer matches) → sig_invalid
    {
        let mut d = mk(0, vec![3]);
        d.idx = vec![7];
        push_delta("delta-tampered-idx", d, &cert_delta, now, false);
    }
    // 7. non-single-step advance (gap) → stale_status
    {
        let mut d = mk(0, vec![3]);
        d.seq = 5;
        push_delta("delta-seq-gap", d, &cert_delta, now, true);
    }
    // 8. non-ascending / duplicate indices → stale_status (structural)
    {
        let mut d = mk(0, vec![3]);
        d.idx = vec![5, 5];
        push_delta("delta-dup-idx", d, &cert_delta, now, true);
    }
    // 9. DESCENDING indices → stale_status (same guard, distinct shape — coverage review #8)
    {
        let mut d = mk(0, vec![3]);
        d.idx = vec![5, 3];
        push_delta("delta-descending-idx", d, &cert_delta, now, true);
    }
    // 10. seq==0 wrap-around (from_seq = u64::MAX, seq = 0) → stale_status. The structural gate fires before any
    // signature check in both implementations, so the (stale) signatures from the base delta are fine as-is.
    {
        let mut d = mk(0, vec![3]);
        d.from_seq = u64::MAX;
        d.seq = 0;
        push_delta("delta-seq-zero-wrap", d, &cert_delta, now, false);
    }

    // ── fresh-head vectors ──
    let mut push_head = |name: &str,
                         list: &status::StatusList,
                         seq: u64,
                         ts: u64,
                         cert: &checkpoint::DelegateCert,
                         at: u64,
                         freshness: status::Freshness,
                         corrupt: bool| {
        let mut h = status::FreshHead::build(uri, seq, ts, list, &delegate).expect("fresh head");
        if corrupt {
            h.sig_delegate[0] ^= 0xff;
        }
        let res = h.verify(&root_pub, cert, at, freshness);
        let fname = match freshness {
            status::Freshness::F1 => "F1",
            status::Freshness::F2 => "F2",
            status::Freshness::F3 => "F3",
        };
        out.push(WireDeltaVector {
            name: name.into(),
            kind: "fresh_head".into(),
            expect: WireDeltaExpect {
                accept: res.is_ok(),
                reason: res.err().map(reason_str),
            },
            root_pub_slh: b64::encode(&root_pub),
            cert: cert_wire(cert),
            now: at,
            registrar_pub: None,
            uri: Some(h.uri.clone()),
            from_seq: None,
            seq: Some(h.seq),
            ts: Some(h.ts),
            idx: None,
            new_status: None,
            sig_registrar: None,
            countersig_delegate: None,
            status_hash: Some(b64::encode(&h.status_hash)),
            sig_delegate: Some(b64::encode(&h.sig_delegate)),
            freshness: Some(fname.into()),
        });
    };
    let list = status::StatusList::from_bits(vec![false, true, false, false, false]);
    // 9. valid fresh head within F1
    push_head(
        "head-valid-f1",
        &list,
        1,
        now,
        &cert_fresh,
        now + 10,
        status::Freshness::F1,
        false,
    );
    // 10. stale past F1 (100 s old > 30 s) → stale_status
    push_head(
        "head-stale-f1",
        &list,
        1,
        now,
        &cert_fresh,
        now + 100,
        status::Freshness::F1,
        false,
    );
    // 11. same 100 s old but F2 (≤5 min) → accept
    push_head(
        "head-ok-f2",
        &list,
        1,
        now,
        &cert_fresh,
        now + 100,
        status::Freshness::F2,
        false,
    );
    // 12. wrong-scope cert (delta cert cannot sign a fresh head) → checkpoint_invalid
    push_head(
        "head-wrong-scope",
        &list,
        1,
        now,
        &cert_delta,
        now + 10,
        status::Freshness::F1,
        false,
    );
    // 13. corrupted delegate signature → checkpoint_invalid
    push_head(
        "head-bad-sig",
        &list,
        1,
        now,
        &cert_fresh,
        now + 10,
        status::Freshness::F1,
        true,
    );
    // 14. FUTURE-DATED head (ts > now) → stale_status (a clock/forgery anomaly is suspect, never trusted —
    // coverage review #8: exercises the future-date branch of the freshness check)
    push_head(
        "head-future-dated",
        &list,
        1,
        now + 500,
        &cert_fresh,
        now,
        status::Freshness::F1,
        false,
    );

    out
}

fn emit_delta(dir: &str) {
    let vectors = generate_delta_vectors();
    std::fs::create_dir_all(dir).expect("create delta out dir");
    for v in &vectors {
        let path = Path::new(dir).join(format!("{}.json", v.name));
        std::fs::write(
            &path,
            serde_json::to_string_pretty(v).expect("ser delta vector"),
        )
        .expect("write delta vector");
    }
    let accept = vectors.iter().filter(|v| v.expect.accept).count();
    let manifest = json!({
        "version": "v1-delta",
        "count": vectors.len(),
        "accept": accept,
        "reject": vectors.len() - accept,
        "note": "CC0 delta/fresh-head conformance vectors. Real crypto; expected accept/reason computed by ainra-core::status. Regenerate with `make vectors`."
    });
    std::fs::write(
        Path::new(dir).join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .expect("write delta manifest");
    println!(
        "wrote {} delta/fresh-head vectors to {}",
        vectors.len(),
        dir
    );
}

/// Replay the committed delta corpus through the CURRENT core and assert every baked expectation reproduces —
/// the delta-corpus twin of `--check` (review #9: without this, a core behavior change could leave the committed
/// corpus stale, degrading the sdk↔core delta differential into sdk-vs-yesterday's-core).
fn check_delta(dir: &str) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .expect("read delta dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension().map(|x| x == "json").unwrap_or(false)
                && p.file_name().map(|f| f != "manifest.json").unwrap_or(false)
        })
        .collect();
    entries.sort();
    let mut total = 0usize;
    let mut fails = 0usize;
    for path in entries {
        let raw = std::fs::read_to_string(&path).expect("read delta vector");
        let v: WireDeltaVector = serde_json::from_str(&raw).expect("parse delta vector");
        let res: Result<(), Reason> = delta_verify(&v);
        let got_accept = res.is_ok();
        let got_reason = res.err().map(reason_str);
        total += 1;
        if got_accept != v.expect.accept || got_reason != v.expect.reason {
            eprintln!(
                "DELTA CHECK MISMATCH {}: expected accept={} reason={:?}, got accept={} reason={:?}",
                v.name, v.expect.accept, v.expect.reason, got_accept, got_reason
            );
            fails += 1;
        }
    }
    if fails > 0 {
        eprintln!("{fails}/{total} delta vectors mismatched");
        std::process::exit(1);
    }
    println!("checked {total} delta vectors: all reproduce their recorded expectation");
}

// ── Directory conformance vectors (M4) ─────────────────────────────────────────────────────────────────────────
//
// A small corpus exercising the dual-root-signed registrar directory. Each vector is a real `Directory` signed by a
// stand-in Ed25519 root (a `TestDelegate` — the FROST group key emits the SAME standard signatures, proven in
// ainra-ceremony) + an SLH-DSA root; the expected accept/registrar-count is computed by the REAL core
// `Directory::accredit`. sdk-ts `runDirectoryVector` re-derives the same result (diff phase E).

fn dir_entry(id: &str, rng: &mut ChaCha20Rng) -> ainra_core::directory::DirectoryEntry {
    let issuer = crypto::HybridKeypair::generate(rng).public();
    let log = crypto::TestRootSlh::generate(rng).public();
    let status = crypto::HybridKeypair::generate(rng).public();
    ainra_core::directory::DirectoryEntry {
        registrar: id.to_string(),
        issuer_ed25519: b64::encode(&issuer.ed25519),
        issuer_mldsa65: b64::encode(&issuer.mldsa65),
        log_root_slh: b64::encode(&log),
        status_ed25519: b64::encode(&status.ed25519),
        status_mldsa65: b64::encode(&status.mldsa65),
        status_uri: format!("status://{id}/1"),
        distrust_from_leaf: None,
        distrust_root: None,
        distrust_status: None,
        chains_bound_from_leaf: None,
    }
}

fn dir_base(
    entries: Vec<ainra_core::directory::DirectoryEntry>,
    revoked: Vec<String>,
) -> ainra_core::directory::Directory {
    ainra_core::directory::Directory {
        epoch: 1,
        issued_at: 1_000_000,
        entries,
        revoked_delegates: revoked,
        sig_root_ed25519: String::new(),
        sig_root_slh: String::new(),
    }
}

/// Sign a directory with both roots over the same canonical bytes.
fn dir_sign(
    mut d: ainra_core::directory::Directory,
    ed: &crypto::TestDelegate,
    slh: &crypto::TestRootSlh,
) -> ainra_core::directory::Directory {
    d.sig_root_ed25519 = String::new();
    d.sig_root_slh = String::new();
    let msg = d.signing_bytes().expect("dir signing bytes");
    d.sig_root_ed25519 = b64::encode(&ed.sign(&msg));
    d.sig_root_slh = b64::encode(&slh.sign(&msg).expect("slh sign"));
    d
}

/// Wrap a directory as a conformance vector, computing the expectation via the REAL core `accredit`.
fn dir_vector(
    name: &str,
    d: &ainra_core::directory::Directory,
    root_ed_pk: &[u8; 32],
    root_slh_pk: &[u8],
) -> serde_json::Value {
    let expect = match d.accredit(root_ed_pk, root_slh_pk) {
        Ok(acc) => json!({ "accept": true, "registrars": acc.anchors.registrars.len() }),
        Err(_) => json!({ "accept": false }),
    };
    json!({
        "name": name,
        "expect": expect,
        "directory": serde_json::to_value(d).expect("ser dir"),
        "root_ed25519": b64::encode(root_ed_pk),
        "root_slh": b64::encode(root_slh_pk),
    })
}

fn generate_directory_vectors() -> Vec<serde_json::Value> {
    let mut rng = ChaCha20Rng::seed_from_u64(0x0D17_EC70);
    let root_ed = crypto::TestDelegate::generate(&mut rng); // stand-in for the FROST group key
    let root_ed_pk = root_ed.public();
    let root_slh = crypto::TestRootSlh::generate(&mut rng);
    let root_slh_pk = root_slh.public();
    let other_slh = crypto::TestRootSlh::generate(&mut rng);
    let other_ed = crypto::TestDelegate::generate(&mut rng);
    let mut out = Vec::new();

    // 1. valid, 2 registrars (sorted)
    let d = dir_sign(
        dir_base(
            vec![
                dir_entry("registrar-02", &mut rng),
                dir_entry("registrar-07", &mut rng),
            ],
            vec![],
        ),
        &root_ed,
        &root_slh,
    );
    out.push(dir_vector(
        "directory-valid-2",
        &d,
        &root_ed_pk,
        &root_slh_pk,
    ));

    // 2. valid, empty directory (0 registrars accredited — still a valid signed statement)
    let d = dir_sign(dir_base(vec![], vec![]), &root_ed, &root_slh);
    out.push(dir_vector(
        "directory-valid-empty",
        &d,
        &root_ed_pk,
        &root_slh_pk,
    ));

    // 3. valid, with a delegate revocation listed
    let d = dir_sign(
        dir_base(
            vec![dir_entry("registrar-07", &mut rng)],
            vec![b64::encode(&[9u8; 32])],
        ),
        &root_ed,
        &root_slh,
    );
    out.push(dir_vector(
        "directory-valid-with-revocation",
        &d,
        &root_ed_pk,
        &root_slh_pk,
    ));

    // 4. wrong SLH root signature (signed by other_slh) → reject
    let d = dir_sign(
        dir_base(vec![dir_entry("registrar-07", &mut rng)], vec![]),
        &root_ed,
        &other_slh,
    );
    out.push(dir_vector(
        "directory-wrong-slh-root",
        &d,
        &root_ed_pk,
        &root_slh_pk,
    ));

    // 5. wrong Ed25519 (FROST) root signature (signed by other_ed) → reject
    let d = dir_sign(
        dir_base(vec![dir_entry("registrar-07", &mut rng)], vec![]),
        &other_ed,
        &root_slh,
    );
    out.push(dir_vector(
        "directory-wrong-ed-root",
        &d,
        &root_ed_pk,
        &root_slh_pk,
    ));

    // 6. tampered entry after signing → reject (both sigs no longer cover the bytes)
    let mut d = dir_sign(
        dir_base(vec![dir_entry("registrar-07", &mut rng)], vec![]),
        &root_ed,
        &root_slh,
    );
    d.entries[0].registrar = "registrar-99".into();
    out.push(dir_vector(
        "directory-tampered-entry",
        &d,
        &root_ed_pk,
        &root_slh_pk,
    ));

    // 7. entries not strictly sorted → reject (canonical order enforced even though the sig covers this order)
    let d = dir_sign(
        dir_base(
            vec![
                dir_entry("registrar-07", &mut rng),
                dir_entry("registrar-02", &mut rng),
            ],
            vec![],
        ),
        &root_ed,
        &root_slh,
    );
    out.push(dir_vector(
        "directory-unsorted-entries",
        &d,
        &root_ed_pk,
        &root_slh_pk,
    ));

    // 8. duplicate registrar id → reject (not strictly increasing)
    let d = dir_sign(
        dir_base(
            vec![
                dir_entry("registrar-07", &mut rng),
                dir_entry("registrar-07", &mut rng),
            ],
            vec![],
        ),
        &root_ed,
        &root_slh,
    );
    out.push(dir_vector(
        "directory-duplicate-registrar",
        &d,
        &root_ed_pk,
        &root_slh_pk,
    ));

    // 9. malformed revoked-delegate fingerprint (not 32 bytes) → reject. Sigs + entries are valid; the bad
    // fingerprint decode fails closed (exercises the M4 revoked-fingerprint length check + sdk-ts parity fix).
    let d = dir_sign(
        dir_base(
            vec![dir_entry("registrar-07", &mut rng)],
            vec![b64::encode(b"too-short")],
        ),
        &root_ed,
        &root_slh,
    );
    out.push(dir_vector(
        "directory-malformed-fingerprint",
        &d,
        &root_ed_pk,
        &root_slh_pk,
    ));

    out
}

fn emit_directory(dir: &str) {
    let vectors = generate_directory_vectors();
    std::fs::create_dir_all(dir).expect("create dir");
    for v in &vectors {
        let name = v["name"].as_str().unwrap();
        std::fs::write(
            Path::new(dir).join(format!("{name}.json")),
            serde_json::to_string_pretty(v).expect("ser"),
        )
        .expect("write directory vector");
    }
    let accept = vectors
        .iter()
        .filter(|v| v["expect"]["accept"] == json!(true))
        .count();
    let manifest = json!({
        "version": "v1-directory", "count": vectors.len(), "accept": accept, "reject": vectors.len() - accept,
        "note": "CC0 directory conformance vectors. Real dual-root signing; expected computed by ainra-core::directory::Directory::accredit. Regenerate with `make vectors`."
    });
    std::fs::write(
        Path::new(dir).join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .expect("write manifest");
    println!("wrote {} directory vectors to {}", vectors.len(), dir);
}

/// Conformance runner adapter (M24 Task 2): read published vectors as JSON Lines on stdin — one vector per line —
/// and for each print `<name>\t<canonical-result-json>` computed by the REAL ainra-core verify path. This is the
/// Rust core's wrapper that fits the language-agnostic conformance CONTRACT (tools/conformance/CONTRACT.md); the
/// runner streams a corpus part here and compares each line to the vector's recorded `expect`. No files, no network.
fn emit_stdin(kind: &str) {
    use std::io::{BufRead, Write};
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    for line in stdin.lock().lines() {
        let line = line.expect("read stdin line");
        if line.trim().is_empty() {
            continue;
        }
        let (name, result) = match kind {
            "passport" => {
                let v: Vector = serde_json::from_str(&line).expect("parse passport vector");
                let r = serde_json::to_value(run(&v)).expect("verdict json");
                (v.name, r)
            }
            "delta" => {
                let v: WireDeltaVector = serde_json::from_str(&line).expect("parse delta vector");
                let r = match delta_verify(&v) {
                    Ok(()) => json!({ "accept": true }),
                    Err(e) => json!({ "accept": false, "reason": reason_str(e) }),
                };
                (v.name, r)
            }
            "directory" => {
                let v: serde_json::Value =
                    serde_json::from_str(&line).expect("parse directory vector");
                let name = v["name"].as_str().expect("name").to_string();
                (name, directory_result(&v))
            }
            // Contract v2 (PLAN-M50 step 3): the corpora a gate, a link check and a decision log are held to. Each
            // is answered by the same function its `--check-*` uses.
            kind @ ("presentation" | "gate" | "link" | "decision" | "directory-epoch"
            | "currency") => {
                let v: serde_json::Value = serde_json::from_str(&line).expect("parse vector");
                let name = v["name"].as_str().expect("name").to_string();
                let r = match kind {
                    "presentation" => presentation_result(&v),
                    "gate" => ainra_adapter::gate_vector_result(&v),
                    "link" => ainra_adapter::link_vector_result(&v),
                    "decision" => ainra_adapter::decision_vector_result(&v),
                    "currency" => ainra_adapter::currency_vector_result(&v),
                    _ => ainra_adapter::directory_epoch_vector_result(&v),
                };
                (name, r)
            }
            other => {
                eprintln!(
                    "unknown --emit kind: {other} (expected passport|delta|directory|presentation|gate|link|decision|directory-epoch|currency)"
                );
                std::process::exit(2);
            }
        };
        writeln!(
            out,
            "{name}\t{}",
            serde_json::to_string(&result).expect("ser result")
        )
        .unwrap();
    }
    out.flush().unwrap();
}

fn check_directory(dir: &str) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension().map(|x| x == "json").unwrap_or(false)
                && p.file_name().map(|f| f != "manifest.json").unwrap_or(false)
        })
        .collect();
    entries.sort();
    let mut total = 0;
    let mut fails = 0;
    for path in entries {
        let v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("parse");
        let got = directory_result(&v);
        total += 1;
        if got != v["expect"] {
            eprintln!(
                "DIRECTORY CHECK MISMATCH {}: expected {} got {got}",
                v["name"], v["expect"]
            );
            fails += 1;
        }
    }
    if fails > 0 {
        eprintln!("{fails}/{total} directory vectors mismatched");
        std::process::exit(1);
    }
    println!("checked {total} directory vectors: all reproduce their recorded expectation");
}

// ── v1-directory-epoch — a verifier never goes back to an older directory (PLAN-M50 step 1) ─────────────────────
//
// Both roots signed every old directory too, so authenticity cannot refuse a replayed one; only the epoch can. Each
// vector hands a list of directories, in order, to a holder that starts at `min_epoch`; the answer is one result per
// directory. Each case declares its answers and the generator refuses one the core disagrees with.

fn directory_epoch_vectors() -> Vec<Value> {
    let mut rng = ChaCha20Rng::seed_from_u64(0x4550_4f43_4800_0050); // "EPOCH" · M50 — a public TEST seed
    let root_ed = crypto::TestDelegate::generate(&mut rng);
    let root_slh = crypto::TestRootSlh::generate(&mut rng);
    let reg07 = dir_entry("registrar-07", &mut rng);
    let reg11 = dir_entry("registrar-11", &mut rng);
    let at =
        |epoch: u64, entries: Vec<ainra_core::directory::DirectoryEntry>, revoked: Vec<String>| {
            let mut d = dir_base(entries, revoked);
            d.epoch = epoch;
            d.issued_at = 1_000_000 + epoch * 86_400;
            serde_json::to_value(dir_sign(d, &root_ed, &root_slh)).expect("ser dir")
        };
    let both = vec![reg07.clone(), reg11.clone()];
    let d1 = at(1, both.clone(), vec![]);
    let d2 = at(2, both.clone(), vec![]);
    let d3 = at(3, both.clone(), vec![]);
    // Epoch 3 withdraws registrar-07; epoch 2 still accredits it.
    let d3_withdrawn = at(3, vec![reg11.clone()], vec![]);
    // Epoch 3 revokes a checkpoint delegate; epoch 2 does not know it.
    let d3_revoked = at(3, both.clone(), vec![b64::encode(&[0x5Au8; 32])]);
    // A forgery: epoch 3's signatures over a directory that claims epoch 9.
    let mut forged = d3.clone();
    forged["epoch"] = json!(9);
    let roots = (
        b64::encode(&root_ed.public()),
        b64::encode(&root_slh.public()),
    );
    let ok = |epoch: u64, n: usize| json!({ "accept": true, "epoch": epoch, "registrars": n });
    let no = |why: &str| json!({ "accept": false, "refusal": why });
    // name, what it tests, the starting floor, the directories in order, the answers.
    type EpochCase<'a> = (&'a str, &'a str, Option<u64>, Vec<Value>, Vec<Value>);
    let cases: Vec<EpochCase> = vec![
        ("e01-newer-each-time", "directories at epochs 1, 2 and 3, in order: each is accepted", None, vec![d1.clone(), d2.clone(), d3.clone()], vec![ok(1, 2), ok(2, 2), ok(3, 2)]),
        ("e02-same-epoch-again", "the same directory twice: an equal epoch is not a rollback", None, vec![d2.clone(), d2.clone()], vec![ok(2, 2), ok(2, 2)]),
        ("e03-rollback", "epoch 2, then the older epoch 1: both are genuinely signed, and the second is refused", None, vec![d2.clone(), d1.clone()], vec![ok(2, 2), no("rollback")]),
        ("e04-floor-held", "a verifier that starts with floor 3 is handed epoch 2", Some(3), vec![d2.clone()], vec![no("rollback")]),
        ("e05-floor-equal", "a verifier that starts with floor 2 is handed epoch 2", Some(2), vec![d2.clone()], vec![ok(2, 2)]),
        ("e06-no-floor", "no floor at all: the first authentic directory is accepted whatever its epoch", None, vec![d1.clone()], vec![ok(1, 2)]),
        ("e07-forgery-never-raises-the-floor", "epoch 2; then a forgery claiming epoch 9 (refused as unauthentic); then epoch 3, still accepted because the forgery raised nothing", None, vec![d2.clone(), forged, d3.clone()], vec![ok(2, 2), no("unauthentic"), ok(3, 2)]),
        ("e08-withdrawn-registrar-replayed", "epoch 3 withdraws registrar-07; the older epoch 2, which still accredits it, is replayed", None, vec![d3_withdrawn, d2.clone()], vec![ok(3, 1), no("rollback")]),
        ("e09-revoked-delegate-replayed", "epoch 3 revokes a checkpoint delegate; the older epoch 2, which does not know it, is replayed", None, vec![d3_revoked, d2.clone()], vec![ok(3, 2), no("rollback")]),
    ];
    let mut out = Vec::new();
    for (name, what, floor, dirs, want) in cases {
        let mut v = json!({ "name": name, "description": what, "root_ed25519": roots.0, "root_slh": roots.1, "directories": dirs });
        if let Some(f) = floor {
            v["min_epoch"] = json!(f);
        }
        let got = ainra_adapter::directory_epoch_vector_result(&v);
        if got != Value::Array(want.clone()) {
            eprintln!(
                "DIRECTORY-EPOCH VECTOR {name} exists to test {} but the core says {got}",
                Value::Array(want)
            );
            std::process::exit(1);
        }
        v["expect"] = got;
        out.push(v);
    }
    out
}

fn emit_directory_epoch(dir: &str) {
    let vectors = directory_epoch_vectors();
    std::fs::create_dir_all(dir).expect("create dir");
    for v in &vectors {
        std::fs::write(
            Path::new(dir).join(format!("{}.json", v["name"].as_str().unwrap())),
            serde_json::to_string_pretty(v).unwrap(),
        )
        .expect("write directory-epoch vector");
    }
    let manifest = json!({
        "version": "v1-directory-epoch",
        "count": vectors.len(),
        "note": "CC0 directory-rollback conformance vectors (PLAN-M50). Each vector hands a list of dual-root-signed directories, in order, to a verifier that starts at `min_epoch` (0 when absent) and keeps the highest epoch it accepts; `expect` is one answer per directory: {accept:true, epoch, registrars} or {accept:false, refusal}, refusal one of rollback, unauthentic. Authenticity is checked before the epoch, so a forged directory never raises the floor. Real signing; expect computed by ainra-adapter::directory_epoch_vector_result, each checked against the case it exists to test. Regenerate with `make vectors`.",
    });
    std::fs::write(
        Path::new(dir).join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .expect("write manifest");
    println!("wrote {} directory-epoch vectors to {dir}", vectors.len());
}

fn check_directory_epoch(dir: &str) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension().is_some_and(|x| x == "json")
                && p.file_name().is_some_and(|f| f != "manifest.json")
        })
        .collect();
    entries.sort();
    let (mut total, mut fails) = (0, 0);
    for path in entries {
        let v: Value = serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("parse");
        let got = ainra_adapter::directory_epoch_vector_result(&v);
        total += 1;
        if got != v["expect"] {
            eprintln!(
                "DIRECTORY-EPOCH CHECK MISMATCH {}: expected {} got {got}",
                v["name"], v["expect"]
            );
            fails += 1;
        }
    }
    if fails > 0 {
        eprintln!("{fails}/{total} directory-epoch vectors mismatched");
        std::process::exit(1);
    }
    println!("checked {total} directory-epoch vectors: all reproduce their recorded expectation");
}

// ── v1-presentation — RFC 9421 request signatures (PLAN-M34 Task 3, D-062) ────────────────────────────────────
//
// The request exactly as a gate sees it, with the instance key that should have signed it. Every vector declares the
// answer it exists to test (`want`), and the generator refuses to write one whose core verdict disagrees — a vector
// named "moved path" that fails for some other reason tests nothing.

const PRES_NOW: u64 = 1_775_866_600;
const PRES_IID: &str = "i-5eed0001";

struct PresReq {
    method: String,
    authority: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
}

// One argument per thing a signed request is made of; bundling them into a struct would only rename the list.
#[allow(clippy::too_many_arguments)]
fn pres_sign(
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    pres: &str,
    created: u64,
    nonce: &str,
    keyid: &str,
    key: &crypto::HybridKeypair,
) -> PresReq {
    pres_sign_over(
        method,
        path,
        body,
        pres,
        created,
        nonce,
        keyid,
        key,
        Vec::new(),
    )
}

/// `pres_sign` on a request that already carries other headers — another signer's signature among them (D-070). The
/// signer's output REPLACES fields of the same name, which is how it appends its member to someone else's.
#[allow(clippy::too_many_arguments)]
fn pres_sign_over(
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    pres: &str,
    created: u64,
    nonce: &str,
    keyid: &str,
    key: &crypto::HybridKeypair,
    prior: Vec<(String, String)>,
) -> PresReq {
    use ainra_core::presentation::{sign_presentation, SignableRequest, PRESENTATION_HEADER};
    let mut headers = prior;
    headers.push((PRESENTATION_HEADER.to_string(), pres.to_string()));
    let req = SignableRequest {
        method,
        authority: "shop.example",
        path,
        headers: &headers,
        body,
    };
    let add = sign_presentation(&req, keyid, nonce, created, key).expect("sign");
    for (n, v) in add {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(&n));
        headers.push((n, v));
    }
    PresReq {
        method: method.into(),
        authority: "shop.example".into(),
        path: path.into(),
        headers,
        body: body.map(|b| b.to_vec()),
    }
}

fn pres_set(r: &mut PresReq, name: &str, value: &str) {
    for h in r.headers.iter_mut() {
        if h.0.eq_ignore_ascii_case(name) {
            h.1 = value.into();
            return;
        }
    }
    r.headers.push((name.into(), value.into()));
}
fn pres_del(r: &mut PresReq, name: &str) {
    r.headers.retain(|h| !h.0.eq_ignore_ascii_case(name));
}
fn pres_get(r: &PresReq, name: &str) -> String {
    r.headers
        .iter()
        .find(|h| h.0.eq_ignore_ascii_case(name))
        .map(|h| h.1.clone())
        .expect("header")
}

// ── the other reader (D-070) ───────────────────────────────────────────────────────────────────────────────────
// A signature-agent's signature as the Web Bot Auth profile makes one: Ed25519, `tag="web-bot-auth"`, `created` and
// `expires`, `keyid` the RFC 8037 JWK thumbprint, covering `@authority` and its own `signature-agent` member. The
// generator builds it by hand; `make signature-agent-check` has an independent implementation of that profile verify
// it, so a mistake here cannot hide behind AINRA ignoring the member.
const AGENT_LABEL: &str = "sig1";
const AGENT_URI: &str = "https://signer.example";

fn agent_jwk(op: &crypto::HybridKeypair) -> (Value, String) {
    use sha2::{Digest, Sha256};
    let x = b64::encode(&op.public().ed25519);
    let thumb = b64::encode(&Sha256::digest(
        format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#).as_bytes(),
    ));
    (json!({ "kty": "OKP", "crv": "Ed25519", "x": x }), thumb)
}

/// Sign `r` as the signature agent, covering `@authority`, its `signature-agent` member, then `more` — each a
/// (serialized component identifier, value) pair. Returns the (signature-input, signature) members.
fn agent_member(
    r: &PresReq,
    more: &[(String, String)],
    created: u64,
    op: &crypto::HybridKeypair,
) -> (String, String) {
    use base64ct::{Base64, Encoding};
    let (_, kid) = agent_jwk(op);
    let mut lines = vec![
        ("\"@authority\"".to_string(), r.authority.clone()),
        (
            format!("\"signature-agent\";key=\"{AGENT_LABEL}\""),
            format!("\"{AGENT_URI}\""),
        ),
    ];
    lines.extend(more.iter().cloned());
    let ids: Vec<&str> = lines.iter().map(|(c, _)| c.as_str()).collect();
    let params = format!(
        "({});created={created};expires={};keyid=\"{kid}\";alg=\"ed25519\";tag=\"web-bot-auth\"",
        ids.join(" "),
        created + 3600
    );
    let mut base: Vec<String> = lines.iter().map(|(c, v)| format!("{c}: {v}")).collect();
    base.push(format!("\"@signature-params\": {params}"));
    let sig = op.sign(base.join("\n").as_bytes()).expect("sign").ed25519;
    (
        format!("{AGENT_LABEL}={params}"),
        format!("{AGENT_LABEL}=:{}:", Base64::encode_string(&sig)),
    )
}

fn presentation_vectors() -> Vec<Value> {
    use ainra_core::presentation::{content_digest, PRESENTATION_HEADER};
    let mut rng = ChaCha20Rng::seed_from_u64(0x4149_4E52_4100_9421); // "AINRA" ⊕ RFC 9421 — a public TEST seed
    let key = crypto::HybridKeypair::generate(&mut rng);
    let other = crypto::HybridKeypair::generate(&mut rng);
    let op = crypto::HybridKeypair::generate(&mut rng); // the signature agent's key (its Ed25519 half), D-070
    let pk = key.public();
    // What PRESENTATION_HEADER carries: since D-065 usually a digest reference; one vector carries a bundle-shaped
    // value, because the signature covers the header whatever it holds.
    let pres_ref = content_digest(b"ainra presentation vector: the stable part of a bundle");
    let pres_full = b64::encode(br#"{"claims":"eyJzdWIiOiJhaW5yYTpyZWdpc3RyYXItMDc6YWNtZTpib3RAMS4wLjAifQ","freshness":"F2"}"#);
    let body: &[u8] = br#"{"sku":"A-1","qty":2}"#;
    let sig = |r: &PresReq| pres_get(r, "signature");
    let zero_half = |field: &str, ed: bool| -> String {
        use base64ct::{Base64, Encoding};
        let inner = field
            .strip_prefix("ainra=:")
            .unwrap()
            .strip_suffix(':')
            .unwrap();
        let mut raw = Base64::decode_vec(inner).unwrap();
        let range = if ed { 0..64 } else { 64..raw.len() };
        for b in &mut raw[range] {
            *b = 0;
        }
        format!("ainra=:{}:", Base64::encode_string(&raw))
    };

    struct Case {
        name: &'static str,
        what: &'static str,
        req: PresReq,
        max_age: u64,
        seen: Vec<&'static str>,
        want: &'static str,
        /// D-070: what the signature agent's own verifier must conclude about its member, when the vector has one.
        other: Option<bool>,
    }
    let base = |m: &str, p: &str, b: Option<&[u8]>| {
        pres_sign(m, p, b, &pres_ref, PRES_NOW, "r-0001", PRES_IID, &key)
    };
    let mut cases: Vec<Case> = Vec::new();
    let mut add = |name, what, req, want| {
        cases.push(Case {
            name,
            what,
            req,
            max_age: 300,
            seen: vec![],
            want,
            other: None,
        })
    };

    add(
        "p01-valid-get",
        "a GET with no body, signed by the running copy",
        base("GET", "/orders", None),
        "ok",
    );
    add(
        "p02-valid-post-with-body",
        "a POST whose body is covered through content-digest",
        base("POST", "/orders", Some(body)),
        "ok",
    );
    add(
        "p03-valid-bundle-in-header",
        "the header carries a bundle rather than a digest reference",
        pres_sign(
            "GET", "/orders", None, &pres_full, PRES_NOW, "r-0003", PRES_IID, &key,
        ),
        "ok",
    );
    add(
        "p04-valid-at-max-age",
        "signed exactly 300 s ago: the window is inclusive",
        pres_sign(
            "GET",
            "/orders",
            None,
            &pres_ref,
            PRES_NOW - 300,
            "r-0004",
            PRES_IID,
            &key,
        ),
        "ok",
    );
    add(
        "p05-valid-at-max-future",
        "signed 30 s in the future: the clock-skew tolerance is inclusive",
        pres_sign(
            "GET",
            "/orders",
            None,
            &pres_ref,
            PRES_NOW + 30,
            "r-0005",
            PRES_IID,
            &key,
        ),
        "ok",
    );
    {
        let mut r = base("GET", "/orders", None);
        r.headers = r
            .headers
            .into_iter()
            .map(|(k, v)| (k.to_uppercase(), v))
            .collect();
        add(
            "p06-valid-header-names-any-case",
            "header names match case-insensitively",
            r,
            "ok",
        );
    }
    {
        let mut r = base("GET", "/orders", None);
        pres_del(&mut r, "signature");
        pres_del(&mut r, "signature-input");
        add(
            "p07-unsigned",
            "no signature at all, under a policy that requires one",
            r,
            "presentation_unsigned",
        );
    }
    {
        let mut r = base("GET", "/orders", None);
        pres_del(&mut r, "signature");
        add(
            "p08-input-without-signature",
            "signature-input present, signature missing",
            r,
            "presentation_unsigned",
        );
    }
    {
        let mut r = base("GET", "/orders", None);
        pres_del(&mut r, "signature-input");
        add(
            "p09-signature-without-input",
            "signature present, signature-input missing",
            r,
            "presentation_unsigned",
        );
    }
    {
        let mut r = base("POST", "/orders", Some(body));
        r.path = "/admin/refunds".into();
        add(
            "p10-moved-path",
            "the signed request replayed against another path",
            r,
            "presentation_sig_invalid",
        );
    }
    {
        let mut r = base("POST", "/orders", Some(body));
        r.authority = "evil.example".into();
        add(
            "p11-moved-authority",
            "the signed request replayed against another host",
            r,
            "presentation_sig_invalid",
        );
    }
    {
        let mut r = base("POST", "/orders", Some(body));
        r.method = "PUT".into();
        add(
            "p12-altered-method",
            "the method changed after signing",
            r,
            "presentation_sig_invalid",
        );
    }
    {
        let mut r = base("POST", "/orders", Some(body));
        r.body = Some(br#"{"sku":"A-1","qty":200}"#.to_vec());
        add(
            "p13-altered-body",
            "the body changed; the digest header still describes the old one",
            r,
            "presentation_sig_invalid",
        );
    }
    {
        let mut r = base("POST", "/orders", Some(body));
        let nb = br#"{"sku":"A-1","qty":200}"#.to_vec();
        pres_set(&mut r, "content-digest", &content_digest(&nb));
        r.body = Some(nb);
        add(
            "p14-altered-body-and-digest",
            "body and digest both changed consistently; the signature covered the old digest",
            r,
            "presentation_sig_invalid",
        );
    }
    {
        let mut r = base("GET", "/orders", None);
        pres_set(
            &mut r,
            PRESENTATION_HEADER,
            &content_digest(b"a different bundle"),
        );
        add(
            "p15-swapped-presentation",
            "another presentation under the same signature",
            r,
            "presentation_sig_invalid",
        );
    }
    add(
        "p16-wrong-key",
        "signed by a key that is not this instance credential's",
        pres_sign(
            "GET", "/orders", None, &pres_ref, PRES_NOW, "r-0016", PRES_IID, &other,
        ),
        "presentation_sig_invalid",
    );
    add(
        "p17-keyid-names-another-copy",
        "keyid names a different instance credential",
        pres_sign(
            "GET",
            "/orders",
            None,
            &pres_ref,
            PRES_NOW,
            "r-0017",
            "i-5eed0002",
            &key,
        ),
        "presentation_sig_invalid",
    );
    {
        let mut r = base("GET", "/orders", None);
        let i = pres_get(&r, "signature-input").replace("ainra-hybrid-v1", "ed25519");
        pres_set(&mut r, "signature-input", &i);
        add(
            "p18-alg-not-hybrid",
            "alg claims a single algorithm: hybrid or invalid",
            r,
            "presentation_sig_invalid",
        );
    }
    {
        let mut r = base("GET", "/orders", None);
        let i = pres_get(&r, "signature-input").replace("\"@path\" ", "");
        pres_set(&mut r, "signature-input", &i);
        add(
            "p19-path-not-covered",
            "the covered set leaves out @path",
            r,
            "presentation_sig_invalid",
        );
    }
    {
        let mut r = base("POST", "/orders", None);
        r.body = Some(body.to_vec());
        add(
            "p20-body-not-covered",
            "a body arrives that the signature never covered",
            r,
            "presentation_sig_invalid",
        );
    }
    {
        let r = pres_sign(
            "GET",
            "/orders",
            None,
            &pres_ref,
            PRES_NOW - 301,
            "r-0021",
            PRES_IID,
            &key,
        );
        add(
            "p21-stale",
            "signed 301 s ago: one second outside the window",
            r,
            "presentation_stale",
        );
    }
    {
        let r = pres_sign(
            "GET",
            "/orders",
            None,
            &pres_ref,
            PRES_NOW + 31,
            "r-0022",
            PRES_IID,
            &key,
        );
        add(
            "p22-from-the-future",
            "signed 31 s ahead: beyond the skew tolerance",
            r,
            "presentation_stale",
        );
    }
    {
        let mut r = pres_sign(
            "GET",
            "/orders",
            None,
            &pres_ref,
            PRES_NOW - 301,
            "r-0023",
            PRES_IID,
            &key,
        );
        r.path = "/admin".into();
        add(
            "p23-stale-and-moved",
            "both stale and moved: freshness is checked before the signature",
            r,
            "presentation_stale",
        );
    }
    {
        let mut r = base("GET", "/orders", None);
        let s = sig(&r);
        pres_set(&mut r, "signature", "ainra=:!!notbase64!!:");
        let _ = s;
        add(
            "p25-signature-not-base64",
            "the signature field is not a byte sequence",
            r,
            "presentation_sig_invalid",
        );
    }
    {
        let mut r = base("GET", "/orders", None);
        let s = sig(&r);
        let cut = format!("{}:", &s[..s.len() - 9]);
        pres_set(&mut r, "signature", &cut);
        add(
            "p26-signature-truncated",
            "the signature is shorter than both halves together",
            r,
            "presentation_sig_invalid",
        );
    }
    {
        let mut r = base("GET", "/orders", None);
        let z = zero_half(&sig(&r), true);
        pres_set(&mut r, "signature", &z);
        add(
            "p27-ed25519-half-zeroed",
            "only the ML-DSA-65 half is valid",
            r,
            "presentation_sig_invalid",
        );
    }
    {
        let mut r = base("GET", "/orders", None);
        let z = zero_half(&sig(&r), false);
        pres_set(&mut r, "signature", &z);
        add(
            "p28-mldsa-half-zeroed",
            "only the Ed25519 half is valid",
            r,
            "presentation_sig_invalid",
        );
    }
    {
        let mut r = base("GET", "/orders", None);
        let i = format!("{};expires=1775867000", pres_get(&r, "signature-input"));
        pres_set(&mut r, "signature-input", &i);
        add(
            "p29-extra-parameter",
            "a parameter outside the profile: the parser accepts exactly one shape",
            r,
            "presentation_sig_invalid",
        );
    }
    {
        let mut r = base("GET", "/orders", None);
        let i = pres_get(&r, "signature-input").replace("nonce=\"r-0001\"", "nonce=\"r 0001\"");
        pres_set(&mut r, "signature-input", &i);
        add(
            "p30-nonce-outside-charset",
            "a nonce with a space in it",
            r,
            "presentation_sig_invalid",
        );
    }
    // Same bytes, non-canonical text: the last base64 character before the padding carries two data bits and four
    // zero bits; flipping the lowest bit changes the text, not the bytes a lenient decoder returns. A trust root's
    // front door accepts exactly one encoding of a signature.
    {
        let mut r = base("GET", "/orders", None);
        let s0 = sig(&r);
        let inner = s0
            .strip_prefix("ainra=:")
            .unwrap()
            .strip_suffix(':')
            .unwrap();
        let body = inner.trim_end_matches('=');
        let alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let last = body.chars().last().unwrap();
        let idx = alpha.find(last).unwrap() ^ 1;
        let flipped = format!(
            "{}{}{}",
            &body[..body.len() - 1],
            &alpha[idx..idx + 1],
            &inner[body.len()..]
        );
        pres_set(&mut r, "signature", &format!("ainra=:{flipped}:"));
        add(
            "p33-signature-noncanonical-base64",
            "the same signature bytes in a non-canonical encoding",
            r,
            "presentation_sig_invalid",
        );
    }
    // ── D-070: one request, two readers ──────────────────────────────────────────────────────────────────────────
    // A signature agent signs first; the running copy appends its own member. Neither signature covers the other.
    let agent_signed = |m: &str, p: &str, b: Option<&[u8]>, nonce: &str| -> PresReq {
        let mut r = PresReq {
            method: m.into(),
            authority: "shop.example".into(),
            path: p.into(),
            headers: vec![(
                "signature-agent".into(),
                format!("{AGENT_LABEL}=\"{AGENT_URI}\""),
            )],
            body: None,
        };
        let (i, sg) = agent_member(&r, &[], PRES_NOW, &op);
        r.headers.push(("signature-input".into(), i));
        r.headers.push(("signature".into(), sg));
        pres_sign_over(
            m, p, b, &pres_ref, PRES_NOW, nonce, PRES_IID, &key, r.headers,
        )
    };
    let mut extra: Vec<Case> = Vec::new();
    let mut both = |name, what, req, want, other| {
        extra.push(Case {
            name,
            what,
            req,
            max_age: 300,
            seen: vec![],
            want,
            other: Some(other),
        })
    };
    both(
        "p34-beside-a-signature-agent",
        "a signature agent signed first and the running copy appended its member: each reader reads its own",
        agent_signed("GET", "/orders", None, "r-0034"),
        "ok",
        true,
    );
    {
        // The same two signatures, each signer's fields on lines of their own: one field, its lines joined.
        let r0 = agent_signed("POST", "/orders", Some(body), "r-0035");
        let mut r = PresReq {
            headers: Vec::new(),
            ..r0
        };
        for (k, v) in agent_signed("POST", "/orders", Some(body), "r-0035").headers {
            if k == "signature-input" || k == "signature" {
                let (agent, own) = v.split_once(", ").expect("two members");
                r.headers.push((k.clone(), agent.into()));
                r.headers.push((k, own.into()));
            } else {
                r.headers.push((k, v));
            }
        }
        both(
            "p35-beside-a-signature-agent-own-lines",
            "the same with a body, each signer's members on header lines of their own",
            r,
            "ok",
            true,
        );
    }
    {
        // The running copy signed first; the signature agent appended after it.
        let mut r = base("GET", "/orders", None);
        r.headers.insert(
            0,
            (
                "signature-agent".into(),
                format!("{AGENT_LABEL}=\"{AGENT_URI}\""),
            ),
        );
        let (i, sg) = agent_member(&r, &[], PRES_NOW, &op);
        let fi = format!("{}, {i}", pres_get(&r, "signature-input"));
        let fs = format!("{}, {sg}", pres_get(&r, "signature"));
        pres_set(&mut r, "signature-input", &fi);
        pres_set(&mut r, "signature", &fs);
        both(
            "p36-ainra-member-first",
            "AINRA's member first, the signature agent's after it",
            r,
            "ok",
            true,
        );
    }
    {
        // Each signature stands alone: one that fails its own verifier does not change the other's answer.
        let mut r = agent_signed("GET", "/orders", None, "r-0037");
        let s0 = pres_get(&r, "signature");
        let (agent, own) = s0.split_once(", ").unwrap();
        let flipped = {
            use base64ct::{Base64, Encoding};
            let inner = agent
                .strip_prefix("sig1=:")
                .unwrap()
                .strip_suffix(':')
                .unwrap();
            let mut raw = Base64::decode_vec(inner).unwrap();
            raw[0] ^= 1;
            format!("sig1=:{}:", Base64::encode_string(&raw))
        };
        pres_set(&mut r, "signature", &format!("{flipped}, {own}"));
        both(
            "p37-signature-agent-signature-broken",
            "the signature agent's signature is broken; AINRA's still holds, and each verifier says so of its own",
            r,
            "ok",
            false,
        );
    }
    {
        let mut r = agent_signed("GET", "/orders", None, "r-0038");
        let (i, _) = pres_get(&r, "signature-input")
            .split_once(", ")
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .unwrap();
        let (sg, _) = pres_get(&r, "signature")
            .split_once(", ")
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .unwrap();
        pres_set(&mut r, "signature-input", &i);
        pres_set(&mut r, "signature", &sg);
        both(
            "p38-signature-agent-only",
            "signed by the signature agent alone: unsigned as far as AINRA is concerned",
            r,
            "presentation_unsigned",
            true,
        );
    }
    {
        let mut r = agent_signed("GET", "/orders", None, "r-0039");
        let (sg, _) = pres_get(&r, "signature")
            .split_once(", ")
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .unwrap();
        pres_set(&mut r, "signature", &sg);
        add(
            "p39-ainra-input-without-ainra-signature",
            "signature-input names an ainra member; signature carries only the signature agent's",
            r,
            "presentation_unsigned",
        );
    }
    {
        let mut r = base("GET", "/orders", None);
        let i = pres_get(&r, "signature-input");
        pres_set(&mut r, "signature-input", &format!("{i}, {i}"));
        add(
            "p40-two-ainra-members",
            "two ainra members: which one is AINRA's is a guess, and a trust root does not guess",
            r,
            "presentation_sig_invalid",
        );
    }
    {
        let mut r = base("GET", "/orders", None);
        let i = pres_get(&r, "signature-input");
        pres_set(
            &mut r,
            "signature-input",
            &format!("other=(\"@authority\");note=\"open, {i}"),
        );
        add(
            "p41-unterminated-quote",
            "another member opens a quoted string that never closes",
            r,
            "presentation_sig_invalid",
        );
    }
    {
        let mut r = base("GET", "/orders", None);
        let i = pres_get(&r, "signature-input");
        pres_set(&mut r, "signature-input", &format!("{i},"));
        add(
            "p42-empty-member",
            "a trailing comma: an empty dictionary member",
            r,
            "presentation_sig_invalid",
        );
    }
    {
        let mut r = base("GET", "/orders", None);
        let (i, sg) = (pres_get(&r, "signature-input"), pres_get(&r, "signature"));
        pres_set(
            &mut r,
            "signature-input",
            &format!("other=(\"@authority\");note=\"a, ainra=(\\\"x\\\")\", {i}"),
        );
        pres_set(&mut r, "signature", &format!("other=:AAAA:, {sg}"));
        add(
            "p43-comma-inside-another-members-string",
            "a comma (and the text ainra=) inside another member's quoted string is not a member boundary",
            r,
            "ok",
        );
    }
    {
        // The signature agent signs LAST and covers AINRA's signature: its inputs, its value, and every component
        // AINRA's covered (the union the signature-agent profile requires of an outer signer).
        let mut r = base("GET", "/orders", None);
        r.headers.insert(
            0,
            (
                "signature-agent".into(),
                format!("{AGENT_LABEL}=\"{AGENT_URI}\""),
            ),
        );
        let ai = pres_get(&r, "signature-input");
        let asg = pres_get(&r, "signature");
        let more = vec![
            ("\"@method\"".to_string(), r.method.clone()),
            ("\"@path\"".to_string(), r.path.clone()),
            (
                format!("\"{PRESENTATION_HEADER}\""),
                pres_get(&r, PRESENTATION_HEADER),
            ),
            (
                "\"signature-input\";key=\"ainra\"".to_string(),
                ai.strip_prefix("ainra=").unwrap().to_string(),
            ),
            (
                "\"signature\";key=\"ainra\"".to_string(),
                asg.strip_prefix("ainra=").unwrap().to_string(),
            ),
        ];
        let (i, sg) = agent_member(&r, &more, PRES_NOW, &op);
        pres_set(&mut r, "signature-input", &format!("{ai}, {i}"));
        pres_set(&mut r, "signature", &format!("{asg}, {sg}"));
        both(
            "p44-signature-agent-covers-ainra",
            "the signature agent's outer signature covers AINRA's: evidence it was present, which AINRA neither needs nor reads",
            r,
            "ok",
            true,
        );
    }
    {
        let mut r = base("GET", "/orders", None);
        let (i, sg) = (pres_get(&r, "signature-input"), pres_get(&r, "signature"));
        pres_set(
            &mut r,
            "signature-input",
            &i.replacen("ainra=", "ainra2=", 1),
        );
        pres_set(&mut r, "signature", &sg.replacen("ainra=", "ainra2=", 1));
        add(
            "p45-label-ainra2",
            "the right signature under the label ainra2: the label is matched exactly, not by prefix",
            r,
            "presentation_unsigned",
        );
    }
    {
        let mut r = base("GET", "/orders", None);
        let (i, sg) = (pres_get(&r, "signature-input"), pres_get(&r, "signature"));
        pres_set(
            &mut r,
            "signature-input",
            &i.replacen("ainra=", "AINRA=", 1),
        );
        pres_set(&mut r, "signature", &sg.replacen("ainra=", "AINRA=", 1));
        add(
            "p46-label-uppercase",
            "dictionary keys are lowercase; AINRA= is not a key, so the field does not parse",
            r,
            "presentation_sig_invalid",
        );
    }
    cases.push(Case {
        name: "p24-replayed",
        what: "a correctly signed request whose nonce the cache has already seen",
        req: base("GET", "/orders", None),
        max_age: 300,
        seen: vec!["r-0001"],
        want: "presentation_replayed",
        other: None,
    });
    {
        let mut r = base("GET", "/orders", None);
        r.path = "/admin".into();
        cases.push(Case { name: "p31-replayed-but-moved", what: "a seen nonce on a moved request: the nonce is asked only after the signature holds",
        req: r, max_age: 300, seen: vec!["r-0001"], want: "presentation_sig_invalid", other: None });
    }
    cases.push(Case {
        name: "p32-verifier-policy-60s",
        what: "a verifier that accepts only 60 s refuses a 61 s-old signature",
        req: pres_sign(
            "GET",
            "/orders",
            None,
            &pres_ref,
            PRES_NOW - 61,
            "r-0032",
            PRES_IID,
            &key,
        ),
        max_age: 60,
        seen: vec![],
        want: "presentation_stale",
        other: None,
    });

    cases.extend(extra);
    cases.sort_by(|a, b| a.name.cmp(b.name));

    let mut out = Vec::new();
    for c in cases {
        let mut v = json!({
            "name": c.name,
            "description": c.what,
            "request": {
                "method": c.req.method, "authority": c.req.authority, "path": c.req.path,
                "headers": c.req.headers.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
                "body_b64u": c.req.body.as_ref().map(|b| b64::encode(b)),
            },
            "instance": { "iid": PRES_IID, "ikey": { "ed25519": b64::encode(&pk.ed25519), "mldsa65": b64::encode(&pk.mldsa65) } },
            "now": PRES_NOW,
            "max_age_secs": c.max_age,
            "seen_nonces": c.seen,
        });
        if let Some(valid) = c.other {
            v["other_signer"] = json!({
                "label": AGENT_LABEL, "signature_agent": AGENT_URI, "jwk": agent_jwk(&op).0, "valid": valid,
                "note": "the signature agent's own signature (Web Bot Auth profile); AINRA does not read it — `make signature-agent-check` has an independent implementation verify it",
            });
        }
        let got = presentation_result(&v);
        let ok = if c.want == "ok" {
            got["ok"] == json!(true)
        } else {
            got["reason"] == json!(c.want)
        };
        if !ok {
            eprintln!(
                "PRESENTATION VECTOR {} exists to test `{}` but the core says {got}",
                c.name, c.want
            );
            std::process::exit(1);
        }
        v["expect"] = got;
        out.push(v);
    }
    out
}

fn emit_presentation(dir: &str) {
    let vectors = presentation_vectors();
    std::fs::create_dir_all(dir).expect("create dir");
    for v in &vectors {
        std::fs::write(
            Path::new(dir).join(format!("{}.json", v["name"].as_str().unwrap())),
            serde_json::to_string_pretty(v).unwrap(),
        )
        .expect("write presentation vector");
    }
    let accept = vectors
        .iter()
        .filter(|v| v["expect"]["ok"] == json!(true))
        .count();
    let manifest = json!({
        "version": "v1-presentation",
        "count": vectors.len(),
        "accept": accept,
        "reject": vectors.len() - accept,
        "note": "CC0 presentation conformance vectors: RFC 9421 request signatures by a running copy's instance key (D-062). Real hybrid signing; expect computed by ainra-core::presentation::verify_presentation, each checked against the case it exists to test. Vectors with `other_signer` also carry a signature agent's signature (D-070), which AINRA does not read; `make signature-agent-check` has an independent implementation verify it. Regenerate with `make vectors`.",
    });
    std::fs::write(
        Path::new(dir).join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .expect("write manifest");
    println!(
        "wrote {} presentation vectors ({accept} accept) to {dir}",
        vectors.len()
    );
}

fn check_presentation(dir: &str) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension().is_some_and(|x| x == "json")
                && p.file_name().is_some_and(|f| f != "manifest.json")
        })
        .collect();
    entries.sort();
    let (mut total, mut fails) = (0, 0);
    for path in entries {
        let v: Value = serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("parse");
        let got = presentation_result(&v);
        total += 1;
        if got != v["expect"] {
            eprintln!(
                "PRESENTATION CHECK MISMATCH {}: expected {} got {got}",
                v["name"], v["expect"]
            );
            fails += 1;
        }
    }
    if fails > 0 {
        eprintln!("{fails}/{total} presentation vectors mismatched");
        std::process::exit(1);
    }
    println!("checked {total} presentation vectors: all reproduce their recorded expectation");
}

// ── v1-gate — what a GATE decides (D-073) ───────────────────────────────────────────────────────────────────────
//
// Every other family here has fixture semantics: the vector supplies the anchors, the freshness class, the status
// list and when it was issued, and the verify function is told to believe them. That is what a self-contained
// vector needs, and it is why the corpus could not see D-072 — the Rust gate path taking the status list on the
// presenter's word. A gate believes none of those things: it takes a DIRECTORY and checks it against the roots, it
// applies its own clock, audience and freshness class, and it accepts only status the registrar signed.
//
// So each vector here is a gate's whole input — directory, roots, the bundle as a presenter sends it, and the gate's
// clock, audience and class — and the answer is what `verify_gate` says after `accredit`. Each declares the answer
// it exists to test (`want`); the generator refuses to write one whose core verdict disagrees.

/// D-130: what the root pins of a status publication — the SHA-256 of the bytes the registrar signed.
fn status_pin(uri: &str, len: u64, issued_at: u64, list: &str) -> String {
    use sha2::{Digest, Sha256};
    let msg = status::publication_signing_bytes(uri, len, issued_at, list).expect("status bytes");
    b64::encode(&Sha256::digest(msg.as_bytes()))
}

/// Sign a status publication the way a registrar's status service does, and put it on the bundle.
fn gate_sign_status(p: &mut WirePresentation, uri: &str, key: &crypto::HybridKeypair) {
    let msg =
        status::publication_signing_bytes(uri, p.status_len, p.status_issued_at, &p.status_list)
            .expect("status signing bytes");
    let sig = key.sign(msg.as_bytes()).expect("sign status");
    p.status_uri = Some(uri.to_string());
    p.status_sig_ed25519 = Some(b64::encode(&sig.ed25519));
    p.status_sig_mldsa65 = Some(b64::encode(&sig.mldsa65));
}

fn gate_vectors() -> Vec<Value> {
    let mut rng = ChaCha20Rng::seed_from_u64(0x4741_5445_0000_0072); // "GATE" · D-072 — a public TEST seed
    let root_ed = crypto::TestDelegate::generate(&mut rng); // stand-in for the FROST group key
    let root_slh = crypto::TestRootSlh::generate(&mut rng);
    let status_key = crypto::HybridKeypair::generate(&mut rng);
    let stranger_key = crypto::HybridKeypair::generate(&mut rng);
    let roots = json!({ "root_ed25519": b64::encode(&root_ed.public()), "root_slh": b64::encode(&root_slh.public()) });

    // One passport, twice: with its status bit clear, and with it set. Same claims, same keys, same log.
    let mut params = valid_params(0);
    params.delegate_checkpoint = true;
    // A thirty-day window, so the freshness cases (an hour later) are about freshness and not about expiry.
    params.exp = params.nbf + 30 * 24 * 3600;
    let clear = build(&params);
    params.status_revoked = true;
    let revoked = build(&params);
    let uri = format!("status://{}/1", clear.registrar);
    let entry = |status: Option<&crypto::HybridKeypair>| ainra_core::directory::DirectoryEntry {
        registrar: clear.registrar.clone(),
        issuer_ed25519: b64::encode(&clear.issuer_pub.ed25519),
        issuer_mldsa65: b64::encode(&clear.issuer_pub.mldsa65),
        log_root_slh: b64::encode(&clear.root_pub),
        status_ed25519: status
            .map(|k| b64::encode(&k.public().ed25519))
            .unwrap_or_default(),
        status_mldsa65: status
            .map(|k| b64::encode(&k.public().mldsa65))
            .unwrap_or_default(),
        status_uri: uri.clone(),
        distrust_from_leaf: None,
        distrust_root: None,
        distrust_status: None,
        chains_bound_from_leaf: None,
    };
    let dir = |entries: Vec<ainra_core::directory::DirectoryEntry>,
               revoked_delegates: Vec<String>| {
        serde_json::to_value(dir_sign(
            dir_base(entries, revoked_delegates),
            &root_ed,
            &root_slh,
        ))
        .expect("ser dir")
    };
    let directory = dir(vec![entry(Some(&status_key))], vec![]);

    // The honest bundles: a real publication, signed by the registrar's status key, issued ten seconds ago.
    let honest = |b: &Built| -> WirePresentation {
        let mut p = wire_valid("-", "-", b).presentation;
        gate_sign_status(&mut p, &uri, &status_key);
        p
    };
    let good = honest(&clear);
    let bad = honest(&revoked);
    let now = good.now;
    let val = |p: &WirePresentation| serde_json::to_value(p).expect("ser bundle");

    struct Case {
        name: &'static str,
        what: &'static str,
        directory: Value,
        bundle: Value,
        now: u64,
        audience: &'static str,
        freshness: &'static str,
        want: &'static str,
    }
    let mut cases: Vec<Case> = Vec::new();
    let mut add = |name, what, bundle: Value, want| {
        cases.push(Case {
            name,
            what,
            directory: directory.clone(),
            bundle,
            now,
            audience: "",
            freshness: "F2",
            want,
        })
    };

    add(
        "g01-valid",
        "a passport whose status the registrar signed ten seconds ago",
        val(&good),
        "valid",
    );
    add(
        "g02-revoked",
        "the same passport after revocation, in a publication the registrar signed",
        val(&bad),
        "revoked",
    );

    // ── status the registrar did not sign (D-072) ────────────────────────────────────────────────────────────────
    {
        let mut p = bad.clone();
        p.status_list = good.status_list.clone();
        p.status_issued_at = now;
        add(
            "g03-revoked-brings-an-all-clear-list",
            "THE D-072 ATTACK: the revoked passport with the earlier list and an issue time of now, under the signature it has",
            val(&p),
            "stale_status",
        );
    }
    {
        let mut p = good.clone();
        p.status_issued_at += 1;
        add(
            "g04-status-redated",
            "the issue time moved by one second",
            val(&p),
            "stale_status",
        );
    }
    {
        let mut p = good.clone();
        p.status_list.push('A');
        add(
            "g05-status-byte-appended",
            "one character appended to the list: it still decodes to the same bits",
            val(&p),
            "stale_status",
        );
    }
    {
        let mut p = good.clone();
        p.status_len += 8;
        add(
            "g06-status-length-changed",
            "the declared length changed",
            val(&p),
            "stale_status",
        );
    }
    {
        let mut p = good.clone();
        p.status_sig_ed25519 = None;
        p.status_sig_mldsa65 = None;
        add(
            "g07-status-unsigned",
            "no status signature at all — what every fixture vector looks like",
            val(&p),
            "stale_status",
        );
    }
    {
        let mut p = good.clone();
        p.status_sig_mldsa65 = None;
        add(
            "g08-status-classical-half-only",
            "the post-quantum half of the status signature removed",
            val(&p),
            "stale_status",
        );
    }
    {
        let mut p = good.clone();
        p.status_sig_ed25519 = Some(b64::encode(&[0u8; 64]));
        add(
            "g09-status-classical-half-zeroed",
            "the classical half of the status signature zeroed",
            val(&p),
            "stale_status",
        );
    }
    {
        let mut p = good.clone();
        p.status_uri = Some("status://someone-else/1".into());
        add(
            "g10-status-other-uri",
            "the bundle says the status was published under another URI",
            val(&p),
            "stale_status",
        );
    }
    {
        let mut p = good.clone();
        p.status_uri = None;
        add(
            "g11-status-no-uri",
            "the status signature with no URI to bind it to",
            val(&p),
            "stale_status",
        );
    }
    {
        let mut p = wire_valid("-", "-", &clear).presentation;
        gate_sign_status(&mut p, &uri, &stranger_key);
        add(
            "g12-status-signed-by-another-key",
            "a well-formed publication signed by a key the directory does not publish",
            val(&p),
            "stale_status",
        );
    }
    {
        // Authentication comes first: a bundle wrong in two ways is refused for its status, as `@ainra/sdk` refuses it.
        let mut p = good.clone();
        p.status_issued_at += 1;
        p.issuer_sig.ed25519 = b64::encode(&[0u8; 64]);
        add(
            "g13-forged-status-and-forged-issuer",
            "the status re-dated AND the issuer signature zeroed: status is checked first",
            val(&p),
            "stale_status",
        );
    }

    // ── what the presenter does not get to choose (D-068) ────────────────────────────────────────────────────────
    {
        let mut p = good.clone();
        p.freshness = "F3".into();
        cases.push(Case {
            name: "g14-presenter-claims-f3",
            what: "an hour-old status; the bundle advertises F3, the gate runs F2",
            directory: directory.clone(),
            bundle: val(&p),
            now: now + 3600,
            audience: "",
            freshness: "F2",
            want: "stale_status",
        });
        cases.push(Case {
            name: "g15-gate-runs-f3",
            what: "the same hour-old status at a gate whose own class is F3",
            directory: directory.clone(),
            bundle: val(&good),
            now: now + 3600,
            audience: "",
            freshness: "F3",
            want: "valid",
        });
    }
    cases.push(Case {
        name: "g16-f2-at-its-bound",
        what: "a status exactly 300 s old under F2: the bound is inclusive",
        directory: directory.clone(),
        bundle: val(&good),
        now: good.status_issued_at + 300,
        audience: "",
        freshness: "F2",
        want: "valid",
    });
    cases.push(Case {
        name: "g17-f2-past-its-bound",
        what: "a status 301 s old under F2",
        directory: directory.clone(),
        bundle: val(&good),
        now: good.status_issued_at + 301,
        audience: "",
        freshness: "F2",
        want: "stale_status",
    });
    {
        // A genuine earlier publication of the same passport, moved into the bundle from after its revocation: a
        // replay of a real snapshot. Authentication does not close this — the freshness class bounds it — and the
        // corpus says so rather than leaving it to be assumed.
        let mut p = bad.clone();
        p.status_list = good.status_list.clone();
        p.status_issued_at = good.status_issued_at;
        p.status_sig_ed25519 = good.status_sig_ed25519.clone();
        p.status_sig_mldsa65 = good.status_sig_mldsa65.clone();
        cases.push(Case { name: "g18-genuine-earlier-publication-replayed", what: "the revoked passport with the registrar's own earlier publication, inside the freshness class: accepted — the bound, stated",
            directory: directory.clone(), bundle: val(&p), now, audience: "", freshness: "F2", want: "valid" });
        cases.push(Case {
            name: "g19-genuine-earlier-publication-aged-out",
            what: "the same replay once the publication is older than the class",
            directory: directory.clone(),
            bundle: val(&p),
            now: good.status_issued_at + 301,
            audience: "",
            freshness: "F2",
            want: "stale_status",
        });
    }
    {
        let mut p = good.clone();
        p.mandate_revocations = vec!["m-anything".into()];
        cases.push(Case { name: "g20-presenter-supplies-mandate-revocations", what: "a mandate-revocation set from the presenter: there is no dynamic feed, so a gate reads none",
            directory: directory.clone(), bundle: val(&p), now, audience: "", freshness: "F2", want: "valid" });
    }
    {
        // The checkpoint is delegate-signed. The DIRECTORY says which delegates are revoked; the bundle's own list
        // is a fixture field and a gate ignores it in both directions.
        let fp = wire_cert_fingerprint(good.checkpoint_sig.cert.as_ref().expect("delegate cert"));
        let mut p = good.clone();
        p.revoked_delegates = vec![fp.clone()];
        cases.push(Case {
            name: "g21-presenter-revokes-its-own-delegate",
            what: "the bundle lists its checkpoint delegate as revoked; the directory does not",
            directory: directory.clone(),
            bundle: val(&p),
            now,
            audience: "",
            freshness: "F2",
            want: "valid",
        });
        cases.push(Case {
            name: "g22-directory-revokes-the-delegate",
            what: "the directory revokes the checkpoint delegate; the bundle says nothing",
            directory: dir(vec![entry(Some(&status_key))], vec![fp]),
            bundle: val(&good),
            now,
            audience: "",
            freshness: "F2",
            want: "checkpoint_invalid",
        });
    }

    // ── the directory ────────────────────────────────────────────────────────────────────────────────────────────
    {
        let mut other = entry(Some(&status_key));
        other.registrar = "registrar-99".into();
        other.status_uri = "status://registrar-99/1".into();
        cases.push(Case {
            name: "g23-registrar-not-in-the-directory",
            what: "a directory that accredits someone else",
            directory: dir(vec![other], vec![]),
            bundle: val(&good),
            now,
            audience: "",
            freshness: "F2",
            want: "unknown_registrar",
        });
    }
    cases.push(Case {
        name: "g24-registrar-publishes-no-status-key",
        what: "an accredited registrar with no status key: its revocations cannot be authenticated",
        directory: dir(vec![entry(None)], vec![]),
        bundle: val(&good),
        now,
        audience: "",
        freshness: "F2",
        want: "stale_status",
    });
    {
        let mut d = directory.clone();
        d["epoch"] = json!(2);
        cases.push(Case {
            name: "g25-directory-does-not-verify",
            what: "the directory edited after it was signed: no gate can be built from it",
            directory: d,
            bundle: val(&good),
            now,
            audience: "",
            freshness: "F2",
            want: "no_gate",
        });
    }
    {
        let mut p = good.clone();
        p.now = 0;
        p.audience = "https://whatever.example".into();
        cases.push(Case {
            name: "g26-presenter-clock-and-audience-ignored",
            what: "the bundle carries its own clock and audience: a gate reads neither",
            directory: directory.clone(),
            bundle: val(&p),
            now,
            audience: "",
            freshness: "F2",
            want: "valid",
        });
    }
    cases.push(Case {
        name: "g27-expired",
        what: "the gate's clock is past the passport's expiry, with a status signed just before",
        directory: directory.clone(),
        bundle: {
            let mut p = wire_valid("-", "-", &clear).presentation;
            p.status_issued_at = clear.exp - 1;
            gate_sign_status(&mut p, &uri, &status_key);
            val(&p)
        },
        now: clear.exp,
        audience: "",
        freshness: "F2",
        want: "expired",
    });

    // ── a list the registrar DID sign, whose bytes disagree with its declared length (PLAN-M50 step 2) ──────────
    // The signature is good, so only the length guard stands between these and an accept: the passport's bit
    // (index 0) is present and clear in both. A list that disagrees with its own header is no status, whoever
    // signed it, and fails closed as status. Drop the guard in any one implementation and that one says valid.
    let signed_list = |bits: usize, declared: u64| {
        let mut p = good.clone();
        p.status_list = b64::encode(
            &status::StatusList::from_bits(vec![false; bits])
                .encode()
                .expect("encode status"),
        );
        p.status_len = declared;
        gate_sign_status(&mut p, &uri, &status_key);
        val(&p)
    };
    for (name, what, bits) in [
        (
            "g28-status-list-short-but-signed",
            "a signed list that declares 16 entries and carries 8: the passport's bit is there and clear",
            8,
        ),
        (
            "g29-status-list-long-but-signed",
            "a signed list that declares 16 entries and inflates to 1,024: past any bound the length allows",
            1024,
        ),
    ] {
        cases.push(Case {
            name,
            what,
            directory: directory.clone(),
            bundle: signed_list(bits, 16),
            now,
            audience: "",
            freshness: "F2",
            want: "stale_status",
        });
    }

    // ── a checkpoint under a delegate cert longer than ADR-002 allows (PLAN-M51) ────────────────────────────────
    // Signed by the registrar's real log root, so only the 92-day ceiling refuses it. Rust and TypeScript always did;
    // the Python package did not, and no vector had such a cert until this one.
    {
        let log_root = {
            let mut r = ChaCha20Rng::seed_from_u64(0x4149_4E52_4100_0000 ^ params.seed);
            let _issuer = crypto::HybridKeypair::generate(&mut r);
            crypto::TestRootSlh::generate(&mut r)
        };
        assert_eq!(log_root.public(), clear.root_pub, "log root re-derivation");
        let mut r = ChaCha20Rng::seed_from_u64(0x4741_5445_0000_0030);
        let del = crypto::TestDelegate::generate(&mut r);
        let cert = cert_unchecked(
            &log_root,
            del.public(),
            vec![checkpoint::SCOPE_CHECKPOINT.to_string()],
            0,
            checkpoint::DELEGATE_CERT_MAX_SECS + 86_400,
        );
        let mut p = good.clone();
        p.checkpoint_sig = WireCheckpointSig {
            mode: "delegate".into(),
            slh: None,
            cert: Some(WireDelegateCert {
                delegate_ed25519: b64::encode(&cert.delegate_ed25519),
                scopes: cert.scopes.clone(),
                nbf: cert.nbf,
                exp: cert.exp,
                sig_slh: b64::encode(&cert.sig_slh),
            }),
            sig_ed25519: Some(b64::encode(
                &clear.cp.sign_delegate(&del).expect("delegate sign"),
            )),
        };
        cases.push(Case {
            name: "g30-checkpoint-delegate-cert-too-long",
            what: "the checkpoint is signed under a delegate cert the log root issued for 93 days: ADR-002 allows 92",
            directory: directory.clone(),
            bundle: val(&p),
            now,
            audience: "",
            freshness: "F2",
            want: "checkpoint_invalid",
        });
    }

    cases.sort_by(|a, b| a.name.cmp(b.name));
    let mut out = Vec::new();
    for c in cases {
        let mut v = json!({
            "name": c.name,
            "description": c.what,
            "directory": c.directory,
            "roots": roots,
            "bundle": c.bundle,
            "now": c.now,
            "audience": c.audience,
            "freshness": c.freshness,
        });
        let got = ainra_adapter::gate_vector_result(&v);
        let ok = match c.want {
            "valid" | "no_gate" => got["verdict"] == json!(c.want),
            reason => got["reason"] == json!(reason),
        };
        if !ok {
            eprintln!(
                "GATE VECTOR {} exists to test `{}` but the core says {got}",
                c.name, c.want
            );
            std::process::exit(1);
        }
        v["expect"] = got;
        out.push(v);
    }

    // ── the gate's own policy (D-100, PLAN-M53 steps 5–6) ───────────────────────────────────────────────────────
    // The same honest bundle and directory, decided by a gate that carries a local policy. A policy can only turn
    // `valid` into `denied_by_policy`; the last case shows it never hides a revocation behind its own reason.
    let sub: String =
        serde_json::from_slice::<Value>(&b64::decode(&good.claims).expect("claims b64"))
            .expect("claims json")["sub"]
            .as_str()
            .expect("sub")
            .to_string();
    let lineage = sub.split('@').next().expect("lineage").to_string();
    let reg = sub.split(':').nth(1).expect("registrar").to_string();
    let issued_at = directory["issued_at"].as_u64().expect("issued_at");
    let other_version = format!("{lineage}@9.9.9");
    let policy_cases: Vec<(&str, &str, Value, Value, &str)> = vec![
        ("g31-policy-denies-the-registrar", "a deny entry names the passport's registrar", val(&good), json!({ "deny": [reg] }), "denied_by_policy"),
        ("g32-policy-denies-the-lineage", "a deny entry names the passport's lineage, every version of it", val(&good), json!({ "deny": [lineage] }), "denied_by_policy"),
        ("g33-policy-denies-another-version", "a deny entry names another version of the lineage: this one is not denied", val(&good), json!({ "deny": [other_version] }), "valid"),
        ("g34-policy-denies-another-registrar", "a deny entry names a registrar that did not issue this passport", val(&good), json!({ "deny": ["registrar-99"] }), "valid"),
        ("g35-policy-directory-too-old", "the gate allows a directory at most one hour old, and this one is older", val(&good), json!({ "max_directory_age_s": now.saturating_sub(issued_at).saturating_sub(1) }), "denied_by_policy"),
        ("g36-policy-directory-within-age", "the same limit with the directory inside it: offline or online, the gate decides as before", val(&good), json!({ "max_directory_age_s": now.saturating_sub(issued_at) + 3600 }), "valid"),
        ("g37-policy-never-hides-a-revocation", "a revoked passport whose registrar is also denied: it is refused as revoked", val(&bad), json!({ "deny": [reg] }), "revoked"),
    ];
    for (name, what, bundle, policy, want) in policy_cases {
        let mut v = json!({
            "name": name, "description": what, "directory": directory, "roots": roots, "bundle": bundle,
            "now": now, "audience": "", "freshness": "F2", "policy": policy,
        });
        let got = ainra_adapter::gate_vector_result(&v);
        let ok = match want {
            "valid" => got["verdict"] == json!("valid"),
            reason => got["reason"] == json!(reason),
        };
        if !ok {
            eprintln!("GATE VECTOR {name} exists to test `{want}` but the core says {got}");
            std::process::exit(1);
        }
        v["expect"] = got;
        out.push(v);
    }

    // ── D-111 (PLAN-M53 R1): a distrust cutoff with the log head the root pinned beside it ─────────────────────
    // A distrusted registrar still holds its log key, so it can fork its log and sign a checkpoint that places new
    // work below its own cutoff. With the head pinned in the signed directory, its passports are proven against that
    // head and no other. Each case is the honest bundle, under a directory that pins a head, with one thing changed.
    // These need no new seed: they reuse the bundles above, so every earlier gate vector keeps its bytes.
    {
        let cut = good.checkpoint.size;
        assert!(
            good.leaf_index < cut,
            "the honest passport sits below the cutoff"
        );
        let pinned_dir = |root: &str, revoked: Vec<String>| {
            let mut e = entry(Some(&status_key));
            e.distrust_from_leaf = Some(cut);
            e.distrust_root = Some(root.to_string());
            dir(vec![e], revoked)
        };
        // Another history at the same size: what a forked log looks like from outside.
        let other_root = b64::encode(&merkle::hash_leaf(b"a different history at the same size"));
        let fp = wire_cert_fingerprint(good.checkpoint_sig.cert.as_ref().expect("delegate cert"));
        let mut root_only = {
            let mut e = entry(Some(&status_key));
            e.distrust_root = Some(good.checkpoint.root.clone());
            e
        };
        root_only.distrust_from_leaf = None;
        let pin_cases: Vec<(&str, &str, Value, &str)> = vec![
            ("g38-distrust-pinned-at-the-presented-head",
             "the registrar is distrusted from the size of the presented checkpoint, and the root pinned that checkpoint's root: earlier work stands",
             pinned_dir(&good.checkpoint.root, vec![]), "valid"),
            ("g39-distrust-pinned-another-history",
             "the root pinned a different root at the same size: the presented checkpoint, though signed by the registrar's own log key, is a forked history",
             pinned_dir(&other_root, vec![]), "registrar_distrusted"),
            ("g40-distrust-pinned-delegate-revoked",
             "the same emergency also revoked the delegate that signed the checkpoint: the root's pin stands in for that signature, so earlier work survives",
             pinned_dir(&good.checkpoint.root, vec![fp.clone()]), "valid"),
            ("g41-distrust-unpinned-delegate-revoked",
             "control for g40: the same revocation under a cutoff with no pinned head refuses the checkpoint, as before D-111",
             {
                 let mut e = entry(Some(&status_key));
                 e.distrust_from_leaf = Some(cut);
                 dir(vec![e], vec![fp])
             }, "checkpoint_invalid"),
            ("g42-distrust-root-without-a-cutoff",
             "a pinned head with no cutoff beside it is a malformed entry, and a directory with one accredits no one",
             dir(vec![root_only], vec![]), "no_gate"),
            ("g43-distrust-root-not-32-bytes",
             "a pinned head that is not a 32-byte root is a malformed entry: the directory accredits no one",
             pinned_dir(&b64::encode(&[7u8; 31]), vec![]), "no_gate"),
        ];
        for (name, what, directory, want) in pin_cases {
            let mut v = json!({
                "name": name, "description": what, "directory": directory, "roots": roots, "bundle": val(&good),
                "now": now, "audience": "", "freshness": "F2",
            });
            let got = ainra_adapter::gate_vector_result(&v);
            let ok = match want {
                "valid" | "no_gate" => got["verdict"] == json!(want),
                reason => got["reason"] == json!(reason),
            };
            if !ok {
                eprintln!("GATE VECTOR {name} exists to test `{want}` but the core says {got}");
                std::process::exit(1);
            }
            v["expect"] = got;
            out.push(v);
        }
    }

    // ── another registrar's genuine all-clear list (13 Dec 2026) ─────────────────────────────────────────────────
    //
    // g10 moves only the URI and g12 signs with a key the directory does not publish. Neither is the whole case: a
    // SECOND accredited registrar, whose status key and URI the directory really does publish, honestly signs an
    // all-clear list, and a presenter staples it to the FIRST registrar's revoked passport. A verifier that took
    // status from any accredited registrar would read "not revoked". The status authority must be the one the
    // passport's own `iss` names (its key, its URI), so the answer is `stale_status`. A fresh seed of its own, so
    // every earlier vector stays byte-identical.
    {
        let mut rng2 = ChaCha20Rng::seed_from_u64(0x4741_5445_0000_0044); // "GATE" · g44 — a public TEST seed
        let other_issuer = crypto::HybridKeypair::generate(&mut rng2);
        let other_status = crypto::HybridKeypair::generate(&mut rng2);
        let other_id = "registrar-02".to_string();
        assert_ne!(
            other_id, clear.registrar,
            "the second registrar must be a different one"
        );
        let other_uri = format!("status://{other_id}/1");
        let other = ainra_core::directory::DirectoryEntry {
            registrar: other_id,
            issuer_ed25519: b64::encode(&other_issuer.public().ed25519),
            issuer_mldsa65: b64::encode(&other_issuer.public().mldsa65),
            log_root_slh: b64::encode(&clear.root_pub),
            status_ed25519: b64::encode(&other_status.public().ed25519),
            status_mldsa65: b64::encode(&other_status.public().mldsa65),
            status_uri: other_uri.clone(),
            distrust_from_leaf: None,
            distrust_root: None,
            distrust_status: None,
            chains_bound_from_leaf: None,
        };
        let two = dir(vec![entry(Some(&status_key)), other], vec![]);
        // g45 is the control: with both registrars in the directory, the honest revoked bundle is still `revoked`, so
        // the second entry changes nothing by itself and g44 refuses for the splice alone.
        let mut p = bad.clone();
        p.status_list = good.status_list.clone(); // the all-clear bits
        p.status_issued_at = now;
        gate_sign_status(&mut p, &other_uri, &other_status); // genuinely signed, by the OTHER registrar
        let spliced: Vec<(&str, &str, Value, &str)> = vec![
            ("g44-status-from-another-accredited-registrar",
             "the revoked passport with a second accredited registrar's genuine all-clear list, under that registrar's own URI and status key: status comes only from the passport's own registrar",
             val(&p), "stale_status"),
            ("g45-two-registrars-honest-revoked",
             "control for g44: the same two-registrar directory and the passport's own signed publication: revoked",
             val(&bad), "revoked"),
        ];
        for (name, what, bundle, want) in spliced {
            let mut v = json!({
                "name": name, "description": what, "directory": two, "roots": roots, "bundle": bundle,
                "now": now, "audience": "", "freshness": "F2",
            });
            let got = ainra_adapter::gate_vector_result(&v);
            if got["reason"] != json!(want) {
                eprintln!("GATE VECTOR {name} exists to test `{want}` but the core says {got}");
                std::process::exit(1);
            }
            v["expect"] = got;
            out.push(v);
        }
    }

    // ── D-130: a distrusted registrar whose status key is stolen ─────────────────────────────────────────────────
    // The pinned head (D-111) stops new work below the cutoff. It says nothing about status: a thief with the status
    // key signs a clean list and an old, revoked passport is back. The root pins the last publication it vouches for,
    // and that registrar's passports count only beside exactly that one, whatever its age. The first case is the gap,
    // kept as the control. No new seed: every earlier gate vector keeps its bytes.
    {
        let cut = good.checkpoint.size;
        let pinned = |head: Option<&str>, status: Option<String>| {
            let mut e = entry(Some(&status_key));
            e.distrust_from_leaf = Some(cut);
            e.distrust_root = head.map(str::to_string);
            e.distrust_status = status;
            dir(vec![e], vec![])
        };
        let head = Some(good.checkpoint.root.as_str());
        let pin_of = |p: &WirePresentation| {
            Some(status_pin(
                &uri,
                p.status_len,
                p.status_issued_at,
                &p.status_list,
            ))
        };
        let mut thief = bad.clone(); // the revoked passport, with a clean list the real status key signed just now
        thief.status_list = good.status_list.clone();
        thief.status_issued_at = now;
        gate_sign_status(&mut thief, &uri, &status_key);
        let mut unsigned = good.clone();
        unsigned.status_sig_ed25519 = None;
        unsigned.status_sig_mldsa65 = None;
        let mut redated = good.clone();
        redated.status_issued_at += 1;
        gate_sign_status(&mut redated, &uri, &status_key);
        let mut elsewhere = good.clone();
        elsewhere.status_uri = Some("status://someone-else/1".into());
        let status_cases: Vec<(&str, &str, Value, Value, u64, &str)> = vec![
            ("g46-stolen-status-key-with-only-the-head-pinned",
             "THE GAP D-130 CLOSES, kept as the control: the registrar is distrusted with a pinned head, its status key is stolen, and a revoked passport comes with a clean list that key signed now. Nothing in the directory speaks of status, so it is accepted",
             pinned(head, None), val(&thief), now, "valid"),
            ("g47-status-pinned-refuses-the-clean-list",
             "the same bundle where the root also pinned the last honest publication: the clean list is not that one",
             pinned(head, pin_of(&bad)), val(&thief), now, "registrar_distrusted"),
            ("g48-status-pinned-revocation-stands",
             "the revoked passport beside the pinned publication: revoked, as it was before the theft",
             pinned(head, pin_of(&bad)), val(&bad), now, "revoked"),
            ("g49-status-pinned-honest-work-stands",
             "an honest passport beside the pinned publication, an hour old at an F2 gate and with the registrar's signature left out: the root's pin stands in for both",
             pinned(head, pin_of(&good)), val(&unsigned), now + 3600, "valid"),
            ("g50-status-pinned-redated",
             "the pinned list under an issue time one second later, signed by the stolen key: the pin covers every field",
             pinned(head, pin_of(&good)), val(&redated), now, "registrar_distrusted"),
            ("g51-status-pinned-another-uri",
             "the pinned publication presented under another URI",
             pinned(head, pin_of(&good)), val(&elsewhere), now, "registrar_distrusted"),
            ("g52-status-pin-without-a-pinned-head",
             "a pinned publication with no pinned head beside it is a malformed entry, and a directory with one accredits no one",
             pinned(None, pin_of(&good)), val(&good), now, "no_gate"),
            ("g53-status-pin-not-32-bytes",
             "a status pin that is not a 32-byte digest is a malformed entry: the directory accredits no one",
             pinned(head, Some(b64::encode(&[7u8; 31]))), val(&good), now, "no_gate"),
        ];
        for (name, what, directory, bundle, now, want) in status_cases {
            let mut v = json!({
                "name": name, "description": what, "directory": directory, "roots": roots, "bundle": bundle,
                "now": now, "audience": "", "freshness": "F2",
            });
            let got = ainra_adapter::gate_vector_result(&v);
            let ok = match want {
                "valid" | "no_gate" => got["verdict"] == json!(want),
                reason => got["reason"] == json!(reason),
            };
            if !ok {
                eprintln!("GATE VECTOR {name} exists to test `{want}` but the core says {got}");
                std::process::exit(1);
            }
            v["expect"] = got;
            out.push(v);
        }
    }

    // ── D-113 at a gate: the directory says from where a chain's parties are bound ───────────────────────────────
    // `v1` holds the rule itself; nothing held a GATE to reading it out of the signed directory, and one of the three
    // did not (found with D-130).
    {
        let bound = |tweak| {
            let (b, parties) = build_bound(1, tweak);
            let mut e = entry(Some(&status_key));
            e.registrar = b.registrar.clone();
            e.issuer_ed25519 = b64::encode(&b.issuer_pub.ed25519);
            e.issuer_mldsa65 = b64::encode(&b.issuer_pub.mldsa65);
            e.log_root_slh = b64::encode(&b.root_pub);
            e.status_uri = format!("status://{}/1", b.registrar);
            e.chains_bound_from_leaf = Some(0);
            let mut p = bound_vector("-", &b, parties, Some(0)).presentation;
            gate_sign_status(&mut p, &e.status_uri, &status_key);
            (dir(vec![e], vec![]), p)
        };
        let (directory, honest) = bound(BoundTweak::Ok);
        let mut alone = honest.clone();
        alone.chain_parties = Vec::new();
        let mut borrowed = honest.clone();
        borrowed.chain_parties.swap(0, 1);
        for (name, what, bundle, want) in [
            ("g54-bound-chain-with-its-parties",
             "the directory binds this registrar's chains, and both delegators present their own passports",
             &honest, "valid"),
            ("g55-bound-chain-without-its-parties",
             "the same passport with its delegators' passports left out: the directory asks for them, so a gate does",
             &alone, "schema_violation"),
            ("g56-bound-chain-with-the-wrong-party",
             "each delegator's passport is genuine and stands at the other's hop",
             &borrowed, "chain_party_unbound"),
        ] {
            let mut v = json!({
                "name": name, "description": what, "directory": directory, "roots": roots, "bundle": val(bundle),
                "now": bundle.now, "audience": "", "freshness": "F2",
            });
            let got = ainra_adapter::gate_vector_result(&v);
            let ok = match want {
                "valid" => got["verdict"] == json!(want),
                reason => got["reason"] == json!(reason),
            };
            if !ok {
                eprintln!("GATE VECTOR {name} exists to test `{want}` but the core says {got}");
                std::process::exit(1);
            }
            v["expect"] = got;
            out.push(v);
        }
    }

    // ── A log position that is not a number (D-044, D-113) ───────────────────────────────────────────────────────
    // Both roots really signed these, so only the shape can refuse them. The TypeScript SDK read the first as no cutoff
    // at all until 21 December 2026.
    for (name, field) in [
        (
            "g57-distrust-cutoff-not-a-log-position",
            "distrust_from_leaf",
        ),
        (
            "g58-chain-cutoff-not-a-log-position",
            "chains_bound_from_leaf",
        ),
    ] {
        let mut body = directory.clone();
        body["entries"][0][field] = json!(-1);
        let map = body.as_object_mut().expect("a directory is an object");
        map.remove("sig_root_ed25519");
        map.remove("sig_root_slh");
        let msg = canon::canonicalize(&body).expect("canon dir").into_bytes();
        body["sig_root_ed25519"] = json!(b64::encode(&root_ed.sign(&msg)));
        body["sig_root_slh"] = json!(b64::encode(&root_slh.sign(&msg).expect("slh sign")));
        let mut v = json!({
            "name": name,
            "description": format!("both roots signed an entry whose {field} is -1: a malformed entry, and a directory with one accredits no one"),
            "directory": body, "roots": roots, "bundle": val(&good), "now": now, "audience": "", "freshness": "F2",
        });
        let got = ainra_adapter::gate_vector_result(&v);
        if got["verdict"] != json!("no_gate") {
            eprintln!("GATE VECTOR {name} exists to test `no_gate` but the core says {got}");
            std::process::exit(1);
        }
        v["expect"] = got;
        out.push(v);
    }
    // ── The shape of what is read (D-133) ────────────────────────────────────────────────────────────────────────
    // Every gate must read one record as one thing. Until 22 December 2026 the core read an object written as a list of
    // its values, and a name written as `{"L1":null}`, as if they were the record itself; the TypeScript and Python
    // gates did not, and each had a few of its own. `make shapes` asks all three in every shape; these are the cases
    // another implementation is most likely to get wrong.
    {
        let edited = |edit: &dyn Fn(&mut Value)| {
            let mut b = val(&good);
            edit(&mut b);
            b
        };
        let claims = |edit: &dyn Fn(&mut Value)| {
            edited(&|b| {
                let raw = b64::decode(b["claims"].as_str().expect("claims")).expect("claims b64");
                let mut c: Value = serde_json::from_slice(&raw).expect("claims json");
                edit(&mut c);
                b["claims"] = json!(b64::encode(
                    canon::canonicalize(&c).expect("canon claims").as_bytes()
                ));
            })
        };
        let listed = |o: &Value, order: &[&str]| -> Value {
            Value::Array(order.iter().map(|k| o[*k].clone()).collect())
        };
        // Beside the honest registrar, one whose published status key cannot be read.
        let mut unreadable = entry(Some(&status_key));
        unreadable.registrar = "registrar-02".into();
        unreadable.status_uri = "status://registrar-02/1".into();
        unreadable.status_ed25519 = "x".into();
        let beside = dir(vec![entry(Some(&status_key)), unreadable], vec![]);
        // A running copy of a passport whose own key is a real one, both named by `letters` times "é", two bytes each.
        let copy = |letters: usize| {
            let mut rng = ChaCha20Rng::seed_from_u64(0x4741_5445_0000_0066); // "GATE" · g66 — a public TEST seed
            let control = crypto::HybridKeypair::generate(&mut rng);
            let own = crypto::HybridKeypair::generate(&mut rng);
            let mut params = valid_params(0);
            params.exp = params.nbf + 30 * 24 * 3600; // the same window, so the same clock, as the bundles above
            params.control_key = Some(control.public());
            let b = build(&params);
            let mut p = honest(&b);
            let claims: Value = serde_json::from_slice(&b.claims).expect("claims json");
            let unsigned = || crypto::HybridSig {
                ed25519: Vec::new(),
                mldsa65: Vec::new(),
            };
            let ic = ainra_core::instance::InstanceCredential {
                sub: claims["sub"].as_str().expect("sub").into(),
                iid: "\u{e9}".repeat(letters),
                ikey: own.public(),
                nbf: p.now - 60,
                exp: p.now + 600,
                capabilities: Vec::new(),
                aud: "https://shop.example".into(),
                passport_leaf: ainra_core::verify::prelog_leaf(&b.claims).expect("prelog leaf"),
                sig: unsigned(),
            };
            let pop = ainra_core::instance::InstancePop {
                aud: ic.aud.clone(),
                nonce: "n-0001".into(),
                ts: p.now,
                sig: unsigned(),
            };
            let wire = |s: crypto::HybridSig| WireSig {
                ed25519: b64::encode(&s.ed25519),
                mldsa65: b64::encode(&s.mldsa65),
            };
            p.instance = Some(WireInstance {
                sig: wire(
                    control
                        .sign(&ic.signing_bytes().expect("ic bytes"))
                        .expect("sign ic"),
                ),
                pop: WirePop {
                    aud: pop.aud.clone(),
                    nonce: pop.nonce.clone(),
                    ts: pop.ts,
                    sig: wire(
                        own.sign(&pop.signing_bytes(&ic).expect("pop bytes"))
                            .expect("sign pop"),
                    ),
                },
                sub: ic.sub,
                iid: ic.iid,
                ikey: wire_key(&ic.ikey),
                nbf: ic.nbf,
                exp: ic.exp,
                capabilities: ic.capabilities,
                aud: ic.aud,
                passport_leaf: b64::encode(&ic.passport_leaf),
            });
            let mut e = entry(Some(&status_key));
            e.issuer_ed25519 = b64::encode(&b.issuer_pub.ed25519);
            e.issuer_mldsa65 = b64::encode(&b.issuer_pub.mldsa65);
            e.log_root_slh = b64::encode(&b.root_pub);
            (dir(vec![e], vec![]), val(&p))
        };
        let (copy_directory, too_long) = copy(33);
        let (_, long_enough) = copy(32);
        // Passports the registrar signed and logged as they stand, so a reader that lets the fault by says `valid`. All
        // come from one seed: one registrar, one directory.
        let window = json!({ "exp": clear.exp });
        let nested = |lists: usize| {
            let mut v = json!([]);
            for _ in 1..lists {
                v = json!([v]);
            }
            build_with(0, false, |b| {
                b["exp"] = window["exp"].clone();
                b["cnf"] = v;
            })
        };
        let signed = |mut b: Built| {
            b.exp = clear.exp;
            val(&honest(&b))
        };
        let (deepest, too_deep) = (nested(126), nested(127));
        let half = build_dup(0, window.clone(), |t| t.replacen("cp-1", "cp-\\ud800", 1));
        let mut e = entry(Some(&status_key));
        e.issuer_ed25519 = b64::encode(&deepest.issuer_pub.ed25519);
        e.issuer_mldsa65 = b64::encode(&deepest.issuer_pub.mldsa65);
        e.log_root_slh = b64::encode(&deepest.root_pub);
        let own_directory = dir(vec![e], vec![]);
        // The valid passport's own list, its packed bytes changed and then signed: every entry can still be read.
        let packed = |change: &dyn Fn(&mut Vec<u8>)| {
            let mut p = good.clone();
            let mut bytes = b64::decode(&p.status_list).expect("the valid passport's list");
            change(&mut bytes);
            p.status_list = b64::encode(&bytes);
            gate_sign_status(&mut p, &uri, &status_key);
            val(&p)
        };
        let shapes: Vec<(&str, &str, &Value, Value, &str)> = vec![
            ("g59-checkpoint-written-as-a-list",
             "the checkpoint's three values in a list, in the order they are declared: a list is not the object",
             &directory, edited(&|b| b["checkpoint"] = listed(&b["checkpoint"], &["origin", "size", "root"])), "schema_violation"),
            ("g60-signature-pair-written-as-a-list",
             "the issuer's two signatures in a list instead of by name: which half is which is not the reader's to guess",
             &directory, edited(&|b| b["issuer_sig"] = listed(&b["issuer_sig"], &["ed25519", "mldsa65"])), "schema_violation"),
            ("g61-tier-written-as-an-object",
             "the claims carry the tier as {\"L1\":null}: a name is text and nothing else",
             &directory, claims(&|c| c["tier"] = json!({ "L1": null })), "schema_violation"),
            ("g62-status-reference-written-as-a-list",
             "the claims carry the status reference as [idx, uri]: a list is not the object",
             &directory, claims(&|c| c["status"]["status_list"] = listed(&c["status"]["status_list"], &["idx", "uri"])), "schema_violation"),
            ("g63-checkpoint-signature-of-an-unknown-mode",
             "a checkpoint signature whose mode is neither root nor delegate: refused, never read as one of the two",
             &directory, edited(&|b| b["checkpoint_sig"]["mode"] = json!("other")), "schema_violation"),
            ("g64-the-verifiers-own-choices-in-the-wrong-shape",
             "now, audience, freshness, revoked_delegates and mandate_revocations are the gate's to choose, so what a presenter writes there is never read, whatever it is",
             &directory, edited(&|b| {
                b["now"] = json!("x");
                b["audience"] = json!(5);
                b["freshness"] = Value::Null;
                b["revoked_delegates"] = json!({});
                b["mandate_revocations"] = json!(true);
             }), "valid"),
            ("g65-a-member-nobody-named",
             "the unsigned envelope carries members no reader knows: they are ignored there, as they are refused inside anything signed",
             &directory, edited(&|b| { b["zzz"] = json!(1); b["checkpoint"]["zzz"] = json!([1]); }), "valid"),
            ("g66-running-copy-name-of-66-bytes",
             "a running copy whose name is 33 letters and 66 bytes long: the limit of 64 is counted in bytes",
             &copy_directory, too_long, "schema_violation"),
            ("g67-running-copy-name-of-64-bytes",
             "control for g66: the same copy with one letter less, 64 bytes, really signed and shown at the service it is for",
             &copy_directory, long_enough, "valid"),
            ("g68-another-registrars-status-key-unreadable",
             "a second accredited registrar publishes a status key that cannot be read: that registrar's passports have no status, and the first one's are untouched",
             &beside, val(&good), "valid"),
            ("g69-claims-nested-127-deep",
             "control for g70: cnf holds lists in lists, 127 levels with the claims' own object, really signed: the deepest a record may be",
             &own_directory, signed(deepest), "valid"),
            ("g70-claims-nested-128-deep",
             "the same passport one list deeper, really signed: past what every reader reads, so no reader reads it",
             &own_directory, signed(too_deep), "schema_violation"),
            ("g71-half-a-surrogate-pair",
             "the signed claims hold the escape \\ud800 alone: half a character, which has no UTF-8 and is not text",
             &own_directory, signed(half), "schema_violation"),
            ("g72-two-faults-shape-first",
             "the issuer is not a name and the tier is a number: what is malformed is said before what is misnamed",
             &directory, claims(&|c| { c["iss"] = json!("x"); c["tier"] = json!(1); }), "schema_violation"),
            ("g73-status-list-cut-before-its-end",
             "a signed list whose packed bytes stop just before their checksum: every entry is there to read, and the stream is not whole",
             &directory, packed(&|z| z.truncate(z.len() - 4)), "stale_status"),
            ("g74-status-list-of-another-checksum",
             "a signed list whose packed bytes end in a checksum its entries do not have",
             &directory, packed(&|z| *z.last_mut().expect("a checksum") ^= 1), "stale_status"),
        ];
        for (name, what, directory, bundle, want) in shapes {
            let mut v = json!({
                "name": name, "description": what, "directory": directory, "roots": roots, "bundle": bundle,
                "now": now, "audience": "https://shop.example", "freshness": "F2",
            });
            let got = ainra_adapter::gate_vector_result(&v);
            let ok = match want {
                "valid" => got["verdict"] == json!(want),
                reason => got["reason"] == json!(reason),
            };
            if !ok {
                eprintln!("GATE VECTOR {name} exists to test `{want}` but the core says {got}");
                std::process::exit(1);
            }
            v["expect"] = got;
            out.push(v);
        }
    }

    // ── D-145: which log a gate lets a passport be proven to ─────────────────────────────────────────────────────
    // The registrar signs the checkpoint itself, so its signature says nothing against it: the checkpoint names a log
    // that is not the registrar's. Every gate let these in up to 0.11.0. Its own seed; no earlier vector changes.
    {
        let log_key = {
            let mut r = ChaCha20Rng::seed_from_u64(0x4149_4E52_4100_0000 ^ params.seed);
            let _issuer = crypto::HybridKeypair::generate(&mut r);
            crypto::TestRootSlh::generate(&mut r)
        };
        assert_eq!(log_key.public(), clear.root_pub, "log root re-derivation");
        let mut r = ChaCha20Rng::seed_from_u64(0x4741_5445_0000_0145); // "GATE" · D-145 — a public TEST seed
        let (second, second_status) = (
            crypto::HybridKeypair::generate(&mut r),
            crypto::HybridKeypair::generate(&mut r),
        );
        let second_log = crypto::TestRootSlh::generate(&mut r);
        let beside = |log_root: Vec<u8>| {
            let e = ainra_core::directory::DirectoryEntry {
                registrar: "registrar-02".into(),
                issuer_ed25519: b64::encode(&second.public().ed25519),
                issuer_mldsa65: b64::encode(&second.public().mldsa65),
                log_root_slh: b64::encode(&log_root),
                status_ed25519: b64::encode(&second_status.public().ed25519),
                status_mldsa65: b64::encode(&second_status.public().mldsa65),
                status_uri: "status://registrar-02/1".into(),
                distrust_from_leaf: None,
                distrust_root: None,
                distrust_status: None,
                chains_bound_from_leaf: None,
            };
            dir(vec![entry(Some(&status_key)), e], vec![])
        };
        let two = beside(second_log.public());
        let one_key = beside(log_key.public());
        let pinned = {
            let mut e = entry(Some(&status_key));
            e.distrust_from_leaf = Some(good.checkpoint.size);
            e.distrust_root = Some(good.checkpoint.root.clone());
            dir(vec![e], vec![])
        };
        let honest = val(&good);
        let mut called = |name: &str| under_log_name(&honest, name, &log_key, &mut r);
        let neighbours = called("ainra-log/registrar-02");
        let invented = called("x");
        for (name, what, directory, bundle, want) in [
            ("g75-log-of-another-accredited-registrar",
             "a good passport, its checkpoint signed by its registrar's own log key under the name of a second accredited registrar's log",
             &two, &neighbours, "checkpoint_invalid"),
            ("g76-log-nobody-watches",
             "a good passport under a checkpoint its registrar signed for a log called \"x\": a second log beside the one the monitor and the witnesses read",
             &directory, &invented, "checkpoint_invalid"),
            ("g77-two-logs-under-one-key",
             "one host signs the logs of two registrars with one key, and the first one's passport is proven to the second one's log: the signature cannot tell the two apart, only the name can",
             &one_key, &neighbours, "checkpoint_invalid"),
            ("g78-pinned-head-under-another-log-name",
             "the size and root the root pinned, under another log's name: no signature is asked for under a pin, and the name is",
             &pinned, &invented, "checkpoint_invalid"),
            ("g79-own-log-beside-another-registrar",
             "control for g75 and g77: the same two registrars under one log key, and the passport proven to its own registrar's log",
             &one_key, &honest, "valid"),
        ] {
            let mut v = json!({
                "name": name, "description": what, "directory": directory, "roots": roots, "bundle": bundle,
                "now": now, "audience": "", "freshness": "F2",
            });
            let got = ainra_adapter::gate_vector_result(&v);
            let ok = match want {
                "valid" => got["verdict"] == json!(want),
                reason => got["reason"] == json!(reason),
            };
            if !ok {
                eprintln!("GATE VECTOR {name} exists to test `{want}` but the core says {got}");
                std::process::exit(1);
            }
            v["expect"] = got;
            out.push(v);
        }
    }
    out
}

// ── Currency vectors (D-021, PLAN-M51 step 1) ──────────────────────────────────────────────────────────────────
//
// A currency gate is stateful: it requires the registrar's delegate-signed fresh head, binds it to the presented list,
// and refuses a lower `seq` than one it has seen. So a vector here is ONE gate's life — a sequence of bundles, each at
// its own clock — and the answer is one verdict per step. The honest limit is pinned too: a gate that never saw a
// newer head accepts the old one (c03).

/// A delegate cert the log root signs over ANY window — including one ADR-002 forbids. `issue_test_root` refuses to
/// build that, as an issuer must; a vector that tests the verifier's refusal needs one signed anyway, because a root
/// that signs an over-long cert is exactly the case the ceiling exists for.
fn cert_unchecked(
    root: &crypto::TestRootSlh,
    delegate_ed25519: [u8; 32],
    scopes: Vec<String>,
    nbf: u64,
    exp: u64,
) -> checkpoint::DelegateCert {
    let mut c = checkpoint::DelegateCert {
        delegate_ed25519,
        scopes,
        nbf,
        exp,
        sig_slh: Vec::new(),
    };
    c.sig_slh = root
        .sign(&c.signing_bytes().expect("cert bytes"))
        .expect("slh sign");
    c
}

/// A second, valid zlib encoding of `data`: one stored (uncompressed) block. Every decoder reads the same bytes back;
/// it is simply not the encoding the registrar published — which is the point of the cases that use it.
fn zlib_stored(data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len()).expect("small list");
    let mut out = vec![0x78, 0x01, 0x01];
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(!len).to_le_bytes());
    out.extend_from_slice(data);
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + u32::from(x)) % 65_521;
        b = (b + a) % 65_521;
    }
    out.extend_from_slice(&((b << 16) | a).to_be_bytes());
    out
}

type CurrencyStep = (Value, u64);
/// (name, what, directory, the gate's freshness class, steps, the answer each step exists to test)
type CurrencyCase<'a> = (
    &'a str,
    &'a str,
    Value,
    &'a str,
    Vec<CurrencyStep>,
    Vec<&'a str>,
);

fn raw(v: &Value) -> Box<serde_json::value::RawValue> {
    serde_json::value::RawValue::from_string(v.to_string()).expect("raw json")
}

fn currency_vectors() -> Vec<Value> {
    let mut rng = ChaCha20Rng::seed_from_u64(0x4355_5252_0000_0021); // "CURR" · D-021 — a public TEST seed
    let root_ed = crypto::TestDelegate::generate(&mut rng);
    let root_slh = crypto::TestRootSlh::generate(&mut rng);
    let status_key = crypto::HybridKeypair::generate(&mut rng);
    let head_key = crypto::TestDelegate::generate(&mut rng);
    let roots = json!({ "root_ed25519": b64::encode(&root_ed.public()), "root_slh": b64::encode(&root_slh.public()) });

    let mut params = valid_params(0);
    params.delegate_checkpoint = true;
    params.exp = params.nbf + 30 * 24 * 3600;
    let clear = build(&params);
    params.status_revoked = true;
    let revoked = build(&params);
    // The registrar's log root, re-derived exactly as `build` draws it: `Built` keeps only its public half.
    let log_root = {
        let mut r = ChaCha20Rng::seed_from_u64(0x4149_4E52_4100_0000 ^ params.seed);
        let _issuer = crypto::HybridKeypair::generate(&mut r);
        crypto::TestRootSlh::generate(&mut r)
    };
    assert_eq!(log_root.public(), clear.root_pub, "log root re-derivation");
    let uri = format!("status://{}/1", clear.registrar);
    let entry = || ainra_core::directory::DirectoryEntry {
        registrar: clear.registrar.clone(),
        issuer_ed25519: b64::encode(&clear.issuer_pub.ed25519),
        issuer_mldsa65: b64::encode(&clear.issuer_pub.mldsa65),
        log_root_slh: b64::encode(&clear.root_pub),
        status_ed25519: b64::encode(&status_key.public().ed25519),
        status_mldsa65: b64::encode(&status_key.public().mldsa65),
        status_uri: uri.clone(),
        distrust_from_leaf: None,
        distrust_root: None,
        distrust_status: None,
        chains_bound_from_leaf: None,
    };
    let directory = |revoked_delegates: Vec<String>| {
        serde_json::to_value(dir_sign(
            dir_base(vec![entry()], revoked_delegates),
            &root_ed,
            &root_slh,
        ))
        .expect("ser dir")
    };

    let base = |b: &Built| -> WirePresentation {
        let mut p = wire_valid("-", "-", b).presentation;
        gate_sign_status(&mut p, &uri, &status_key);
        p
    };
    let now = base(&clear).now;
    let cert_for = |scopes: Vec<String>, nbf: u64, exp: u64| {
        checkpoint::DelegateCert::issue_test_root(&log_root, head_key.public(), scopes, nbf, exp)
            .expect("head cert")
    };
    let cert = cert_for(
        vec![checkpoint::SCOPE_FRESH_HEAD.into()],
        now - 100,
        now + 86_400,
    );
    // A fresh head over `hashed` (the text it names) for `head_uri`, signed by the head delegate under `cert`.
    let headed = |mut p: WirePresentation,
                  head_uri: &str,
                  seq: u64,
                  ts: u64,
                  cert: &checkpoint::DelegateCert,
                  hashed: (u64, &str)| {
        let mut h = status::FreshHead {
            uri: head_uri.into(),
            seq,
            ts,
            status_hash: status::head_hash_of(head_uri, hashed.0, hashed.1).expect("head hash"),
            sig_delegate: Vec::new(),
        };
        h.sig_delegate = head_key.sign(&h.signing_bytes().expect("head bytes"));
        p.fresh_head = Some(raw(&json!({ "uri": h.uri, "seq": seq, "ts": ts,
            "status_hash": b64::encode(&h.status_hash), "sig_delegate": b64::encode(&h.sig_delegate) })));
        p.status_delegate_cert = Some(raw(
            &serde_json::to_value(ainra_adapter::cert_wire(cert)).expect("ser cert")
        ));
        p
    };
    let val = |p: &WirePresentation| serde_json::to_value(p).expect("ser bundle");
    let ts = now - 5;
    let honest = |b: &Built, seq: u64| {
        let p = base(b);
        let (len, text) = (p.status_len, p.status_list.clone());
        val(&headed(p, &uri, seq, ts, &cert, (len, &text)))
    };
    let good5 = honest(&clear, 5);
    let bad6 = honest(&revoked, 6);

    // The same bits as the clear list, in a stored block, re-signed by the registrar's status key.
    let reencoded = {
        let mut p = base(&clear);
        let bits = clear.status_list.clone().into_bits();
        let mut packed = vec![0u8; bits.len().div_ceil(8)];
        for (i, &bit) in bits.iter().enumerate() {
            if bit {
                packed[i / 8] |= 1 << (i % 8);
            }
        }
        p.status_list = b64::encode(&zlib_stored(&packed));
        gate_sign_status(&mut p, &uri, &status_key);
        p
    };
    let canonical_text = base(&clear).status_list;

    let mut cases: Vec<CurrencyCase> = Vec::new();
    let dir0 = directory(vec![]);
    let mut add = |name, what, steps: Vec<CurrencyStep>, want: Vec<&'static str>| {
        cases.push((name, what, dir0.clone(), "F1", steps, want));
    };
    add(
        "c01-current-head",
        "a bundle whose fresh head names its own list, ten seconds old",
        vec![(good5.clone(), now)],
        vec!["valid"],
    );
    add("c02-replay-after-the-revocation-was-seen",
        "the clear snapshot (seq 5), then the revoked passport's bundle (seq 6), then the clear snapshot again",
        vec![(good5.clone(), now), (bad6.clone(), now + 1), (good5.clone(), now + 2)],
        vec!["valid", "revoked", "stale_status"]);
    add("c03-the-honest-limit", "the clear snapshot to a gate that never saw a newer head: accepted while its head is F1-fresh",
        vec![(good5.clone(), now + 15)], vec!["valid"]);
    add(
        "c04-the-same-head-twice",
        "one head, twice: not a replay of anything newer",
        vec![(good5.clone(), now), (good5.clone(), now + 1)],
        vec!["valid", "valid"],
    );
    add(
        "c05-newer-head-first",
        "the revoked passport's bundle (seq 6) first, then the clear snapshot (seq 5)",
        vec![(bad6.clone(), now), (good5.clone(), now + 1)],
        vec!["revoked", "stale_status"],
    );
    add(
        "c06-seq-only-rises",
        "seq 5, 7, then 6: the gate keeps the highest it has seen",
        vec![
            (good5.clone(), now),
            (honest(&clear, 7), now + 1),
            (honest(&clear, 6), now + 2),
        ],
        vec!["valid", "valid", "stale_status"],
    );
    {
        let mut p: WirePresentation = serde_json::from_value(good5.clone()).expect("de");
        p.fresh_head = None;
        add(
            "c07-head-stripped",
            "no fresh head: currency mode cannot be downgraded by leaving it out",
            vec![(val(&p), now)],
            vec!["stale_status"],
        );
        let mut p: WirePresentation = serde_json::from_value(good5.clone()).expect("de");
        p.status_delegate_cert = None;
        add(
            "c08-cert-stripped",
            "the head without the cert it was signed under",
            vec![(val(&p), now)],
            vec!["stale_status"],
        );
    }
    {
        let p = base(&clear);
        let other = base(&revoked);
        add(
            "c09-head-for-another-list",
            "a genuine head, but for the revoked list, stapled to the clear one",
            vec![(
                val(&headed(
                    p,
                    &uri,
                    5,
                    ts,
                    &cert,
                    (other.status_len, &other.status_list),
                )),
                now,
            )],
            vec!["stale_status"],
        );
    }
    let c10 = {
        let p = base(&clear);
        let (len, text) = (p.status_len, p.status_list.clone());
        val(&headed(p, &uri, 5, now - 31, &cert, (len, &text)))
    };
    {
        let p = base(&clear);
        let (len, text) = (p.status_len, p.status_list.clone());
        let wrong = cert_for(
            vec![checkpoint::SCOPE_DELTA.into()],
            now - 100,
            now + 86_400,
        );
        add(
            "c11-cert-of-the-wrong-scope",
            "the head's cert authorizes deltas, not fresh heads",
            vec![(val(&headed(p, &uri, 5, ts, &wrong, (len, &text))), now)],
            vec!["stale_status"],
        );
    }
    {
        let p = base(&clear);
        let (len, text) = (p.status_len, p.status_list.clone());
        let other_uri = format!("status://{}/2", clear.registrar);
        add(
            "c12-head-for-another-uri",
            "a head for another of the registrar's lists, hashed under that uri",
            vec![(val(&headed(p, &other_uri, 5, ts, &cert, (len, &text))), now)],
            vec!["stale_status"],
        );
    }
    {
        let p = base(&clear);
        let (len, text) = (p.status_len, p.status_list.clone());
        let long = cert_unchecked(
            &log_root,
            head_key.public(),
            vec![checkpoint::SCOPE_FRESH_HEAD.into()],
            now - 100,
            now - 100 + checkpoint::DELEGATE_CERT_MAX_SECS + 1,
        );
        add(
            "c13-cert-longer-than-92-days",
            "the head's cert outlives ADR-002's ceiling by one second",
            vec![(val(&headed(p, &uri, 5, ts, &long, (len, &text))), now)],
            vec!["stale_status"],
        );
    }
    {
        let p = reencoded.clone();
        let len = p.status_len;
        add("c14-head-names-another-encoding",
            "the list's bits in another zlib encoding, signed by the registrar; the head names the published encoding",
            vec![(val(&headed(p, &uri, 5, ts, &cert, (len, &canonical_text))), now)], vec!["stale_status"]);
        let p = reencoded.clone();
        let text = p.status_list.clone();
        add(
            "c15-head-names-this-encoding",
            "the same re-encoded list, with a head that names exactly its text",
            vec![(val(&headed(p, &uri, 5, ts, &cert, (len, &text))), now)],
            vec!["valid"],
        );
    }
    {
        let mut p: WirePresentation = serde_json::from_value(good5.clone()).expect("de");
        let mut h: Value =
            serde_json::from_str(p.fresh_head.as_ref().expect("head").get()).expect("head json");
        h["seq"] = json!("5");
        p.fresh_head = Some(raw(&h));
        add(
            "c16-head-malformed",
            "the head's seq is a string",
            vec![(val(&p), now)],
            vec!["stale_status"],
        );
        // A cert whose nbf is 2^53: no canonical encoding exists for it, so nothing can have signed it. Every
        // implementation must refuse it as status, not as a malformed passport (the review of PLAN-M51 step 1).
        let mut p: WirePresentation = serde_json::from_value(good5.clone()).expect("de");
        let mut c: Value =
            serde_json::from_str(p.status_delegate_cert.as_ref().expect("cert").get())
                .expect("cert json");
        c["nbf"] = json!(9_007_199_254_740_992u64);
        p.status_delegate_cert = Some(raw(&c));
        add(
            "c18-cert-time-beyond-2-53",
            "the head's cert claims nbf = 2^53, which nothing can sign",
            vec![(val(&p), now)],
            vec!["stale_status"],
        );
    }
    let fp = b64::encode(&cert.fingerprint());
    cases.push((
        "c17-head-delegate-revoked",
        "the directory revokes the delegate that signs fresh heads",
        directory(vec![fp]),
        "F1",
        vec![(good5.clone(), now)],
        vec!["stale_status"],
    ));
    // At an F2 gate on purpose: the head is held to F1 whatever the gate's own class, and only a looser gate shows it.
    cases.push((
        "c10-head-older-than-f1",
        "a head 31 seconds old, at a gate whose class is F2: currency is F1 regardless",
        dir0.clone(),
        "F2",
        vec![(c10, now)],
        vec!["stale_status"],
    ));

    // D-130: the root pinned this registrar's last honest publication, because its online keys are stolen: the thief
    // signs heads too, and no head of that registrar's is asked for or believed.
    {
        let last = base(&revoked);
        let mut e = entry();
        e.distrust_from_leaf = Some(clear.cp.tree_size);
        e.distrust_root = Some(b64::encode(&clear.cp.root));
        e.distrust_status = Some(status_pin(
            &uri,
            last.status_len,
            last.status_issued_at,
            &last.status_list,
        ));
        let mut honest_entry = e.clone();
        let ok = base(&clear);
        honest_entry.distrust_status = Some(status_pin(
            &uri,
            ok.status_len,
            ok.status_issued_at,
            &ok.status_list,
        ));
        let signed = |e| {
            serde_json::to_value(dir_sign(dir_base(vec![e], vec![]), &root_ed, &root_slh))
                .expect("ser dir")
        };
        cases.push((
            "c19-status-pinned-a-stolen-head-is-not-believed",
            "a revoked passport with a clean list and a newer fresh head, both signed with the stolen keys, is refused; beside the pinned publication, with no head at all, it is revoked",
            signed(e),
            "F1",
            vec![(honest(&clear, 99), now), (val(&last), now)],
            vec!["registrar_distrusted", "revoked"],
        ));
        cases.push((
            "c20-status-pinned-honest-work-needs-no-head",
            "an honest passport beside the pinned publication, an hour later and with no fresh head: the root's pin stands in for both",
            signed(honest_entry),
            "F1",
            vec![(val(&ok), now + 3600)],
            vec!["valid"],
        ));
    }

    let mut out = Vec::new();
    for (name, what, dir, freshness, steps, want) in cases {
        let mut v = json!({
            "name": name,
            "description": what,
            "directory": dir,
            "roots": roots,
            "audience": "",
            "freshness": freshness,
            "steps": steps.iter().map(|(b, n)| json!({ "bundle": b, "now": n })).collect::<Vec<_>>(),
        });
        let got = ainra_adapter::currency_vector_result(&v);
        let ok = got.as_array().is_some_and(|a| {
            a.len() == want.len()
                && a.iter().zip(&want).all(|(g, w)| match *w {
                    "valid" => g["verdict"] == json!("valid"),
                    reason => g["reason"] == json!(reason),
                })
        });
        if !ok {
            eprintln!("CURRENCY VECTOR {name} exists to test {want:?} but the core says {got}");
            std::process::exit(1);
        }
        v["expect"] = got;
        out.push(v);
    }
    out
}

fn emit_currency(dir: &str) {
    let vectors = currency_vectors();
    std::fs::create_dir_all(dir).expect("create dir");
    for v in &vectors {
        std::fs::write(
            Path::new(dir).join(format!("{}.json", v["name"].as_str().unwrap())),
            serde_json::to_string_pretty(v).unwrap(),
        )
        .expect("write currency vector");
    }
    let manifest = json!({
        "version": "v1-currency",
        "count": vectors.len(),
        "note": "CC0 currency-mode conformance vectors (D-021, PLAN-M51). Each vector is ONE currency gate's life: a dual-root-signed directory, the roots, the gate's freshness class and audience, and `steps` — bundles in order, each at its own `now`. The gate requires the registrar's delegate-signed fresh head, binds it to the presented list's text, refuses a head under a revoked or over-long delegate cert, and refuses a lower `seq` than one it has seen for that uri. `expect` is one verdict per step. Real signing; expect computed by ainra-adapter::currency_vector_result, each checked against the case it exists to test. Regenerate with `make vectors`.",
    });
    std::fs::write(
        Path::new(dir).join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .expect("write manifest");
    println!("wrote {} currency vectors to {dir}", vectors.len());
}

fn check_currency(dir: &str) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension().is_some_and(|x| x == "json")
                && p.file_name().is_some_and(|f| f != "manifest.json")
        })
        .collect();
    entries.sort();
    let (mut total, mut fails) = (0, 0);
    for path in entries {
        let v: Value = serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("parse");
        let got = ainra_adapter::currency_vector_result(&v);
        total += 1;
        if got != v["expect"] {
            eprintln!(
                "CURRENCY CHECK MISMATCH {}: expected {} got {got}",
                v["name"], v["expect"]
            );
            fails += 1;
        }
    }
    if total == 0 || fails > 0 {
        eprintln!("currency check: {fails} of {total} mismatched");
        std::process::exit(1);
    }
    println!("checked {total} currency vectors: all reproduce their recorded expectation");
}

fn emit_gate(dir: &str) {
    let vectors = gate_vectors();
    std::fs::create_dir_all(dir).expect("create dir");
    for v in &vectors {
        std::fs::write(
            Path::new(dir).join(format!("{}.json", v["name"].as_str().unwrap())),
            serde_json::to_string_pretty(v).unwrap(),
        )
        .expect("write gate vector");
    }
    let accept = vectors
        .iter()
        .filter(|v| v["expect"]["verdict"] == json!("valid"))
        .count();
    let manifest = json!({
        "version": "v1-gate",
        "count": vectors.len(),
        "accept": accept,
        "reject": vectors.len() - accept,
        "note": "CC0 gate conformance vectors (D-073): a dual-root-signed directory, a bundle as a presenter sends it, and the GATE's own clock, audience and freshness class. Unlike vectors/v1, nothing here is taken on the presenter's word: the status list must carry the registrar's signature, or be the one publication the root pinned for a distrusted registrar (D-130, g46-g53). g54-g56 hold a gate to reading the chain rule (D-113) out of the signed directory, g57 and g58 to refusing a log position that is not one, and g75-g79 to a checkpoint of the registrar's own log, ainra-log/<registrar>, whoever signed another (D-145). Real signing throughout; expect computed by ainra-adapter::verify_gate after accredit, each checked against the case it exists to test. Regenerate with `make vectors`.",
    });
    std::fs::write(
        Path::new(dir).join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .expect("write manifest");
    println!(
        "wrote {} gate vectors ({accept} accept) to {dir}",
        vectors.len()
    );
}

fn check_gate(dir: &str) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension().is_some_and(|x| x == "json")
                && p.file_name().is_some_and(|f| f != "manifest.json")
        })
        .collect();
    entries.sort();
    let (mut total, mut fails) = (0, 0);
    for path in entries {
        let v: Value = serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("parse");
        let got = ainra_adapter::gate_vector_result(&v);
        total += 1;
        if got != v["expect"] {
            eprintln!(
                "GATE CHECK MISMATCH {}: expected {} got {got}",
                v["name"], v["expect"]
            );
            fails += 1;
        }
    }
    if fails > 0 {
        eprintln!("{fails}/{total} gate vectors mismatched");
        std::process::exit(1);
    }
    println!("checked {total} gate vectors: all reproduce their recorded expectation");
}

// ── v1-link — who stands behind a key a gate has already verified (D-078) ──────────────────────────────────────
//
// Gate semantics from the start (the D-072 lesson): each vector is a gate's whole input — a dual-root-signed
// directory and the roots, one link as a gate receives it (record, registrar signature, inclusion proof, checkpoint,
// and the registrar's SIGNED status publication), the key the gate verified the request with, and the gate's own
// clock, freshness class and the capability the request exercises. The answer is `link_vector_result` after
// `accredit`; each case declares the answer it exists to test, and the generator refuses one the core disagrees with.

/// Everything one link record is built from. Each case changes one thing.
#[derive(Clone)]
struct LinkSpecV {
    registrar: String,
    passport: String,
    /// The key the record names (its thumbprint).
    subject: [u8; 32],
    scope: Vec<String>,
    nbf: u64,
    exp: u64,
    link_idx: u64,
    passport_idx: u64,
    uri: String,
}

struct LinkWorld {
    issuer: crypto::HybridKeypair,
    log_root: crypto::TestRootSlh,
    status_key: crypto::HybridKeypair,
}

/// A link record exactly as a registrar issues one: the body logged, then signed with the `log` back-reference.
/// `pop_by` signs the consent; `signer` signs the record; `mutate` edits the body after logging (tamper cases).
fn link_record(
    s: &LinkSpecV,
    pop_by: &crypto::TestDelegate,
    signer: &crypto::HybridKeypair,
    mutate: impl FnOnce(&mut Value),
) -> (Vec<u8>, crypto::HybridSig, [u8; 32], Vec<u8>) {
    let tp = ainra_core::link::jwk_thumbprint_ed25519(&s.subject);
    let pop = pop_by.sign(&ainra_core::link::pop_signing_bytes(
        &s.registrar,
        &s.passport,
        &tp,
        s.nbf,
    ));
    let mut body = json!({
        "v": ainra_core::link::LINK_V,
        "registrar": s.registrar,
        "passport": s.passport,
        "subject": { "kind": "jwk", "alg": "Ed25519", "thumbprint": tp },
        "scope": s.scope,
        "nbf": s.nbf,
        "exp": s.exp,
        "status": { "uri": s.uri, "idx": s.link_idx },
        "passport_status": { "uri": s.uri, "idx": s.passport_idx },
        "pop": b64::encode(&pop),
    });
    let body_bytes = canon::canonicalize(&body).expect("canon body").into_bytes();
    let leaf = merkle::hash_leaf(&body_bytes);
    body["log"] = json!({ "leaf": b64::encode(&leaf) });
    mutate(&mut body);
    let claims = canon::canonicalize(&body).expect("canon link").into_bytes();
    let sig = signer.sign(&claims).expect("sign link");
    (claims, sig, leaf, body_bytes)
}

/// A link record for a key of any algorithm (D-082): the subject's `alg` and `thumbprint` and the consent signature are
/// given, so a case can pair any of them wrongly on purpose. Otherwise exactly [`link_record`].
fn link_record_alg(
    s: &LinkSpecV,
    alg: &str,
    thumbprint: &str,
    pop: &[u8],
    signer: &crypto::HybridKeypair,
) -> (Vec<u8>, crypto::HybridSig, Vec<u8>) {
    let mut body = json!({
        "v": ainra_core::link::LINK_V,
        "registrar": s.registrar,
        "passport": s.passport,
        "subject": { "kind": "jwk", "alg": alg, "thumbprint": thumbprint },
        "scope": s.scope,
        "nbf": s.nbf,
        "exp": s.exp,
        "status": { "uri": s.uri, "idx": s.link_idx },
        "passport_status": { "uri": s.uri, "idx": s.passport_idx },
        "pop": b64::encode(pop),
    });
    let body_bytes = canon::canonicalize(&body).expect("canon body").into_bytes();
    body["log"] = json!({ "leaf": b64::encode(&merkle::hash_leaf(&body_bytes)) });
    let claims = canon::canonicalize(&body).expect("canon link").into_bytes();
    let sig = signer.sign(&claims).expect("sign link");
    (claims, sig, body_bytes)
}

/// A link record with the whole `subject` given (D-110), so a case can state any kind, with or without an issuer
/// name, well-formed or not. Otherwise exactly [`link_record_alg`].
fn link_record_subject(
    s: &LinkSpecV,
    subject: Value,
    pop: &[u8],
    signer: &crypto::HybridKeypair,
) -> (Vec<u8>, crypto::HybridSig, Vec<u8>) {
    let mut body = json!({
        "v": ainra_core::link::LINK_V,
        "registrar": s.registrar,
        "passport": s.passport,
        "subject": subject,
        "scope": s.scope,
        "nbf": s.nbf,
        "exp": s.exp,
        "status": { "uri": s.uri, "idx": s.link_idx },
        "passport_status": { "uri": s.uri, "idx": s.passport_idx },
        "pop": b64::encode(pop),
    });
    let body_bytes = canon::canonicalize(&body).expect("canon body").into_bytes();
    body["log"] = json!({ "leaf": b64::encode(&merkle::hash_leaf(&body_bytes)) });
    let claims = canon::canonicalize(&body).expect("canon link").into_bytes();
    let sig = signer.sign(&claims).expect("sign link");
    (claims, sig, body_bytes)
}

/// A status publication over `bits` (64 by default), signed by `key` under `uri`, issued at `issued_at`.
fn link_status(
    revoked: &[u64],
    len: usize,
    issued_at: u64,
    uri: &str,
    key: &crypto::HybridKeypair,
) -> Value {
    let mut bits = vec![false; len];
    for &i in revoked {
        bits[i as usize] = true;
    }
    let list = b64::encode(
        &status::StatusList::from_bits(bits)
            .encode()
            .expect("encode"),
    );
    let msg =
        status::publication_signing_bytes(uri, len as u64, issued_at, &list).expect("pub bytes");
    let sig = key.sign(msg.as_bytes()).expect("sign status");
    json!({
        "status_list": list,
        "status_len": len,
        "status_issued_at": issued_at,
        "status_uri": uri,
        "status_sig_ed25519": b64::encode(&sig.ed25519),
        "status_sig_mldsa65": b64::encode(&sig.mldsa65),
    })
}

fn link_vectors() -> Vec<Value> {
    let mut rng = ChaCha20Rng::seed_from_u64(0x4C49_4E4B_0000_0078); // "LINK" · D-078 — a public TEST seed
    let root_ed = crypto::TestDelegate::generate(&mut rng);
    let root_slh = crypto::TestRootSlh::generate(&mut rng);
    let w = LinkWorld {
        issuer: crypto::HybridKeypair::generate(&mut rng),
        log_root: crypto::TestRootSlh::generate(&mut rng),
        status_key: crypto::HybridKeypair::generate(&mut rng),
    };
    let stranger = crypto::HybridKeypair::generate(&mut rng);
    let agent = crypto::TestDelegate::generate(&mut rng);
    let other = crypto::TestDelegate::generate(&mut rng);
    let roots = json!({ "root_ed25519": b64::encode(&root_ed.public()), "root_slh": b64::encode(&root_slh.public()) });
    let reg = "registrar-07".to_string();
    let uri = format!("status://{reg}/1");
    // Small instants on purpose: the checkpoint delegate is certified for [0, 92 days], as in every other family.
    let (nbf, exp) = (1_000u64, 1_000 + 30 * 24 * 3600);
    let now = nbf + 24 * 3600;
    let base = LinkSpecV {
        registrar: reg.clone(),
        passport: format!("ainra:{reg}:acme:invoicing@1.0.0"),
        subject: agent.public(),
        scope: vec![],
        nbf,
        exp,
        link_idx: 5,
        passport_idx: 3,
        uri: uri.clone(),
    };

    let entry = |id: &str, distrust: Option<u64>| ainra_core::directory::DirectoryEntry {
        registrar: id.to_string(),
        issuer_ed25519: b64::encode(&w.issuer.public().ed25519),
        issuer_mldsa65: b64::encode(&w.issuer.public().mldsa65),
        log_root_slh: b64::encode(&w.log_root.public()),
        status_ed25519: b64::encode(&w.status_key.public().ed25519),
        status_mldsa65: b64::encode(&w.status_key.public().mldsa65),
        status_uri: format!("status://{id}/1"),
        distrust_from_leaf: distrust,
        distrust_root: None,
        distrust_status: None,
        chains_bound_from_leaf: None,
    };
    let dir = |entries, revoked: Vec<String>| {
        serde_json::to_value(dir_sign(dir_base(entries, revoked), &root_ed, &root_slh))
            .expect("ser dir")
    };
    let directory = dir(vec![entry(&reg, None)], vec![]);

    // One log holds three earlier entries and then the record, under one delegate-signed checkpoint.
    let assemble = |claims: &[u8],
                    sig: &crypto::HybridSig,
                    logged: &[u8],
                    rng: &mut ChaCha20Rng|
     -> (Value, u64) {
        let mut log = merkle::TestLog::new();
        for k in 0..3u8 {
            log.append(&[k]);
        }
        let idx = log.append(logged);
        let cp = checkpoint::Checkpoint {
            origin: format!("ainra-log/{reg}"),
            tree_size: log.size(),
            root: log.root(),
        };
        let cp_sig = checkpoint_sig(&cp, &w.log_root, rng, true, None);
        let proof = log.inclusion_proof(idx).expect("proof");
        (
            json!({
                "claims": b64::encode(claims),
                "registrar_sig": { "ed25519": b64::encode(&sig.ed25519), "mldsa65": b64::encode(&sig.mldsa65) },
                "leaf_index": idx,
                "inclusion_proof": proof.iter().map(|h| b64::encode(h)).collect::<Vec<_>>(),
                "checkpoint": { "origin": cp.origin, "size": cp.tree_size, "root": b64::encode(&cp.root) },
                "checkpoint_sig": serde_json::to_value(&cp_sig).expect("ser cp sig"),
            }),
            idx,
        )
    };
    let with_status = |mut l: Value, st: Value| {
        for (k, v) in st.as_object().expect("status object") {
            l[k] = v.clone();
        }
        l
    };
    let mut rng2 = ChaCha20Rng::seed_from_u64(0x4C49_4E4B_0000_0079);
    let mut build = |s: &LinkSpecV,
                     pop_by: &crypto::TestDelegate,
                     signer: &crypto::HybridKeypair,
                     mutate: &dyn Fn(&mut Value)| {
        let (claims, sig, _leaf, logged) = link_record(s, pop_by, signer, |b| mutate(b));
        assemble(&claims, &sig, &logged, &mut rng2)
    };
    let clear = |at: u64| link_status(&[], 64, at, &uri, &w.status_key);
    let (good, good_idx) = build(&base, &agent, &w.issuer, &|_| {});
    let key = |k: &crypto::TestDelegate| b64::encode(&k.public());

    struct Case {
        name: &'static str,
        what: &'static str,
        directory: Value,
        link: Value,
        presented: String,
        now: u64,
        freshness: &'static str,
        capability: Option<&'static str>,
        want: &'static str,
    }
    let mut cases: Vec<Case> = Vec::new();
    // D-110: for the cases where the gate verified a TOKEN with the key, the issuer name that token carried. A case
    // not named here has no `issuer` member at all, so every vector before l54 is byte-identical.
    let mut token_issuer: std::collections::BTreeMap<&'static str, String> =
        std::collections::BTreeMap::new();
    macro_rules! add {
        ($name:expr, $what:expr, $link:expr, $presented:expr, $at:expr, $cap:expr, $want:expr) => {
            cases.push(Case {
                name: $name,
                what: $what,
                directory: directory.clone(),
                link: $link,
                presented: $presented,
                now: $at,
                freshness: "F2",
                capability: $cap,
                want: $want,
            })
        };
    }
    add!(
        "l01-valid",
        "a linked key, its status signed ten seconds ago",
        with_status(good.clone(), clear(now - 10)),
        key(&agent),
        now,
        None,
        "valid"
    );
    add!(
        "l02-valid-at-nbf",
        "the gate's clock is exactly the link's nbf",
        with_status(good.clone(), clear(nbf - 10)),
        key(&agent),
        nbf,
        None,
        "valid"
    );
    add!(
        "l03-expired-at-exp",
        "the gate's clock is exactly the link's exp",
        with_status(good.clone(), clear(exp - 10)),
        key(&agent),
        exp,
        None,
        "expired"
    );
    add!(
        "l04-not-yet-valid",
        "one second before the link's nbf",
        with_status(good.clone(), clear(nbf - 11)),
        key(&agent),
        nbf - 1,
        None,
        "not_yet_valid"
    );
    add!(
        "l05-link-revoked",
        "the link's own bit is set: this key is no longer attributable",
        with_status(
            good.clone(),
            link_status(&[5], 64, now - 10, &uri, &w.status_key)
        ),
        key(&agent),
        now,
        None,
        "revoked"
    );
    add!(
        "l06-operator-suspended",
        "the passport's bit is set: every link of the operator refuses",
        with_status(
            good.clone(),
            link_status(&[3], 64, now - 10, &uri, &w.status_key)
        ),
        key(&agent),
        now,
        None,
        "revoked"
    );
    add!(
        "l07-another-key",
        "the gate verified a different key than the one linked",
        with_status(good.clone(), clear(now - 10)),
        key(&other),
        now,
        None,
        "sig_invalid"
    );
    {
        let (l, _) = build(&base, &other, &w.issuer, &|_| {});
        add!(
            "l08-consent-by-another-key",
            "the record names the agent's key, but another key signed the consent",
            with_status(l, clear(now - 10)),
            key(&agent),
            now,
            None,
            "sig_invalid"
        );
    }
    {
        let (l, _) = build(&base, &other, &w.issuer, &|_| {});
        add!("l09-attacker-presents-own-key", "a record naming the victim's key with the attacker's consent, presented with the attacker's key", with_status(l, clear(now - 10)), key(&other), now, None, "sig_invalid");
    }
    {
        let (l, _) = build(&base, &agent, &stranger, &|_| {});
        add!(
            "l10-registrar-sig-forged",
            "the record is signed by a key that is not the registrar's",
            with_status(l, clear(now - 10)),
            key(&agent),
            now,
            None,
            "sig_invalid"
        );
    }
    {
        let mut l = with_status(good.clone(), clear(now - 10));
        l["registrar_sig"]["mldsa65"] = json!("");
        add!(
            "l11-classical-half-only",
            "the registrar signature carries Ed25519 only",
            l,
            key(&agent),
            now,
            None,
            "alg_downgrade"
        );
    }
    let scoped = LinkSpecV {
        scope: vec!["read:invoices".into()],
        ..base.clone()
    };
    let (narrow, _) = build(&scoped, &agent, &w.issuer, &|_| {});
    add!(
        "l12-scope-allows",
        "a narrowed link, exercising the capability it names",
        with_status(narrow.clone(), clear(now - 10)),
        key(&agent),
        now,
        Some("read:invoices"),
        "valid"
    );
    add!(
        "l13-outside-scope",
        "a narrowed link, exercising a capability it does not name",
        with_status(narrow, clear(now - 10)),
        key(&agent),
        now,
        Some("sign:invoice"),
        "ceiling_exceeded"
    );
    add!(
        "l14-unscoped-any-capability",
        "an unnarrowed link defers to the passport for scope",
        with_status(good.clone(), clear(now - 10)),
        key(&agent),
        now,
        Some("sign:invoice"),
        "valid"
    );
    add!(
        "l15-status-stale",
        "the status publication is 301 seconds old at an F2 gate",
        with_status(good.clone(), clear(now - 301)),
        key(&agent),
        now,
        None,
        "stale_status"
    );
    {
        let mut l = with_status(good.clone(), clear(now - 10));
        for k in ["status_uri", "status_sig_ed25519", "status_sig_mldsa65"] {
            l.as_object_mut().unwrap().remove(k);
        }
        add!(
            "l16-status-unsigned",
            "a status list with no registrar signature",
            l,
            key(&agent),
            now,
            None,
            "stale_status"
        );
    }
    {
        let revoked = link_status(&[5], 64, now - 10, &uri, &w.status_key);
        let mut l = with_status(good.clone(), revoked);
        l["status_list"] = clear(now - 10)["status_list"].clone();
        add!(
            "l17-revoked-brings-an-all-clear-list",
            "a revoked link swaps in an all-clear list under the revoked list's signature",
            l,
            key(&agent),
            now,
            None,
            "stale_status"
        );
    }
    add!(
        "l18-status-other-uri",
        "a genuine signature, but under another registrar's status URI",
        with_status(
            good.clone(),
            link_status(&[], 64, now - 10, "status://registrar-08/1", &w.status_key)
        ),
        key(&agent),
        now,
        None,
        "stale_status"
    );
    {
        let mut l = with_status(good.clone(), clear(now - 400));
        l["status_issued_at"] = json!(now - 10);
        add!(
            "l19-status-redated",
            "an old publication re-dated to look fresh after signing",
            l,
            key(&agent),
            now,
            None,
            "stale_status"
        );
    }
    {
        let list = b64::encode(b"not a zlib stream");
        let msg = status::publication_signing_bytes(&uri, 64, now - 10, &list).unwrap();
        let sig = w.status_key.sign(msg.as_bytes()).unwrap();
        let st = json!({ "status_list": list, "status_len": 64, "status_issued_at": now - 10, "status_uri": uri,
                         "status_sig_ed25519": b64::encode(&sig.ed25519), "status_sig_mldsa65": b64::encode(&sig.mldsa65) });
        add!(
            "l20-status-signed-but-unreadable",
            "the registrar signed a list that does not decompress: unavailable status",
            with_status(good.clone(), st),
            key(&agent),
            now,
            None,
            "stale_status"
        );
    }
    {
        let far = LinkSpecV {
            link_idx: 70,
            ..base.clone()
        };
        let (l, _) = build(&far, &agent, &w.issuer, &|_| {});
        add!(
            "l21-bit-past-the-list-end",
            "the link's bit lies past the end of a 64-bit list: fail closed",
            with_status(l, clear(now - 10)),
            key(&agent),
            now,
            None,
            "revoked"
        );
    }
    {
        let mut l = with_status(good.clone(), clear(now - 10));
        let other_leaf = merkle::hash_leaf(&[1u8]); // a leaf that IS in this log, just not this record's
        let mut c: Value =
            serde_json::from_slice(&b64::decode(l["claims"].as_str().unwrap()).unwrap()).unwrap();
        c["log"]["leaf"] = json!(b64::encode(&other_leaf));
        let claims = canon::canonicalize(&c).unwrap().into_bytes();
        let sig = w.issuer.sign(&claims).unwrap();
        l["claims"] = json!(b64::encode(&claims));
        l["registrar_sig"] =
            json!({ "ed25519": b64::encode(&sig.ed25519), "mldsa65": b64::encode(&sig.mldsa65) });
        // The whole attack, not half of it: the index and the proof move to that leaf too, so inclusion holds and only
        // the binding of the record's own bytes to its leaf can refuse it. With the leaf and nothing else changed,
        // inclusion failed first and a verifier with no binding check still answered not_logged.
        let (_, _, _, logged) = link_record(&base, &agent, &w.issuer, |_| {});
        let mut log = merkle::TestLog::new();
        for k in 0..3u8 {
            log.append(&[k]);
        }
        log.append(&logged);
        assert_eq!(
            b64::encode(&log.root()),
            l["checkpoint"]["root"].as_str().unwrap(),
            "same log as the record's"
        );
        l["leaf_index"] = json!(1);
        l["inclusion_proof"] = json!(log
            .inclusion_proof(1)
            .unwrap()
            .iter()
            .map(|h| b64::encode(h))
            .collect::<Vec<_>>());
        add!("l22-points-at-another-leaf", "a registrar-signed record whose log reference, index and proof all name another logged leaf", l, key(&agent), now, None, "not_logged");
    }
    {
        let mut l = with_status(good.clone(), clear(now - 10));
        l["inclusion_proof"][0] = json!(b64::encode(&[7u8; 32]));
        add!(
            "l23-inclusion-proof-altered",
            "the inclusion proof does not lead to the signed root",
            l,
            key(&agent),
            now,
            None,
            "not_logged"
        );
    }
    {
        let mut l = with_status(good.clone(), clear(now - 10));
        l["checkpoint"]["size"] = json!(l["checkpoint"]["size"].as_u64().unwrap() + 1);
        add!(
            "l24-checkpoint-altered",
            "the checkpoint was changed after the delegate signed it",
            l,
            key(&agent),
            now,
            None,
            "checkpoint_invalid"
        );
    }
    {
        let cert: WireDelegateCert =
            serde_json::from_value(good["checkpoint_sig"]["cert"].clone()).unwrap();
        let revoked_dir = dir(vec![entry(&reg, None)], vec![wire_cert_fingerprint(&cert)]);
        cases.push(Case {
            name: "l25-checkpoint-delegate-revoked",
            what: "the directory revokes the delegate that signed the checkpoint",
            directory: revoked_dir,
            link: with_status(good.clone(), clear(now - 10)),
            presented: key(&agent),
            now,
            freshness: "F2",
            capability: None,
            want: "checkpoint_invalid",
        });
    }
    cases.push(Case {
        name: "l26-registrar-distrusted",
        what: "the root distrusts this registrar from the record's leaf onward",
        directory: dir(vec![entry(&reg, Some(good_idx))], vec![]),
        link: with_status(good.clone(), clear(now - 10)),
        presented: key(&agent),
        now,
        freshness: "F2",
        capability: None,
        want: "registrar_distrusted",
    });
    cases.push(Case {
        name: "l27-distrust-after-this-leaf",
        what: "a distrust cutoff after the record's leaf leaves it standing",
        directory: dir(vec![entry(&reg, Some(good_idx + 1))], vec![]),
        link: with_status(good.clone(), clear(now - 10)),
        presented: key(&agent),
        now,
        freshness: "F2",
        capability: None,
        want: "valid",
    });
    cases.push(Case {
        name: "l28-unknown-registrar",
        what: "the directory accredits another registrar only",
        directory: dir(vec![entry("registrar-08", None)], vec![]),
        link: with_status(good.clone(), clear(now - 10)),
        presented: key(&agent),
        now,
        freshness: "F2",
        capability: None,
        want: "unknown_registrar",
    });
    {
        let x = LinkSpecV {
            passport: "ainra:registrar-08:acme:invoicing@1.0.0".into(),
            ..base.clone()
        };
        let (l, _) = build(&x, &agent, &w.issuer, &|_| {});
        add!(
            "l29-another-registrars-passport",
            "a registrar links a passport it did not issue",
            with_status(l, clear(now - 10)),
            key(&agent),
            now,
            None,
            "schema_violation"
        );
    }
    {
        let x = LinkSpecV {
            passport: "ainra:registrar-07:Acme:invoicing@1.0.0".into(),
            ..base.clone()
        };
        let (l, _) = build(&x, &agent, &w.issuer, &|_| {});
        add!(
            "l30-passport-name-malformed",
            "the passport name is outside the grammar (an upper-case label)",
            with_status(l, clear(now - 10)),
            key(&agent),
            now,
            None,
            "name_malformed"
        );
    }
    {
        let mut l = with_status(good.clone(), clear(now - 10));
        let raw = b64::decode(l["claims"].as_str().unwrap()).unwrap();
        let spaced = String::from_utf8(raw)
            .unwrap()
            .replacen(",", ", ", 1)
            .into_bytes();
        let sig = w.issuer.sign(&spaced).unwrap();
        l["claims"] = json!(b64::encode(&spaced));
        l["registrar_sig"] =
            json!({ "ed25519": b64::encode(&sig.ed25519), "mldsa65": b64::encode(&sig.mldsa65) });
        add!(
            "l31-non-canonical-claims",
            "registrar-signed claims that are not in canonical form",
            l,
            key(&agent),
            now,
            None,
            "schema_violation"
        );
    }
    {
        let (l, _) = build(&base, &agent, &w.issuer, &|b| b["note"] = json!("x"));
        add!(
            "l32-unknown-field",
            "a registrar-signed record with a field version 1 does not define",
            with_status(l, clear(now - 10)),
            key(&agent),
            now,
            None,
            "schema_violation"
        );
    }
    {
        let same = LinkSpecV {
            link_idx: 3,
            ..base.clone()
        };
        let (l, _) = build(&same, &agent, &w.issuer, &|_| {});
        add!(
            "l33-one-bit-for-both",
            "the link's bit and the passport's bit are the same index",
            with_status(l, clear(now - 10)),
            key(&agent),
            now,
            None,
            "schema_violation"
        );
    }
    {
        let mut d = directory.clone();
        d["epoch"] = json!(2);
        cases.push(Case {
            name: "l34-directory-does-not-verify",
            what: "the directory was edited after the roots signed it: no gate",
            directory: d,
            link: with_status(good.clone(), clear(now - 10)),
            presented: key(&agent),
            now,
            freshness: "F2",
            capability: None,
            want: "no_gate",
        });
    }
    cases.push(Case {
        name: "l35-f1-gate-refuses-a-minute-old-status",
        what: "a strict F1 gate and a status signed sixty seconds ago",
        directory: directory.clone(),
        link: with_status(good.clone(), clear(now - 60)),
        presented: key(&agent),
        now,
        freshness: "F1",
        capability: None,
        want: "stale_status",
    });
    cases.push(Case {
        name: "l36-f3-gate-accepts-an-hour-old-status",
        what: "a lenient F3 gate and a status signed an hour ago",
        directory: directory.clone(),
        link: with_status(good.clone(), clear(now - 3600)),
        presented: key(&agent),
        now,
        freshness: "F3",
        capability: None,
        want: "valid",
    });

    // ── D-082 ES256K: a secp256k1 key, as agents on ledgers hold one ─────────────────────────────────────────────
    // Their own seed, so every Ed25519 vector above stays byte-identical. The key is a compressed SEC1 point; the
    // consent is ECDSA-SHA256, `r || s`, low-S.
    {
        use k256::ecdsa::signature::Signer as _;
        use k256::elliptic_curve::sec1::ToSec1Point as _;
        let mut krng = ChaCha20Rng::seed_from_u64(0x4553_3235_364B_0082); // "ES256K" · D-082 — a public TEST seed
        let k1 = |seed: u8| {
            let sk = k256::ecdsa::SigningKey::from_bytes(&[seed; 32].into()).expect("k1 key");
            let pk: [u8; 33] = sk
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes()
                .try_into()
                .expect("33 bytes");
            (sk, pk)
        };
        let (k1_sk, k1_pk) = k1(0x4B);
        let (k1_other, _) = k1(0x4C);
        let k1_tp = ainra_core::link::jwk_thumbprint_es256k(&k1_pk).expect("on curve");
        let consent = |tp: &str| {
            ainra_core::link::pop_signing_bytes(&base.registrar, &base.passport, tp, base.nbf)
        };
        let sign_k1 = |sk: &k256::ecdsa::SigningKey, msg: &[u8]| -> [u8; 64] {
            let sig: k256::ecdsa::Signature = sk.sign(msg);
            sig.to_bytes().into()
        };
        let low = sign_k1(&k1_sk, &consent(&k1_tp));
        let high: [u8; 64] = {
            let s = k256::ecdsa::Signature::from_slice(&low).expect("sig");
            let (r, s_) = s.split_scalars();
            k256::ecdsa::Signature::from_scalars(r, -*s_)
                .expect("high-s")
                .to_bytes()
                .into()
        };
        let mut k1_link = |alg: &str, tp: &str, pop: &[u8]| {
            let (claims, sig, logged) = link_record_alg(&base, alg, tp, pop, &w.issuer);
            with_status(
                assemble(&claims, &sig, &logged, &mut krng).0,
                clear(now - 10),
            )
        };
        let valid = k1_link("ES256K", &k1_tp, &low);
        let high_s = k1_link("ES256K", &k1_tp, &high);
        let other = k1_link("ES256K", &k1_tp, &sign_k1(&k1_other, &consent(&k1_tp)));
        // The thumbprint of an Ed25519 key with the same 32 bytes as the point's x: the right bytes, the wrong curve.
        let ed_tp = ainra_core::link::jwk_thumbprint_ed25519(&k1_pk[1..].try_into().expect("32"));
        let wrong_curve = k1_link("ES256K", &ed_tp, &sign_k1(&k1_sk, &consent(&ed_tp)));
        let k1_key = b64::encode(&k1_pk);
        let uncompressed = b64::encode(
            k256::PublicKey::from_sec1_bytes(&k1_pk)
                .expect("point")
                .to_sec1_point(false)
                .as_bytes(),
        );
        add!("l37-es256k", "an ES256K (secp256k1) key, linked with its own low-S consent, presented as a compressed point", valid.clone(), k1_key.clone(), now, None, "valid");
        add!("l38-es256k-high-s-consent", "the same consent with s replaced by n - s: valid curve math, refused as the non-canonical twin", high_s, k1_key.clone(), now, None, "sig_invalid");
        add!(
            "l39-es256k-consent-by-another-key",
            "the link names this key, but another secp256k1 key signed the consent",
            other,
            k1_key.clone(),
            now,
            None,
            "sig_invalid"
        );
        add!(
            "l40-es256k-link-ed25519-key",
            "an ES256K link, and the gate presents an Ed25519 key",
            valid.clone(),
            key(&agent),
            now,
            None,
            "sig_invalid"
        );
        add!(
            "l41-ed25519-link-es256k-key",
            "an Ed25519 link, and the gate presents a secp256k1 key",
            with_status(good.clone(), clear(now - 10)),
            k1_key.clone(),
            now,
            None,
            "sig_invalid"
        );
        add!(
            "l42-es256k-uncompressed-key",
            "the secp256k1 key presented as an uncompressed point: not a key Link takes",
            valid,
            uncompressed,
            now,
            None,
            "schema_violation"
        );
        add!(
            "l43-es256k-thumbprint-of-another-curve",
            "alg ES256K with the thumbprint of an Ed25519 key made of the point's x bytes",
            wrong_curve,
            k1_key,
            now,
            None,
            "sig_invalid"
        );
    }

    // ── D-108 ES256: a NIST P-256 key, as certificates, signed agent cards and token issuers hold one ────────────
    // Their own seed again, so the 43 vectors above stay byte-identical. The key is an UNCOMPRESSED SEC1 point
    // (65 bytes); the consent is ECDSA-SHA256, `r || s`, low-S.
    {
        use p256::ecdsa::signature::Signer as _;
        let mut prng = ChaCha20Rng::seed_from_u64(0x4553_3235_3600_0108); // "ES256" · D-108 — a public TEST seed
        let r1 = |seed: u8| {
            let sk = p256::ecdsa::SigningKey::from_bytes(&[seed; 32].into()).expect("p256 key");
            let pk: [u8; 65] = sk
                .verifying_key()
                .to_sec1_point(false)
                .as_bytes()
                .try_into()
                .expect("65 bytes");
            (sk, pk)
        };
        let (r1_sk, r1_pk) = r1(0x52);
        let (r1_other, _) = r1(0x53);
        let r1_tp = ainra_core::link::jwk_thumbprint_es256(&r1_pk).expect("on curve");
        let consent = |tp: &str| {
            ainra_core::link::pop_signing_bytes(&base.registrar, &base.passport, tp, base.nbf)
        };
        // The low-S form, whichever twin the signer returned (RFC 7518 allows both; Link takes one).
        let sign_r1 = |sk: &p256::ecdsa::SigningKey, msg: &[u8]| -> [u8; 64] {
            let sig: p256::ecdsa::Signature = sk.sign(msg);
            sig.normalize_s().to_bytes().into()
        };
        let low = sign_r1(&r1_sk, &consent(&r1_tp));
        let high: [u8; 64] = {
            let s = p256::ecdsa::Signature::from_slice(&low).expect("sig");
            let (r, s_) = s.split_scalars();
            p256::ecdsa::Signature::from_scalars(r, -*s_)
                .expect("high-s")
                .to_bytes()
                .into()
        };
        let mut r1_link = |alg: &str, tp: &str, pop: &[u8]| {
            let (claims, sig, logged) = link_record_alg(&base, alg, tp, pop, &w.issuer);
            with_status(
                assemble(&claims, &sig, &logged, &mut prng).0,
                clear(now - 10),
            )
        };
        let valid = r1_link("ES256", &r1_tp, &low);
        let high_s = r1_link("ES256", &r1_tp, &high);
        let other = r1_link("ES256", &r1_tp, &sign_r1(&r1_other, &consent(&r1_tp)));
        // The thumbprint of an Ed25519 key with the same 32 bytes as the point's x: the right bytes, the wrong curve.
        let ed_tp = ainra_core::link::jwk_thumbprint_ed25519(&r1_pk[1..33].try_into().expect("32"));
        let wrong_curve = r1_link("ES256", &ed_tp, &sign_r1(&r1_sk, &consent(&ed_tp)));
        // A secp256k1 link and key of this suite's own, for the two cross-curve cases.
        let (k1_sk, k1_pk) = {
            let sk = k256::ecdsa::SigningKey::from_bytes(&[0x4D; 32].into()).expect("k1 key");
            let pk: [u8; 33] = sk
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes()
                .try_into()
                .expect("33 bytes");
            (sk, pk)
        };
        let k1_tp = ainra_core::link::jwk_thumbprint_es256k(&k1_pk).expect("on curve");
        let k1_valid = {
            use k256::ecdsa::signature::Signer as _;
            let sig: k256::ecdsa::Signature = k1_sk.sign(&consent(&k1_tp));
            let pop: [u8; 64] = sig.to_bytes().into();
            r1_link("ES256K", &k1_tp, &pop)
        };
        let r1_key = b64::encode(&r1_pk);
        let compressed = b64::encode(r1_sk.verifying_key().to_sec1_point(true).as_bytes());
        let off_curve = {
            let mut k = r1_pk;
            k[64] ^= 1;
            b64::encode(&k)
        };
        add!("l44-es256", "an ES256 (P-256) key, linked with its own low-S consent, presented as an uncompressed point", valid.clone(), r1_key.clone(), now, None, "valid");
        add!("l45-es256-high-s-consent", "the same consent with s replaced by n - s: RFC 7518 accepts it, Link takes only the low-S twin", high_s, r1_key.clone(), now, None, "sig_invalid");
        add!(
            "l46-es256-consent-by-another-key",
            "the link names this key, but another P-256 key signed the consent",
            other,
            r1_key.clone(),
            now,
            None,
            "sig_invalid"
        );
        add!(
            "l47-es256-link-ed25519-key",
            "an ES256 link, and the gate presents an Ed25519 key",
            valid.clone(),
            key(&agent),
            now,
            None,
            "sig_invalid"
        );
        add!(
            "l48-ed25519-link-es256-key",
            "an Ed25519 link, and the gate presents a P-256 key",
            with_status(good.clone(), clear(now - 10)),
            r1_key.clone(),
            now,
            None,
            "sig_invalid"
        );
        add!(
            "l49-es256-compressed-key",
            "the P-256 key presented as a compressed point: 33 bytes names secp256k1, so it is not this link's key",
            valid.clone(),
            compressed,
            now,
            None,
            "sig_invalid"
        );
        add!(
            "l50-es256-thumbprint-of-another-curve",
            "alg ES256 with the thumbprint of an Ed25519 key made of the point's x bytes",
            wrong_curve,
            r1_key.clone(),
            now,
            None,
            "sig_invalid"
        );
        add!(
            "l51-es256k-link-es256-key",
            "an ES256K link, and the gate presents a P-256 key",
            k1_valid,
            r1_key,
            now,
            None,
            "sig_invalid"
        );
        add!(
            "l52-es256-link-es256k-key",
            "an ES256 link, and the gate presents a secp256k1 key",
            valid.clone(),
            b64::encode(&k1_pk),
            now,
            None,
            "sig_invalid"
        );
        add!(
            "l53-es256-key-off-the-curve",
            "65 bytes that begin 0x04 and are not a point on P-256: not a key at all",
            valid,
            off_curve,
            now,
            None,
            "schema_violation"
        );
    }

    // ── D-110 issuer links: a key that signs TOKENS naming other agents, and the one issuer name it signs as ────
    // Their own seed, so the 53 vectors above stay byte-identical. In these cases the gate says how it used the
    // key: `issuer` is the name in the token it verified; no `issuer` means the key signed the request itself.
    {
        use p256::ecdsa::signature::Signer as _;
        let mut prng = ChaCha20Rng::seed_from_u64(0x4953_5355_4552_0110); // "ISSUER" · D-110 — a public TEST seed
        const ISS: &str = "https://issuer.example";
        const OTHER_ISS: &str = "https://other.example";
        let r1 = |seed: u8| {
            let sk = p256::ecdsa::SigningKey::from_bytes(&[seed; 32].into()).expect("p256 key");
            let pk: [u8; 65] = sk
                .verifying_key()
                .to_sec1_point(false)
                .as_bytes()
                .try_into()
                .expect("65 bytes");
            (sk, pk)
        };
        let (iss_sk, iss_pk) = r1(0x49);
        let (other_sk, other_pk) = r1(0x4A);
        let tp = ainra_core::link::jwk_thumbprint_es256(&iss_pk).expect("on curve");
        let sign_r1 = |sk: &p256::ecdsa::SigningKey, msg: &[u8]| -> [u8; 64] {
            let sig: p256::ecdsa::Signature = sk.sign(msg);
            sig.normalize_s().to_bytes().into()
        };
        let issuer_consent = |iss: &str| {
            ainra_core::link::issuer_pop_signing_bytes(
                &base.registrar,
                &base.passport,
                &tp,
                iss,
                base.nbf,
            )
        };
        let key_consent =
            ainra_core::link::pop_signing_bytes(&base.registrar, &base.passport, &tp, base.nbf);
        let subject = |kind: &str, iss: Option<&str>| {
            let mut s = json!({ "kind": kind, "alg": "ES256", "thumbprint": tp });
            if let Some(i) = iss {
                s["iss"] = json!(i);
            }
            s
        };
        let ed = crypto::TestDelegate::generate(&mut prng);
        let mut record = |spec: &LinkSpecV, subject: Value, pop: &[u8], st: Value| {
            let (claims, sig, logged) = link_record_subject(spec, subject, pop, &w.issuer);
            with_status(assemble(&claims, &sig, &logged, &mut prng).0, st)
        };
        let ok_pop = sign_r1(&iss_sk, &issuer_consent(ISS));
        let valid = record(
            &base,
            subject("issuer", Some(ISS)),
            &ok_pop,
            clear(now - 10),
        );
        let key_link = record(
            &base,
            subject("jwk", None),
            &sign_r1(&iss_sk, &key_consent),
            clear(now - 10),
        );
        let iss_key = b64::encode(&iss_pk);
        macro_rules! add_token {
            ($name:expr, $what:expr, $link:expr, $presented:expr, $issuer:expr, $cap:expr, $want:expr) => {
                add!($name, $what, $link, $presented, now, $cap, $want);
                if let Some(i) = $issuer {
                    token_issuer.insert($name, String::from(i));
                }
            };
        }
        let none: Option<&str> = None;
        add_token!("l54-issuer", "an issuer link: the gate verified a token with this P-256 key, and the token names the issuer the link is for", valid.clone(), iss_key.clone(), Some(ISS), None, "valid");
        add_token!(
            "l55-issuer-link-revoked",
            "the issuer link's own bit is set: every token this key signs as this issuer is refused",
            record(
                &base,
                subject("issuer", Some(ISS)),
                &ok_pop,
                link_status(&[5], 64, now - 10, &uri, &w.status_key)
            ),
            iss_key.clone(),
            Some(ISS),
            None,
            "revoked"
        );
        add_token!(
            "l56-issuer-operator-suspended",
            "the passport's bit is set: the operator behind the issuer is suspended",
            record(
                &base,
                subject("issuer", Some(ISS)),
                &ok_pop,
                link_status(&[3], 64, now - 10, &uri, &w.status_key)
            ),
            iss_key.clone(),
            Some(ISS),
            None,
            "revoked"
        );
        add_token!(
            "l57-issuer-token-names-another-issuer",
            "the same key signed a token that names a different issuer: the link is for one name only",
            valid.clone(),
            iss_key.clone(),
            Some(OTHER_ISS),
            None,
            "sig_invalid"
        );
        add_token!(
            "l58-issuer-key-signed-the-request",
            "an issuer link, but the key signed the request itself: it consented to answer for its tokens, not to act",
            valid.clone(),
            iss_key.clone(),
            none,
            None,
            "sig_invalid"
        );
        add_token!(
            "l59-key-link-used-as-issuer",
            "an ordinary link, but the key signed a token naming an issuer: it consented to act, not to answer for tokens",
            key_link.clone(),
            iss_key.clone(),
            Some(ISS),
            None,
            "sig_invalid"
        );
        add_token!(
            "l60-key-link-empty-issuer-name",
            "an ordinary link, and a token whose issuer name is the empty string: an empty name is still a token, not a request",
            key_link,
            iss_key.clone(),
            Some(""),
            None,
            "sig_invalid"
        );
        add_token!(
            "l61-issuer-consent-was-for-a-key-link",
            "the record says issuer, but the key signed the ordinary consent: a registrar cannot turn one into the other",
            record(
                &base,
                subject("issuer", Some(ISS)),
                &sign_r1(&iss_sk, &key_consent),
                clear(now - 10)
            ),
            iss_key.clone(),
            Some(ISS),
            None,
            "sig_invalid"
        );
        add_token!(
            "l62-issuer-consent-for-another-issuer",
            "the key consented to one issuer name and the record carries another",
            record(
                &base,
                subject("issuer", Some(ISS)),
                &sign_r1(&iss_sk, &issuer_consent(OTHER_ISS)),
                clear(now - 10)
            ),
            iss_key.clone(),
            Some(ISS),
            None,
            "sig_invalid"
        );
        add_token!(
            "l63-issuer-consent-by-another-key",
            "the record names this issuer key, but another key signed the consent",
            record(
                &base,
                subject("issuer", Some(ISS)),
                &sign_r1(&other_sk, &issuer_consent(ISS)),
                clear(now - 10)
            ),
            iss_key.clone(),
            Some(ISS),
            None,
            "sig_invalid"
        );
        add_token!(
            "l64-issuer-token-verified-with-another-key",
            "a token that names a linked issuer but was verified with a key the link does not name",
            valid.clone(),
            b64::encode(&other_pk),
            Some(ISS),
            None,
            "sig_invalid"
        );
        add_token!(
            "l65-issuer-kind-without-a-name",
            "kind issuer with no iss member",
            record(&base, subject("issuer", None), &ok_pop, clear(now - 10)),
            iss_key.clone(),
            Some(ISS),
            None,
            "schema_violation"
        );
        add_token!(
            "l66-key-kind-with-a-name",
            "kind jwk carrying an iss member",
            record(
                &base,
                subject("jwk", Some(ISS)),
                &sign_r1(&iss_sk, &key_consent),
                clear(now - 10)
            ),
            iss_key.clone(),
            none,
            None,
            "schema_violation"
        );
        add_token!(
            "l67-key-kind-with-a-null-name",
            "kind jwk with iss written as null: not the canonical bytes of any link",
            {
                let mut s = subject("jwk", None);
                s["iss"] = Value::Null;
                record(&base, s, &sign_r1(&iss_sk, &key_consent), clear(now - 10))
            },
            iss_key.clone(),
            none,
            None,
            "schema_violation"
        );
        for (name, what, bad) in [
            ("l68-issuer-name-empty", "an issuer name of no bytes", String::new()),
            (
                "l69-issuer-name-with-a-space",
                "an issuer name with a space in it",
                String::from("https://issuer.example/a b"),
            ),
            (
                "l70-issuer-name-not-ascii",
                "an issuer name with a letter outside ASCII: two names that look alike must be the same bytes",
                String::from("https://issu\u{e9}r.example"),
            ),
            (
                "l71-issuer-name-256-bytes",
                "an issuer name one byte longer than a link may carry",
                format!("https://issuer.example/{}", "a".repeat(256 - 23)),
            ),
        ] {
            let pop = sign_r1(&iss_sk, &issuer_consent(&bad));
            let l = record(&base, subject("issuer", Some(&bad)), &pop, clear(now - 10));
            add!(name, what, l, iss_key.clone(), now, None, "schema_violation");
            token_issuer.insert(name, bad);
        }
        {
            let long = format!("https://issuer.example/{}", "a".repeat(255 - 23));
            assert_eq!(long.len(), 255);
            let pop = sign_r1(&iss_sk, &issuer_consent(&long));
            let l = record(&base, subject("issuer", Some(&long)), &pop, clear(now - 10));
            add!(
                "l72-issuer-name-255-bytes",
                "the longest issuer name a link may carry",
                l,
                iss_key.clone(),
                now,
                None,
                "valid"
            );
            token_issuer.insert("l72-issuer-name-255-bytes", long);
        }
        {
            // An Ed25519 issuer key (tokens signed with EdDSA): the kind is independent of the algorithm.
            let ed_tp = ainra_core::link::jwk_thumbprint_ed25519(&ed.public());
            let pop = ed.sign(&ainra_core::link::issuer_pop_signing_bytes(
                &base.registrar,
                &base.passport,
                &ed_tp,
                ISS,
                base.nbf,
            ));
            let l = record(
                &base,
                json!({ "kind": "issuer", "alg": "Ed25519", "thumbprint": ed_tp, "iss": ISS }),
                &pop,
                clear(now - 10),
            );
            add_token!(
                "l73-issuer-ed25519",
                "an issuer that signs its tokens with an Ed25519 key",
                l,
                key(&ed),
                Some(ISS),
                None,
                "valid"
            );
        }
        {
            let narrowed = LinkSpecV {
                scope: vec!["read:invoices".into()],
                ..base.clone()
            };
            let l = record(
                &narrowed,
                subject("issuer", Some(ISS)),
                &ok_pop,
                clear(now - 10),
            );
            add_token!(
                "l74-issuer-outside-scope",
                "a narrowed issuer link, and a request exercising a capability it does not name",
                l,
                iss_key.clone(),
                Some(ISS),
                Some("pay:invoices"),
                "ceiling_exceeded"
            );
        }
        add_token!(
            "l75-unknown-kind",
            "a subject kind no version-1 verifier knows",
            record(&base, subject("x509", None), &ok_pop, clear(now - 10)),
            iss_key,
            none,
            None,
            "schema_violation"
        );
    }

    // ── D-111 (PLAN-M53 R1): links of a distrusted registrar are proven against the head the root pinned ──────
    // The ordinary link (l01's record, its own status), under a directory that distrusts the registrar from the size
    // of the link's checkpoint and pins a head there. No new seed; every earlier link vector keeps its bytes.
    {
        let cp = &good["checkpoint"];
        let cut = cp["size"].as_u64().expect("size");
        let pin = |root: &str| {
            let mut e = entry(&reg, Some(cut));
            e.distrust_root = Some(root.to_string());
            dir(vec![e], vec![])
        };
        let honest_root = cp["root"].as_str().expect("root").to_string();
        let other_root = b64::encode(&merkle::hash_leaf(b"a different history at the same size"));
        for (name, what, directory, want) in [
            ("l76-distrust-pinned-at-the-presented-head",
             "the registrar is distrusted from the size of the link's checkpoint, and the root pinned that root: the link stands",
             pin(&honest_root), "valid"),
            ("l77-distrust-pinned-another-history",
             "the root pinned a different root at that size: the registrar-signed checkpoint is a forked history",
             pin(&other_root), "registrar_distrusted"),
        ] {
            cases.push(Case {
                name,
                what,
                directory,
                link: with_status(good.clone(), clear(now - 10)),
                presented: key(&agent),
                now,
                freshness: "F2",
                capability: None,
                want,
            });
        }
    }

    // ── D-130: the same distrust, and the registrar's status key is stolen ───────────────────────────────────────
    {
        let cp = &good["checkpoint"];
        let dead = link_status(&[5], 64, now - 10, &uri, &w.status_key);
        let old = clear(now - 10);
        let pinned = |st: &Value| {
            let mut e = entry(&reg, Some(cp["size"].as_u64().expect("size")));
            e.distrust_root = Some(cp["root"].as_str().expect("root").to_string());
            e.distrust_status = Some(status_pin(
                &uri,
                st["status_len"].as_u64().expect("len"),
                st["status_issued_at"].as_u64().expect("at"),
                st["status_list"].as_str().expect("list"),
            ));
            dir(vec![e], vec![])
        };
        for (name, what, directory, st, at, want) in [
            ("l93-status-pinned-refuses-a-clean-list",
             "the root pinned the last honest publication; the link comes with a newer clean list the stolen status key signed",
             pinned(&dead), clear(now), now, "registrar_distrusted"),
            ("l94-status-pinned-honest-link-stands",
             "the link beside the pinned publication, an hour old at an F2 gate: the root's pin stands in for freshness",
             pinned(&old), old.clone(), now + 3600, "valid"),
        ] {
            cases.push(Case { name, what, directory, link: with_status(good.clone(), st), presented: key(&agent),
                now: at, freshness: "F2", capability: None, want });
        }
    }

    // ── D-145: a link is proven to the log of the registrar that made it ─────────────────────────────────────────
    // l01's record and status under a checkpoint the registrar's own log key signed, called another log. The control is
    // l01, and l76 under the pinned head.
    {
        let mut r = ChaCha20Rng::seed_from_u64(0x4C49_4E4B_0000_0145); // "LINK" · D-145 — a public TEST seed
        let mut called = |name: &str| under_log_name(&good, name, &w.log_root, &mut r);
        let pinned = {
            let cp = &good["checkpoint"];
            let mut e = entry(&reg, Some(cp["size"].as_u64().expect("size")));
            e.distrust_root = Some(cp["root"].as_str().expect("root").to_string());
            dir(vec![e], vec![])
        };
        let two = dir(vec![entry(&reg, None), entry("registrar-08", None)], vec![]);
        for (name, what, directory, link) in [
            ("l95-log-of-another-accredited-registrar",
             "a good link, its checkpoint signed by its registrar's own log key under the name of a second accredited registrar's log",
             two, called("ainra-log/registrar-08")),
            ("l96-log-nobody-watches",
             "a good link under a checkpoint its registrar signed for a log called \"x\"",
             directory.clone(), called("x")),
            ("l97-pinned-head-under-another-log-name",
             "the size and root the root pinned, under another log's name: no signature is asked for under a pin, and the name is",
             pinned, called("x")),
        ] {
            cases.push(Case {
                name,
                what,
                directory,
                link: with_status(link, clear(now - 10)),
                presented: key(&agent),
                now,
                freshness: "F2",
                capability: None,
                want: "checkpoint_invalid",
            });
        }
    }

    // ── D-112: RSA keys, as RS256 and PS256 — how the large identity providers sign ─────────────────────────────
    // Fixed test keys (rsa_test_keys.rs), signed by hand (rsa_sign.rs) with a salt derived from the message, so the
    // corpus regenerates byte for byte. The presented key is the DER SubjectPublicKeyInfo in its one canonical form,
    // which the generator first checks is exactly what openssl writes. Every earlier vector keeps its bytes.
    {
        use rsa_sign::TestRsa;
        let mut prng = ChaCha20Rng::seed_from_u64(0x5253_4100_0000_0112); // "RSA" · D-112 — a public TEST seed
        let ka = TestRsa::from_hex(rsa_test_keys::A);
        let kb = TestRsa::from_hex(rsa_test_keys::B);
        let kc = TestRsa::from_hex(rsa_test_keys::C);
        let ko = TestRsa::from_hex(rsa_test_keys::OTHER);
        let ks = TestRsa::from_hex(rsa_test_keys::SMALL);
        let kbig = TestRsa::from_hex(rsa_test_keys::BIG);
        let spki = |k: &TestRsa| ainra_core::link::rsa_spki(&k.n);
        assert_eq!(
            b64::encode(&spki(&ka)),
            rsa_test_keys::A_SPKI_OPENSSL,
            "the canonical SubjectPublicKeyInfo is what openssl writes"
        );
        let tp = |k: &TestRsa| ainra_core::link::jwk_thumbprint_rsa(&k.n);
        let consent = |t: &str| {
            ainra_core::link::pop_signing_bytes(&base.registrar, &base.passport, t, base.nbf)
        };
        let mut rsa_link = |alg: &str, t: &str, pop: &[u8]| {
            let (claims, sig, logged) = link_record_alg(&base, alg, t, pop, &w.issuer);
            with_status(
                assemble(&claims, &sig, &logged, &mut prng).0,
                clear(now - 10),
            )
        };
        let a_rs = rsa_link("RS256", &tp(&ka), &ka.sign_rs256(&consent(&tp(&ka))));
        let b_ps = rsa_link("PS256", &tp(&kb), &kb.sign_ps256(&consent(&tp(&kb)), 32));
        let c_rs = rsa_link("RS256", &tp(&kc), &kc.sign_rs256(&consent(&tp(&kc))));
        let b_ps_salt20 = rsa_link("PS256", &tp(&kb), &kb.sign_ps256(&consent(&tp(&kb)), 20));
        let a_ps_by_rs = rsa_link("PS256", &tp(&ka), &ka.sign_rs256(&consent(&tp(&ka))));
        let b_ps_short = rsa_link(
            "PS256",
            &tp(&kb),
            &kb.sign_ps256(&consent(&tp(&kb)), 32)[..256],
        );
        let s_rs = rsa_link("RS256", &tp(&ks), &[1u8; 256]);
        let big_rs = rsa_link("RS256", &tp(&kbig), &kbig.sign_rs256(&consent(&tp(&kbig))));
        let issuer_link = {
            const ISS: &str = "https://issuer.example";
            let pop = ko.sign_rs256(&ainra_core::link::issuer_pop_signing_bytes(
                &base.registrar,
                &base.passport,
                &tp(&ko),
                ISS,
                base.nbf,
            ));
            let (claims, sig, logged) = link_record_subject(
                &base,
                json!({ "kind": "issuer", "alg": "RS256", "thumbprint": tp(&ko), "iss": ISS }),
                &pop,
                &w.issuer,
            );
            with_status(
                assemble(&claims, &sig, &logged, &mut prng).0,
                clear(now - 10),
            )
        };
        let key_of = |k: &TestRsa| b64::encode(&spki(k));
        let mut bare_pkcs1 = spki(&ka);
        bare_pkcs1.drain(..24); // SEQUENCE + AlgorithmIdentifier + BIT STRING header + unused-bits octet
        assert_eq!(bare_pkcs1[0], 0x30, "the bare RSAPublicKey");
        let mut trailing = spki(&ka);
        trailing.push(0);
        add!("l78-rs256", "an RSA key (2048 bits) linked as RS256 with its own consent, presented as its DER SubjectPublicKeyInfo", a_rs.clone(), key_of(&ka), now, None, "valid");
        add!(
            "l79-ps256",
            "an RSA key (3072 bits) linked as PS256: RSASSA-PSS, MGF1 with SHA-256, a 32-byte salt",
            b_ps.clone(),
            key_of(&kb),
            now,
            None,
            "valid"
        );
        add!(
            "l80-rs256-4096-bits",
            "the largest RSA key Link accepts: 4096 bits",
            c_rs,
            key_of(&kc),
            now,
            None,
            "valid"
        );
        add!("l81-ps256-salt-of-20-bytes", "a PS256 consent with a 20-byte salt: valid PSS, but RFC 7518 fixes the salt at the hash length", b_ps_salt20, key_of(&kb), now, None, "sig_invalid");
        add!(
            "l82-ps256-link-rs256-consent",
            "the link says PS256 and the key signed its consent as RS256",
            a_ps_by_rs,
            key_of(&ka),
            now,
            None,
            "sig_invalid"
        );
        add!("l83-ps256-consent-shorter-than-the-modulus", "a 3072-bit key's consent cut to 256 bytes: an RSA signature is exactly as long as the modulus", b_ps_short, key_of(&kb), now, None, "sig_invalid");
        add!(
            "l84-rsa-key-1024-bits",
            "a 1024-bit RSA key: below 2048 bits it is not a key Link accepts",
            s_rs,
            key_of(&ks),
            now,
            None,
            "schema_violation"
        );
        add!(
            "l85-rsa-key-4104-bits",
            "a 4104-bit RSA key: above 4096 bits it is not a key Link accepts",
            big_rs,
            key_of(&kbig),
            now,
            None,
            "schema_violation"
        );
        add!("l86-rsa-key-exponent-3", "an RSA key with public exponent 3, exactly as openssl writes it: Link takes 65537 only", a_rs.clone(), rsa_test_keys::E3_SPKI_OPENSSL.to_string(), now, None, "schema_violation");
        add!(
            "l87-rsa-key-bare-pkcs1",
            "key A as a bare PKCS #1 RSAPublicKey, without its SubjectPublicKeyInfo",
            a_rs.clone(),
            b64::encode(&bare_pkcs1),
            now,
            None,
            "schema_violation"
        );
        add!(
            "l88-rsa-key-trailing-byte",
            "key A's SubjectPublicKeyInfo with one byte after it: not the canonical encoding",
            a_rs.clone(),
            b64::encode(&trailing),
            now,
            None,
            "schema_violation"
        );
        add!(
            "l89-rs256-link-ed25519-key",
            "an RS256 link, and the gate presents an Ed25519 key",
            a_rs,
            key(&agent),
            now,
            None,
            "sig_invalid"
        );
        add!(
            "l90-ed25519-link-rsa-key",
            "an Ed25519 link, and the gate presents an RSA key",
            with_status(good.clone(), clear(now - 10)),
            key_of(&ka),
            now,
            None,
            "sig_invalid"
        );
        add!(
            "l91-ps256-key-presented-as-another-rsa-key",
            "a PS256 link for key B, and the gate presents RSA key A",
            b_ps,
            key_of(&ka),
            now,
            None,
            "sig_invalid"
        );
        add!("l92-rs256-issuer", "an issuer link for an RSA key that signs tokens as RS256, as the large identity providers do", issuer_link, key_of(&ko), now, None, "valid");
        token_issuer.insert("l92-rs256-issuer", String::from("https://issuer.example"));
    }

    cases.sort_by(|a, b| a.name.cmp(b.name));
    let mut out = Vec::new();
    for c in cases {
        let mut v = json!({
            "name": c.name,
            "description": c.what,
            "directory": c.directory,
            "roots": roots,
            "link": c.link,
            "presented_key": c.presented,
            "now": c.now,
            "freshness": c.freshness,
            "capability": c.capability,
        });
        if let Some(iss) = token_issuer.get(c.name) {
            v["issuer"] = json!(iss);
        }
        let got = ainra_adapter::link_vector_result(&v);
        let ok = match c.want {
            "valid" | "no_gate" => got["verdict"] == json!(c.want),
            reason => got["reason"] == json!(reason),
        };
        if !ok {
            eprintln!(
                "LINK VECTOR {} exists to test `{}` but the core says {got}",
                c.name, c.want
            );
            std::process::exit(1);
        }
        v["expect"] = got;
        out.push(v);
    }
    out
}

fn emit_link(dir: &str) {
    let vectors = link_vectors();
    std::fs::create_dir_all(dir).expect("create dir");
    for v in &vectors {
        std::fs::write(
            Path::new(dir).join(format!("{}.json", v["name"].as_str().unwrap())),
            serde_json::to_string_pretty(v).unwrap(),
        )
        .expect("write link vector");
    }
    let accept = vectors
        .iter()
        .filter(|v| v["expect"]["verdict"] == json!("valid"))
        .count();
    let manifest = json!({
        "version": "v1-link",
        "count": vectors.len(),
        "accept": accept,
        "reject": vectors.len() - accept,
        "note": "CC0 AINRA Link conformance vectors (D-078, D-082, D-108, D-110, D-111, D-112, D-130): a dual-root-signed directory, one link as a gate receives it (record, registrar signature, inclusion proof, checkpoint, signed status publication), the key the gate already verified a signature with — 32 bytes is Ed25519, 33 a compressed secp256k1 point (ES256K, RFC 8812; l37-l43), 65 an uncompressed P-256 point (ES256, RFC 7518; l44-l53), and anything longer the canonical DER SubjectPublicKeyInfo of a 2048- to 4096-bit RSA key with exponent 65537 (RS256 or PS256, RFC 7518; l78-l92) — and the gate's own clock, freshness class and capability. From l54 a vector may carry `issuer` (D-110): the gate verified a TOKEN with the key, and this is the issuer name in that token; with no `issuer` member the key signed the request itself. A valid answer names the registrar, operator, passport and scope, and for an issuer link the issuer. Real signing throughout; expect computed by ainra-adapter::link_vector_result after accredit, each checked against the case it exists to test. Regenerate with `make vectors`.",
    });
    std::fs::write(
        Path::new(dir).join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .expect("write manifest");
    println!(
        "wrote {} link vectors ({accept} accept) to {dir}",
        vectors.len()
    );
}

fn check_link(dir: &str) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension().is_some_and(|x| x == "json")
                && p.file_name().is_some_and(|f| f != "manifest.json")
        })
        .collect();
    entries.sort();
    let (mut total, mut fails) = (0, 0);
    for path in entries {
        let v: Value = serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("parse");
        let got = ainra_adapter::link_vector_result(&v);
        total += 1;
        if got != v["expect"] {
            eprintln!(
                "LINK CHECK MISMATCH {}: expected {} got {got}",
                v["name"], v["expect"]
            );
            fails += 1;
        }
    }
    if fails > 0 {
        eprintln!("{fails}/{total} link vectors mismatched");
        std::process::exit(1);
    }
    println!("checked {total} link vectors: all reproduce their recorded expectation");
}

// ── v1-decision — a gate's signed, chained decision log (D-079) ─────────────────────────────────────────────────
//
// Each vector is a log (one canonical record per line), the gate's public key, and optionally the anchor a segment
// continues from. The answer is the core's `verify_chain`: `{ok, count}` or the first break `{index, problem}`. Each
// case declares the answer it exists to test; the generator refuses one the core disagrees with.

fn decision_vectors() -> Vec<Value> {
    use ainra_core::decision::{
        self, DecisionCheckpoint, DecisionPolicy, DecisionRecord, DecisionStatus,
    };
    let mut rng = ChaCha20Rng::seed_from_u64(0x4445_4349_0000_0079); // "DECI" · D-079 — a public TEST seed
    let gate = crypto::TestDelegate::generate(&mut rng);
    let other = crypto::TestDelegate::generate(&mut rng);
    let passport = "ainra:registrar-07:acme:invoicing@1.0.0";
    let rec = |g: &crypto::TestDelegate,
               seq: u64,
               at: u64,
               prev: String,
               kind: &str,
               verdict: &str,
               reason: Option<&str>| DecisionRecord {
        v: decision::DECISION_V.to_string(),
        gate: decision::gate_id(&g.public()),
        seq,
        at,
        kind: kind.to_string(),
        subject: if kind == "link" {
            b64::encode(&[seq as u8 + 1; 32])
        } else {
            passport.to_string()
        },
        passport: (kind == "link" && verdict == "valid").then(|| passport.to_string()),
        operator: (verdict == "valid").then(|| "acme".to_string()),
        verdict: verdict.to_string(),
        reason: reason.map(String::from),
        request: b64::encode(&merkle::hash_leaf(&seq.to_be_bytes())),
        status: Some(DecisionStatus {
            uri: "status://registrar-07/1".into(),
            issued_at: at - 3,
            list: b64::encode(&[seq as u8; 32]),
        }),
        checkpoint: Some(DecisionCheckpoint {
            origin: "ainra-log/registrar-07".into(),
            size: 40 + seq,
            root: b64::encode(&[0xAB; 32]),
        }),
        policy: DecisionPolicy {
            freshness: "F1".into(),
            audience: "https://shop.example".into(),
        },
        prev,
        sig: String::new(),
    };
    let sign = |g: &crypto::TestDelegate, mut r: DecisionRecord| {
        r.sig = b64::encode(&g.sign(&r.signing_bytes().expect("signing bytes")));
        r
    };
    let line = |r: &DecisionRecord| String::from_utf8(r.to_line().expect("line")).expect("utf8");
    // The genuine log: a passport accepted, a link accepted, a key nobody linked, a revoked passport.
    let shapes = [
        ("passport", "valid", None),
        ("link", "valid", None),
        ("link", "invalid", Some("not_linked")),
        ("passport", "invalid", Some("revoked")),
    ];
    let mut genuine: Vec<DecisionRecord> = Vec::new();
    for (i, (kind, verdict, reason)) in shapes.iter().enumerate() {
        let prev = genuine
            .last()
            .map(|r| b64::encode(&r.digest().expect("digest")))
            .unwrap_or_default();
        genuine.push(sign(
            &gate,
            rec(
                &gate,
                i as u64,
                1_000 + 10 * i as u64,
                prev,
                kind,
                verdict,
                *reason,
            ),
        ));
    }
    let g_lines: Vec<String> = genuine.iter().map(line).collect();
    let key = b64::encode(&gate.public());

    struct Case {
        name: &'static str,
        what: &'static str,
        key: String,
        lines: Vec<String>,
        anchor: Value,
        want: Value,
    }
    let mut cases: Vec<Case> = Vec::new();
    let mut add = |name, what, lines: Vec<String>, anchor: Value, want: Value| {
        cases.push(Case {
            name,
            what,
            key: key.clone(),
            lines,
            anchor,
            want,
        })
    };
    let ok = |n: usize| json!({ "ok": true, "count": n });
    let brk = |i: usize, p: &str| json!({ "ok": false, "index": i, "problem": p });

    add("d01-genuine", "four genuine records: a passport accepted, a link accepted, a key nobody linked, a revoked passport", g_lines.clone(), Value::Null, ok(4));
    add(
        "d02-empty",
        "an empty log holds, trivially",
        vec![],
        Value::Null,
        ok(0),
    );
    {
        let mut rs = genuine.clone();
        rs[3].reason = Some("stale_status".into());
        add(
            "d03-edited",
            "the fourth record's reason was changed after the gate signed it",
            rs.iter().map(line).collect(),
            Value::Null,
            brk(3, "signature"),
        );
    }
    {
        let mut ls = g_lines.clone();
        ls.remove(1);
        add(
            "d04-deleted",
            "the second record was removed",
            ls,
            Value::Null,
            brk(1, "sequence"),
        );
    }
    {
        let mut ls = g_lines.clone();
        ls.swap(1, 2);
        add(
            "d05-reordered",
            "two records swapped",
            ls,
            Value::Null,
            brk(1, "sequence"),
        );
    }
    {
        let mut ls = g_lines.clone();
        let forged = sign(
            &other,
            rec(
                &gate,
                2,
                1_020,
                b64::encode(&genuine[1].digest().unwrap()),
                "link",
                "valid",
                None,
            ),
        );
        ls.insert(2, line(&forged));
        add(
            "d06-inserted-by-another-key",
            "a record claiming this gate, signed by another key, inserted",
            ls,
            Value::Null,
            brk(2, "signature"),
        );
    }
    {
        let mut ls = g_lines.clone();
        ls[2] = line(&sign(
            &gate,
            rec(
                &gate,
                2,
                1_020,
                b64::encode(&[0u8; 32]),
                "link",
                "invalid",
                Some("not_linked"),
            ),
        ));
        add(
            "d07-wrong-prev",
            "a genuinely signed record that names the wrong predecessor",
            ls,
            Value::Null,
            brk(2, "link"),
        );
    }
    {
        let mut ls = g_lines.clone();
        ls[3] = line(&sign(
            &gate,
            rec(
                &gate,
                3,
                900,
                b64::encode(&genuine[2].digest().unwrap()),
                "passport",
                "invalid",
                Some("revoked"),
            ),
        ));
        add(
            "d08-clock-backwards",
            "the gate's clock went backwards between two records",
            ls,
            Value::Null,
            brk(3, "clock"),
        );
    }
    {
        let other_chain = sign(
            &other,
            rec(&other, 0, 1_000, String::new(), "passport", "valid", None),
        );
        add(
            "d09-another-gates-log",
            "a genuine log, checked against the wrong gate's key",
            vec![line(&other_chain)],
            Value::Null,
            brk(0, "gate"),
        );
    }
    {
        let mut ls = g_lines.clone();
        ls[0] = ls[0].replacen('{', "{\"email\":\"a@b.c\",", 1);
        add(
            "d10-a-field-for-personal-data",
            "a record with a field outside the closed set",
            ls,
            Value::Null,
            brk(0, "schema"),
        );
    }
    {
        let mut ls = g_lines.clone();
        ls[0] = ls[0].replacen(',', ", ", 1);
        add(
            "d11-non-canonical",
            "a record not in canonical form",
            ls,
            Value::Null,
            brk(0, "schema"),
        );
    }
    {
        let mut r = rec(&gate, 0, 1_000, String::new(), "passport", "valid", None);
        r.reason = Some("revoked".into());
        add(
            "d12-reason-on-valid",
            "a valid verdict carrying a reason",
            vec![line(&sign(&gate, r))],
            Value::Null,
            brk(0, "schema"),
        );
    }
    add(
        "d13-not-linked-on-a-passport",
        "not_linked is a link outcome only",
        vec![line(&sign(
            &gate,
            rec(
                &gate,
                0,
                1_000,
                String::new(),
                "passport",
                "invalid",
                Some("not_linked"),
            ),
        ))],
        Value::Null,
        brk(0, "schema"),
    );
    add(
        "d14-reason-not-frozen",
        "a reason outside the frozen set",
        vec![line(&sign(
            &gate,
            rec(
                &gate,
                0,
                1_000,
                String::new(),
                "passport",
                "invalid",
                Some("disliked"),
            ),
        ))],
        Value::Null,
        brk(0, "schema"),
    );
    add(
        "d21-request-not-bound",
        "a refusal for a request the credential did not sign: the request-signature vocabulary is in the closed set too",
        vec![line(&sign(&gate, rec(&gate, 0, 1_000, String::new(), "passport", "invalid", Some("presentation_unsigned"))))],
        Value::Null,
        ok(1),
    );
    let anchor_of = |r: &DecisionRecord| json!({ "seq": r.seq, "at": r.at, "digest": b64::encode(&r.digest().unwrap()) });
    add(
        "d15-segment",
        "the last two records, continuing from the second",
        g_lines[2..].to_vec(),
        anchor_of(&genuine[1]),
        ok(2),
    );
    add(
        "d16-segment-wrong-anchor",
        "the same segment, continuing from a record it does not follow",
        g_lines[2..].to_vec(),
        anchor_of(&genuine[0]),
        brk(0, "sequence"),
    );
    add("d17-tail-cut-is-invisible", "HONEST LIMIT: the last record removed. A chain cannot show what is missing after its end; publishing the latest digest (a head) is the defence", g_lines[..3].to_vec(), Value::Null, ok(3));
    add(
        "d18-starts-mid-chain",
        "a segment presented as a whole log, with no anchor",
        g_lines[1..].to_vec(),
        Value::Null,
        brk(0, "sequence"),
    );
    {
        let mut ls = g_lines.clone();
        ls.insert(2, ls[1].clone());
        add(
            "d19-replayed-record",
            "a genuine record repeated",
            ls,
            Value::Null,
            brk(2, "sequence"),
        );
    }
    {
        // An explicit null, signed as written: in the closed format, absent and null are not the same record.
        let mut v = serde_json::to_value(rec(
            &gate,
            0,
            1_000,
            String::new(),
            "passport",
            "valid",
            None,
        ))
        .unwrap();
        let o = v.as_object_mut().unwrap();
        o.remove("sig");
        o.insert("status".into(), Value::Null);
        let msg = canon::canonicalize(&v).unwrap().into_bytes();
        v["sig"] = json!(b64::encode(&gate.sign(&msg)));
        add(
            "d20-explicit-null",
            "a field written as null instead of left out, and signed that way",
            vec![canon::canonicalize(&v).unwrap()],
            Value::Null,
            brk(0, "schema"),
        );
    }

    cases.sort_by(|a, b| a.name.cmp(b.name));
    let mut out = Vec::new();
    for c in cases {
        let mut v = json!({ "name": c.name, "description": c.what, "gate_key": c.key, "anchor": c.anchor, "lines": c.lines });
        let got = ainra_adapter::decision_vector_result(&v);
        if got != c.want {
            eprintln!(
                "DECISION VECTOR {} exists to test {} but the core says {got}",
                c.name, c.want
            );
            std::process::exit(1);
        }
        v["expect"] = got;
        out.push(v);
    }

    // ── D-081 logged heads ──────────────────────────────────────────────────────────────────────────────────────
    // The same genuine log, now checked against a head the gate signed: bare (the checker holds the statement), or
    // as a registrar's receipt (logged under a checkpoint the registrar's log key signed, against a dual-root-signed
    // directory). Their own seed, so every vector above stays byte-identical.
    let mut hrng = ChaCha20Rng::seed_from_u64(0x4845_4144_0000_0081); // "HEAD" · D-081 — a public TEST seed
    let head_line = |g: &crypto::TestDelegate, r: &DecisionRecord, edit: &dyn Fn(&mut Value)| {
        let mut h = decision::HeadStatement {
            v: decision::HEAD_V.into(),
            gate: decision::gate_id(&g.public()),
            seq: r.seq,
            at: r.at,
            head: b64::encode(&r.digest().expect("digest")),
            sig: String::new(),
        };
        h.sig = b64::encode(&g.sign(&h.signing_bytes().expect("head bytes")));
        let mut v = serde_json::to_value(&h).expect("ser head");
        edit(&mut v);
        canon::canonicalize(&v).expect("canon head")
    };
    let root_ed = crypto::TestDelegate::generate(&mut hrng);
    let root_slh = crypto::TestRootSlh::generate(&mut hrng);
    let log_root = crypto::TestRootSlh::generate(&mut hrng);
    let foreign_log = crypto::TestRootSlh::generate(&mut hrng);
    let issuer = crypto::HybridKeypair::generate(&mut hrng);
    let status_key = crypto::HybridKeypair::generate(&mut hrng);
    let reg = "registrar-07";
    let directory = serde_json::to_value(dir_sign(
        dir_base(
            vec![ainra_core::directory::DirectoryEntry {
                registrar: reg.to_string(),
                issuer_ed25519: b64::encode(&issuer.public().ed25519),
                issuer_mldsa65: b64::encode(&issuer.public().mldsa65),
                log_root_slh: b64::encode(&log_root.public()),
                status_ed25519: b64::encode(&status_key.public().ed25519),
                status_mldsa65: b64::encode(&status_key.public().mldsa65),
                status_uri: format!("status://{reg}/1"),
                distrust_from_leaf: None,
                distrust_root: None,
                distrust_status: None,
                chains_bound_from_leaf: None,
            }],
            vec![],
        ),
        &root_ed,
        &root_slh,
    ))
    .expect("ser dir");
    let roots = json!({ "root_ed25519": b64::encode(&root_ed.public()), "root_slh": b64::encode(&root_slh.public()) });
    let now = 2_000u64;
    // A registrar log with two other entries around the statement, under one delegate-signed checkpoint.
    let receipt = |statement: &str,
                   signer: &crypto::TestRootSlh,
                   registrar: &str,
                   wrong_proof: bool,
                   rng: &mut ChaCha20Rng| {
        let mut log = merkle::TestLog::new();
        log.append(b"a passport body");
        let idx = log.append(statement.as_bytes());
        log.append(b"a link body");
        let cp = checkpoint::Checkpoint {
            origin: format!("ainra-log/{reg}"),
            tree_size: log.size(),
            root: log.root(),
        };
        let proof = log
            .inclusion_proof(if wrong_proof { 0 } else { idx })
            .expect("proof");
        json!({
            "v": "ainra-decision-head-receipt-1",
            "registrar": registrar,
            "statement": statement,
            "leaf_index": idx,
            "inclusion_proof": proof.iter().map(|h| b64::encode(h)).collect::<Vec<_>>(),
            "checkpoint": { "origin": cp.origin, "size": cp.tree_size, "root": b64::encode(&cp.root) },
            "checkpoint_sig": serde_json::to_value(checkpoint_sig(&cp, signer, rng, true, None)).expect("ser cp sig"),
        })
    };
    let at_head = head_line(&gate, &genuine[3], &|_| {});
    let forked = {
        let mut rs = genuine.clone();
        let prev = b64::encode(&rs[2].digest().expect("digest"));
        rs[3] = sign(
            &gate,
            rec(
                &gate,
                3,
                1_030,
                prev,
                "passport",
                "invalid",
                Some("expired"),
            ),
        );
        rs.iter().map(line).collect::<Vec<_>>()
    };
    // Rust has no string that holds half a surrogate pair, so the escape goes into the text the gate signs.
    let half = {
        let mut r = rec(
            &gate,
            0,
            1_000,
            String::new(),
            "passport",
            "invalid",
            Some("expired"),
        );
        r.policy.audience.push_str("HALF");
        let escaped = |b: Vec<u8>| {
            String::from_utf8(b)
                .expect("utf8")
                .replace("HALF", "\\ud800")
        };
        let msg = escaped(r.signing_bytes().expect("signing bytes"));
        r.sig = b64::encode(&gate.sign(msg.as_bytes()));
        escaped(r.to_line().expect("line"))
    };
    let r_good = receipt(&at_head, &log_root, reg, false, &mut hrng);
    // D-145, with a seed of its own.
    let mut r145 = ChaCha20Rng::seed_from_u64(0x4845_4144_0000_0145); // "HEAD" · D-145 — a public TEST seed
    let mut called = |name: &str| under_log_name(&r_good, name, &log_root, &mut r145);
    let (r_neighbour, r_invented) = (called("ainra-log/registrar-08"), called("x"));
    // name, what it tests, the log, the bare head (or null), the receipt (or null), the answer.
    type HeadCase<'a> = (&'a str, &'a str, Vec<String>, Value, Value, Value);
    let heads: Vec<HeadCase> = vec![
        ("d22-head-reached", "the whole log, checked against a head the gate signed at its last record", g_lines.clone(), json!(at_head), Value::Null, ok(4)),
        ("d23-head-then-grown", "a head at the second record; the log grew after it was anchored, which is fine", g_lines.clone(), json!(head_line(&gate, &genuine[1], &|_| {})), Value::Null, ok(4)),
        ("d24-tail-cut-is-visible", "d17's cut — the last record removed — against the head logged at that record: truncated", g_lines[..3].to_vec(), json!(at_head), Value::Null, brk(3, "truncated")),
        ("d25-forked", "a different, genuinely signed record at the head's seq: the log was replaced after it was anchored", forked, json!(at_head), Value::Null, brk(3, "forked")),
        ("d26-head-by-another-gate", "a head signed by another key (it names that key's gate)", g_lines.clone(), json!(head_line(&other, &genuine[3], &|_| {})), Value::Null, json!({ "ok": false, "head": "sig_invalid" })),
        ("d27-head-edited", "a head whose seq was lowered after the gate signed it", g_lines.clone(), json!(head_line(&gate, &genuine[3], &|h| h["seq"] = json!(1))), Value::Null, json!({ "ok": false, "head": "sig_invalid" })),
        ("d28-receipt", "a registrar's receipt for the head: logged under a checkpoint its log key signed", g_lines.clone(), Value::Null, r_good.clone(), ok(4)),
        ("d29-receipt-tail-cut", "the same receipt, the last record removed: truncated", g_lines[..3].to_vec(), Value::Null, r_good, brk(3, "truncated")),
        ("d30-receipt-wrong-proof", "a receipt whose inclusion proof is another leaf's", g_lines.clone(), Value::Null, receipt(&at_head, &log_root, reg, true, &mut hrng), json!({ "ok": false, "head": "not_logged" })),
        ("d31-receipt-foreign-checkpoint", "a receipt under a checkpoint another log key signed", g_lines.clone(), Value::Null, receipt(&at_head, &foreign_log, reg, false, &mut hrng), json!({ "ok": false, "head": "checkpoint_invalid" })),
        ("d32-receipt-unaccredited-registrar", "a receipt from a registrar the directory does not list", g_lines.clone(), Value::Null, receipt(&at_head, &log_root, "registrar-99", false, &mut hrng), json!({ "ok": false, "head": "unknown_registrar" })),
        ("d33-half-a-surrogate-pair", "one record, really signed, whose audience ends in the escape \\ud800 alone: half a character is not text", vec![half], Value::Null, Value::Null, brk(0, "schema")),
        ("d34-receipt-from-another-registrars-log", "d28's receipt, its checkpoint signed by the same log key under another registrar's log name", g_lines.clone(), Value::Null, r_neighbour, json!({ "ok": false, "head": "checkpoint_invalid" })),
        ("d35-receipt-from-a-log-nobody-watches", "the same receipt from a log called \"x\"", g_lines.clone(), Value::Null, r_invented, json!({ "ok": false, "head": "checkpoint_invalid" })),
    ];
    for (name, what, lines, head, rcpt, want) in heads {
        let mut v = json!({ "name": name, "description": what, "gate_key": key, "anchor": Value::Null, "lines": lines });
        if !head.is_null() {
            v["head"] = head;
        }
        if !rcpt.is_null() {
            v["receipt"] = rcpt;
            v["directory"] = directory.clone();
            v["roots"] = roots.clone();
            v["now"] = json!(now);
        }
        let got = ainra_adapter::decision_vector_result(&v);
        if got != want {
            eprintln!("DECISION VECTOR {name} exists to test {want} but the core says {got}");
            std::process::exit(1);
        }
        v["expect"] = got;
        out.push(v);
    }
    out
}

fn emit_decision(dir: &str) {
    let vectors = decision_vectors();
    std::fs::create_dir_all(dir).expect("create dir");
    for v in &vectors {
        std::fs::write(
            Path::new(dir).join(format!("{}.json", v["name"].as_str().unwrap())),
            serde_json::to_string_pretty(v).unwrap(),
        )
        .expect("write decision vector");
    }
    let holds = vectors
        .iter()
        .filter(|v| v["expect"]["ok"] == json!(true))
        .count();
    let manifest = json!({
        "version": "v1-decision",
        "count": vectors.len(),
        "hold": holds,
        "break": vectors.len() - holds,
        "note": "CC0 decision-log conformance vectors (D-079, D-081): a gate's signed, hash-chained decision records, one canonical record per line, with the gate's Ed25519 public key and an optional anchor for a segment. The answer is {ok, count} or the first break {index, problem}, problem one of schema, gate, signature, sequence, link, clock, truncated, forked. d17 pins an honest limit: removing records from the END of a log is invisible to the chain itself. d22-d32 close it (D-081): a vector may carry a head the gate signed (`head`), or a registrar's receipt for one (`receipt`, with `directory`, `roots`, `now`); the head is checked first — a failure is {ok:false, head:reason} in the frozen vocabulary — then the log against it, so d24 shows d17's cut as truncated; d34 and d35 come from a log that is not the registrar's own (D-145). Real signing throughout; expect computed by ainra-adapter::decision_vector_result, each checked against the case it exists to test. Regenerate with `make vectors`.",
    });
    std::fs::write(
        Path::new(dir).join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .expect("write manifest");
    println!(
        "wrote {} decision vectors ({holds} hold) to {dir}",
        vectors.len()
    );
}

fn check_decision(dir: &str) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension().is_some_and(|x| x == "json")
                && p.file_name().is_some_and(|f| f != "manifest.json")
        })
        .collect();
    entries.sort();
    let (mut total, mut fails) = (0, 0);
    for path in entries {
        let v: Value = serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("parse");
        let got = ainra_adapter::decision_vector_result(&v);
        total += 1;
        if got != v["expect"] {
            eprintln!(
                "DECISION CHECK MISMATCH {}: expected {} got {got}",
                v["name"], v["expect"]
            );
            fails += 1;
        }
    }
    if fails > 0 {
        eprintln!("{fails}/{total} decision vectors mismatched");
        std::process::exit(1);
    }
    println!("checked {total} decision vectors: all reproduce their recorded expectation");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut out_dir: Option<String> = None;
    let mut delta_out: Option<String> = None;
    let mut directory_out: Option<String> = None;
    let mut check_dir: Option<String> = None;
    let mut check_delta_dir: Option<String> = None;
    let mut check_directory_dir: Option<String> = None;
    let mut presentation_out: Option<String> = None;
    let mut check_presentation_dir: Option<String> = None;
    let mut gate_out: Option<String> = None;
    let mut check_gate_dir: Option<String> = None;
    let mut link_out: Option<String> = None;
    let mut check_link_dir: Option<String> = None;
    let mut decision_out: Option<String> = None;
    let mut directory_epoch_out: Option<String> = None;
    let mut check_directory_epoch_dir: Option<String> = None;
    let mut check_decision_dir: Option<String> = None;
    let mut currency_out: Option<String> = None;
    let mut check_currency_dir: Option<String> = None;
    let mut canon_file: Option<String> = None;
    let mut emit_kind: Option<String> = None;
    // D-147: a verifier's challenge. Its randomness and its date are the caller's, so this binary still reads neither
    // a clock nor the operating system's entropy.
    let mut challenge_out: Option<String> = None;
    let mut challenge_answers: Option<String> = None;
    let mut challenge_time: Option<u64> = None;
    let mut challenge_plans: Option<usize> = None;
    let mut copies: usize = 1;
    let mut valid: usize = challenge::VALID_DEFAULT;
    let mut min: usize = 0;
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--out" => out_dir = it.next().cloned(),
            "--delta-out" => delta_out = it.next().cloned(),
            "--directory-out" => directory_out = it.next().cloned(),
            "--check" => check_dir = it.next().cloned(),
            "--check-delta" => check_delta_dir = it.next().cloned(),
            "--check-directory" => check_directory_dir = it.next().cloned(),
            "--presentation-out" => presentation_out = it.next().cloned(),
            "--check-presentation" => check_presentation_dir = it.next().cloned(),
            "--gate-out" => gate_out = it.next().cloned(),
            "--check-gate" => check_gate_dir = it.next().cloned(),
            "--link-out" => link_out = it.next().cloned(),
            "--check-link" => check_link_dir = it.next().cloned(),
            "--decision-out" => decision_out = it.next().cloned(),
            "--directory-epoch-out" => directory_epoch_out = it.next().cloned(),
            "--check-directory-epoch" => check_directory_epoch_dir = it.next().cloned(),
            "--check-decision" => check_decision_dir = it.next().cloned(),
            "--currency-out" => currency_out = it.next().cloned(),
            "--check-currency" => check_currency_dir = it.next().cloned(),
            "--canon" => canon_file = it.next().cloned(),
            "--emit" => emit_kind = it.next().cloned(),
            "--challenge-out" => challenge_out = it.next().cloned(),
            "--challenge-answers" => challenge_answers = it.next().cloned(),
            "--challenge-time" => challenge_time = it.next().and_then(|s| s.parse().ok()),
            "--challenge-plans" => challenge_plans = it.next().and_then(|s| s.parse().ok()),
            "--copies" => copies = it.next().and_then(|s| s.parse().ok()).unwrap_or(0),
            "--valid" => valid = it.next().and_then(|s| s.parse().ok()).unwrap_or(0),
            "--bench" => {} // handled after parsing
            "--min" => min = it.next().and_then(|s| s.parse().ok()).unwrap_or(0),
            other => {
                eprintln!("unknown arg: {other}");
                std::process::exit(2);
            }
        }
    }

    if args.iter().any(|a| a == "--bench") {
        bench_mode();
        return;
    }
    if challenge_out.is_some() || challenge_plans.is_some() {
        let mut line = String::new();
        let seed = std::io::stdin()
            .read_line(&mut line)
            .map_err(|e| e.to_string())
            .and_then(|_| challenge::seed_from_hex(&line));
        let made = match (challenge_out, challenge_plans) {
            // The plans alone, as the minter draws them: no case is built.
            (None, Some(count)) => {
                seed.and_then(|seed| challenge::print_plans(count, valid, copies, seed))
            }
            (Some(dir), _) => {
                let (Some(answers), Some(at)) = (challenge_answers, challenge_time) else {
                    eprintln!("usage: ainra-vector-gen --challenge-out DIR --challenge-answers FILE --challenge-time UNIX [--valid N] [--copies N]  (64 hex characters on stdin)");
                    eprintln!("       ainra-vector-gen --challenge-plans N [--valid N] [--copies N]  (64 hex characters on stdin)");
                    std::process::exit(2);
                };
                seed.and_then(|seed| challenge::mint(&dir, &answers, valid, copies, at, seed))
            }
            (None, None) => Ok(()),
        };
        if let Err(e) = made {
            eprintln!("no challenge written: {e}");
            std::process::exit(1);
        }
        return;
    }
    if let Some(file) = canon_file {
        canon_mode(&file);
        return;
    }
    if let Some(kind) = emit_kind {
        emit_stdin(&kind);
        return;
    }
    if let Some(dir) = delta_out {
        emit_delta(&dir);
        return;
    }
    if let Some(dir) = directory_out {
        emit_directory(&dir);
        return;
    }
    if let Some(dir) = presentation_out {
        emit_presentation(&dir);
        return;
    }
    if let Some(dir) = check_presentation_dir {
        check_presentation(&dir);
        return;
    }
    if let Some(dir) = directory_epoch_out {
        emit_directory_epoch(&dir);
        return;
    }
    if let Some(dir) = check_directory_epoch_dir {
        check_directory_epoch(&dir);
        return;
    }
    if let Some(dir) = decision_out {
        emit_decision(&dir);
        return;
    }
    if let Some(dir) = check_decision_dir {
        check_decision(&dir);
        return;
    }
    if let Some(dir) = link_out {
        emit_link(&dir);
        return;
    }
    if let Some(dir) = check_link_dir {
        check_link(&dir);
        return;
    }
    if let Some(dir) = currency_out {
        emit_currency(&dir);
        return;
    }
    if let Some(dir) = check_currency_dir {
        check_currency(&dir);
        return;
    }
    if let Some(dir) = gate_out {
        emit_gate(&dir);
        return;
    }
    if let Some(dir) = check_gate_dir {
        check_gate(&dir);
        return;
    }
    if let Some(dir) = check_delta_dir {
        check_delta(&dir);
        return;
    }
    if let Some(dir) = check_directory_dir {
        check_directory(&dir);
        return;
    }
    if let Some(dir) = check_dir {
        check(&dir, min);
        return;
    }
    let dir = out_dir.unwrap_or_else(|| {
        eprintln!(
            "usage: ainra-vector-gen --out DIR [--min N] | --delta-out DIR | --check DIR [--min N]"
        );
        std::process::exit(2);
    });
    emit(&dir, min);
}

fn emit(dir: &str, min: usize) {
    let vectors = generate();
    if vectors.len() < min {
        eprintln!("generated {} vectors, below --min {}", vectors.len(), min);
        std::process::exit(1);
    }
    // Self-check before writing: the generator must never emit a vector whose recorded verdict it cannot reproduce.
    let mut mismatches = 0;
    for v in &vectors {
        if run(v) != expected(v) {
            eprintln!(
                "SELF-CHECK MISMATCH: {} expected {:?} got {:?}",
                v.name,
                expected(v),
                run(v)
            );
            mismatches += 1;
        }
    }
    if mismatches > 0 {
        eprintln!("{mismatches} vectors failed self-check; refusing to write a dishonest corpus");
        std::process::exit(1);
    }

    std::fs::create_dir_all(dir).expect("create out dir");
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for v in &vectors {
        let key = v
            .expect
            .reason
            .clone()
            .unwrap_or_else(|| "valid".to_string());
        *counts.entry(key).or_default() += 1;
        let path = Path::new(dir).join(format!("{}.json", v.name));
        let json = serde_json::to_string_pretty(v).expect("serialize vector");
        std::fs::write(&path, json).expect("write vector");
    }
    let manifest = json!({
        "version": "v1",
        "count": vectors.len(),
        "by_outcome": counts,
        "note": "CC0 conformance vectors. Each is a real signed credential + expected verdict. Regenerate with `make vectors`."
    });
    std::fs::write(
        Path::new(dir).join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .expect("write manifest");
    println!(
        "wrote {} vectors to {} (self-check: all reproduce)",
        vectors.len(),
        dir
    );
}

/// Canonicalize each JSON value (one per line) from `file`, printing the canonical string or `REJECT` per line.
/// The diff-harness feeds the SAME inputs to sdk-ts and the P0 cli-node `cjson` and asserts byte-identical output
/// (property P-5). `REJECT` marks an input ainra-core's canon refuses (float / non-ASCII key / out-of-range int).
fn canon_mode(file: &str) {
    let data = std::fs::read_to_string(file).expect("read canon input");
    for line in data.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(line).expect("parse json line");
        match canon::canonicalize_value(&v) {
            Ok(s) => println!("{s}"),
            Err(_) => println!("REJECT"),
        }
    }
}

/// Print real, single-host timings as Markdown (→ BENCHMARKS.md via `make bench`). No fabricated numbers.
fn bench_mode() {
    use std::time::Instant;
    let mut vs: Vec<Vector> = Vec::new();
    for entry in
        std::fs::read_dir("vectors/v1").expect("read vectors/v1 (run `make vectors` first)")
    {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if path.file_name().and_then(|n| n.to_str()) == Some("manifest.json") {
            continue;
        }
        vs.push(serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap());
    }
    for v in &vs {
        let _ = run(v); // warm caches
    }
    let iters = 5u64;
    let start = Instant::now();
    let mut n = 0u64;
    for _ in 0..iters {
        for v in &vs {
            let _ = run(v);
            n += 1;
        }
    }
    let per_verify = start.elapsed().as_nanos() as f64 / n as f64;

    let sample = json!({
        "vct": "ainra/passport/v1", "iss": "did:ainra:registrar-01:acme:invoicing",
        "sub": "ainra:registrar-01:acme:invoicing@1.0.0", "nbf": 1000u64, "exp": 2000u64,
        "capabilities": ["read:x", "sign:y"], "nested": { "a": 1, "b": [1, 2, 3] }
    });
    let citers = 200_000u64;
    let cstart = Instant::now();
    for _ in 0..citers {
        let _ = canon::canonicalize_value(&sample).unwrap();
    }
    let per_canon = cstart.elapsed().as_nanos() as f64 / citers as f64;

    println!("<!-- Generated by `make bench` (ainra-vector-gen --bench). Real measurements, single host, release. -->");
    println!("# BENCHMARKS\n");
    println!("Indicative single-host numbers (release build). Reproduce with `make bench`. Not a controlled");
    println!("multi-region run — those are M2 (§21).\n");
    println!("| Operation | Per-op | Throughput |");
    println!("|---|---|---|");
    println!("| Full credential verify — 9 steps (hybrid Ed25519+ML-DSA-65, SLH-DSA checkpoint, RFC 6962 inclusion) | {:.1} µs | {:.0}/s |", per_verify / 1000.0, 1e9 / per_verify);
    println!(
        "| Canonical encode (representative claim body) | {:.0} ns | {:.0}/s |",
        per_canon,
        1e9 / per_canon
    );
    println!(
        "\n- verify: {} vectors × {} iterations = {} verifications.",
        vs.len(),
        iters,
        n
    );
    println!("- SLH-DSA-SHA2-128s *signing* is the slow primitive (~0.2 s/op); *verifying* is fast — which is why a");
    println!("  real log signs one checkpoint and serves many inclusion proofs.");
}

fn check(dir: &str, min: usize) {
    let mut total = 0usize;
    let mut fails = 0usize;
    for entry in std::fs::read_dir(dir).expect("read vectors dir") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if path.file_name().and_then(|n| n.to_str()) == Some("manifest.json") {
            continue;
        }
        let data = std::fs::read(&path).expect("read vector");
        let v: Vector = serde_json::from_slice(&data).expect("parse vector");
        total += 1;
        let (got, want) = (run(&v), expected(&v));
        if got != want {
            eprintln!("FAIL {}: expected {:?}, got {:?}", v.name, want, got);
            fails += 1;
        }
    }
    if total == 0 {
        eprintln!("no vectors found in {dir} — refusing to report success on an empty corpus");
        std::process::exit(1);
    }
    if total < min {
        eprintln!("checked {total} vectors, below --min {min}");
        std::process::exit(1);
    }
    if fails > 0 {
        eprintln!("{fails}/{total} vectors mismatched");
        std::process::exit(1);
    }
    println!("checked {total} vectors: all reproduce their recorded verdict");
}

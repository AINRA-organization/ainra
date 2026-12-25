// SPDX-License-Identifier: Apache-2.0 OR MIT
//! D-145: whatever a registrar proves, it proves to its own log, `ainra-log/<registrar>`. Can that rule refuse an honest
//! passport? This goes through the things a registrar really makes, with its real code, keys, log and status list, and
//! shows each to a gate that starts from a directory both roots signed: a first passport, a renewed one and the one
//! before it, one delegated by agents of another registrar, one whose chain is bound to passports, a link, an issuer
//! link and a receipt for a decision log's head; again after the registrar was stopped and started, after its folder
//! went to another machine, and after its checkpoint delegate was renewed; a lineage that moved to another registrar;
//! one that got a new owner; and the earlier work of a registrar the root distrusted with a pinned head.
//!
//! WITNESS: each is shown a second time from a log of another name, signed by the registrar's own log key, and must be
//! `checkpoint_invalid`. Up to 0.11.0 every one of those was let in. So a gate that lost the rule fails here, and so does
//! one that applies it to an honest thing.

use std::path::PathBuf;

use ainra_core::checkpoint::{Checkpoint, CheckpointSig};
use ainra_core::directory::{Directory, DirectoryEntry};
use ainra_core::link::{issuer_pop_signing_bytes, jwk_thumbprint_ed25519, pop_signing_bytes};
use ainra_core::passport::ActLink;
use ainra_core::{b64, chain, crypto, decision, merkle, verify};
use ainra_services::registrar::link::LinkSpec;
use ainra_services::registrar::transfer::{
    operator_key_message, ownership_message, request_message, sign_b64, wire_of, NewOwnerAssurance,
    OwnershipRequest, PeerRegistrar, TransferRequest, CONTEST_WINDOW_SECS,
};
use ainra_services::registrar::{
    holder_pop_message, verify_log_inclusion, HopSpec, HybridB64, IssueSpec, IssuedRecord,
    RegistrarBox, WireCheckpointSig,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde_json::{json, Value};

const NBF: u64 = 1_775_865_600;
const EXP: u64 = NBF + ainra_core::consts::PASSPORT_VALIDITY_DEFAULT_SECS;
const DAY: u64 = 86_400;
const T0: u64 = NBF + DAY;
const ISS: &str = "https://issuer.example";

// ── the root, a gate, and a registrar whose log key the test also holds ──────────────────────────────────────────

struct Root {
    ed: crypto::TestDelegate,
    slh: crypto::TestRootSlh,
}

impl Root {
    fn new() -> Self {
        let mut rng = ChaCha20Rng::seed_from_u64(0xD1_45);
        Self {
            ed: crypto::TestDelegate::generate(&mut rng),
            slh: crypto::TestRootSlh::generate(&mut rng),
        }
    }

    /// What a gate starts from: the directory of these registrars, checked against both roots. `pin` distrusts one of
    /// them from a log position on and pins the head there (D-111).
    fn gate(&self, of: &[&RegistrarBox], pin: Option<(&str, u64, [u8; 32])>) -> Gate {
        let mut entries: Vec<DirectoryEntry> = of
            .iter()
            .map(|r| {
                let a = r.accreditation();
                let pin = pin.filter(|(id, _, _)| *id == a.registrar);
                DirectoryEntry {
                    registrar: a.registrar,
                    issuer_ed25519: a.issuer_key.ed25519,
                    issuer_mldsa65: a.issuer_key.mldsa65,
                    log_root_slh: a.log_root_key,
                    status_ed25519: a.status_key.ed25519,
                    status_mldsa65: a.status_key.mldsa65,
                    status_uri: a.status_uri,
                    distrust_from_leaf: pin.map(|p| p.1),
                    distrust_root: pin.map(|p| b64::encode(&p.2)),
                    distrust_status: None,
                    chains_bound_from_leaf: a.chains_bound_from_leaf,
                }
            })
            .collect();
        entries.sort_by(|a, b| a.registrar.cmp(&b.registrar));
        let mut d = Directory {
            epoch: 1,
            issued_at: NBF,
            entries,
            revoked_delegates: Vec::new(),
            sig_root_ed25519: String::new(),
            sig_root_slh: String::new(),
        };
        let msg = d.signing_bytes().unwrap();
        d.sig_root_ed25519 = b64::encode(&self.ed.sign(&msg));
        d.sig_root_slh = b64::encode(&self.slh.sign(&msg).unwrap());
        let roots = json!({ "root_ed25519": b64::encode(&self.ed.public()), "root_slh": b64::encode(&self.slh.public()) });
        let acc: Value = serde_json::from_str(&ainra_adapter::accredit_json(
            &serde_json::to_string(&d).unwrap(),
            &roots.to_string(),
        ))
        .unwrap();
        assert_eq!(acc["ok"], json!(true), "the directory accredits");
        Gate {
            trust: acc["trust"].to_string(),
        }
    }
}

struct Gate {
    trust: String,
}

impl Gate {
    /// `valid`, or the reason: what a gate answers to a passport.
    fn passport(&self, bundle: &Value, now: u64) -> String {
        let e: Value = serde_json::from_str(&ainra_adapter::credential_json(
            &bundle.to_string(),
            &self.trust,
            now,
            "",
            "F2",
        ))
        .unwrap();
        e["reason"].as_str().unwrap_or("valid").to_string()
    }

    /// What a gate answers about a key it verified a request with, or a token of `issuer`.
    fn link(&self, link: &Value, key: &[u8; 32], issuer: Option<&str>, now: u64) -> String {
        let v: Value = serde_json::from_str(&ainra_adapter::link_check_json(
            &link.to_string(),
            &self.trust,
            &b64::encode(key),
            now,
            "F2",
            "",
            issuer,
        ))
        .unwrap();
        v["reason"].as_str().unwrap_or("valid").to_string()
    }
}

/// A registrar, and a copy of the key that signs its log, so that the test can do what only that registrar can.
struct Reg {
    rb: RegistrarBox,
    dir: PathBuf,
    log_key: crypto::TestRootSlh,
}

impl Drop for Reg {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn registrar(tag: &str, id: &str, seed: u64) -> Reg {
    let dir =
        std::env::temp_dir().join(format!("ainra-log-name-{tag}-{id}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let rb = RegistrarBox::create_seeded(&dir, id, 64, seed, NBF - 1000, NBF, EXP).unwrap();
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let _issuer = crypto::HybridKeypair::generate(&mut rng);
    let log_key = crypto::TestRootSlh::generate(&mut rng);
    assert_eq!(log_key.public(), rb.root_public(), "the same log key");
    Reg { rb, dir, log_key }
}

/// `logged` (a passport's bundle, a link or a receipt) as it would come out of a second log of the same registrar: the
/// same tree under the name `name`, signed as that by the registrar's log key.
fn under(logged: &Value, name: &str, log_key: &crypto::TestRootSlh) -> Value {
    let mut v = logged.clone();
    let cp = Checkpoint {
        origin: name.to_string(),
        tree_size: v["checkpoint"]["size"].as_u64().unwrap(),
        root: b64::decode_array(v["checkpoint"]["root"].as_str().unwrap()).unwrap(),
    };
    v["checkpoint"]["origin"] = json!(name);
    v["checkpoint_sig"] =
        json!({ "mode": "root", "slh": b64::encode(&cp.sign_test_root(log_key).unwrap()) });
    v
}

/// `rec`, the registrar's own record of a passport, as if it had been made in a second log called `name`.
fn in_log(rec: &IssuedRecord, name: &str, log_key: &crypto::TestRootSlh) -> IssuedRecord {
    let cp = Checkpoint {
        origin: name.into(),
        tree_size: rec.checkpoint_size,
        root: b64::decode_array(&rec.checkpoint_root).unwrap(),
    };
    IssuedRecord {
        log_origin: name.into(),
        checkpoint_sig: WireCheckpointSig::from_core(&CheckpointSig::Root {
            slh: cp.sign_test_root(log_key).unwrap(),
        }),
        ..rec.clone()
    }
}

/// The honest thing names its registrar's own log and is taken. The same thing from a log of any other name is not.
fn only_from_its_own_log(what: &str, reg: &Reg, logged: &Value, answer: &dyn Fn(&Value) -> String) {
    let own = format!("ainra-log/{}", reg.rb.id());
    assert_eq!(logged["checkpoint"]["origin"], json!(own), "{what}");
    assert_eq!(answer(logged), "valid", "{what}");
    assert_eq!(
        answer(&under(logged, &own, &reg.log_key)),
        "valid",
        "{what}: the control, signed here under the right name"
    );
    for name in ["x", "ainra-log/registrar-19"] {
        assert_eq!(
            answer(&under(logged, name, &reg.log_key)),
            "checkpoint_invalid",
            "{what}, from a log called {name:?}"
        );
    }
}

fn spec(operator: &str, lineage: &str) -> IssueSpec {
    IssueSpec {
        operator: operator.into(),
        lineage: lineage.into(),
        version: "1.0.0".into(),
        tier: "L2".into(),
        auth_class: "A2".into(),
        principal_proof: "deadbeef".into(),
        capabilities: vec!["read:invoices".into()],
        scope_ceiling: vec!["read:invoices".into(), "sign:invoice".into()],
        hops: vec![],
        audit: None,
        holder_key: None,
        holder_pop: None,
        principal_evidence: None,
    }
}

/// `spec` for an agent that brings its own key (D-063).
fn spec_with_key(
    operator: &str,
    lineage: &str,
    agent: &crypto::HybridKeypair,
    reg: &str,
) -> IssueSpec {
    let key = wire_of(&agent.public());
    let pop = sign_b64(agent, &holder_pop_message(reg, &key).unwrap()).unwrap();
    IssueSpec {
        holder_key: Some(key),
        holder_pop: Some(pop),
        ..spec(operator, lineage)
    }
}

fn hop(from: &str, to: &str, granted: &[&str]) -> HopSpec {
    HopSpec {
        from: from.into(),
        to: to.into(),
        granted: granted.iter().map(|g| g.to_string()).collect(),
        sig_from: None,
        sig_to: None,
    }
}

/// `h`, signed by both of its parties (D-113).
fn signed(h: HopSpec, from: &crypto::HybridKeypair, to: &crypto::HybridKeypair) -> HopSpec {
    let link = ActLink {
        from: h.from.clone(),
        to: h.to.clone(),
        granted: h.granted.clone(),
        exp: EXP,
        sig_ed25519: String::new(),
        sig_mldsa65: String::new(),
        sig_child_ed25519: String::new(),
        sig_child_mldsa65: String::new(),
        log_leaf: String::new(),
    };
    let msg = chain::hop_signing_bytes(&link).unwrap();
    let by = |k: &crypto::HybridKeypair| {
        let s = k.sign(&msg).unwrap();
        Some(HybridB64 {
            ed25519: b64::encode(&s.ed25519),
            mldsa65: b64::encode(&s.mldsa65),
        })
    };
    HopSpec {
        sig_from: by(from),
        sig_to: by(to),
        ..h
    }
}

/// One link out of a registrar's published index, beside its published status, as a gate puts the two together.
fn link_of(rb: &RegistrarBox, thumbprint: &str, now: u64) -> Value {
    let index = rb.link_index(now).unwrap();
    let e = index["links"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["thumbprint"] == json!(thumbprint))
        .unwrap()
        .clone();
    let st = rb.publish_status(now - 1);
    json!({
        "claims": e["claims"], "registrar_sig": e["registrar_sig"], "leaf_index": e["leaf_index"],
        "inclusion_proof": e["inclusion_proof"], "checkpoint": index["checkpoint"],
        "checkpoint_sig": index["checkpoint_sig"], "status_list": st.status_list_b64, "status_len": st.bit_len,
        "status_issued_at": st.issued_at, "status_uri": st.uri, "status_sig_ed25519": st.sig_ed25519,
        "status_sig_mldsa65": st.sig_mldsa65,
    })
}

// ── what one registrar makes ─────────────────────────────────────────────────────────────────────────────────────

#[test]
fn everything_a_registrar_proves_is_proven_to_its_own_log() {
    let root = Root::new();
    let mut r = registrar("makes", "registrar-07", 0x14507);
    let mut rng = ChaCha20Rng::seed_from_u64(1);

    let first =
        r.rb.issue(&spec("acme", "invoicing"), &[], &mut rng)
            .unwrap();
    let renewed =
        r.rb.reissue(&first.sub, Some("1.1.0"), T0, None, &mut rng)
            .unwrap();
    // Two agents of another registrar delegate to an agent of this one. Every hop is logged here, where the passport is.
    let mut s = spec("acme", "support-bot");
    s.hops = vec![
        hop(
            "ainra:registrar-11:acme:owner@1.0.0",
            "ainra:registrar-11:acme:desk@1.0.0",
            &["read:invoices", "sign:invoice"],
        ),
        hop(
            "ainra:registrar-11:acme:desk@1.0.0",
            "ainra:registrar-07:acme:support-bot@1.0.0",
            &["read:invoices"],
        ),
    ];
    let delegated = r.rb.issue(&s, &[], &mut rng).unwrap();
    // A chain bound to its parties' passports (D-113).
    let [owner, bot] = [(); 2].map(|_| crypto::HybridKeypair::generate(&mut rng));
    r.rb.issue(
        &spec_with_key("acme", "owner", &owner, "registrar-07"),
        &[],
        &mut rng,
    )
    .unwrap();
    r.rb.bind_chains();
    let mut s = spec_with_key("acme", "bot", &bot, "registrar-07");
    s.hops = vec![signed(
        hop(
            "ainra:registrar-07:acme:owner@1.0.0",
            "ainra:registrar-07:acme:bot@1.0.0",
            &["read:invoices"],
        ),
        &owner,
        &bot,
    )];
    let bound = r.rb.issue(&s, &[], &mut rng).unwrap();
    // A key that signs requests, linked, and one that signs tokens as an issuer (D-078, D-110).
    let (key, issuer) = (
        crypto::TestDelegate::generate(&mut rng),
        crypto::TestDelegate::generate(&mut rng),
    );
    let linked = |k: &crypto::TestDelegate, iss: Option<&str>| {
        let tp = jwk_thumbprint_ed25519(&k.public());
        let consent = match iss {
            None => pop_signing_bytes("registrar-07", &first.sub, &tp, NBF),
            Some(i) => issuer_pop_signing_bytes("registrar-07", &first.sub, &tp, i, NBF),
        };
        LinkSpec {
            passport: first.sub.clone(),
            alg: "Ed25519".into(),
            key: b64::encode(&k.public()),
            pop: b64::encode(&k.sign(&consent)),
            scope: vec![],
            issuer: iss.map(Into::into),
            nbf: NBF,
            exp: NBF + 30 * DAY,
        }
    };
    let l1 = r.rb.link(&linked(&key, None)).unwrap().thumbprint;
    let l2 = r.rb.link(&linked(&issuer, Some(ISS))).unwrap().thumbprint;
    // The head of some gate's decision log (D-081).
    let gate_key = crypto::TestDelegate::generate(&mut rng);
    let statement = {
        let mut h = decision::HeadStatement {
            v: decision::HEAD_V.into(),
            gate: decision::gate_id(&gate_key.public()),
            seq: 4,
            at: T0,
            head: b64::encode(&merkle::hash_leaf(b"the last record")),
            sig: String::new(),
        };
        h.sig = b64::encode(&gate_key.sign(&h.signing_bytes().unwrap()));
        String::from_utf8(h.to_line().unwrap()).unwrap()
    };
    let gate_b64 = b64::encode(&gate_key.public());
    r.rb.log_head(&statement, &gate_b64).unwrap();

    let all = |r: &mut Reg, when: &str, now: u64| {
        let gate = root.gate(&[&r.rb], None);
        for (what, sub) in [
            ("a first passport", &first.sub),
            ("a renewed passport", &renewed.sub),
            ("a delegated passport", &delegated.sub),
            ("a bound chain", &bound.sub),
        ] {
            let b = r.rb.present(sub, now, "F2").unwrap();
            only_from_its_own_log(&format!("{what} {when}"), r, &b, &|b| gate.passport(b, now));
        }
        let l = link_of(&r.rb, &l1, now);
        only_from_its_own_log(&format!("a link {when}"), r, &l, &|l| {
            gate.link(l, &key.public(), None, now)
        });
        let l = link_of(&r.rb, &l2, now);
        only_from_its_own_log(&format!("an issuer link {when}"), r, &l, &|l| {
            gate.link(l, &issuer.public(), Some(ISS), now)
        });
        // Asked for again, the registrar answers with the same receipt, proven under its newest checkpoint.
        let receipt = r.rb.log_head(&statement, &gate_b64).unwrap();
        let anchors = r.rb.trust_anchors();
        only_from_its_own_log(&format!("a receipt {when}"), r, &receipt, &|v| {
            let w: ainra_adapter::WireHeadReceipt = serde_json::from_value(v.clone()).unwrap();
            let cp = Checkpoint {
                origin: w.checkpoint.origin.clone(),
                tree_size: w.checkpoint.size,
                root: b64::decode_array(&w.checkpoint.root).unwrap(),
            };
            let proof: Vec<[u8; 32]> = w
                .inclusion_proof
                .iter()
                .map(|h| b64::decode_array(h).unwrap())
                .collect();
            decision::verify_head_receipt(
                &decision::HeadReceiptCheck {
                    statement: w.statement.as_bytes(),
                    gate_key: gate_key.public(),
                    registrar: &w.registrar,
                    checkpoint: &cp,
                    checkpoint_sig: &ainra_adapter::decode_cp_sig(&w.checkpoint_sig).unwrap(),
                    leaf_index: w.leaf_index,
                    inclusion_proof: &proof,
                    revoked_delegates: &Default::default(),
                    now,
                },
                &anchors,
            )
            .map_or_else(|e| e.as_str().to_string(), |_| "valid".to_string())
        });
    };
    all(&mut r, "as it was made", T0 + 60);

    // Stopped and started: the log is opened again from its folder, and is the same log.
    r.rb.save().unwrap();
    r.rb = RegistrarBox::load(&r.dir).unwrap();
    all(&mut r, "after a restart", T0 + 120);

    // Handed over (D-124): its folder is moved to the machine of the organisation it was run for, and started there.
    r.rb.save().unwrap();
    let theirs = r.dir.with_extension("theirs");
    let _ = std::fs::remove_dir_all(&theirs);
    std::fs::rename(&r.dir, &theirs).unwrap();
    r.rb = RegistrarBox::load(&theirs).unwrap();
    r.dir = theirs;
    all(&mut r, "after a hand-over", T0 + 180);

    // `ainra log-verify`: the record alone against the log key of the folder it is in.
    let log_verify = |rec: &IssuedRecord| {
        verify_log_inclusion(rec, r.rb.id(), &r.rb.root_public(), T0 + 180)
            .map_or_else(|e| e.as_str().to_string(), |()| "valid".to_string())
    };
    assert_eq!(log_verify(&first), "valid");
    for (name, says) in [
        ("x", "registrar-07"),
        ("ainra-log/registrar-19", "registrar-19"),
    ] {
        let mut elsewhere = in_log(&first, name, &r.log_key);
        elsewhere.registrar = says.into();
        assert_eq!(log_verify(&elsewhere), "checkpoint_invalid", "{name:?}");
    }
    // That key speaks for this registrar and no other. A passport of registrar-19, in a log of registrar-19's name, agrees
    // with itself in every byte, and it is this registrar that signed it. The first of the two is the control.
    for (id, answer) in [
        ("registrar-07", "valid"),
        ("registrar-19", "unknown_registrar"),
    ] {
        let mut alone = first.clone();
        alone.claims = first.claims.replace("registrar-07", id);
        let leaf = verify::prelog_leaf(alone.claims.as_bytes()).unwrap();
        (alone.leaf_index, alone.checkpoint_size) = (0, 1);
        (alone.inclusion_proof, alone.checkpoint_root) = (vec![], b64::encode(&leaf));
        let alone = in_log(&alone, &format!("ainra-log/{id}"), &r.log_key);
        assert_eq!(log_verify(&alone), answer, "a passport of {id}");
    }

    // A new certificate for the delegate that signs checkpoints. The delegate is not the log, and has no name of its own.
    let now = r.rb.delegate_window().1 - DAY;
    assert!(r.rb.ensure_delegates(now).unwrap(), "renewed");
    assert!(
        now < first.exp,
        "the passport outlives the certificate (ADR-017)"
    );
    let gate = root.gate(&[&r.rb], None);
    let b = r.rb.present(&first.sub, now, "F2").unwrap();
    only_from_its_own_log("a passport under a renewed delegate", &r, &b, &|b| {
        gate.passport(b, now)
    });
}

// ── a lineage that changes registrar, and one that changes owner ─────────────────────────────────────────────────

#[test]
fn a_passport_that_moved_is_proven_to_the_log_it_moved_to() {
    let root = Root::new();
    let (mut from, mut to) = (
        registrar("moves", "registrar-07", 0x14571),
        registrar("moves", "registrar-08", 0x14581),
    );
    let mut rng = ChaCha20Rng::seed_from_u64(2);
    let [agent, operator] = [(); 2].map(|_| crypto::HybridKeypair::generate(&mut rng));
    let old = from
        .rb
        .issue(
            &spec_with_key("acme", "billing", &agent, "registrar-07"),
            &[],
            &mut rng,
        )
        .unwrap();
    let okey = wire_of(&operator.public());
    let opop = sign_b64(
        &operator,
        &operator_key_message("registrar-07", "acme", "billing", &okey).unwrap(),
    )
    .unwrap();
    from.rb
        .register_operator_key("acme", "billing", &okey, &opop)
        .unwrap();

    let new_key = wire_of(&agent.public());
    let new_pop = sign_b64(
        &agent,
        &holder_pop_message("registrar-08", &new_key).unwrap(),
    )
    .unwrap();
    let msg = request_message(&old.sub, "registrar-08", T0, &new_key).unwrap();
    let request = TransferRequest {
        from_sub: old.sub.clone(),
        to_registrar: "registrar-08".into(),
        requested_at: T0,
        new_holder_key: new_key,
        new_holder_pop: new_pop,
        holder_sig: sign_b64(&agent, &msg).unwrap(),
        operator_sig: Some(sign_b64(&operator, &msg).unwrap()),
    };
    let anchors = from.rb.trust_anchors();
    let none = Default::default();
    let receipt = from.rb.operator_key_receipt("acme", "billing").unwrap();
    let status_key = from.rb.status_public();
    let open = |to: &mut Reg, old, at| {
        to.rb.transfer_in(
            request.clone(),
            old,
            &receipt,
            &PeerRegistrar {
                anchors: &anchors,
                revoked_delegates: &none,
                status_key: &status_key,
                status: &from.rb.publish_status(at),
            },
            at,
        )
    };
    // The door asks the same question of the passport it is shown: one from a second log does not move (D-102).
    let hidden = in_log(&old, "x", &from.log_key);
    let e = open(&mut to, &hidden, T0).unwrap_err().to_string();
    assert!(e.contains("checkpoint_invalid"), "{e}");

    let id = open(&mut to, &old, T0).unwrap().id;
    let now = T0 + CONTEST_WINDOW_SECS;
    let new = {
        let st = from.rb.publish_status(now);
        to.rb
            .transfer_complete(
                &id,
                &old,
                &PeerRegistrar {
                    anchors: &anchors,
                    revoked_delegates: &none,
                    status_key: &status_key,
                    status: &st,
                },
                None,
                None,
                now,
                &mut rng,
            )
            .unwrap()
    };
    // Its signed history names the log it came from. Its own proof is to the log it is in.
    let claims: Value = serde_json::from_str(&new.claims).unwrap();
    assert_eq!(
        claims["transfer_history"][0]["log_origin"],
        "ainra-log/registrar-07"
    );
    let gate = root.gate(&[&from.rb, &to.rb], None);
    let at = now + 60;
    let b = to.rb.present(&new.sub, at, "F2").unwrap();
    only_from_its_own_log("a passport that moved here", &to, &b, &|b| {
        gate.passport(b, at)
    });
    assert_eq!(
        gate.passport(&under(&b, "ainra-log/registrar-07", &to.log_key), at),
        "checkpoint_invalid",
        "under the name of the log it came from, which its history gives"
    );
    // The old passport, until the losing registrar revokes it, is still proven to the old log.
    let b = from.rb.present(&old.sub, at, "F2").unwrap();
    only_from_its_own_log("the passport it moved with", &from, &b, &|b| {
        gate.passport(b, at)
    });
}

#[test]
fn a_new_owner_changes_no_log() {
    let root = Root::new();
    let mut r = registrar("owner", "registrar-07", 0x14572);
    let mut rng = ChaCha20Rng::seed_from_u64(3);
    let [agent, operator, new_operator, new_agent] =
        [(); 4].map(|_| crypto::HybridKeypair::generate(&mut rng));
    let old =
        r.rb.issue(
            &spec_with_key("acme", "billing", &agent, "registrar-07"),
            &[],
            &mut rng,
        )
        .unwrap();
    let logged_key = |k: &crypto::HybridKeypair, op: &str| {
        let key = wire_of(&k.public());
        let msg = operator_key_message("registrar-07", op, "billing", &key).unwrap();
        let pop = sign_b64(k, &msg).unwrap();
        (key, pop)
    };
    let (k, p) = logged_key(&operator, "acme");
    r.rb.register_operator_key("acme", "billing", &k, &p)
        .unwrap();
    let (nok, nop) = logged_key(&new_operator, "globex");
    let nhk = wire_of(&new_agent.public());
    let nhp = sign_b64(
        &new_agent,
        &holder_pop_message("registrar-07", &nhk).unwrap(),
    )
    .unwrap();
    let msg = ownership_message(&old.sub, "globex", T0, &nok, &nhk).unwrap();
    let id =
        r.rb.ownership_open(
            OwnershipRequest {
                from_sub: old.sub.clone(),
                new_operator: "globex".into(),
                requested_at: T0,
                new_operator_key: nok,
                new_operator_pop: nop,
                new_holder_key: nhk,
                new_holder_pop: nhp,
                old_operator_sig: sign_b64(&operator, &msg).unwrap(),
            },
            T0,
        )
        .unwrap()
        .id;
    let now = T0 + CONTEST_WINDOW_SECS;
    let new =
        r.rb.ownership_complete(
            &id,
            &NewOwnerAssurance {
                tier: "L1".into(),
                auth_class: "A3".into(),
                principal_proof: "c0ffee".into(),
                capabilities: vec!["read:invoices".into()],
                scope_ceiling: vec!["read:invoices".into()],
                audit: None,
                principal_evidence: None,
            },
            now,
            &mut rng,
        )
        .unwrap();
    let gate = root.gate(&[&r.rb], None);
    let b = r.rb.present(&new.sub, now + 60, "F2").unwrap();
    only_from_its_own_log("a passport with a new owner", &r, &b, &|b| {
        gate.passport(b, now + 60)
    });
}

// ── the earlier work of a registrar the root distrusted (D-111) ──────────────────────────────────────────────────

#[test]
fn a_pinned_head_is_the_head_of_the_registrars_own_log() {
    let root = Root::new();
    let mut r = registrar("pinned", "registrar-07", 0x14573);
    let mut rng = ChaCha20Rng::seed_from_u64(4);
    let rec =
        r.rb.issue(&spec("acme", "invoicing"), &[], &mut rng)
            .unwrap();
    let now = T0;
    let b = r.rb.present(&rec.sub, now, "F2").unwrap();
    let (size, head) = (
        b["checkpoint"]["size"].as_u64().unwrap(),
        b64::decode_array(b["checkpoint"]["root"].as_str().unwrap()).unwrap(),
    );
    let gate = root.gate(&[&r.rb], Some(("registrar-07", size, head)));
    only_from_its_own_log("a distrusted registrar's earlier passport", &r, &b, &|b| {
        gate.passport(b, now)
    });
    // Nobody asks for a signature under a pin, so whoever shows the passport can write any name there, and can also put
    // the right one back: an honest holder is never stuck with a wrong one.
    let mut unsigned = b.clone();
    unsigned["checkpoint_sig"] = json!({ "mode": "root", "slh": "" });
    assert_eq!(gate.passport(&unsigned, now), "valid");
    unsigned["checkpoint"]["origin"] = json!("ainra-log/registrar-19");
    assert_eq!(gate.passport(&unsigned, now), "checkpoint_invalid");
}

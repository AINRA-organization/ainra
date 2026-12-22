// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `ainra issue` and `ainra renew` must mint the passport holder keypair from OS entropy, never from public
//! facts. Before the fix, `issue` seeded the keypair from the lineage name and `renew` from `subject ^ now`
//! (and `now` becomes the renewed passport's `nbf`), so anyone could recompute the holder SECRET from the
//! passport alone and sign requests a `requireSignature` gate would accept as the agent (INC-2026-022, D-142).
//!
//! Each test drives the REAL `ainra` binary against a registrar directory, recomputes the keypair from the
//! public facts the old code used, and asserts (a) neither half of the issued key is the recomputed one, and
//! (b) a request signed with the recomputed secret is REFUSED by `verify_presentation` (the check a gate runs).
//! On an unpatched CLI both assertions fail: the recomputed key matches byte for byte and the request verifies.

use ainra_core::b64;
use ainra_core::crypto::{HybridKeypair, HybridPublic};
use ainra_core::presentation::{
    sign_presentation, verify_presentation, SignableRequest, PRESENTATION_HEADER,
};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::process::Command;

/// The FNV-1a seed the old `issue`/`renew` used — the public derivation an attacker would replay.
fn default_seed(id: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in id.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h | 1
}

fn ainra(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_ainra"))
        .args(args)
        .output()
        .expect("run ainra");
    assert!(
        out.status.success(),
        "ainra {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn holder_key(dir: &str, sub: &str) -> HybridPublic {
    let present = ainra(&["present", dir, sub]);
    let rec: serde_json::Value = serde_json::from_str(&present).unwrap();
    let claims: serde_json::Value = serde_json::from_str(rec["claims"].as_str().unwrap()).unwrap();
    let k0 = &claims["keys"][0];
    HybridPublic {
        ed25519: b64::decode(k0["ed25519"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        mldsa65: b64::decode(k0["mldsa65"].as_str().unwrap()).unwrap(),
    }
}

fn tmp(tag: &str) -> String {
    let d = format!(
        "{}/ainra-oskey-{tag}-{}",
        std::env::temp_dir().display(),
        std::process::id()
    );
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// A request signed with `kp`, then verified against `embedded` under keyid `kid`. `Ok` means the holder of
/// `kp`'s secret can present as the owner of `embedded` — i.e. the key was forgeable.
fn forged_request_accepted(kp: &HybridKeypair, embedded: &HybridPublic, kid: &str) -> bool {
    let headers = vec![(
        PRESENTATION_HEADER.to_string(),
        "sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:".to_string(),
    )];
    let created = 1_775_900_000;
    let req = SignableRequest {
        method: "GET",
        authority: "shop.example",
        path: "/pay",
        headers: &headers,
        body: None,
    };
    let mut signed = headers.clone();
    for (n, v) in sign_presentation(&req, kid, "nonce-1", created, kp).unwrap() {
        signed.retain(|(k, _)| !k.eq_ignore_ascii_case(&n));
        signed.push((n, v));
    }
    let vreq = SignableRequest {
        headers: &signed,
        ..req
    };
    verify_presentation(&vreq, kid, embedded, created, 86_400, |_| false).is_ok()
}

#[test]
fn issue_holder_key_is_not_computable_from_lineage_name() {
    let dir = tmp("issue");
    ainra(&["init", &dir, "demo-reg"]);
    ainra(&[
        "issue",
        &dir,
        "--operator",
        "acme",
        "--lineage",
        "assistant",
        "--version",
        "1",
        "--tier",
        "L1",
        "--auth",
        "A2",
    ]);
    let embedded = holder_key(&dir, "ainra:demo-reg:acme:assistant@1");

    // What the old code did, replayed from the public lineage name alone.
    let kp = HybridKeypair::generate(&mut ChaCha20Rng::seed_from_u64(default_seed("assistant")));

    assert!(
        kp.public().ed25519 != embedded.ed25519 && kp.public().mldsa65 != embedded.mldsa65,
        "EXPOSED: the issued holder key is reproducible from the lineage name"
    );
    assert!(
        !forged_request_accepted(&kp, &embedded, "forged"),
        "EXPOSED: a request signed with the name-derived key is accepted as the agent"
    );
}

#[test]
fn renew_holder_key_is_not_computable_from_the_renewed_passport() {
    let dir = tmp("renew");
    ainra(&["init", &dir, "demo-reg"]);
    let sub = "ainra:demo-reg:acme:assistant@1";
    ainra(&[
        "issue",
        &dir,
        "--operator",
        "acme",
        "--lineage",
        "assistant",
        "--version",
        "1",
        "--tier",
        "L1",
        "--auth",
        "A2",
    ]);
    // `now` sits inside the genesis delegate window and becomes the renewed passport's nbf, so an attacker
    // reads it straight off the renewed passport.
    let now: u64 = 1_776_000_000;
    ainra(&["renew", &dir, sub, "--now", &now.to_string()]);
    let embedded = holder_key(&dir, sub);

    // What the old code did, replayed from facts the renewed passport carries (subject + nbf).
    let kp = HybridKeypair::generate(&mut ChaCha20Rng::seed_from_u64(default_seed(sub) ^ now));

    assert!(
        kp.public().ed25519 != embedded.ed25519 && kp.public().mldsa65 != embedded.mldsa65,
        "EXPOSED: the renewed holder key is reproducible from the renewed passport"
    );
    assert!(
        !forged_request_accepted(&kp, &embedded, "forged"),
        "EXPOSED: a request signed with the renewed-passport-derived key is accepted as the agent"
    );
}

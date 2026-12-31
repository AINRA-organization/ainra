// SPDX-License-Identifier: Apache-2.0 OR MIT
//! D-151: what a registrar cannot save, it does not answer as done. Until then a save that failed was a line in the
//! daemon's own log, and the door answered 200: the passport it gave out was unknown to the registrar after the next
//! start, no withdrawal reached it, and the next agent got its place in the status list.
//!
//! These tests run the real binary on a disk that refuses, one act after the other, then stop it as a power cut does
//! and start it again. A folder that stands where `registrar.json` was is such a disk, for every user and for any way
//! of writing the file. The log itself still takes entries, which is what made the fault: log and records part.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ainra_core::link::{jwk_thumbprint_ed25519, pop_signing_bytes};
use ainra_core::{b64, crypto};
use ainra_services::registrar::holder_pop_message;
use ainra_services::registrar::transfer::{
    contest_message, operator_key_message, ownership_message, request_message, sign_b64, wire_of,
    CONTEST_WINDOW_SECS,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde_json::{json, Value};

const NBF: u64 = 1_775_865_600;
const T0: u64 = NBF + 2 * 86_400;

struct Daemon {
    child: Child,
    addr: String,
}
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn folder(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ainra-save-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A free port that no other test here was given. The system may offer one twice, and then a test would talk to the
/// registrar of another.
fn free_port() -> u16 {
    static GIVEN: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());
    loop {
        let offered = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = offered.local_addr().unwrap().port();
        if GIVEN.lock().unwrap().insert(port) {
            return port;
        }
    }
}

fn spawn(dir: &Path, before: &str) -> Daemon {
    spawn_as(dir, "registrar-07", None, before)
}

/// `roots`: the file with the roots it pins. Without it the doors of a move between registrars stay closed.
fn spawn_as(dir: &Path, id: &str, roots: Option<&Path>, before: &str) -> Daemon {
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.with_extension("said"))
        .unwrap();
    let mut cmd = Command::new("bash");
    match roots {
        Some(file) => cmd.env("AINRA_ROOTS_FILE", file),
        None => cmd.env_remove("AINRA_ROOTS_FILE"),
    };
    let child = cmd
        .args(["-c", &format!("{before} exec \"$@\""), "bash"])
        .args([env!("CARGO_BIN_EXE_registrar-box"), &addr, id])
        .arg(dir)
        .env("AINRA_CLOCK", "pinned")
        .env("AINRA_OPEN_WRITES", "1")
        .env("AINRA_STAGE", "1")
        .env_remove("AINRA_STAGE_ISSUE_TOKEN")
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .expect("spawn registrar-box");
    Daemon { child, addr }
}

impl Daemon {
    /// Started and answering.
    fn start(dir: &Path) -> Self {
        Self::start_after(dir, "")
    }
    fn start_after(dir: &Path, before: &str) -> Self {
        spawn(dir, before).up(dir)
    }
    fn start_as(dir: &Path, id: &str, roots: &Path) -> Self {
        spawn_as(dir, id, Some(roots), "").up(dir)
    }
    fn up(mut self, dir: &Path) -> Self {
        let deadline = Instant::now() + Duration::from_secs(120);
        while Instant::now() < deadline {
            if let Some(code) = self.child.try_wait().unwrap() {
                panic!("registrar-box stopped with {code}: {}", said(dir));
            }
            if self
                .try_ask("GET", "/health", "")
                .is_some_and(|r| r.0 == 200)
            {
                return self;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("registrar-box did not come up");
    }
    /// Started, and it stops by itself: its exit code.
    fn refuses(dir: &Path) -> i32 {
        let mut d = spawn(dir, "");
        let deadline = Instant::now() + Duration::from_secs(120);
        while Instant::now() < deadline {
            if let Some(code) = d.child.try_wait().unwrap() {
                return code.code().unwrap_or(-1);
            }
            if d.try_ask("GET", "/health", "").is_some() {
                return 0;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("registrar-box neither came up nor stopped");
    }
    fn try_ask(&self, method: &str, path: &str, body: &str) -> Option<(u16, Value)> {
        let mut s = TcpStream::connect(&self.addr).ok()?;
        let n = body.len();
        s.write_all(format!("{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n{body}").as_bytes())
            .ok()?;
        let mut raw = String::new();
        s.read_to_string(&mut raw).ok()?;
        let code = raw.split(' ').nth(1)?.parse().ok()?;
        let body = raw.split_once("\r\n\r\n")?.1;
        Some((code, serde_json::from_str(body).unwrap_or(Value::Null)))
    }
    fn get(&self, path: &str) -> (u16, Value) {
        self.try_ask("GET", path, "").expect("an answer")
    }
    fn post(&self, path: &str, body: &Value) -> (u16, Value) {
        self.try_ask("POST", path, &body.to_string())
            .expect("an answer")
    }
    /// An act that has to work.
    fn done(&self, path: &str, body: &Value) -> Value {
        let (code, v) = self.post(path, body);
        assert_eq!(code, 200, "{path}: {v}");
        v
    }
    /// An act on a disk that refuses: 503, and not a word of what was made.
    fn not_done(&self, path: &str, body: &Value) -> Value {
        let (code, v) = self.post(path, body);
        assert_eq!(code, 503, "{path} was answered as done: {v}");
        assert_eq!(v["saved"], json!(false), "{path}: {v}");
        assert!(v["error"].is_string() && v.get("sub").is_none(), "{v}");
        v
    }
    /// A withdrawal that the registrar refuses, also while it cannot save: its own reason, and not a word that says
    /// something was withdrawn.
    fn refused(&self, path: &str, body: &Value, why: &str) {
        let (code, v) = self.post(path, body);
        assert_eq!(code, 400, "{path}: {v}");
        assert!(v["error"].as_str().unwrap().contains(why), "{path}: {v}");
        assert!(v.get("withdrawn").is_none(), "{path}: {v}");
    }
    /// Is the bit at this index set in the list the registrar serves?
    fn bit(&self, idx: u64) -> bool {
        let (_, l) = self.get(&format!("/status-list?now={}", T0 + 60));
        let raw = b64::decode(l["status_list_b64"].as_str().unwrap()).unwrap();
        let len = l["bit_len"].as_u64().unwrap() as usize;
        ainra_core::status::StatusList::decode(&raw, len)
            .unwrap()
            .status_of(idx)
            == ainra_core::status::LineageStatus::Revoked
    }
    /// Every entry of the log.
    fn log(&self) -> Vec<Value> {
        let (_, page) = self.get("/log/entries");
        let entries = page["entries"].as_array().expect("entries");
        entries
            .iter()
            .map(|e| serde_json::from_slice(&b64::decode(e.as_str().unwrap()).unwrap()).unwrap())
            .collect()
    }
    /// The property all of this is for: each passport in the log is in the records, or its bit is set.
    fn log_and_records_agree(&self) {
        let (_, list) = self.get("/records");
        let known: Vec<u64> = list["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["status_idx"].as_u64().unwrap())
            .collect();
        for e in self.log().iter().filter(|e| e.get("vct").is_some()) {
            let idx = e["status"]["status_list"]["idx"].as_u64().unwrap();
            assert!(
                known.contains(&idx) || self.bit(idx),
                "{} is in the log, unknown to the registrar and not withdrawn",
                e["sub"]
            );
        }
    }
    fn stop(self) {}
}

fn said(dir: &Path) -> String {
    std::fs::read_to_string(dir.with_extension("said")).unwrap_or_default()
}

/// From now on nothing can be saved in `dir`; the log still takes entries.
fn disk_refuses(dir: &Path) {
    std::fs::rename(dir.join("registrar.json"), dir.join("before")).unwrap();
    std::fs::create_dir(dir.join("registrar.json")).unwrap();
}
/// The disk works again under a running registrar, which writes its records anew.
fn disk_takes_files_again(dir: &Path) {
    std::fs::remove_dir(dir.join("registrar.json")).unwrap();
}
/// The registrar has stopped. The disk works again and holds what it held when it began to refuse.
fn disk_works(dir: &Path) {
    std::fs::remove_dir(dir.join("registrar.json")).unwrap();
    std::fs::rename(dir.join("before"), dir.join("registrar.json")).unwrap();
}

fn spec(lineage: &str, version: &str) -> Value {
    json!({ "operator": "acme", "lineage": lineage, "version": version, "tier": "L2", "auth_class": "A2",
        "principal_proof": "deadbeef", "capabilities": ["read:invoices"], "scope_ceiling": ["read:invoices"], "hops": [] })
}
fn name(lineage: &str, version: &str) -> String {
    format!("ainra:registrar-07:acme:{lineage}@{version}")
}

/// The story that was found: the second passport is not saved, the registrar stops, the agent is withdrawn, and
/// somebody else comes along.
#[test]
fn a_passport_that_was_not_saved_is_not_given_out_and_does_not_outlive_its_agent() {
    let d = folder("issue");
    let rb = Daemon::start(&d);
    rb.done("/issue", &spec("bot", "1.0.0"));
    disk_refuses(&d);
    rb.not_done("/issue", &spec("bot", "1.0.1"));
    // No other door hands it out either.
    let sub = name("bot", "1.0.1");
    for path in ["record", "present", "verify"] {
        let (code, v) = rb.get(&format!("/{path}?sub={sub}"));
        assert_eq!(code, 503, "/{path} gave out what is not saved: {v}");
    }
    for path in ["records", "export"] {
        let (_, v) = rb.get(&format!("/{path}"));
        assert_eq!(v["records"].as_array().unwrap().len(), 1, "/{path}: {v}");
    }
    // The status list and what is saved are served as before, and /health says how it stands.
    assert_eq!(rb.get("/status-list").0, 200);
    assert_eq!(rb.get("/fresh-head").0, 200);
    let saved = name("bot", "1.0.0");
    assert_eq!(rb.get(&format!("/present?sub={saved}")).0, 200);
    assert_eq!(rb.get("/health").1["unsaved"], json!(true));
    // Nothing new is begun: the log does not grow by an entry that nobody could save.
    let entries = rb.log().len();
    rb.not_done("/issue", &spec("other", "1.0.0"));
    assert_eq!(rb.log().len(), entries);
    rb.stop();

    disk_works(&d);
    let rb = Daemon::start(&d);
    assert!(rb.bit(1), "the forgotten passport is withdrawn");
    assert!(!rb.bit(0), "and the one that was saved is not");
    rb.log_and_records_agree();
    let stranger = rb.done("/issue", &spec("stranger", "1.0.0"));
    assert_eq!(stranger["status_idx"], json!(2), "no index is given twice");
    // Whoever asked asks again with the same request, and gets one that a withdrawal reaches.
    let again = rb.done("/issue", &spec("bot", "1.0.1"));
    let idx = again["status_idx"].as_u64().unwrap();
    rb.done("/revoke", &json!({ "sub": saved, "now": T0 }));
    assert!(rb.bit(0) && rb.bit(1) && rb.bit(idx) && !rb.bit(2));
}

/// A disk that comes back while the registrar runs: what was done is saved, and is there to read.
#[test]
fn when_the_disk_works_again_the_registrar_goes_on_by_itself() {
    let d = folder("back");
    let rb = Daemon::start(&d);
    rb.done("/issue", &spec("bot", "1.0.0"));
    disk_refuses(&d);
    rb.not_done("/issue", &spec("bot", "1.0.1"));
    disk_takes_files_again(&d);
    let deadline = Instant::now() + Duration::from_secs(30);
    while rb.get("/health").1["unsaved"] == json!(true) {
        assert!(Instant::now() < deadline, "it never saved again");
        std::thread::sleep(Duration::from_millis(200));
    }
    let sub = name("bot", "1.0.1");
    assert_eq!(rb.get(&format!("/record?sub={sub}")).1["sub"], json!(sub));
    rb.done("/issue", &spec("bot", "1.0.2"));
    rb.stop();
    let rb = Daemon::start(&d);
    assert_eq!(rb.get(&format!("/record?sub={sub}")).1["sub"], json!(sub));
    assert!(!rb.bit(0) && !rb.bit(1) && !rb.bit(2));
}

#[test]
fn a_renewal_that_was_not_saved_is_not_given_out() {
    let d = folder("renew");
    let rb = Daemon::start(&d);
    let sub = name("bot", "1.0.0");
    rb.done("/issue", &spec("bot", "1.0.0"));
    disk_refuses(&d);
    let renew = json!({ "sub": sub, "new_version": "1.0.1", "now": T0 });
    rb.not_done("/renew", &renew);
    rb.stop();
    disk_works(&d);
    let rb = Daemon::start(&d);
    rb.log_and_records_agree();
    rb.done("/renew", &renew);
}

/// A withdrawal by `/revoke` is not refused for the disk's sake, is in force at once, and is not called done before
/// it is saved.
#[test]
fn a_withdrawal_that_cannot_be_saved_is_in_force_and_is_not_called_done() {
    let d = folder("revoke");
    let rb = Daemon::start(&d);
    for l in ["bot", "aide", "clerk"] {
        rb.done("/issue", &spec(l, "1.0.0"));
    }
    disk_refuses(&d);
    let revoke = |l: &str| json!({ "sub": name(l, "1.0.0"), "now": T0 });
    let v = rb.not_done("/revoke", &revoke("bot"));
    assert_eq!(v["withdrawn"], json!(true), "{v}");
    assert!(rb.bit(0), "gates see it now");
    // While nothing can be saved, another one is taken all the same.
    rb.not_done("/revoke", &revoke("aide"));
    assert!(rb.bit(1));
    // The disk works again: both are saved without anybody asking.
    disk_takes_files_again(&d);
    let deadline = Instant::now() + Duration::from_secs(30);
    while rb.get("/health").1["unsaved"] == json!(true) {
        assert!(Instant::now() < deadline, "it never saved again");
        std::thread::sleep(Duration::from_millis(200));
    }
    rb.stop();
    let rb = Daemon::start(&d);
    assert!(rb.bit(0) && rb.bit(1) && !rb.bit(2));
}

/// "It is in force" is said about a withdrawal that is in force, and about no other. Whoever mistypes a name while the
/// disk refuses has to hear that nobody was withdrawn.
#[test]
fn a_withdrawal_that_was_refused_is_not_called_in_force() {
    let d = folder("typo");
    let rb = Daemon::start(&d);
    let passport = rb.done("/issue", &spec("bot", "1.0.0"));
    let (thumbprint, link) = link_to(&passport, 1);
    rb.done("/link", &link);
    disk_refuses(&d);
    rb.not_done("/issue", &spec("other", "1.0.0"));
    assert_eq!(rb.get("/health").1["unsaved"], json!(true));

    let (sub, late) = (name("bot", "1.0.0"), NBF + 900 * 86_400);
    let gone = |t: &str, now: u64| json!({ "thumbprint": t, "kind": "link", "now": now });
    let mistyped = json!({ "sub": name("bto", "1.0.0"), "now": T0 });
    rb.refused("/revoke", &mistyped, "unknown subject");
    rb.refused("/revoke", &json!({ "now": T0 }), "sub required");
    rb.refused("/revoke", &json!({ "sub": sub, "now": late }), "window");
    rb.refused("/link/revoke", &gone("nobody", T0), "unknown link");
    rb.refused("/link/revoke", &gone(&thumbprint, late), "window");
    rb.refused("/link/revoke", &json!({ "now": T0 }), "thumbprint required");
    let no_since = json!({ "thumbprint": thumbprint, "kind": "compromise", "now": T0 });
    rb.refused("/link/revoke", &no_since, "suspect_since");
    assert_eq!(rb.get("/health").1["status_seq"], json!(0), "nobody was");
    assert!(!rb.bit(0) && !rb.bit(1));

    // The real ones are in force and say so, and so does the same request sent once more.
    for _ in 0..2 {
        let v = rb.not_done("/link/revoke", &gone(&thumbprint, T0));
        assert_eq!(v["withdrawn"], json!(true), "{v}");
        let v = rb.not_done("/revoke", &json!({ "sub": sub, "now": T0 }));
        assert_eq!(v["withdrawn"], json!(true), "{v}");
    }
    assert!(rb.bit(0) && rb.bit(1));
    // It is withdrawn, whatever else is wrong with the request. A mistyped name is still refused, and so is a
    // compromise that nobody has recorded.
    let v = rb.not_done("/revoke", &json!({ "sub": sub, "now": late }));
    assert_eq!(v["withdrawn"], json!(true), "{v}");
    rb.refused("/revoke", &mistyped, "unknown subject");
    rb.refused("/link/revoke", &no_since, "suspect_since");
}

/// The bit of a link is set before its withdrawal is logged. When the log refuses, the answer says that it is in force,
/// and the request sent again finishes it.
#[test]
fn a_link_withdrawal_that_the_log_refused_says_that_it_is_in_force() {
    let d = folder("unlogged");
    let rb = Daemon::start(&d);
    let passport = rb.done("/issue", &spec("bot", "1.0.0"));
    let (thumbprint, link) = link_to(&passport, 1);
    rb.done("/link", &link);
    let (log, aside) = (d.join("entries.log"), d.join("aside"));
    std::fs::rename(&log, &aside).unwrap();
    std::fs::create_dir(&log).unwrap();
    let gone = json!({ "thumbprint": thumbprint, "kind": "link", "now": T0 });
    let v = rb.not_done("/link/revoke", &gone);
    assert_eq!(v["withdrawn"], json!(true), "{v}");
    assert!(rb.bit(1) && !rb.bit(0));
    std::fs::remove_dir(&log).unwrap();
    std::fs::rename(&aside, &log).unwrap();
    rb.done("/link/revoke", &gone);
    rb.stop();
    let rb = Daemon::start(&d);
    assert!(rb.bit(1) && !rb.bit(0));
}

#[test]
fn a_bound_position_that_was_not_saved_is_not_answered() {
    let d = folder("bind");
    let rb = Daemon::start(&d);
    disk_refuses(&d);
    rb.not_done("/bind-chains", &json!({}));
}

#[test]
fn the_demo_door_gives_out_nothing_that_is_not_saved() {
    let d = folder("demo");
    let rb = Daemon::start(&d);
    let first = rb.done("/demo/issue", &json!({ "lineage": "one" }));
    let second = rb.done("/demo/issue", &json!({ "lineage": "two" }));
    disk_refuses(&d);
    rb.not_done("/demo/issue", &json!({ "lineage": "three" }));
    let v = rb.not_done("/demo/revoke", &json!({ "sub": first["sub"], "now": T0 }));
    assert_eq!(v["withdrawn"], json!(true), "{v}");
    rb.stop();
    disk_works(&d);
    let rb = Daemon::start(&d);
    rb.log_and_records_agree();
    disk_refuses(&d);
    let renew = json!({ "sub": second["sub"], "new_version": "2.0.0", "now": T0 });
    rb.not_done("/demo/renew", &renew);
}

/// A request to link a key of its own to `passport`.
fn link_to(passport: &Value, seed: u64) -> (String, Value) {
    let key = crypto::TestDelegate::generate(&mut ChaCha20Rng::seed_from_u64(seed));
    let (pk, nbf) = (key.public(), passport["nbf"].as_u64().unwrap());
    let thumbprint = jwk_thumbprint_ed25519(&pk);
    let sub = passport["sub"].as_str().unwrap();
    let pop = key.sign(&pop_signing_bytes("registrar-07", sub, &thumbprint, nbf));
    let body = json!({ "passport": sub, "key": b64::encode(&pk), "pop": b64::encode(&pop), "nbf": nbf,
        "exp": passport["exp"] });
    (thumbprint, body)
}

#[test]
fn a_link_that_was_not_saved_is_not_given_out_and_does_not_outlive_its_passport() {
    let d = folder("link");
    let rb = Daemon::start(&d);
    let passport = rb.done("/issue", &spec("bot", "1.0.0"));
    let specimen = rb.done("/demo/issue", &json!({}));
    disk_refuses(&d);
    rb.not_done("/link", &link_to(&passport, 1).1);
    let links = rb.get("/links").1["links"].clone();
    assert_eq!(links, json!([]), "the index names a link that is not saved");
    rb.stop();
    disk_works(&d);
    let rb = Daemon::start(&d);
    assert!(rb.bit(2), "the forgotten link is withdrawn");
    disk_refuses(&d);
    rb.not_done("/demo/link", &link_to(&specimen, 2).1);
    rb.stop();
    disk_works(&d);
    let rb = Daemon::start(&d);
    assert!(rb.bit(3), "the forgotten demo link is withdrawn");
    rb.done("/link", &link_to(&passport, 1).1);
}

#[test]
fn a_withdrawn_link_is_not_called_withdrawn_before_it_is_saved() {
    let d = folder("unlink");
    let rb = Daemon::start(&d);
    let passport = rb.done("/issue", &spec("bot", "1.0.0"));
    let specimen = rb.done("/demo/issue", &json!({}));
    let (one, body) = link_to(&passport, 1);
    rb.done("/link", &body);
    let (two, body) = link_to(&specimen, 2);
    rb.done("/demo/link", &body);
    disk_refuses(&d);
    let gone = |t: &str| json!({ "thumbprint": t, "kind": "link", "now": T0 });
    rb.not_done("/link/revoke", &gone(&one));
    assert!(rb.bit(2));
    // Sent once more: "already revoked" is no answer while it is not on the disk.
    rb.not_done("/link/revoke", &gone(&one));
    rb.not_done("/demo/link/revoke", &gone(&two));
    assert!(rb.bit(3));
}

#[test]
fn a_decision_head_that_was_not_saved_gets_no_receipt() {
    use ainra_core::decision::{gate_id, HeadStatement, HEAD_V};
    let gate = crypto::TestDelegate::generate(&mut ChaCha20Rng::seed_from_u64(3));
    let mut h = HeadStatement {
        v: HEAD_V.into(),
        gate: gate_id(&gate.public()),
        seq: 5,
        at: 1_005,
        head: b64::encode(&[5; 32]),
        sig: String::new(),
    };
    h.sig = b64::encode(&gate.sign(&h.signing_bytes().unwrap()));
    let statement = String::from_utf8(h.to_line().unwrap()).unwrap();
    let d = folder("head");
    let rb = Daemon::start(&d);
    disk_refuses(&d);
    let body = json!({ "statement": statement, "gate_key": b64::encode(&gate.public()) });
    rb.not_done("/decision-head", &body);
}

/// The doors of a move and of a change of owner share one function. A change of owner logs a key, opens, makes a
/// passport and withdraws one.
#[test]
fn a_change_of_owner_is_not_answered_before_it_is_saved() {
    let mut rng = ChaCha20Rng::seed_from_u64(4);
    let (old, new, agent) = (
        crypto::HybridKeypair::generate(&mut rng),
        crypto::HybridKeypair::generate(&mut rng),
        crypto::HybridKeypair::generate(&mut rng),
    );
    let (okey, nkey, akey) = (
        wire_of(&old.public()),
        wire_of(&new.public()),
        wire_of(&agent.public()),
    );
    let signed_by = |k: &crypto::HybridKeypair, m: String| sign_b64(k, &m).unwrap();
    let of = |op: &str, key| operator_key_message("registrar-07", op, "bot", key).unwrap();
    let key = json!({ "operator": "acme", "lineage": "bot", "key": okey, "pop": signed_by(&old, of("acme", &okey)) });
    let sub = name("bot", "1.0.0");
    let give = ownership_message(&sub, "globex", T0, &nkey, &akey).unwrap();
    let open = json!({ "now": T0, "request": {
        "from_sub": sub, "new_operator": "globex", "requested_at": T0,
        "new_operator_key": nkey, "new_operator_pop": signed_by(&new, of("globex", &nkey)),
        "new_holder_key": akey, "new_holder_pop": signed_by(&agent, holder_pop_message("registrar-07", &akey).unwrap()),
        "old_operator_sig": signed_by(&old, give),
    }});
    let complete = |id: &Value| {
        json!({ "id": id, "now": T0 + CONTEST_WINDOW_SECS + 60, "assurance": {
            "tier": "L2", "auth_class": "A2", "principal_proof": "cafe", "capabilities": ["read:invoices"],
            "scope_ceiling": ["read:invoices"] } })
    };
    let d = folder("owner");
    let rb = Daemon::start(&d);
    rb.done("/issue", &spec("bot", "1.0.0"));
    disk_refuses(&d);
    rb.not_done("/operator-key", &key);
    rb.stop();
    disk_works(&d);

    let rb = Daemon::start(&d);
    rb.done("/operator-key", &key);
    disk_refuses(&d);
    rb.not_done("/ownership-open", &open);
    rb.stop();
    disk_works(&d);

    let rb = Daemon::start(&d);
    let id = rb.done("/ownership-open", &open)["id"].clone();
    disk_refuses(&d);
    let v = rb.not_done("/ownership-complete", &complete(&id));
    assert_eq!(v["withdrawn"], json!(true), "{v}");
    rb.stop();
    disk_works(&d);

    // Half of it is nowhere: the new owner's passport is withdrawn, and the change can be completed again.
    let rb = Daemon::start(&d);
    rb.log_and_records_agree();
    let rec = rb.done("/ownership-complete", &complete(&id));
    assert!(rb.bit(0) && rb.bit(1) && !rb.bit(rec["status_idx"].as_u64().unwrap()));
}

/// The old owner's word against a change of owner. If it is lost, a thief gets the lineage.
#[test]
fn a_contest_of_a_change_of_owner_is_not_answered_before_it_is_saved() {
    let mut rng = ChaCha20Rng::seed_from_u64(5);
    let (old, new) = (
        crypto::HybridKeypair::generate(&mut rng),
        crypto::HybridKeypair::generate(&mut rng),
    );
    let (okey, nkey) = (wire_of(&old.public()), wire_of(&new.public()));
    let by = |k: &crypto::HybridKeypair, m: String| sign_b64(k, &m).unwrap();
    let of = |op: &str, key| operator_key_message("registrar-07", op, "bot", key).unwrap();
    let sub = name("bot", "1.0.0");
    let d = folder("contest");
    let rb = Daemon::start(&d);
    rb.done("/issue", &spec("bot", "1.0.0"));
    rb.done("/operator-key", &json!({ "operator": "acme", "lineage": "bot", "key": okey, "pop": by(&old, of("acme", &okey)) }));
    let give = ownership_message(&sub, "globex", T0, &nkey, &nkey).unwrap();
    let id = rb.done("/ownership-open", &json!({ "now": T0, "request": {
        "from_sub": sub, "new_operator": "globex", "requested_at": T0,
        "new_operator_key": nkey, "new_operator_pop": by(&new, of("globex", &nkey)),
        "new_holder_key": nkey, "new_holder_pop": by(&new, holder_pop_message("registrar-07", &nkey).unwrap()),
        "old_operator_sig": by(&old, give),
    }}))["id"].as_str().unwrap().to_string();
    let contest = json!({ "id": id, "reason": "stolen", "now": T0 + 60,
        "sig": by(&old, contest_message(&id, "operator", "stolen").unwrap()) });
    disk_refuses(&d);
    rb.not_done("/ownership-contest", &contest);
    rb.stop();
    disk_works(&d);
    let rb = Daemon::start(&d);
    let state =
        |rb: &Daemon| rb.get("/ownership-changes").1["ownership_changes"][0]["state"].clone();
    assert_eq!(state(&rb), json!("open"));
    rb.done("/ownership-contest", &contest);
    rb.stop();
    assert_ne!(state(&Daemon::start(&d)), json!("open"));
}

/// The TEST roots of a directory, and the file a registrar pins them by.
struct Roots(crypto::TestDelegate, crypto::TestRootSlh);
impl Roots {
    fn new() -> Self {
        let mut rng = ChaCha20Rng::seed_from_u64(6);
        Self(
            crypto::TestDelegate::generate(&mut rng),
            crypto::TestRootSlh::generate(&mut rng),
        )
    }
    fn file(&self, at: &Path) -> PathBuf {
        let p = at.with_extension("roots");
        let v = json!({ "root_ed25519": b64::encode(&self.0.public()), "root_slh": b64::encode(&self.1.public()) });
        std::fs::write(&p, v.to_string()).unwrap();
        p
    }
    fn directory(&self, registrars: &[&Daemon]) -> Value {
        let entries: Vec<Value> = registrars
            .iter()
            .map(|rb| {
                let a = rb.get("/accreditation").1;
                json!({ "registrar": a["registrar"], "issuer_ed25519": a["issuer_key"]["ed25519"],
                    "issuer_mldsa65": a["issuer_key"]["mldsa65"], "log_root_slh": a["log_root_key"],
                    "status_ed25519": a["status_key"]["ed25519"], "status_mldsa65": a["status_key"]["mldsa65"],
                    "status_uri": a["status_uri"] })
            })
            .collect();
        let mut d: ainra_core::directory::Directory = serde_json::from_value(
            json!({ "epoch": 2, "issued_at": T0 - 3600, "entries": entries,
                "revoked_delegates": [], "sig_root_ed25519": "", "sig_root_slh": "" }),
        )
        .unwrap();
        let msg = d.signing_bytes().unwrap();
        d.sig_root_ed25519 = b64::encode(&self.0.sign(&msg));
        d.sig_root_slh = b64::encode(&self.1.sign(&msg).unwrap());
        serde_json::to_value(d).unwrap()
    }
}

/// A move between two registrars, with every door of it on a disk that refuses first: opened, signed by the operator,
/// contested, completed, and the old passport withdrawn. Each is asked again after a restart and is done then.
#[test]
fn a_move_is_not_answered_before_it_is_saved() {
    let (d7, d8) = (folder("move-07"), folder("move-08"));
    let roots = Roots::new();
    let file = roots.file(&d7);
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let (agent, operator) = (
        crypto::HybridKeypair::generate(&mut rng),
        crypto::HybridKeypair::generate(&mut rng),
    );
    let by = |k: &crypto::HybridKeypair, m: String| sign_b64(k, &m).unwrap();
    let (akey, okey) = (wire_of(&agent.public()), wire_of(&operator.public()));
    let seven = Daemon::start_as(&d7, "registrar-07", &file);
    let start8 = || Daemon::start_as(&d8, "registrar-08", &file);
    let mut eight = start8();
    let directory = roots.directory(&[&seven, &eight]);
    let list = |rb: &Daemon, now: u64| rb.get(&format!("/status-list?now={now}")).1;

    // Two lineages at registrar-07, and for each the request to move it. The operator has signed neither yet.
    let ask = |lineage: &str| {
        let mut s = spec(lineage, "1.0.0");
        s["holder_key"] = json!(akey);
        s["holder_pop"] = json!(by(
            &agent,
            holder_pop_message("registrar-07", &akey).unwrap()
        ));
        let passport = seven.done("/issue", &s);
        let pop = operator_key_message("registrar-07", "acme", lineage, &okey).unwrap();
        let receipt = seven.done("/operator-key", &json!({ "operator": "acme", "lineage": lineage, "key": okey, "pop": by(&operator, pop) }));
        let sub = name(lineage, "1.0.0");
        let msg = request_message(&sub, "registrar-08", T0, &akey).unwrap();
        let request = json!({ "from_sub": sub, "to_registrar": "registrar-08", "requested_at": T0,
            "new_holder_key": akey, "new_holder_pop": by(&agent, holder_pop_message("registrar-08", &akey).unwrap()),
            "holder_sig": by(&agent, msg.clone()), "operator_sig": null });
        let body = json!({ "request": request, "passport": passport, "operator_key": receipt,
            "directory": directory, "status": list(&seven, T0), "now": T0 });
        (body, by(&operator, msg))
    };
    let (moved, consent) = ask("bot");
    let (stopped, _) = ask("aide");

    // Not saved, lost with a restart, asked again and done.
    let mut twice = |path: &str, body: &Value| {
        disk_refuses(&d8);
        eight.not_done(path, body);
        // What stands in for the registrar while the next one starts is never asked.
        let old = std::mem::replace(&mut eight, spawn(&folder("nobody"), "exit 0;"));
        old.stop();
        disk_works(&d8);
        eight = start8();
        eight.log_and_records_agree();
        eight.done(path, body)
    };
    let id = twice("/transfer-in", &moved)["id"].clone();
    twice(
        "/transfer-consent",
        &json!({ "id": id, "operator_sig": consent, "now": T0 + 60 }),
    );
    let other = twice("/transfer-in", &stopped)["id"].clone();
    let no = contest_message(other.as_str().unwrap(), "operator", "not asked for").unwrap();
    let contest = json!({ "id": other, "by": "operator", "reason": "not asked for", "sig": by(&operator, no),
        "directory": directory, "now": T0 + 60 });
    let v = twice("/transfer-contest", &contest);
    assert_ne!(v["state"], json!("open"), "{v}");
    let at = T0 + CONTEST_WINDOW_SECS;
    let complete = json!({ "id": id, "passport": moved["passport"], "directory": directory,
        "status": list(&seven, at), "now": at });
    let new = twice("/transfer-complete", &complete);
    assert_eq!(new["sub"], json!("ainra:registrar-08:acme:bot@1.0.0"));

    // Registrar-07 cannot save when it is shown the new passport. A request that it refuses is refused.
    let mut request = moved["request"].clone();
    request["operator_sig"] = json!(consent);
    let out = |request: &Value| {
        json!({ "passport": new, "request": request, "directory": directory,
            "status": list(&eight, at + 60), "now": at + 60 })
    };
    disk_refuses(&d7);
    seven.not_done("/issue", &spec("other", "1.0.0"));
    let mut wrong = request.clone();
    wrong["requested_at"] = json!(T0 + 1);
    let refusal = "the request is not the one the new passport's history records";
    seven.refused("/transfer-out", &out(&wrong), refusal);
    seven.refused("/transfer-out", &json!({}), "passport");
    assert!(!seven.bit(0));
    let v = seven.not_done("/transfer-out", &out(&request));
    assert_eq!(v["withdrawn"], json!(true), "{v}");
    assert!(seven.bit(0));
    seven.stop();
    disk_works(&d7);
    let seven = Daemon::start_as(&d7, "registrar-07", &file);
    assert!(!seven.bit(0), "it was lost, as the 503 said it can be");
    seven.done("/transfer-out", &out(&request));
    assert!(seven.bit(0));
}

/// A disk that is full takes half a line. The half is cut off, so the log stays one that a start can read, and no
/// entry is in the file that the registrar does not count.
#[test]
fn a_full_disk_leaves_no_half_entry_in_the_log() {
    let d = folder("full");
    let rb = Daemon::start(&d);
    rb.done("/issue", &spec("bot", "1.0.0"));
    rb.stop();
    let whole = std::fs::metadata(d.join("entries.log")).unwrap().len();
    // No file of this process may grow past a few bytes more than the log has now.
    let limit = whole / 1024 + 2;
    let rb = Daemon::start_after(&d, &format!("trap '' XFSZ; ulimit -f {limit};"));
    let (code, v) = rb.post("/issue", &spec("bot", "1.0.1"));
    assert_eq!(code, 503, "{v}");
    assert_eq!(
        std::fs::metadata(d.join("entries.log")).unwrap().len(),
        whole,
        "half an entry stands in the log"
    );
    rb.stop();
    // And one that a power cut left there is no entry, and is gone with the next one.
    let mut log = std::fs::OpenOptions::new()
        .append(true)
        .open(d.join("entries.log"))
        .unwrap();
    log.write_all(b"eyJhdXRob3JpdHki").unwrap();
    let rb = Daemon::start(&d);
    rb.done("/issue", &spec("bot", "1.0.1"));
    rb.stop();
    let rb = Daemon::start(&d);
    assert_eq!(rb.log().len(), 2);
    rb.log_and_records_agree();
}

/// Half a `registrar.json` cannot come from this registrar any more: a stop inside the write leaves the old file. What
/// the stop leaves beside it is written over.
#[test]
fn a_stop_inside_the_write_of_the_records_leaves_the_old_ones() {
    let d = folder("half");
    let rb = Daemon::start(&d);
    rb.done("/issue", &spec("bot", "1.0.0"));
    rb.stop();
    let mut before = std::fs::read(d.join("registrar.json")).unwrap();
    before.truncate(before.len() / 2);
    std::fs::write(d.join("registrar.json.new"), &before).unwrap();
    // The one thing the test can see of it from outside: the file that is replaced is a new one each time.
    let file = |d: &Path| {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(d.join("registrar.json")).unwrap().ino()
    };
    let old = file(&d);
    let rb = Daemon::start(&d);
    rb.done("/issue", &spec("bot", "1.0.1"));
    assert_ne!(file(&d), old, "registrar.json was written in place");
    assert!(!d.join("registrar.json.new").exists());
}

/// The registrar that the old fault already hit: the forgotten passport's place was given to somebody else. One bit
/// stands for both, so it does not start by itself, says who is concerned, and starts after the operator decided.
#[test]
fn a_registrar_the_fault_already_hit_does_not_go_on_silently() {
    let (d, twin) = (folder("hit"), folder("hit-twin"));
    let rb = Daemon::start(&d);
    rb.done("/issue", &spec("bot", "1.0.0"));
    rb.stop();
    for f in std::fs::read_dir(&d).unwrap() {
        let f = f.unwrap();
        std::fs::copy(f.path(), twin.join(f.file_name())).unwrap();
    }
    // The same registrar twice from here: one gave index 1 to the bot's next version, one gave it to a stranger. The
    // log of both, with the records of the second, is what the fault left behind.
    let rb = Daemon::start(&d);
    rb.done("/issue", &spec("bot", "1.0.1"));
    rb.stop();
    let rb = Daemon::start(&twin);
    rb.done("/issue", &spec("stranger", "1.0.0"));
    rb.stop();
    let last = std::fs::read_to_string(twin.join("entries.log")).unwrap();
    let mut log = std::fs::read_to_string(d.join("entries.log")).unwrap();
    log.push_str(last.lines().last().unwrap());
    log.push('\n');
    std::fs::write(d.join("entries.log"), log).unwrap();
    let text = std::fs::read_to_string(twin.join("registrar.json")).unwrap();
    let mut records: Value = serde_json::from_str(&text).unwrap();
    for r in records["records"].as_array_mut().unwrap() {
        if r["lineage"] == json!("stranger") {
            r["leaf_index"] = json!(2);
        }
    }
    std::fs::write(d.join("registrar.json"), records.to_string()).unwrap();

    assert_eq!(Daemon::refuses(&d), 2, "it started: {}", said(&d));
    let words = said(&d);
    for part in [
        name("bot", "1.0.1"),
        name("stranger", "1.0.0"),
        "log-check".into(),
    ] {
        assert!(words.contains(&part), "it does not say {part}: {words}");
    }
    // What `ainra log-check --withdraw` does.
    let mut rb = ainra_services::registrar::RegistrarBox::load(&d).unwrap();
    let done = rb.settle_forgotten(T0, true).unwrap();
    assert_eq!(done.len(), 1);
    rb.save().unwrap();
    let rb = Daemon::start(&d);
    assert!(rb.bit(1) && !rb.bit(0));
    rb.log_and_records_agree();
    let next = rb.done("/issue", &spec("bot", "1.0.2"));
    assert_eq!(next["status_idx"], json!(2));
}

/// Records that are gone are not the same as none that were ever there.
#[test]
fn a_registrar_whose_records_are_gone_does_not_start_empty() {
    let d = folder("gone");
    let rb = Daemon::start(&d);
    rb.done("/issue", &spec("bot", "1.0.0"));
    rb.stop();
    std::fs::remove_file(d.join("registrar.json")).unwrap();
    assert_eq!(Daemon::refuses(&d), 2, "{}", said(&d));
}

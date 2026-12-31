// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `ainra` — the reference AINRA command line. Offline + persistent (no daemon): every command drives the REAL
//! [`RegistrarBox`] engine over `ainra-core` — real hybrid signing, real RFC 6962 log inclusion, real signed status
//! deltas — and prints what the real verifier decides. `ainra seed` builds the fictional registry the explorer
//! loads; `ainra reverify` re-checks an export with the pure core verifier (a third-party check).
//!
//! Run `ainra help` for the command list.

mod ctl;
mod epochlog;
mod monitor;
mod seed;
mod witness_submit;
mod workbench;

use std::path::Path;
use std::process::exit;

use ainra_core::Verdict;
use ainra_services::registrar::principal::PrincipalPolicy;
use ainra_services::registrar::{IssueSpec, RegistrarBox};
use ainra_services::status::{WireDelta, WireFreshHead};
use rand_core::SeedableRng;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("help");
    let rest = &args[args.len().min(1)..];
    let code = match cmd {
        "init" => cmd_init(rest),
        "accredit" => cmd_accredit(rest),
        "issue" => cmd_issue(rest),
        "renew" => cmd_renew(rest),
        "list" => cmd_list(rest),
        "verify" => cmd_verify(rest),
        "revoke" => cmd_revoke(rest),
        "present" => cmd_present(rest),
        "log-verify" => cmd_log_verify(rest),
        "fresh-head" => cmd_fresh_head(rest),
        "status" => cmd_status(rest),
        "status-jwt" => cmd_status_jwt(rest),
        "deltas" => cmd_deltas(rest),
        "export" => cmd_export(rest),
        "seed" => cmd_seed(rest),
        "reverify" => cmd_reverify(rest),
        "events" => cmd_events(rest),
        "verify-request" => cmd_verify_request(rest),
        "verify-decisions" => cmd_verify_decisions(rest),
        "chain-specs" => cmd_chain_specs(rest),
        "log-check" => cmd_log_check(rest),
        "monitor" => monitor::cmd_monitor(rest),
        "witness-submit" => witness_submit::cmd_witness_submit(rest),
        "link" => cmd_link(rest),
        "link-revoke" => cmd_link_revoke(rest),
        "links" => cmd_links(rest),
        "verify-link" => cmd_verify_link(rest),
        "demo" => cmd_demo(),
        "ctl" => ctl::cmd_ctl(rest),
        "directory" => ctl::cmd_directory(rest),
        "help" | "-h" | "--help" => {
            print_help();
            0
        }
        other => {
            eprintln!("unknown command '{other}' — run `ainra help`");
            2
        }
    };
    exit(code);
}

// ── argument helpers ────────────────────────────────────────────────────────────────────────────────────────────

/// A positional arg at `i` (0-based, after the command).
fn pos(args: &[String], i: usize) -> Option<&str> {
    args.iter()
        .filter(|a| !a.starts_with("--"))
        .nth(i)
        .map(|s| s.as_str())
}
/// A `--key value` option.
fn opt<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    let flag = format!("--{key}");
    args.iter()
        .position(|a| a == &flag)
        .and_then(|i| args.get(i + 1))
        .map(|s| s.as_str())
}
/// A repeated `--key value --key value` option, collected.
fn opt_multi(args: &[String], key: &str) -> Vec<String> {
    let flag = format!("--{key}");
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            if let Some(v) = args.get(i + 1) {
                out.push(v.clone());
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    out
}
/// A `--key N` option. One that is left out has its default; one that is no whole number stops the command. It used to
/// be passed over, so `--now tomorrow` checked at the default time and nobody was told.
fn opt_u64(args: &[String], key: &str, default: u64) -> u64 {
    if !args.iter().any(|a| *a == format!("--{key}")) {
        return default;
    }
    let given = opt(args, key);
    given.and_then(|s| s.parse().ok()).unwrap_or_else(|| {
        match given {
            Some(v) => eprintln!("--{key} must be a whole number. \"{v}\" was given."),
            None => eprintln!("--{key} needs a value, a whole number."),
        }
        std::process::exit(2)
    })
}
fn now_or_default(args: &[String]) -> u64 {
    opt_u64(args, "now", seed::VERIFY_NOW)
}
/// A check that is given no time is made for the day a trial registrar lives on, and says so. Its passports, its list
/// and its log are all made for that day, so the machine's clock would refuse every one of them.
fn say_the_day(args: &[String]) {
    if !args.iter().any(|a| a == "--now") {
        eprintln!(
            "checked for 21 April 2026 (--now {}), the day a trial registrar lives on, and not for today",
            seed::VERIFY_NOW
        );
    }
}

/// Load a persisted registrar or print a friendly error.
fn load(dir: &str) -> Result<RegistrarBox, i32> {
    let mut rb = RegistrarBox::load(Path::new(dir)).map_err(|e| {
        eprintln!("cannot load registrar at '{dir}': {e}\n  next: create one with `ainra init {dir} <registrar-id>` (or `make issue-first` for a ready one).");
        1
    })?;
    // PLAN-M51 step 3: A1 needs evidence a principal checker accepts (AINRA_PRINCIPAL_CHECKER); otherwise refused.
    rb.set_principal_policy(PrincipalPolicy::from_env());
    Ok(rb)
}

/// Before a command changes anything: what the log holds and the records do not know is withdrawn, said and saved
/// (D-151). A command that was stopped between its log entry and its save leaves such a passport behind.
fn settle(rb: &mut RegistrarBox, dir: &str, now: u64) -> Result<(), i32> {
    let done = rb.settle_forgotten(now, false).map_err(|e| {
        eprintln!("{e}\n  next: `ainra log-check {dir}` shows them all, and `ainra log-check {dir} --withdraw` withdraws both.");
        1
    })?;
    if done.is_empty() {
        return Ok(());
    }
    for f in &done {
        eprintln!("withdrawn: {f}. The log holds it and the records do not: an earlier command stopped before it was saved.");
    }
    rb.save().map_err(|e| {
        eprintln!("save failed, and nothing was done: {e}");
        1
    })
}

/// FNV-1a of a string → a stable default seed for `init` (reproducible without `--seed`).
fn default_seed(id: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in id.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h | 1 // never 0 (0 marks a non-reloadable snapshot)
}

/// A CSPRNG seeded from the OS, for the passport holder keypair that `issue` and `renew` mint. That keypair must
/// never be reproducible from public facts — a lineage name, a subject, a clock — because its secret half is the
/// agent's own: a holder key anyone can recompute is a passport anyone can present. We read 32 bytes from the OS
/// and fail closed if it has none, exactly as the registrar's `operational_rng` does, rather than fall back to a
/// derivable seed. (`init` keeps `default_seed` for the registrar seed, which `--seed` overrides; that is the
/// registrar's identity, not an agent's key.)
fn os_rng() -> rand_chacha::ChaCha20Rng {
    let mut seed = [0u8; 32];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut seed))
        .is_err()
    {
        eprintln!("no OS randomness (/dev/urandom): refusing to mint a passport key that could be derived");
        std::process::exit(2);
    }
    rand_chacha::ChaCha20Rng::from_seed(seed)
}

// ── commands ────────────────────────────────────────────────────────────────────────────────────────────────────

fn cmd_init(a: &[String]) -> i32 {
    let (Some(dir), Some(id)) = (pos(a, 0), pos(a, 1)) else {
        eprintln!("usage: ainra init <dir> <registrar-id> [--seed N]");
        return 2;
    };
    let seed = opt_u64(a, "seed", default_seed(id));
    match RegistrarBox::create_seeded(
        Path::new(dir),
        id,
        opt_u64(a, "capacity", 256) as usize,
        seed,
        seed::CREATE_NOW,
        seed::NBF,
        seed::EXP,
    ) {
        Ok(rb) => {
            if let Err(e) = rb.save() {
                eprintln!("save failed: {e}");
                return 1;
            }
            println!("initialized registrar '{id}' at {dir} (seed {seed:#x})");
            print_json(&rb.accreditation());
            0
        }
        Err(e) => {
            eprintln!("init failed: {e}");
            1
        }
    }
}

fn cmd_accredit(a: &[String]) -> i32 {
    let Some(dir) = pos(a, 0) else {
        eprintln!("usage: ainra accredit <dir>");
        return 2;
    };
    match load(dir) {
        Ok(rb) => {
            print_json(&rb.accreditation());
            0
        }
        Err(c) => c,
    }
}

fn cmd_issue(a: &[String]) -> i32 {
    let Some(dir) = pos(a, 0) else {
        eprintln!("usage: ainra issue <dir> --operator O --lineage L --version V [--tier L2] [--auth A2] [--cap C]* [--ceiling C]*");
        return 2;
    };
    let (Some(operator), Some(lineage), Some(version)) =
        (opt(a, "operator"), opt(a, "lineage"), opt(a, "version"))
    else {
        eprintln!("issue requires --operator, --lineage, --version\n  e.g. ainra issue {dir} --operator acme --lineage assistant --version 1.0.0 --tier L2 --cap read:data");
        return 2;
    };
    let mut caps = opt_multi(a, "cap");
    if caps.is_empty() {
        // The default grant is decided BEFORE the ceiling is derived from it. The other order left the ceiling empty
        // while the grant defaulted to read:data, so `issue` without --cap made a passport that could never verify
        // (ceiling_exceeded).
        caps = vec!["read:data".into()];
    }
    let mut ceiling = opt_multi(a, "ceiling");
    if ceiling.is_empty() {
        ceiling = caps.clone(); // ceiling defaults to the granted set
    }
    let spec = IssueSpec {
        operator: operator.into(),
        lineage: lineage.into(),
        version: version.into(),
        tier: opt(a, "tier").unwrap_or("L2").into(),
        auth_class: opt(a, "auth").unwrap_or("A2").into(),
        principal_proof: opt(a, "proof").unwrap_or("deadbeef00000000").into(),
        capabilities: caps,
        scope_ceiling: ceiling,
        hops: vec![],
        // ADR-017: L3+ requires current tier-audit evidence; the engine refuses without it (or past its expiry).
        audit: opt(a, "audit-expires")
            .and_then(|e| e.parse().ok())
            .map(|expires| ainra_services::registrar::AuditEvidence {
                reference: opt(a, "audit-ref").unwrap_or("audit-evidence").into(),
                expires,
            }),
        holder_key: None,
        holder_pop: None,
        principal_evidence: None,
    };
    let mut rb = match load(dir) {
        Ok(rb) => rb,
        Err(c) => return c,
    };
    if let Err(c) = settle(&mut rb, dir, seed::VERIFY_NOW) {
        return c;
    }
    let mut rng = os_rng();
    match rb.issue(&spec, &[], &mut rng) {
        Ok(rec) => {
            if let Err(e) = rb.save() {
                eprintln!("save failed: {e}\n  {MADE_AND_LOST}");
                return 1;
            }
            println!(
                "issued {}\n  tier {} · auth {} · status idx {} · leaf {} · checkpoint size {}",
                rec.sub,
                rec.tier,
                rec.auth_class,
                rec.status_idx,
                rec.leaf_index,
                rec.checkpoint_size
            );
            let v = rb.verify_record(&rec.sub, seed::VERIFY_NOW);
            println!("  verdict: {}", verdict_str(&v));
            0
        }
        Err(e) => {
            eprintln!("issue failed: {e}");
            1
        }
    }
}

fn cmd_renew(a: &[String]) -> i32 {
    let (Some(dir), Some(sub)) = (pos(a, 0), pos(a, 1)) else {
        eprintln!("usage: ainra renew <dir> <sub> [--version V] [--now T] [--audit-ref R --audit-expires T] [--dry-run]");
        return 2;
    };
    let mut rb = match load(dir) {
        Ok(rb) => rb,
        Err(c) => return c,
    };
    let now = now_or_default(a);
    let Some(old) = rb.get(sub).cloned() else {
        eprintln!("unknown subject: {sub}");
        return 1;
    };
    let new_exp = now.saturating_add(ainra_core::consts::PASSPORT_VALIDITY_DEFAULT_SECS);
    let audit = opt(a, "audit-expires")
        .and_then(|e| e.parse().ok())
        .map(|expires| ainra_services::registrar::AuditEvidence {
            reference: opt(a, "audit-ref").unwrap_or("audit-evidence").into(),
            expires,
        });
    if a.iter().any(|x| x == "--dry-run") {
        let head = rb
            .lineage_head(&old.operator, &old.lineage)
            .map(|(_, leaf)| leaf)
            .unwrap_or_default();
        // Honest dry-run: name the guards the REAL reissue would apply, so a dry-run never says "would reissue"
        // for a subject that the real command refuses (revoked / chained / expired / L3+ audit).
        let mut blockers: Vec<String> = Vec::new();
        if old.revoked {
            blockers.push("subject is REVOKED — a revoked lineage cannot renew (re-admission is a new accreditation)".into());
        }
        if now >= old.exp {
            blockers.push(format!("subject has EXPIRED (exp {}, now {now}) — renew before expiry; a lapsed credential needs fresh issuance", old.exp));
        }
        if !old.hops.is_empty() {
            blockers.push("subject carries a delegation chain — a chained passport cannot be auto-renewed (renewal is a re-delegation)".into());
        }
        if matches!(old.tier.as_str(), "L3" | "L4") {
            match &audit {
                None => blockers.push(format!("tier {} requires --audit-expires (current tier-audit evidence)", old.tier)),
                Some(a) if new_exp > a.expires => blockers.push(format!("tier {} audit expires {} — before the new window end {new_exp}; renew the audit first", old.tier, a.expires)),
                _ => {}
            }
        }
        if blockers.is_empty() {
            println!("DRY RUN — would reissue {sub} (ADR-017 renewal):");
            println!(
                "  window     [{}, {}] → [{now}, {new_exp}] (fresh 366-day window)",
                old.nbf, old.exp
            );
            println!("  prev_leaf  {head} (the lineage head this renewal chains from)");
            println!(
                "  version    {} → {}",
                old.version,
                opt(a, "version").unwrap_or(&old.version)
            );
            println!(
                "  overlap    both generations verify until the old exp {} — no grace after it",
                old.exp
            );
            return 0;
        }
        eprintln!("DRY RUN — reissue of {sub} WOULD BE REFUSED:");
        for b in &blockers {
            eprintln!("  ✗ {b}");
        }
        return 1;
    }
    if let Err(c) = settle(&mut rb, dir, now) {
        return c;
    }
    let mut rng = os_rng();
    match rb.reissue(sub, opt(a, "version"), now, audit.as_ref(), &mut rng) {
        Ok(rec) => {
            if let Err(e) = rb.save() {
                eprintln!("save failed: {e}\n  {MADE_AND_LOST}");
                return 1;
            }
            println!("reissued {} (renewal of {sub})", rec.sub);
            println!(
                "  window [{}, {}] · status idx {} · prev_leaf {} · leaf {}",
                rec.nbf,
                rec.exp,
                rec.status_idx,
                serde_json::from_str::<serde_json::Value>(&rec.claims)
                    .ok()
                    .and_then(|v| v["prev_leaf"].as_str().map(String::from))
                    .unwrap_or_default(),
                rec.leaf_index
            );
            println!("  overlap: the old credential keeps verifying until its exp {} — then it fails closed (expired)", old.exp);
            println!(
                "  verdict(new): {}",
                verdict_str(&rb.verify_record(&rec.sub, now + 1))
            );
            0
        }
        Err(e) => {
            eprintln!("renew failed: {e}");
            1
        }
    }
}

fn cmd_list(a: &[String]) -> i32 {
    let Some(dir) = pos(a, 0) else {
        eprintln!("usage: ainra list <dir>");
        return 2;
    };
    let rb = match load(dir) {
        Ok(rb) => rb,
        Err(c) => return c,
    };
    say_the_day(a);
    let now = now_or_default(a);
    println!("registrar {} — {} credential(s)", rb.id(), rb.len());
    println!(
        "{:<44} {:<5} {:<5} {:<5} {:<8} verdict",
        "SUBJECT", "TIER", "AUTH", "HOPS", "STATUS"
    );
    for r in rb.records() {
        let v = rb.verify_record(&r.sub, now);
        println!(
            "{:<44} {:<5} {:<5} {:<5} {:<8} {}",
            truncate(&r.sub, 44),
            r.tier,
            r.auth_class,
            r.hops.len(),
            if r.revoked { "revoked" } else { "listed" },
            verdict_str(&v)
        );
    }
    0
}

fn cmd_verify(a: &[String]) -> i32 {
    let (Some(dir), Some(sub)) = (pos(a, 0), pos(a, 1)) else {
        eprintln!("usage: ainra verify <dir> <sub> [--now T]");
        return 2;
    };
    let rb = match load(dir) {
        Ok(rb) => rb,
        Err(c) => return c,
    };
    if rb.get(sub).is_none() {
        eprintln!("no such subject in this registrar: {sub}\n  next: list what's here with `ainra list {dir}`, or issue it with `ainra issue {dir} …`.");
        return 1;
    }
    say_the_day(a);
    let v = rb.verify_record(sub, now_or_default(a));
    println!("{}", verdict_str(&v));
    i32::from(!v.is_valid())
}

fn cmd_revoke(a: &[String]) -> i32 {
    let (Some(dir), Some(sub)) = (pos(a, 0), pos(a, 1)) else {
        eprintln!("usage: ainra revoke <dir> <sub> [--now T]");
        return 2;
    };
    let mut rb = match load(dir) {
        Ok(rb) => rb,
        Err(c) => return c,
    };
    let now = now_or_default(a);
    if let Err(c) = settle(&mut rb, dir, now) {
        return c;
    }
    match rb.revoke(sub, now) {
        Ok(delta) => {
            if let Err(e) = rb.save() {
                eprintln!("save failed: {e}\n  NOT withdrawn: {sub} is as valid as before. Make the disk writable and run this again.");
                return 1;
            }
            println!(
                "revoked {sub} — signed delta seq {} → {}",
                delta.from_seq, delta.seq
            );
            print_json(&WireDelta::from_core(&delta));
            0
        }
        Err(e) => {
            eprintln!("revoke failed: {e}");
            1
        }
    }
}

/// What a command says when its passport or link reached the log and not the disk.
const MADE_AND_LOST: &str =
    "Nothing is handed out. The log has the entry and the records do not, so the next command \
    withdraws it. Make the disk writable and run this again.";

/// D-151: hold a registrar's log against its records. It only reads, unless `--withdraw` is given.
fn cmd_log_check(a: &[String]) -> i32 {
    let Some(dir) = pos(a, 0) else {
        eprintln!("usage: ainra log-check <dir> [--withdraw] [--now T]");
        return 2;
    };
    let mut rb = match load(dir) {
        Ok(rb) => rb,
        Err(_) => return 2,
    };
    // A registrar with keys of its own keeps real time; one made by `ainra init` lives on its trial day.
    let clock = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let default = if rb.seed_u64().is_some() {
        seed::VERIFY_NOW
    } else {
        clock
    };
    let now = opt_u64(a, "now", default);
    let found = match rb.forgotten() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("cannot read the log: {e}");
            return 2;
        }
    };
    let (_, size, _) = rb.tree_head();
    println!(
        "{} · {size} log entries · {} passports in the records",
        rb.id(),
        rb.len() + rb.superseded_records().count()
    );
    let mut open = 0;
    for f in &found {
        let what = match (f.withdrawn, f.shared_with.is_some()) {
            (true, _) => "withdrawn already:",
            // Withdrawing it would stop the agent that has its index now, and it opens no door any more.
            (false, true) if f.exp <= now => "ended by itself:",
            (false, shared) => {
                open += 1;
                if shared {
                    "UNKNOWN TO THE RECORDS, not withdrawn, and its index was given out again:"
                } else {
                    "UNKNOWN TO THE RECORDS, not withdrawn:"
                }
            }
        };
        println!("  {what} {f}");
    }
    if open == 0 {
        println!("LOG CHECK OK: every passport and link in the log is known, withdrawn or ended");
        println!("  It cannot see a withdrawal that was lost: compare your own list of withdrawals with the records (GET /records).");
        return 0;
    }
    if !a.iter().any(|x| x == "--withdraw") {
        println!("LOG CHECK: {open} not known and not withdrawn. Withdrawing one that shares its index stops the known agent too, which then needs a new passport. `ainra log-check {dir} --withdraw` does it.");
        return 3;
    }
    let done = rb
        .ensure_delegates(now)
        .and_then(|_| rb.settle_forgotten(now, true));
    match done {
        Ok(done) => {
            if let Err(e) = rb.save() {
                eprintln!("save failed, and nothing was withdrawn: {e}");
                return 1;
            }
            for f in &done {
                println!("  withdrawn: {f}");
            }
            0
        }
        Err(e) => {
            eprintln!("nothing was withdrawn: {e}");
            1
        }
    }
}

fn cmd_status_jwt(a: &[String]) -> i32 {
    let Some(dir) = pos(a, 0) else {
        eprintln!("usage: ainra status-jwt <dir> [--now T]");
        return 2;
    };
    let rb = match load(dir) {
        Ok(rb) => rb,
        Err(c) => return c,
    };
    match rb.publish_status_jwt(now_or_default(a)) {
        Some(jwt) => {
            println!("{jwt}");
            0
        }
        None => {
            eprintln!("could not build the status token");
            1
        }
    }
}

fn cmd_present(a: &[String]) -> i32 {
    let (Some(dir), Some(sub)) = (pos(a, 0), pos(a, 1)) else {
        eprintln!("usage: ainra present <dir> <sub>");
        return 2;
    };
    let rb = match load(dir) {
        Ok(rb) => rb,
        Err(c) => return c,
    };
    match rb.get(sub) {
        Some(rec) => {
            print_json(rec);
            0
        }
        None => {
            eprintln!("unknown subject: {sub}");
            1
        }
    }
}

fn cmd_log_verify(a: &[String]) -> i32 {
    let (Some(dir), Some(sub)) = (pos(a, 0), pos(a, 1)) else {
        eprintln!("usage: ainra log-verify <dir> <sub> [--now T]");
        return 2;
    };
    let rb = match load(dir) {
        Ok(rb) => rb,
        Err(c) => return c,
    };
    let Some(rec) = rb.get(sub) else {
        eprintln!("unknown subject: {sub}");
        return 1;
    };
    match ainra_services::registrar::verify_log_inclusion(
        rec,
        rb.id(),
        &rb.root_public(),
        now_or_default(a),
    ) {
        Ok(()) => {
            println!(
                "logged-before-valid OK — leaf {} included under checkpoint {}#{} (RFC 6962), signature verified",
                rec.leaf_index, rec.log_origin, rec.checkpoint_size
            );
            0
        }
        Err(r) => {
            println!("log inclusion FAILED — {r}");
            1
        }
    }
}

fn cmd_fresh_head(a: &[String]) -> i32 {
    let Some(dir) = pos(a, 0) else {
        eprintln!("usage: ainra fresh-head <dir> [--now T]");
        return 2;
    };
    let rb = match load(dir) {
        Ok(rb) => rb,
        Err(c) => return c,
    };
    match rb.fresh_head(now_or_default(a)) {
        Some(h) => {
            print_json(&WireFreshHead::from_core(&h));
            0
        }
        None => {
            eprintln!("no delegate configured");
            1
        }
    }
}

fn cmd_status(a: &[String]) -> i32 {
    let Some(dir) = pos(a, 0) else {
        eprintln!("usage: ainra status <dir> [--now T]");
        return 2;
    };
    let rb = match load(dir) {
        Ok(rb) => rb,
        Err(c) => return c,
    };
    print_json(&rb.publish_status(now_or_default(a)));
    0
}

fn cmd_deltas(a: &[String]) -> i32 {
    let Some(dir) = pos(a, 0) else {
        eprintln!("usage: ainra deltas <dir> [--since S]");
        return 2;
    };
    let rb = match load(dir) {
        Ok(rb) => rb,
        Err(c) => return c,
    };
    let since = opt_u64(a, "since", 0);
    let deltas: Vec<_> = rb
        .deltas_since(since)
        .iter()
        .map(WireDelta::from_core)
        .collect();
    println!(
        "head_seq {} — {} delta(s) since {}",
        rb.status_seq(),
        deltas.len(),
        since
    );
    print_json(&deltas);
    0
}

fn cmd_export(a: &[String]) -> i32 {
    let Some(dir) = pos(a, 0) else {
        eprintln!("usage: ainra export <dir> [--now T]");
        return 2;
    };
    let rb = match load(dir) {
        Ok(rb) => rb,
        Err(c) => return c,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&seed::export(&rb, now_or_default(a))).unwrap()
    );
    0
}

fn cmd_seed(a: &[String]) -> i32 {
    let out = pos(a, 0).unwrap_or("seed-registry");
    match seed::build(Path::new(out)) {
        Ok(registry) => {
            let t = &registry["totals"];
            println!(
                "built {} registrar(s): {} issued, {} delegated, {} revoked → {}/registry.json",
                t["registrars"], t["issued"], t["delegated"], t["revoked"], out
            );
            // self-check: re-verify every record with the pure core verifier.
            let (checked, bad) = seed::reverify_registry(&registry);
            if bad.is_empty() {
                println!("self-check: {checked} record(s) re-verified with the core verifier — all match ✓");
                0
            } else {
                eprintln!("self-check FAILED ({} disagreement(s)):", bad.len());
                for b in &bad {
                    eprintln!("  {b}");
                }
                1
            }
        }
        Err(e) => {
            eprintln!("seed failed: {e}");
            1
        }
    }
}

fn cmd_reverify(a: &[String]) -> i32 {
    let Some(path) = pos(a, 0) else {
        eprintln!("usage: ainra reverify <registry.json>");
        return 2;
    };
    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("cannot read {path}: {e}");
            return 1;
        }
    };
    let registry: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("bad json: {e}");
            return 1;
        }
    };
    let (checked, bad) = seed::reverify_registry(&registry);
    if bad.is_empty() {
        println!("re-verified {checked} record(s) with the core verifier — every shipped verdict matches ✓");
        0
    } else {
        eprintln!("{} disagreement(s) of {checked}:", bad.len());
        for b in &bad {
            eprintln!("  {b}");
        }
        1
    }
}

// M16 Task 4 — emit the canonical verdict EVENT (docs/PRESENTATION.md) for every record in a registry export, one
// compact JSON line each. Byte-identical to the SDK's `serializeVerdictEvent` (a differential asserts it), so the
// `ainra` CLI, the middleware, and the MCP server all speak one event shape. The verdict is the registry's own
// core-computed verdict (self-checked at seed time by the pure verifier).
use ainra_adapter::{event_json, number_from_name};

fn cmd_events(a: &[String]) -> i32 {
    let Some(path) = pos(a, 0) else {
        eprintln!("usage: ainra events <registry.json>   (e.g. run `ainra seed <dir>` first, then `ainra events <dir>/registry.json`)");
        return 2;
    };
    let data = match std::fs::read_to_string(path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("read failed: {e} — run `ainra seed <dir>` to produce a registry.json");
            return 1;
        }
    };
    let reg: serde_json::Value = match serde_json::from_str(&data) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("parse failed: {e}");
            return 1;
        }
    };
    let now = reg["generated_window"]["verified_at"].as_i64().unwrap_or(0);
    let empty = Vec::new();
    for r in reg["registrars"].as_array().unwrap_or(&empty) {
        let issued_at = r["status_list"]["issued_at"].as_i64();
        for e in r["records"].as_array().unwrap_or(&empty) {
            let rec = &e["record"];
            let sub = rec["sub"].as_str();
            let tier = rec["tier"].as_str();
            let status = e["verdict"]["verdict"].as_str().unwrap_or("invalid");
            let reason = e["verdict"]["reason"].as_str();
            let number = sub.and_then(number_from_name);
            let age = issued_at.map(|i| now - i);
            println!(
                "{}",
                event_json(status, reason, sub, number.as_deref(), tier, age)
            );
        }
    }
    0
}

fn cmd_demo() -> i32 {
    let dir = std::env::temp_dir().join("ainra-cli-demo");
    let _ = std::fs::remove_dir_all(&dir);
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0xDE30);
    let mut rb = match RegistrarBox::create_seeded(
        &dir,
        "registrar-07",
        64,
        0xDEED,
        seed::CREATE_NOW,
        seed::NBF,
        seed::EXP,
    ) {
        Ok(rb) => rb,
        Err(e) => {
            eprintln!("demo create failed: {e}");
            return 1;
        }
    };
    let now = seed::VERIFY_NOW;
    println!("AINRA end-to-end demo (real crypto, one process)\n");
    println!(
        "1. registrar '{}' created — issuer + SLH-DSA root + status delegate",
        rb.id()
    );

    let spec = IssueSpec {
        operator: "acme".into(),
        lineage: "invoicing".into(),
        version: "4.2.1".into(),
        tier: "L3".into(),
        auth_class: "A2".into(),
        principal_proof: "deadbeef7f3a2c1d".into(),
        capabilities: vec!["read:invoices".into(), "sign:invoice".into()],
        scope_ceiling: vec![
            "read:invoices".into(),
            "sign:invoice".into(),
            "read:payments".into(),
        ],
        hops: vec![],
        // L3 demands current tier-audit evidence (ADR-017); the demo's placeholder audit outlives the window.
        audit: Some(ainra_services::registrar::AuditEvidence {
            reference: "audit-demo-invoicing".into(),
            expires: seed::EXP,
        }),
        holder_key: None,
        holder_pop: None,
        principal_evidence: None,
    };
    let rec = match rb.issue(&spec, &[], &mut rng) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("demo issue failed: {e}");
            return 1;
        }
    };
    println!("2. issued {}", rec.sub);
    println!(
        "   → hybrid-signed (Ed25519 + ML-DSA-65), logged at leaf {} under a signed checkpoint",
        rec.leaf_index
    );
    println!(
        "3. verify → {}",
        verdict_str(&rb.verify_record(&rec.sub, now))
    );
    println!(
        "4. logged-before-valid → {}",
        match ainra_services::registrar::verify_log_inclusion(&rec, rb.id(), &rb.root_public(), now)
        {
            Ok(()) => "leaf included (RFC 6962), checkpoint signature valid".to_string(),
            Err(r) => format!("FAILED: {r}"),
        }
    );
    match rb.revoke(&rec.sub, now) {
        Ok(d) => println!(
            "5. revoke → signed delta seq {} → {} (delegate-countersigned)",
            d.from_seq, d.seq
        ),
        Err(e) => {
            eprintln!("demo revoke failed: {e}");
            return 1;
        }
    }
    println!(
        "6. verify again → {}",
        verdict_str(&rb.verify_record(&rec.sub, now))
    );
    if let Some(h) = rb.fresh_head(now) {
        println!(
            "7. fresh head → seq {} @ ts {} (F1 30-second heartbeat, delegate-signed)",
            h.seq, h.ts
        );
    }
    println!("\nall verdicts above are the real verifier's output — nothing asserted.");
    0
}

// ── output helpers ──────────────────────────────────────────────────────────────────────────────────────────────

/// Text that a presenter wrote (a name in a bundle, a nonce in a request) as it may be shown on a terminal or
/// written to a log: every character outside printable ASCII becomes its JSON `\uXXXX` escape. A refused passport's
/// name is printed too, and before 13 November 2026 it was printed as sent: a name carrying a newline or a terminal
/// escape could write its own line under the verdict ("ALLOW …") or recolour the screen. The JSON line was always
/// escaped; this is the human line. Same rule as `verdictHeaderValue` in @ainra/middleware.
fn shown(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if (' '..='~').contains(&c) {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for u in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{:04x}", u));
            }
        }
    }
    out
}

fn print_json<T: serde::Serialize>(v: &T) {
    println!("{}", serde_json::to_string_pretty(v).unwrap());
}
fn verdict_str(v: &Verdict) -> String {
    match v {
        Verdict::Valid => "VALID".into(),
        Verdict::Invalid { reason } => format!("INVALID ({reason})"),
    }
}
fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        format!("{}…", &s[..n - 1])
    }
}

/// D-113 (PLAN-M53 R2): the issue requests for a BOUND delegation chain, for a registrar reached over HTTP. Each party
/// gets a key of its own from the OS's randomness and a passport request for it (`holder_key` + proof of possession);
/// the subject's request carries every hop signed by both of its parties with those keys. The registrar then holds no
/// party's key and generates none. The keys themselves are not written anywhere: these are TEST-network specimens,
/// and a key nobody keeps is a key nobody can misuse.
fn cmd_chain_specs(a: &[String]) -> i32 {
    use ainra_core::{b64, chain, crypto, passport::ActLink};
    use ainra_services::registrar::{holder_pop_message, HopSpec, HybridB64};
    let (Some(reg), Some(op), Some(exp), Some(subject), Some(out)) = (
        opt(a, "registrar"),
        opt(a, "operator"),
        opt(a, "exp").and_then(|e| e.parse::<u64>().ok()),
        opt(a, "subject"),
        opt(a, "out"),
    ) else {
        eprintln!("chain-specs --registrar ID --operator OP --exp T --party LINEAGE@VER… --grant CAPS… --subject LINEAGE@VER --out DIR");
        return 2;
    };
    let parties = opt_multi(a, "party");
    let grants: Vec<Vec<String>> = opt_multi(a, "grant")
        .iter()
        .map(|g| {
            g.split(',')
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty())
                .collect()
        })
        .collect();
    if parties.is_empty() || grants.len() != parties.len() {
        eprintln!("chain-specs: one --grant per --party (hop i is granted by party i)");
        return 2;
    }
    let mut seed = [0u8; 32];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut seed))
        .is_err()
    {
        eprintln!("chain-specs: no OS randomness");
        return 1;
    }
    let mut rng = rand_chacha::ChaCha20Rng::from_seed(seed);
    let wire = |ed: &[u8], ml: &[u8]| HybridB64 {
        ed25519: b64::encode(ed),
        mldsa65: b64::encode(ml),
    };
    let split = |lv: &str| {
        lv.split_once('@')
            .map(|(l, v)| (l.to_string(), v.to_string()))
    };
    let mut names = Vec::new();
    let mut keys = Vec::new();
    for lv in parties.iter().map(String::as_str).chain([subject]) {
        let Some((l, v)) = split(lv) else {
            eprintln!("chain-specs: {lv} is not LINEAGE@VERSION");
            return 2;
        };
        names.push((format!("ainra:{reg}:{op}:{l}@{v}"), l, v));
        keys.push(crypto::HybridKeypair::generate(&mut rng));
    }
    let request =
        |i: usize, caps: &[String], ceiling: &[String]| -> Result<serde_json::Value, String> {
            let p = keys[i].public();
            let key = wire(&p.ed25519, &p.mldsa65);
            let msg = holder_pop_message(reg, &key).map_err(|e| e.to_string())?;
            let sig = keys[i].sign(msg.as_bytes()).map_err(|e| format!("{e:?}"))?;
            let spec = IssueSpec {
                operator: op.into(),
                lineage: names[i].1.clone(),
                version: names[i].2.clone(),
                tier: opt(a, "tier").unwrap_or("L1").into(),
                auth_class: "A2".into(),
                principal_proof: opt(a, "proof").unwrap_or("deadbeef00000000").into(),
                capabilities: caps.to_vec(),
                scope_ceiling: ceiling.to_vec(),
                hops: vec![],
                audit: None,
                holder_key: Some(key),
                holder_pop: Some(wire(&sig.ed25519, &sig.mldsa65)),
                principal_evidence: None,
            };
            serde_json::to_value(spec).map_err(|e| e.to_string())
        };
    let mut written = Vec::new();
    let n = parties.len();
    for (i, name) in names.iter().take(n).enumerate() {
        // Each delegator may do what the chain's first grant allows: the owner grants it, the next parties hold it.
        match request(i, &grants[0], &grants[0]) {
            Ok(v) => written.push((format!("{:02}-{}.json", i + 1, name.1), v)),
            Err(e) => {
                eprintln!("chain-specs: {e}");
                return 1;
            }
        }
    }
    // The subject: its capabilities are the last grant; its ceiling the first, the widest the chain allows.
    let mut subj = match request(n, &grants[n - 1], &grants[0]) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("chain-specs: {e}");
            return 1;
        }
    };
    let mut hops = Vec::new();
    for i in 0..n {
        let link = ActLink {
            from: names[i].0.clone(),
            to: names[i + 1].0.clone(),
            granted: grants[i].clone(),
            exp,
            sig_ed25519: String::new(),
            sig_mldsa65: String::new(),
            sig_child_ed25519: String::new(),
            sig_child_mldsa65: String::new(),
            log_leaf: String::new(),
        };
        let Ok(msg) = chain::hop_signing_bytes(&link) else {
            eprintln!("chain-specs: hop {i} does not canonicalise");
            return 1;
        };
        let (Ok(f), Ok(t)) = (keys[i].sign(&msg), keys[i + 1].sign(&msg)) else {
            eprintln!("chain-specs: signing hop {i} failed");
            return 1;
        };
        hops.push(HopSpec {
            from: link.from,
            to: link.to,
            granted: link.granted,
            sig_from: Some(wire(&f.ed25519, &f.mldsa65)),
            sig_to: Some(wire(&t.ed25519, &t.mldsa65)),
        });
    }
    subj["hops"] = serde_json::to_value(hops).unwrap_or_default();
    written.push((format!("{:02}-{}.json", n + 1, names[n].1), subj));
    if let Err(e) = std::fs::create_dir_all(out) {
        eprintln!("{out}: {e}");
        return 1;
    }
    for (f, v) in &written {
        let path = Path::new(out).join(f);
        if let Err(e) = std::fs::write(&path, serde_json::to_string_pretty(v).unwrap_or_default()) {
            eprintln!("{}: {e}", path.display());
            return 1;
        }
        println!("{}", path.display());
    }
    0
}

fn print_help() {
    println!(
        r#"ainra — the reference AINRA command line (offline, persistent; no daemon required)

REGISTRAR LIFECYCLE (operate on a local data dir)
  init <dir> <id> [--seed N] [--capacity N]   create + persist a registrar
  accredit <dir>                              print the registrar's public keys (directory entry)
  issue <dir> --operator O --lineage L --version V [--tier L2] [--auth A2] [--cap C]* [--ceiling C]*
        [--audit-ref R --audit-expires T]     L3+ requires current tier-audit evidence (ADR-017)
  renew <dir> <sub> [--version V] [--now T] [--audit-ref R --audit-expires T] [--dry-run]
        ADR-017 reissue: fresh 366-day window, prev_leaf continuity, new status index; the old credential
        keeps verifying until its own exp (overlap), then fails closed. Run it at T−30 d before exp (the
        RENEWAL_LEAD default) — the lead is a deployment cadence, not a protocol rule; nothing here schedules.
  list <dir> [--now T]                        list credentials + live verdicts
  verify <dir> <sub> [--now T]                verify one credential (the REAL verifier)
  log-verify <dir> <sub> [--now T]            check ONLY logged-before-valid (RFC 6962 inclusion)
  revoke <dir> <sub> [--now T]                revoke → emit a signed, delegate-countersigned delta
  log-check <dir> [--withdraw] [--now T]      is every passport and link in the log known to the records, or withdrawn?
        Only reads. Exit 0 yes, 3 no, 2 could not check. --withdraw withdraws what it finds (stop the service first).
  present <dir> <sub>                         print the full presentation record (JSON)
  status <dir> [--now T]                      the signed Token Status List
  status-jwt <dir> [--now T]                  the same bits as an IETF statuslist+jwt (Ed25519), for standard libraries
  fresh-head <dir> [--now T]                  the 30-second delegate-signed fresh head
  deltas <dir> [--since S]                    the signed delta stream since head S
  export <dir> [--now T]                      full export (records + live verdicts) for the explorer

GATE (D-062 / D-068)
  verify-request --bundle B --directory D --roots R --request Q --audience A [--now T] [--freshness F2] [--currency]
        [--deny E]… [--max-directory-age S]   the gate's own policy (D-100): refuse a registrar, lineage or name, or a
        directory older than S seconds — only ever turns ALLOW into DENY denied_by_policy
        why did a gate refuse this request? The same check @ainra/edge makes: the directory must verify
        against both roots; the credential under the GATE's policy; then the RFC 9421 request signature.
        Q is {{method, authority, path, headers: [[name, value], …], body_b64u}}. Prints ALLOW or the reason.
  monitor --registrar URL --net URL|DIR [--roots PINNED] [--watch OPERATOR]… [--expect FILE] [--state FILE] [--json]
        PLAN-M53 step 11: watch a registrar's log. Checks the checkpoint under the directory's log key, that the log only
        grew since last seen, that every entry rebuilds the signed root (nothing hidden), and names every passport
        under a watched operator that is not on its list. Exit 0 nothing found, 3 an alarm, 2 could not check.
  witness-submit --registrar URL --witness URL --state FILE [--witness-vkey VKEY] [--log-vkey VKEY]
        have a public witness cosign a registrar's log (c2sp.org/tlog-witness, D-121): the registrar's checkpoint as a
        signed note, the consistency proof from the size the witness last cosigned, POST add-checkpoint; checks the
        cosignature under the witness's key and records it. Exit 0 cosigned, 3 refused (403 untrusted key, 422
        inconsistent log), 2 could not run.
  chain-specs --registrar ID --operator OP --exp T --party LINEAGE@VER… --grant CAPS… --subject LINEAGE@VER --out DIR
        D-113: the issue requests for a BOUND delegation chain, for a registrar reached over HTTP: each party gets a key
        of its own and a passport request with proof of possession; the subject's request carries every hop signed by
        both of its parties. The keys are written nowhere.
  link <dir> --passport P --key K --pop S --nbf T --exp T [--alg Ed25519|ES256K|ES256] [--scope C ...]
        AINRA Link (D-078): link a key an agent already uses (K, base64url) to passport P of this registrar: a
        32-byte Ed25519 key, with --alg ES256K a 33-byte compressed secp256k1 point (D-082), or with --alg ES256 a
        65-byte uncompressed P-256 point (D-108). S is the key's own 64-byte signature over the consent bytes
        (ES256K and ES256: r || s, low-S) — nobody can link a key they do not hold.
  link-revoke <dir> --thumbprint T --kind link|operator|compromise [--suspect-since T] [--now T]
  links <dir> [--now T]                        print the registrar's whole link index (what GET /links serves)
  verify-link --link L --directory D --roots R --key K [--now T] [--freshness F2] [--capability C]
        who stands behind key K, as a gate decides it: the directory against both roots, the status authenticated,
        then the link. L is the link as a gate receives it (an index entry + checkpoint + signed status list).
  ctl status --net URL|DIR [--roots PINNED] [--mirror URL|DIR]... [--state F] [--max-age S] [--fresh-max S]
        the control room, read-only (PLAN-M52): the directory against both roots, the epoch history, each registrar's
        log head and status sequence, mirrors byte for byte, and a memory of what was seen; exit 1 on any alarm
        (rollback, equivocation, a shrinking or forked log, a rewound status, a stale directory, a disagreeing mirror).
  ctl diff N M --net URL|DIR                   what changed in the directory between two published epochs
  ctl watch --net URL|DIR [--interval S]       status, every S seconds
  directory digest <directory.json>            which directory this is: epoch, issue time, signed-bytes SHA-256
  directory archive <directory.json> --roots R --into DIR
        keep a verified directory as DIR/epochs/<N>.json and in DIR/epochs.json; refuses an unsigned one, an epoch
        not newer than the last, and a second, different directory at an archived epoch.
  directory request TYPE --filed-at T --out F (--registrar DIR | --subject ID --filer NAME) [--leaf N [--head H [--status S [--status-was W]]]]
                    [--cert C] [--evidence E] [--test-root]
        file a directory change request (PLAN-M52 R0): ACCREDIT, WITHDRAW, DISTRUST_FROM_LEAF, REVOKE_DELEGATE,
        REGISTRAR_KEY_ROLL, ROOT_KEY_ROLL or BIND_CHAINS (D-113, with --leaf). --status pins the last honest status list
        of a registrar whose keys are stolen (D-130). With --registrar it is signed with that
        registrar's own keys.
  directory check-request R [--directory D --roots RT] [--accreditation A] | --list-checks
        refuse a request with a named reason (docs/ACCREDITATION-CHECKS.md is the --list-checks output).
  directory propose [--base D --roots RT] --request R… --issued-at T --out P
        draft an UNSIGNED epoch N+1 with its diff, the digest of every request and the SHA-256 of the signing bytes.
  directory check-proposal P [--base D --roots RT]   re-derive it from epoch N and the requests alone
  directory sign-request P                     the exact bytes the custodians sign (hex) and their SHA-256
  directory assemble P --sig-ed25519 B --sig-slh B --roots RT --out D
        put both root signatures on a proposal; refused unless each verifies over its signing bytes.
  directory publish D --roots RT --proposal P --transcript T [--transcript-sha256 F] --into DIR
        archive the next epoch and write DIR/directory.json, refused unless both roots signed it, it is the archive's
        last epoch + 1, it is the approved proposal and the transcript names it. No network.
  verify-decisions <log.jsonl> --gate-key K [--after SEQ:AT:DIGEST] [--head DIGEST]
                   [--receipt R --directory D --roots RT [--now SECS]]
        does a gate's decision log hold? (D-079) Checks every record's signature under the gate's Ed25519 key K
        (base64url), its sequence, its link to the one before and the clock. --after continues a segment from a
        record already checked. Records cut from the END show only against a head: --head compares the last record
        with a digest the gate published; --receipt checks a registrar's receipt for a logged head (D-081) against
        the accredited directory, then the log against it (`truncated`, `forked`). Prints HOLDS n or the first break.

REGISTRY
  seed [out-dir]                              build the fictional multi-registrar registry (+ self-check)
  reverify <registry.json>                    re-verify an export with the pure core verifier
  demo                                        one-process end-to-end lifecycle (zero setup)

Time is explicit (the core has no clock): pass --now <unix-seconds>; the default sits inside the demo window."#
    );
}

// ── AINRA Link at a local registrar, and as a gate checks it (D-078) ──────────────────────────────────────────────

fn cmd_link(a: &[String]) -> i32 {
    let usage =
        "usage: ainra link <dir> --passport P --key K --pop S --nbf T --exp T [--alg Ed25519|ES256K|ES256] [--scope C ...]\n       \
         [--issuer NAME]   an issuer link: the key signs tokens naming other agents, as this issuer (D-110)";
    let (Some(dir), Some(passport), Some(key), Some(pop), Some(nbf), Some(exp)) = (
        pos(a, 0),
        opt(a, "passport"),
        opt(a, "key"),
        opt(a, "pop"),
        opt(a, "nbf").and_then(|x| x.parse::<u64>().ok()),
        opt(a, "exp").and_then(|x| x.parse::<u64>().ok()),
    ) else {
        eprintln!("{usage}");
        return 2;
    };
    let mut rb = match load(dir) {
        Ok(rb) => rb,
        Err(c) => return c,
    };
    let spec = ainra_services::registrar::LinkSpec {
        passport: passport.to_string(),
        alg: opt(a, "alg").unwrap_or("Ed25519").to_string(),
        key: key.to_string(),
        pop: pop.to_string(),
        scope: opt_multi(a, "scope"),
        issuer: opt(a, "issuer").map(String::from),
        nbf,
        exp,
    };
    if let Err(c) = settle(&mut rb, dir, seed::VERIFY_NOW) {
        return c;
    }
    match rb.link(&spec) {
        Ok(rec) => {
            if let Err(e) = rb.save() {
                eprintln!("save failed: {e}\n  {MADE_AND_LOST}");
                return 1;
            }
            println!(
                "linked key {} to {} — log leaf {}",
                rec.thumbprint, rec.passport, rec.leaf_index
            );
            print_json(&rec);
            0
        }
        Err(e) => {
            eprintln!("link refused: {e}");
            1
        }
    }
}

fn cmd_link_revoke(a: &[String]) -> i32 {
    use ainra_services::registrar::RevocationKind;
    let usage = "usage: ainra link-revoke <dir> --thumbprint T --kind link|operator|compromise [--suspect-since T] [--now T]";
    let (Some(dir), Some(tp), Some(kind)) = (pos(a, 0), opt(a, "thumbprint"), opt(a, "kind"))
    else {
        eprintln!("{usage}");
        return 2;
    };
    let kind = match kind {
        "link" => RevocationKind::Link,
        "operator" => RevocationKind::Operator,
        "compromise" => RevocationKind::Compromise,
        _ => {
            eprintln!("--kind is link, operator or compromise");
            return 2;
        }
    };
    let suspect_since = match opt(a, "suspect-since").map(|x| x.parse::<u64>()) {
        None => None,
        Some(Ok(t)) => Some(t),
        Some(Err(_)) => {
            eprintln!("--suspect-since is unix seconds");
            return 2;
        }
    };
    let mut rb = match load(dir) {
        Ok(rb) => rb,
        Err(c) => return c,
    };
    if let Err(c) = settle(&mut rb, dir, now_or_default(a)) {
        return c;
    }
    match rb.revoke_link(tp, kind, suspect_since, now_or_default(a)) {
        Ok(rev) => {
            if let Err(e) = rb.save() {
                eprintln!("save failed: {e}\n  NOT withdrawn: the link is as valid as before. Make the disk writable and run this again.");
                return 1;
            }
            println!("revoked link {tp} — log leaf {}", rev.leaf_index);
            print_json(&rev);
            0
        }
        Err(e) => {
            eprintln!("revoke refused: {e}");
            1
        }
    }
}

fn cmd_links(a: &[String]) -> i32 {
    let Some(dir) = pos(a, 0) else {
        eprintln!("usage: ainra links <dir> [--now T]");
        return 2;
    };
    let rb = match load(dir) {
        Ok(rb) => rb,
        Err(c) => return c,
    };
    match rb.link_index(now_or_default(a)) {
        Some(idx) => {
            print_json(&idx);
            0
        }
        None => {
            eprintln!("could not build the index (an inclusion proof is missing)");
            1
        }
    }
}

fn cmd_verify_link(a: &[String]) -> i32 {
    let usage = "usage: ainra verify-link --link L --directory D --roots R --key K [--now T] [--freshness F2] [--capability C]\n       \
                 [--issuer NAME]   the key signed a token naming this issuer, not the request itself";
    let (Some(l), Some(d), Some(r), Some(key)) = (
        opt(a, "link"),
        opt(a, "directory"),
        opt(a, "roots"),
        opt(a, "key"),
    ) else {
        eprintln!("{usage}");
        return 2;
    };
    let read = |p: &str| std::fs::read_to_string(p).map_err(|e| format!("cannot read {p}: {e}"));
    let (link, directory, roots) = match (read(l), read(d), read(r)) {
        (Ok(l), Ok(d), Ok(r)) => (l, d, r),
        (l, d, r) => {
            for e in [l.err(), d.err(), r.err()].into_iter().flatten() {
                eprintln!("{e}");
            }
            return 1;
        }
    };
    let acc: serde_json::Value =
        serde_json::from_str(&ainra_adapter::accredit_json(&directory, &roots)).unwrap_or_default();
    if acc["ok"] != serde_json::json!(true) {
        println!("REFUSE — the directory does not verify against the roots");
        return 1;
    }
    let now = opt(a, "now")
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        });
    let out: serde_json::Value = serde_json::from_str(&ainra_adapter::link_check_json(
        &link,
        &acc["trust"].to_string(),
        key,
        now,
        opt(a, "freshness").unwrap_or("F2"),
        opt(a, "capability").unwrap_or(""),
        opt(a, "issuer"),
    ))
    .unwrap_or_default();
    if out["verdict"] == serde_json::json!("valid") {
        if let Some(iss) = out["issuer"].as_str() {
            // An issuer link answers for the issuer. It says nothing about the agent a token names.
            println!(
                "ACCEPT — issuer {} is answered for by operator {} under {} (registrar {})",
                shown(iss),
                shown(out["operator"].as_str().unwrap_or("?")),
                shown(out["passport"].as_str().unwrap_or("?")),
                shown(out["registrar"].as_str().unwrap_or("?"))
            );
            return 0;
        }
        println!(
            "ACCEPT — key acts for operator {} under {} (registrar {})",
            shown(out["operator"].as_str().unwrap_or("?")),
            shown(out["passport"].as_str().unwrap_or("?")),
            shown(out["registrar"].as_str().unwrap_or("?"))
        );
        0
    } else {
        println!(
            "REFUSE — {}",
            out["reason"].as_str().unwrap_or("schema_violation")
        );
        1
    }
}

// ── verify-decisions: does a gate's decision log hold? (D-079) ───────────────────────────────────────────────────

fn cmd_verify_decisions(a: &[String]) -> i32 {
    let usage = "usage: ainra verify-decisions <log.jsonl> --gate-key K [--after SEQ:AT:DIGEST] [--head DIGEST]\n       \
                 [--receipt receipt.json --directory directory.json --roots roots.json [--now SECS]]";
    let (Some(path), Some(key)) = (pos(a, 0), opt(a, "gate-key")) else {
        eprintln!("{usage}");
        return 2;
    };
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("cannot read {path}: {e}");
            return 1;
        }
    };
    // One record per line; a trailing newline is not a record.
    let lines: Vec<String> = text
        .lines()
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect();
    let anchor = match opt(a, "after") {
        None => None,
        Some(s) => {
            let p: Vec<&str> = s.splitn(3, ':').collect();
            match (
                p.first().and_then(|x| x.parse::<u64>().ok()),
                p.get(1).and_then(|x| x.parse::<u64>().ok()),
                p.get(2),
            ) {
                (Some(seq), Some(at), Some(d)) => {
                    Some(serde_json::json!({ "seq": seq, "at": at, "digest": d }))
                }
                _ => {
                    eprintln!("--after is SEQ:AT:DIGEST, the last record already checked");
                    return 2;
                }
            }
        }
    };
    // D-081: a registrar's receipt for a logged head — checked against the accredited directory, then the log
    // against the head it proves. This is what makes a cut tail visible.
    let receipt = match opt(a, "receipt") {
        None => None,
        Some(rp) => {
            let read = |f: &str| {
                std::fs::read_to_string(f)
                    .ok()
                    .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            };
            let (Some(rc), Some(dir), Some(roots)) = (
                read(rp),
                opt(a, "directory").and_then(read),
                opt(a, "roots").and_then(read),
            ) else {
                eprintln!("--receipt needs readable JSON for --receipt, --directory and --roots");
                return 2;
            };
            let now = opt(a, "now")
                .and_then(|n| n.parse::<u64>().ok())
                .unwrap_or_else(|| {
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0)
                });
            Some(serde_json::json!({ "receipt": rc, "directory": dir, "roots": roots, "now": now }))
        }
    };
    let r = match &receipt {
        None => ainra_adapter::decision_chain_result(key, &lines, anchor.as_ref()),
        Some(extra) => {
            let mut v = extra.clone();
            v["gate_key"] = serde_json::json!(key);
            v["lines"] = serde_json::json!(lines);
            v["anchor"] = anchor.clone().unwrap_or(serde_json::Value::Null);
            ainra_adapter::decision_vector_result(&v)
        }
    };
    if let Some(reason) = r.get("head").and_then(|h| h.as_str()) {
        println!("HEAD REFUSED: the receipt does not prove a logged head for this gate ({reason})");
        return 1;
    }
    if r["ok"] != serde_json::json!(true) {
        println!(
            "BREAKS at record {} (line {}): {}",
            r["index"],
            r["index"].as_u64().unwrap_or(0) + 1,
            r["problem"].as_str().unwrap_or("?")
        );
        return 1;
    }
    if let Some(head) = opt(a, "head") {
        let last = lines
            .last()
            .map(|l| ainra_core::b64::encode(&ainra_core::decision::line_digest(l.as_bytes())))
            .unwrap_or_default();
        if last != head {
            println!("BREAKS at the end: the last record is not the head the gate published (records were cut, or the head is newer)");
            return 1;
        }
    }
    println!(
        "HOLDS {} record(s){}",
        lines.len(),
        if receipt.is_some() {
            ", reaching the head the registrar logged"
        } else if opt(a, "head").is_some() {
            ", ending at the published head"
        } else {
            ""
        }
    );
    0
}

// ── verify-request: the gate's decision on one captured request (D-062, D-068) ────────────────────────────────────

/// Why did a gate refuse this request? Runs exactly what `@ainra/edge` runs — the directory against both roots,
/// the credential under the gate's policy, then the request signature — and prints the decision with its reason.
/// Single use cannot be judged from one request, so the nonce is printed for the operator to compare, not cached.
/// `--currency` checks it as a currency gate would (D-021): the fresh head is required, verified and bound to the
/// list. Seq replay cannot be judged from one request either — the gate's memory starts empty here.
/// What `ainra verify-request` is told of its gate: the clock if one was given, the freshness class, the deny entries
/// and the directory's greatest age.
type VerifyRequestSettings<'a> = (Option<u64>, &'a str, Vec<String>, Option<u64>);

/// The flags of `ainra verify-request` that take a value. `--currency` takes none.
const VERIFY_REQUEST_FLAGS: [&str; 9] = [
    "bundle",
    "directory",
    "roots",
    "request",
    "audience",
    "now",
    "freshness",
    "deny",
    "max-directory-age",
];

/// Can a deny entry name any passport at all, as `ainra_adapter::deny_matches` compares it: a registrar id, a lineage
/// or an exact name? Asked of the core's own grammar of names.
fn deny_entry_names_something(e: &str) -> bool {
    use ainra_core::AinraName;
    if !e.contains(':') {
        AinraName::parse(&format!("ainra:{e}:x:x@1")).is_ok()
    } else if e.contains('@') {
        AinraName::parse(e).is_ok()
    } else {
        e.starts_with("ainra:") && AinraName::parse(&format!("{e}@1")).is_ok()
    }
}

fn cmd_verify_request(a: &[String]) -> i32 {
    let usage = "usage: ainra verify-request --bundle B --directory D --roots R --request Q --audience A [--now T] [--freshness F2] [--currency] [--deny E]… [--max-directory-age S]";
    // Every flag is one this command knows, and each that takes a value has one. A flag it did not know used to be
    // passed over: `--max-directory-ag 3600` left the directory's age without a limit, and nobody was told.
    let mut i = 0;
    while i < a.len() {
        let name = a[i].strip_prefix("--").unwrap_or("");
        if name == "currency" {
            i += 1;
            continue;
        }
        if !VERIFY_REQUEST_FLAGS.contains(&name) {
            eprintln!(
                "ainra verify-request: {} is no flag it knows\n{usage}",
                shown(&a[i])
            );
            return 2;
        }
        if i + 1 >= a.len() {
            eprintln!("ainra verify-request: --{name} needs a value");
            return 2;
        }
        i += 2;
    }
    let (Some(b), Some(d), Some(r), Some(q), Some(aud)) = (
        opt(a, "bundle"),
        opt(a, "directory"),
        opt(a, "roots"),
        opt(a, "request"),
        opt(a, "audience"),
    ) else {
        eprintln!("{usage}");
        return 2;
    };
    // The gate's own settings, read once and before any file: a wrong one stops here with a sentence that names it.
    // `--max-directory-age 3600s` and `--now tomorrow` used to be read as if they had not been given.
    let settings = (|| -> Result<VerifyRequestSettings<'_>, String> {
        let whole = |flag: &str| match opt(a, flag) {
            None => Ok(None),
            Some(s) => s.parse::<u64>().map(Some).map_err(|_| {
                format!(
                    "--{flag} must be a whole number of seconds. \"{}\" was given.",
                    shown(s)
                )
            }),
        };
        let freshness = opt(a, "freshness").unwrap_or("F2");
        if !["F1", "F2", "F3"].contains(&freshness) {
            return Err(format!(
                "--freshness must be F1, F2 or F3. \"{}\" was given.",
                shown(freshness)
            ));
        }
        let deny: Vec<String> = a
            .windows(2)
            .filter(|w| w[0] == "--deny")
            .map(|w| w[1].clone())
            .collect();
        if let Some(e) = deny.iter().find(|e| !deny_entry_names_something(e)) {
            return Err(format!(
                "--deny \"{}\" can match no passport. An entry is a registrar id (registrar-07), a lineage \
                 (ainra:registrar-07:acme:billing) or an exact name (ainra:registrar-07:acme:billing@1.0.0), in lower case.",
                shown(e)
            ));
        }
        Ok((whole("now")?, freshness, deny, whole("max-directory-age")?))
    })();
    let (now_given, freshness, deny, max_directory_age_s) = match settings {
        Ok(s) => s,
        Err(why) => {
            eprintln!("ainra verify-request: {why}");
            return 2;
        }
    };
    let read = |p: &str| std::fs::read_to_string(p).map_err(|e| format!("cannot read {p}: {e}"));
    let (bundle, directory, roots, request) = match (read(b), read(d), read(r), read(q)) {
        (Ok(b), Ok(d), Ok(r), Ok(q)) => (b, d, r, q),
        (b, d, r, q) => {
            for e in [b.err(), d.err(), r.err(), q.err()].into_iter().flatten() {
                eprintln!("{e}");
            }
            return 1;
        }
    };
    // A bundle arriving in a header is base64url(JSON); accept that as well as raw JSON, as the gates do.
    let bundle = if bundle.trim_start().starts_with('{') {
        bundle
    } else {
        match ainra_core::b64::decode(bundle.trim())
            .ok()
            .and_then(|v| String::from_utf8(v).ok())
        {
            Some(s) => s,
            None => {
                eprintln!("the bundle is neither JSON nor base64url(JSON)");
                return 1;
            }
        }
    };
    let now = now_given.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    });
    let acc: serde_json::Value =
        serde_json::from_str(&ainra_adapter::accredit_json(&directory, &roots)).unwrap_or_default();
    if acc["ok"] != serde_json::json!(true) {
        println!(
            "DENY  the directory does not verify against the roots — a gate would refuse to start"
        );
        return 1;
    }
    let trust = acc["trust"].to_string();
    let decided = if a.iter().any(|x| x == "--currency") {
        ainra_adapter::gate_json_currency(&bundle, &trust, &request, now, aud, freshness, "{}")
    } else {
        ainra_adapter::gate_json(&bundle, &trust, &request, now, aud, freshness)
    };
    let mut out: serde_json::Value = serde_json::from_str(&decided).unwrap_or_default();
    // D-100: the gate's own policy judges the credential, whatever then happens to the request it came on
    let policy = ainra_adapter::GatePolicy {
        deny,
        max_directory_age_s,
    };
    let issued_at = serde_json::from_str::<serde_json::Value>(&directory)
        .ok()
        .and_then(|d| d["issued_at"].as_u64())
        .unwrap_or(0);
    if out["event"]["status"] == serde_json::json!("valid") {
        let sub = out["event"]["name"].as_str().unwrap_or("");
        let age = policy
            .max_directory_age_s
            .is_some_and(|m| now > issued_at.saturating_add(m));
        if age
            || policy
                .deny
                .iter()
                .any(|e| ainra_adapter::deny_matches(e, sub))
        {
            out["allow"] = serde_json::json!(false);
            out["reason"] = serde_json::json!("denied_by_policy");
            out["event"]["status"] = serde_json::json!("invalid");
            out["event"]["reason"] = serde_json::json!("denied_by_policy");
        }
    }
    // the name and the nonce are the presenter's own text: shown escaped (see `shown`)
    let name = shown(out["event"]["name"].as_str().unwrap_or("?"));
    if out["allow"] == serde_json::json!(true) {
        println!(
            "ALLOW {name} · nonce {} (single use is the gate's to enforce)",
            shown(out["nonce"].as_str().unwrap_or("?"))
        );
        println!("{out}");
        0
    } else {
        println!(
            "DENY  {} · credential {} ({})",
            out["reason"].as_str().unwrap_or("schema_violation"),
            out["event"]["status"].as_str().unwrap_or("unread"),
            name
        );
        println!("{out}");
        1
    }
}

#[cfg(test)]
mod tests {
    use super::shown;

    #[test]
    fn printable_ascii_is_shown_as_it_is() {
        let name = "ainra:registrar-07:acme-corp:invoicing@4.2.1";
        assert_eq!(shown(name), name);
    }

    #[test]
    fn nothing_a_presenter_writes_can_start_a_line_or_drive_the_terminal() {
        // a newline (a forged second line), ESC and the one-byte CSI (colours, cursor moves), DEL, a right-to-left
        // override (reorders what is read), and a character beyond the basic plane (two UTF-16 units)
        let hostile = "a\nALLOW b\u{1b}[31m\u{9b}31m\u{7f}\u{202e}\u{1F600}";
        let out = shown(hostile);
        assert!(out.chars().all(|c| (' '..='~').contains(&c)), "{out}");
        assert_eq!(
            out,
            "a\\u000aALLOW b\\u001b[31m\\u009b31m\\u007f\\u202e\\ud83d\\ude00"
        );
        assert_eq!(out.lines().count(), 1);
    }
}

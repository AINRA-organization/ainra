// SPDX-License-Identifier: Apache-2.0 OR MIT
//! D-151 at the command line: `ainra log-check` finds a passport that the log holds and the records do not, changes
//! nothing unless it is told to, and a command that could not save hands nothing out and leaves nothing open behind it.

use std::path::{Path, PathBuf};
use std::process::Command;

fn folder(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ainra-log-check-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// Exit code, and everything it said.
fn ainra(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ainra"))
        .args(args)
        .output()
        .expect("run ainra");
    let said = [out.stdout, out.stderr].concat();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&said).into_owned(),
    )
}

fn issue(dir: &Path, lineage: &str, version: &str) -> (i32, String) {
    let d = dir.to_str().unwrap();
    ainra(&[
        "issue",
        d,
        "--operator",
        "acme",
        "--lineage",
        lineage,
        "--version",
        version,
        "--tier",
        "L0",
    ])
}

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for f in std::fs::read_dir(from).unwrap() {
        let f = f.unwrap();
        std::fs::copy(f.path(), to.join(f.file_name())).unwrap();
    }
}

fn bytes_of(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut all: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|f| {
            let p = f.unwrap().path();
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            (name, std::fs::read(&p).unwrap())
        })
        .collect();
    all.sort();
    all
}

#[test]
fn a_passport_only_the_log_knows_is_found_and_the_next_command_withdraws_it() {
    let dir = folder("free");
    let d = dir.to_str().unwrap();
    assert_eq!(ainra(&["init", d, "registrar-07"]).0, 0);
    assert_eq!(issue(&dir, "bot", "1.0.0").0, 0);
    let (code, said) = ainra(&["log-check", d]);
    assert_eq!(code, 0, "{said}");
    // What it cannot answer it says, or OK would be read as "nothing was lost".
    assert!(said.contains("cannot see a withdrawal"), "{said}");

    // The disk refuses while 1.0.1 is made: a folder stands where the records are written.
    let records = dir.join("registrar.json");
    std::fs::create_dir(dir.join("registrar.json.new")).unwrap();
    let (code, said) = issue(&dir, "bot", "1.0.1");
    assert_eq!(code, 1, "{said}");
    assert!(
        said.contains("save failed") && !said.contains("issued ainra:"),
        "{said}"
    );
    std::fs::remove_dir(dir.join("registrar.json.new")).unwrap();
    assert!(records.is_file());

    let before = bytes_of(&dir);
    let (code, said) = ainra(&["log-check", d]);
    assert_eq!(code, 3, "{said}");
    assert!(said.contains("ainra:registrar-07:acme:bot@1.0.1"), "{said}");
    assert_eq!(
        bytes_of(&dir),
        before,
        "a check that only reads changed something"
    );

    let (code, said) = issue(&dir, "bot", "1.0.1");
    assert_eq!(code, 0, "{said}");
    assert!(
        said.contains("withdrawn: ainra:registrar-07:acme:bot@1.0.1"),
        "{said}"
    );
    assert!(
        said.contains("status idx 2"),
        "no index is given twice: {said}"
    );
    let (code, said) = ainra(&["log-check", d]);
    assert_eq!(code, 0, "{said}");
}

/// What the fault left behind in a registrar that went on: the forgotten passport's index belongs to somebody else.
#[test]
fn an_index_that_was_given_twice_needs_the_operators_word() {
    let (dir, twin) = (folder("hit"), folder("hit-twin"));
    let d = dir.to_str().unwrap();
    assert_eq!(ainra(&["init", d, "registrar-07"]).0, 0);
    assert_eq!(issue(&dir, "bot", "1.0.0").0, 0);
    copy(&dir, &twin);
    assert_eq!(issue(&dir, "bot", "1.0.1").0, 0);
    assert_eq!(issue(&twin, "stranger", "1.0.0").0, 0);
    // The log of both, with the records of the second.
    let last = std::fs::read_to_string(twin.join("entries.log")).unwrap();
    let mut log = std::fs::read_to_string(dir.join("entries.log")).unwrap();
    log.push_str(last.lines().last().unwrap());
    log.push('\n');
    std::fs::write(dir.join("entries.log"), log).unwrap();
    let text = std::fs::read_to_string(twin.join("registrar.json")).unwrap();
    let mut records: serde_json::Value = serde_json::from_str(&text).unwrap();
    for r in records["records"].as_array_mut().unwrap() {
        if r["lineage"] == "stranger" {
            r["leaf_index"] = serde_json::json!(2);
        }
    }
    std::fs::write(dir.join("registrar.json"), records.to_string()).unwrap();

    let (code, said) = issue(&dir, "third", "1.0.0");
    assert_eq!(code, 1, "it went on: {said}");
    assert!(
        said.contains("bot@1.0.1") && said.contains("stranger@1.0.0"),
        "{said}"
    );
    let (code, said) = ainra(&["log-check", d]);
    assert_eq!(code, 3, "{said}");
    assert!(said.contains("given out again"), "{said}");
    let (code, said) = ainra(&["log-check", d, "--withdraw"]);
    assert_eq!(code, 0, "{said}");
    assert_eq!(ainra(&["log-check", d]).0, 0);
    // Both are off, the known agent gets its next version, and the one that shared nothing is as it was.
    let v = |sub: &str| ainra(&["verify", d, sub]);
    assert_eq!(v("ainra:registrar-07:acme:stranger@1.0.0").0, 1);
    assert_eq!(v("ainra:registrar-07:acme:bot@1.0.0").0, 0);
    assert_eq!(issue(&dir, "third", "1.0.0").0, 0);
}

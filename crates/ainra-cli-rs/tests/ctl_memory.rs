// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `ainra ctl status` keeps a memory of what it saw, so that a record that goes backwards is found. Up to 0.11.2 it said
//! "Memory moved forward" also when nothing could be written, and took a memory it could not read for a first look
//! (D-151). Both end with exit code 2 now, "could not check".

use std::path::Path;
use std::process::Command;

/// The published record of the test network, as this repository keeps it, at the moment it was published.
fn status(memory: &Path) -> (i32, String) {
    let net = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../site/net");
    let index = std::fs::read(net.join("index.json")).unwrap();
    let index: serde_json::Value = serde_json::from_slice(&index).unwrap();
    let now = index["generated_window"]["verified_at"].as_u64().unwrap() + 60;
    let long = "99999999";
    let out = Command::new(env!("CARGO_BIN_EXE_ainra"))
        .args(["ctl", "status", "--net", net.to_str().unwrap()])
        .args(["--now", &now.to_string()])
        .args(["--max-age", long, "--fresh-max", long])
        .args(["--state", memory.to_str().unwrap()])
        .output()
        .expect("run ainra");
    let said = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    (out.status.code().unwrap_or(-1), said)
}

#[test]
fn a_memory_that_is_not_kept_is_not_called_kept() {
    let d = std::env::temp_dir().join(format!("ainra-ctl-memory-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();

    let kept = d.join("kept.json");
    let (code, said) = status(&kept);
    assert_eq!(code, 0, "{said}");
    assert!(
        kept.is_file() && said.contains("Memory moved forward"),
        "{said}"
    );

    // Nothing can be written in a folder that is no folder.
    std::fs::write(d.join("file"), b"").unwrap();
    let (code, said) = status(&d.join("file").join("memory.json"));
    assert_eq!(code, 2, "{said}");
    assert!(!said.contains("Memory moved forward"), "{said}");

    // It can be read and not written: a folder stands where the new file has to go.
    std::fs::create_dir(d.join("kept.json.new")).unwrap();
    let (code, said) = status(&kept);
    assert_eq!(code, 2, "{said}");
    assert!(said.contains("could NOT be written"), "{said}");

    // Half a file, as a stop inside the old way of writing left it.
    let half = d.join("half.json");
    let mut text = std::fs::read(&kept).unwrap();
    text.truncate(text.len() / 2);
    std::fs::write(&half, &text).unwrap();
    let (code, said) = status(&half);
    assert_eq!(code, 2, "{said}");
    assert_eq!(
        std::fs::read(&half).unwrap(),
        text,
        "the lost memory was written over"
    );
}

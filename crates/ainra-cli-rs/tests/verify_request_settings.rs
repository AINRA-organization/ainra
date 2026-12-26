// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `ainra verify-request` reads its flags once, before any file, and a wrong one stops the command with a sentence
//! that names it. A flag it did not know, a number that is none and a deny entry that can match nothing used to be
//! passed over: `--max-directory-age 3600s` left the directory's age without a limit, `--now tomorrow` read the
//! machine's clock, and `--deny REGISTRAR-07` denied nobody.

use std::process::Command;

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../packages/middleware/test/fixtures"
);

/// Runs the command on the fixture's passport and a request nobody signed, at the fixture's own time.
fn ask(more: &[&str]) -> (i32, String, String) {
    let dir = std::env::temp_dir().join(format!("ainra-verify-request-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let request = dir.join("request.json");
    std::fs::write(
        &request,
        r#"{"method":"GET","authority":"shop.example","path":"/","headers":[]}"#,
    )
    .unwrap();
    let clock: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{FIXTURES}/meta.json")).unwrap())
            .unwrap();
    let now = clock["now"].as_u64().unwrap().to_string();
    let mut args = vec![
        "verify-request".to_string(),
        "--bundle".into(),
        format!("{FIXTURES}/bundle-valid.json"),
        "--directory".into(),
        format!("{FIXTURES}/directory.json"),
        "--roots".into(),
        format!("{FIXTURES}/roots.json"),
        "--request".into(),
        request.display().to_string(),
        "--audience".into(),
        "https://shop.example".into(),
    ];
    if !more.contains(&"--now") {
        args.extend(["--now".to_string(), now]);
    }
    args.extend(more.iter().map(|s| s.to_string()));
    let out = Command::new(env!("CARGO_BIN_EXE_ainra"))
        .args(&args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn a_right_setting_decides_as_before() {
    // The fixture is a passport nobody signed this request with: the gate refuses it for that, and for nothing else.
    let (code, out, _) = ask(&[]);
    assert!(
        code == 1 && out.contains("presentation_unsigned"),
        "{code} {out}"
    );
    for entry in [
        "registrar-07",
        "ainra:registrar-07:acme:invoicing",
        "ainra:registrar-07:acme:invoicing@1.0.0",
    ] {
        let (code, out, _) = ask(&[
            "--deny",
            entry,
            "--freshness",
            "F2",
            "--max-directory-age",
            "999999999",
        ]);
        assert!(
            code == 1 && out.contains("denied_by_policy"),
            "{entry}: {code} {out}"
        );
    }
    let (code, out, _) = ask(&["--max-directory-age", "0"]);
    assert!(
        code == 1 && out.contains("denied_by_policy"),
        "{code} {out}"
    );
}

#[test]
fn a_wrong_setting_stops_the_command_and_is_named() {
    for (flags, says) in [
        (
            &["--max-directory-age", "3600s"][..],
            "--max-directory-age must be a whole number of seconds. \"3600s\" was given.",
        ),
        (
            &["--max-directory-age", "-1"],
            "--max-directory-age must be a whole number of seconds",
        ),
        (
            &["--now", "tomorrow"],
            "--now must be a whole number of seconds. \"tomorrow\" was given.",
        ),
        (
            &["--freshness", "f1"],
            "--freshness must be F1, F2 or F3. \"f1\" was given.",
        ),
        (
            &["--deny", "REGISTRAR-07"],
            "--deny \"REGISTRAR-07\" can match no passport.",
        ),
        (
            &["--deny", "ainra:registrar-07:acme"],
            "can match no passport",
        ),
        (&["--deny", "acme:invoicing"], "can match no passport"),
        (
            &["--deny", "did:ainra:registrar-07:acme:invoicing"],
            "can match no passport",
        ),
        (
            &["--deny", "ainra:registrar-07:acme:*"],
            "can match no passport",
        ),
        (
            &["--deny", "registrar-07", "--deny", ""],
            "can match no passport",
        ),
        (
            &["--max-directory-ag", "3600"],
            "--max-directory-ag is no flag it knows",
        ),
        (&["--strict"], "--strict is no flag it knows"),
        (&["later"], "later is no flag it knows"),
        (&["--deny"], "--deny needs a value"),
    ] {
        let (code, out, err) = ask(flags);
        assert!(
            code == 2 && err.contains(says) && out.is_empty(),
            "{flags:?}: exit {code}, said {err:?}, decided {out:?}"
        );
    }
}

// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `ainra verify` checks a trial registrar for the day it lives on, says so, and stops at a time that is none.
//!
//! WITNESS: without `--now`, and with `--now tomorrow`, the command printed `VALID` for that day in April and told
//! nobody which day it had asked about. Take the check out of `opt_u64` and this test goes red.

use std::process::Command;

fn ainra(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ainra"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn a_check_says_which_day_it_is_for_and_a_time_that_is_none_stops_it() {
    let dir = std::env::temp_dir().join(format!("ainra-trial-day-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let d = dir.to_str().unwrap();
    let sub = "ainra:registrar-07:acme:assistant@1.0.0";
    assert_eq!(ainra(&["init", d, "registrar-07"]).0, 0);
    let (code, _, err) = ainra(&[
        "issue",
        d,
        "--operator",
        "acme",
        "--lineage",
        "assistant",
        "--version",
        "1.0.0",
        "--tier",
        "L2",
        "--cap",
        "read:data",
    ]);
    assert_eq!(code, 0, "{err}");

    let (code, out, err) = ainra(&["verify", d, sub]);
    assert!(code == 0 && out.trim() == "VALID", "{code} {out}");
    assert!(
        err.contains("checked for 21 April 2026 (--now 1776729600)")
            && err.contains("not for today"),
        "{err}"
    );
    let (_, _, err) = ainra(&["list", d]);
    assert!(err.contains("not for today"), "{err}");

    // A time that is given is used, and nothing has to be said about it.
    let (code, out, err) = ainra(&["verify", d, sub, "--now", "1776729600"]);
    assert!(
        code == 0 && out.trim() == "VALID" && err.is_empty(),
        "{code} {out} {err}"
    );
    let (code, out, _) = ainra(&["verify", d, sub, "--now", "2092089600"]);
    assert!(code == 1 && out.contains("INVALID"), "{code} {out}");

    for (flags, says) in [
        (
            &["--now", "tomorrow"][..],
            "--now must be a whole number. \"tomorrow\" was given.",
        ),
        (&["--now", "-1"], "--now must be a whole number"),
        (&["--now", "1.5"], "--now must be a whole number"),
        (&["--now"], "--now needs a value, a whole number."),
    ] {
        let mut args = vec!["verify", d, sub];
        args.extend_from_slice(flags);
        let (code, out, err) = ainra(&args);
        assert!(
            code == 2 && out.is_empty() && err.contains(says),
            "{flags:?}: exit {code}, said {err:?}, decided {out:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

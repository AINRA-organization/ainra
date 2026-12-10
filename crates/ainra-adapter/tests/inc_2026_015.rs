// SPDX-License-Identifier: Apache-2.0 OR MIT
//! INC-2026-015 (RUSTSEC-2026-0650): before `serde_json` 1.0.157, a key named `$serde_json::private::RawValue` let
//! nested text slip past the parser's depth limit of 128 and overflow the stack while a `Value` was being built.
//! The trick needs `serde_json`'s `raw_value` feature, which this crate turns on, so every build that links it (the
//! gate, the WebAssembly builds, the services) parses a presented passport with that feature. A passport is parsed
//! into a `Value` before any check (`Passport::parse_checked`), so this input must come back as a refusal.
//!
//! The payload is the advisory's own. On 1.0.150 this test does not fail politely: the thread overflows its stack
//! and the test process aborts.

use ainra_core::passport::Passport;
use ainra_core::verdict::Reason;

/// The advisory's construction: `layers` RawValue envelopes, each wrapping 120 brackets around the last.
fn payload(layers: usize) -> String {
    let mut nested = "1".to_string();
    for _ in 0..layers {
        let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }
    nested
}

#[test]
fn a_raw_value_envelope_cannot_overflow_the_passport_parser() {
    let worker = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| Passport::parse_checked(payload(400).as_bytes()).err())
        .expect("spawn");
    assert_eq!(
        worker.join().expect("the parser crashed"),
        Some(Reason::SchemaViolation)
    );
}

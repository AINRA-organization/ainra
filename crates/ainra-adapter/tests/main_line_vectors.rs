// SPDX-License-Identifier: Apache-2.0 OR MIT
//! D-131, D-133 and D-145 on the 0.10 line: the core gives the answers of the main line. The questions are its gate
//! vectors g54 to g79, its decision vectors d33 to d35 and its link vectors l95 to l97. On this line they stand beside the
//! Python tests, and the published corpus is the one of 0.10.2, unchanged.
//!
//! WITNESS — could this fail? In 0.10.2 the core answered seven of them otherwise: it read an object written as a list
//! of its values and a name written as an object (g59 to g62), refused a bundle for what stands in the gate's own
//! members (g64) and every registrar for one unreadable status key (g68), and took a list cut before its end for whole
//! (g73). In 0.10.3 it answered nine otherwise: it took a passport, a link and a receipt from a log of any name (g75 to
//! g78, l95 to l97, d34 and d35).

use serde_json::{json, Value};

/// The vectors whose names start so, in order.
fn main_line(starts: &[&str]) -> Vec<Value> {
    let dir = format!(
        "{}/../../packages/sdk-py/tests/data",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{dir}: {e}"))
        .map(|f| f.unwrap().file_name().into_string().unwrap())
        .filter(|n| starts.iter().any(|s| n.starts_with(s)))
        .collect();
    names.sort();
    names
        .iter()
        .map(|n| {
            serde_json::from_str(&std::fs::read_to_string(format!("{dir}/{n}")).unwrap()).unwrap()
        })
        .collect()
}

#[test]
fn every_question_gets_the_answer_of_the_main_line() {
    let gate = main_line(&["g54", "g55", "g56", "g57", "g58", "g59", "g6", "g7"]);
    let decision = main_line(&["d3"]);
    let link = main_line(&["l9"]);
    assert_eq!((gate.len(), decision.len(), link.len()), (26, 3, 3));
    let wrong: Vec<String> = gate
        .iter()
        .map(|v| (v, ainra_adapter::gate_vector_result(v)))
        .chain(
            decision
                .iter()
                .map(|v| (v, ainra_adapter::decision_vector_result(v))),
        )
        .chain(
            link.iter()
                .map(|v| (v, ainra_adapter::link_vector_result(v))),
        )
        .filter(|(v, said)| *said != v["expect"])
        .map(|(v, said)| format!("{}: {said}", v["name"]))
        .collect();
    assert_eq!(wrong, Vec::<String>::new());
    // g47 pins a registrar's last honest status list (D-130). This line does not know the member, so the directory
    // accredits nobody, as in every release before.
    let pinned = &main_line(&["g47"])[0];
    assert!(pinned["directory"]["entries"][0]["distrust_status"].is_string());
    assert_eq!(
        ainra_adapter::gate_vector_result(pinned),
        json!({ "verdict": "no_gate" })
    );
}

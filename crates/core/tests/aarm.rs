//! `docs/aarm.md` (Phase C, C9) stays complete and honest: every AARM
//! requirement has a row with a status, and every test it cites exists.

use std::path::{Path, PathBuf};

const REQUIREMENTS: &[&str] = &[
    "R1",
    "R1.1",
    "R1.2",
    "R1.3",
    "R1.4",
    "R2",
    "R2.1",
    "R2.2",
    "R2.3",
    "R2.4",
    "R2.5",
    "R2.6–R2.7",
    "R3",
    "R3.1–R3.3",
    "R3.4",
    "R3.5",
    "R3.6",
    "R3.7",
    "R4",
    "R4.1–R4.4",
    "R4.5–R4.8",
    "R4.9",
    "R4.10–R4.11",
    "R4.12",
    "R5",
    "R5.1–R5.7",
    "R5.8–R5.11",
    "R6",
    "R6.1–R6.4",
    "R7",
    "R8",
    "R9",
];

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn rust_sources(dir: &Path, out: &mut String) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_sources(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push_str(&std::fs::read_to_string(&p).unwrap_or_default());
        }
    }
}

#[test]
fn every_requirement_has_a_row_and_every_cited_test_exists() {
    let doc = std::fs::read_to_string(repo().join("docs/aarm.md")).unwrap_or_default();
    assert!(doc.contains("not a conformance claim"));
    assert!(!doc.to_lowercase().contains("is aarm-compliant"));
    let mut sources = String::new();
    rust_sources(&repo().join("crates"), &mut sources);
    let rows: Vec<Vec<String>> = doc
        .lines()
        .filter(|l| l.starts_with("| R"))
        .map(|l| l.split('|').map(|c| c.trim().to_owned()).collect())
        .collect();
    for id in REQUIREMENTS {
        let row = rows
            .iter()
            .find(|r| r.get(1).map(String::as_str) == Some(*id))
            .unwrap_or_else(|| panic!("docs/aarm.md has no row for {id}"));
        let status = row.get(4).map(String::as_str).unwrap_or("");
        assert!(
            ["met", "partial", "not met", "n/a"].contains(&status),
            "{id}: status {status:?}"
        );
        let tests = row.get(6).cloned().unwrap_or_default();
        for name in tests.split('`').skip(1).step_by(2) {
            assert!(
                sources.contains(&format!("fn {name}(")),
                "{id}: no test named {name}"
            );
        }
        if status == "met" {
            assert!(!tests.is_empty(), "{id} is met but cites no test");
        }
    }
    assert_eq!(
        rows.len(),
        REQUIREMENTS.len(),
        "a row for each requirement, no more"
    );
}

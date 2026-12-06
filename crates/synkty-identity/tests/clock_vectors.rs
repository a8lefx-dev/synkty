//! The clock corpus, executed.
//!
//! `tests/vectors/clock/MANIFEST.tsv` is the contract: one row per case, with the bytes on disk
//! and the verdict it must produce. This test reads that file rather than hard-coding the cases,
//! so a vector that is added to the manifest without bytes — or bytes without a verdict — fails.
//!
//! The corpus bytes are the ones a careless or hostile peer would send, not the ones our encoder
//! emits: `clock-unsorted` and `clock-duplicate` cannot be produced by `VectorClock::encode`, which
//! re-validates. That is the point. A decoder tested only against its own encoder tests nothing.

use std::path::{Path, PathBuf};

use synkty_identity::clock::{ClockError, VectorClock};

fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/clock")
}

struct Row {
    id: String,
    file: String,
    verdict: String,
    rule: String,
}

fn manifest() -> Vec<Row> {
    let text = std::fs::read_to_string(vectors_dir().join("MANIFEST.tsv")).expect("MANIFEST.tsv");
    let mut rows = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(
            fields.len(),
            4,
            "manifest row needs 4 tab-separated fields: {line}"
        );
        rows.push(Row {
            id: fields[0].to_string(),
            file: fields[1].to_string(),
            verdict: fields[2].to_string(),
            rule: fields[3].to_string(),
        });
    }
    rows
}

fn variant(err: &ClockError) -> &'static str {
    match err {
        ClockError::TooManyEntries(_) => "TooManyEntries",
        ClockError::Duplicate { .. } => "Duplicate",
        ClockError::Unsorted { .. } => "Unsorted",
        ClockError::EpochZero { .. } => "EpochZero",
        ClockError::ZeroDevice { .. } => "ZeroDevice",
        ClockError::Encode(_) => "Encode",
        ClockError::Decode(_) => "Decode",
    }
}

#[test]
fn every_manifest_row_produces_its_declared_verdict() {
    let rows = manifest();
    assert!(!rows.is_empty(), "the clock corpus cannot be empty");

    for row in &rows {
        let bytes = std::fs::read(vectors_dir().join(&row.file))
            .unwrap_or_else(|e| panic!("{}: cannot read {}: {e}", row.id, row.file));

        match row.verdict.as_str() {
            "accept" => {
                let clock = VectorClock::decode(&bytes)
                    .unwrap_or_else(|e| panic!("{}: expected accept, got {e}", row.id));
                // An accepted clock must re-encode to the same bytes: canonical means one encoding.
                assert_eq!(
                    clock.encode().expect("an accepted clock encodes"),
                    bytes,
                    "{}: accepted bytes are not the canonical encoding",
                    row.id
                );
            }
            other => {
                let want = other
                    .strip_prefix("refuse:")
                    .unwrap_or_else(|| panic!("{}: unknown verdict {other}", row.id));
                let err = VectorClock::decode(&bytes)
                    .err()
                    .unwrap_or_else(|| panic!("{}: expected {want}, but it was accepted", row.id));
                assert_eq!(variant(&err), want, "{}: wrong refusal — {err}", row.id);
            }
        }
    }
}

#[test]
fn the_two_named_clock_vectors_are_present() {
    // The checklist names these two ids; a rename would otherwise go unnoticed.
    let ids: Vec<String> = manifest().into_iter().map(|r| r.id).collect();
    for id in ["clock-unsorted", "clock-duplicate"] {
        assert!(ids.iter().any(|i| i == id), "manifest is missing {id}");
    }
}

#[test]
fn no_manifest_row_is_silently_an_acceptance_of_garbage() {
    // Guard against a manifest that drifts to all-refuse: at least one row must be an accept, or
    // the suite would pass with a decoder that rejects everything.
    let rows = manifest();
    let accepts = rows.iter().filter(|r| r.verdict == "accept").count();
    assert!(accepts >= 1, "the corpus has no accept case");
    for row in &rows {
        assert!(
            !row.rule.trim().is_empty(),
            "{}: row has no stated rule",
            row.id
        );
    }
}

//! The malformed corpus, executed.
//!
//! `tests/vectors/malformed/MANIFEST.tsv` is the contract: one row per case, naming the decoder,
//! the bytes on disk, and the error that must come out. This test reads that file rather than
//! hard-coding the cases, so a fixture added without a row — or a row added without bytes — fails
//! rather than being quietly skipped.
//!
//! These bytes are ones a careless or hostile peer could send. None of them can be produced by our
//! own encoder, which is the point: a decoder tested only against its own encoder tests nothing
//! about the wire.
//!
//! `expected` is the **prefix** of the error's `Debug` rendering. A prefix because the tail can be
//! a dependency's wording (`postcard`'s `Decode("Hit the end of buffer…")`), which may change on an
//! upgrade; the variant and the values this repository chose are ours and must not drift.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use synkty_identity::clock::VectorClock;
use synkty_identity::revocation::SignedRevocationRecord;
use synkty_identity::{DeviceId, EncryptionKey, SignedGrant, SignedRecord, SignedRevocations};

/// The checklist item says 47. The manifest is the record; this keeps a silent shrink visible.
const CORPUS_SIZE: usize = 47;

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/malformed")
}

struct Row {
    id: String,
    target: String,
    expected: String,
    file: String,
}

fn manifest() -> Vec<Row> {
    let text = std::fs::read_to_string(corpus_dir().join("MANIFEST.tsv"))
        .expect("MANIFEST.tsv is present");
    let mut rows = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(
            fields.len(),
            4,
            "manifest row needs 4 tab-separated fields, got {}: {line}",
            fields.len()
        );
        rows.push(Row {
            id: fields[0].to_string(),
            target: fields[1].to_string(),
            expected: fields[2].to_string(),
            file: fields[3].to_string(),
        });
    }
    rows
}

/// Decode with the decoder the row names, and render whatever it refused with.
fn decode(target: &str, bytes: &[u8]) -> Result<String, String> {
    // Every arm returns Err's Debug rendering; an Ok here is the failure the test is looking for,
    // so it is reported as a distinct string rather than panicking inside the match.
    match target {
        "device-record" => match SignedRecord::decode(bytes) {
            Ok(_) => Err("ACCEPTED".to_string()),
            Err(e) => Ok(format!("{e:?}")),
        },
        "grant" => match SignedGrant::decode(bytes) {
            Ok(_) => Err("ACCEPTED".to_string()),
            Err(e) => Ok(format!("{e:?}")),
        },
        "revocation-list" => match SignedRevocations::decode(bytes) {
            Ok(_) => Err("ACCEPTED".to_string()),
            Err(e) => Ok(format!("{e:?}")),
        },
        "revocation-record" => match SignedRevocationRecord::decode(bytes) {
            Ok(_) => Err("ACCEPTED".to_string()),
            Err(e) => Ok(format!("{e:?}")),
        },
        "clock" => match VectorClock::decode(bytes) {
            Ok(_) => Err("ACCEPTED".to_string()),
            Err(e) => Ok(format!("{e:?}")),
        },
        "encryption-key" => match EncryptionKey::decode(bytes) {
            Ok(_) => Err("ACCEPTED".to_string()),
            Err(e) => Ok(format!("{e:?}")),
        },
        "device-id" => {
            let text = match std::str::from_utf8(bytes) {
                Ok(text) => text,
                Err(_) => return Ok("not utf-8".to_string()),
            };
            match DeviceId::parse(text) {
                Ok(_) => Err("ACCEPTED".to_string()),
                Err(e) => Ok(format!("{e:?}")),
            }
        }
        other => panic!("manifest names an unknown decoder: {other}"),
    }
}

#[test]
fn every_malformed_case_is_refused_by_name() {
    let rows = manifest();
    assert_eq!(
        rows.len(),
        CORPUS_SIZE,
        "the corpus is {CORPUS_SIZE} cases; the manifest has {}",
        rows.len()
    );

    let mut seen_ids = BTreeSet::new();
    let mut seen_files = BTreeSet::new();
    let mut failures = Vec::new();

    for row in &rows {
        assert!(
            !row.expected.is_empty(),
            "{} names no expected error",
            row.id
        );
        assert!(seen_ids.insert(row.id.clone()), "duplicate id {}", row.id);
        assert!(
            seen_files.insert(row.file.clone()),
            "duplicate file {}",
            row.file
        );

        let path = corpus_dir().join(&row.file);
        let bytes = std::fs::read(&path)
            .unwrap_or_else(|e| panic!("{}: cannot read {}: {e}", row.id, path.display()));

        match decode(&row.target, &bytes) {
            // ACCEPTED is not a Debug rendering, so it can never satisfy an expected prefix.
            Err(accepted) => failures.push(format!(
                "{} ({}, {} bytes): {accepted} — the corpus case decoded successfully",
                row.id,
                row.target,
                bytes.len()
            )),
            Ok(debug) => {
                if !debug.starts_with(&row.expected) {
                    failures.push(format!(
                        "{} ({}): expected an error starting `{}`, got `{debug}`",
                        row.id, row.target, row.expected
                    ));
                }
            }
        }
    }

    assert!(
        failures.is_empty(),
        "corpus failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn the_manifest_and_the_bytes_agree_on_what_exists() {
    // A fixture with no row is dead weight a later reader cannot understand; a row with no fixture
    // is a claim about a test that does not run. Both are caught here rather than by eye.
    let rows = manifest();
    let listed: BTreeSet<String> = rows.iter().map(|r| r.file.clone()).collect();

    let mut on_disk = BTreeSet::new();
    for entry in std::fs::read_dir(corpus_dir()).expect("corpus dir") {
        let entry = entry.expect("dir entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".bin") {
            on_disk.insert(name);
        }
    }

    let orphans: Vec<&String> = on_disk.difference(&listed).collect();
    let missing: Vec<&String> = listed.difference(&on_disk).collect();
    assert!(
        orphans.is_empty(),
        "fixtures with no manifest row: {orphans:?}"
    );
    assert!(
        missing.is_empty(),
        "manifest rows with no fixture: {missing:?}"
    );
}

#[test]
fn every_decoder_the_manifest_names_is_a_decoder_this_test_has() {
    // `decode` panics on an unknown target, which tells you nothing until that row runs. Enumerate
    // the targets up front so a typo fails here, with the whole list in the message.
    let mut targets: Vec<String> = manifest().into_iter().map(|r| r.target).collect();
    targets.sort();
    targets.dedup();
    for target in &targets {
        assert!(
            [
                "device-record",
                "grant",
                "revocation-list",
                "revocation-record",
                "clock",
                "encryption-key",
                "device-id",
            ]
            .contains(&target.as_str()),
            "manifest uses decoder `{target}`, which this test does not implement"
        );
    }
}

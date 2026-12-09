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
//! `expected` records the **whole** `Debug` rendering, as evidence of what this implementation does.
//! What the test asserts is `class` — a named rule — because a dependency's message text may change
//! on an upgrade and because a prefix is weaker than it looks: `Path(` matches `Path(DotDotSegment)`
//! and `Path(DriveLetter)` alike, and `Decode(` matches every truncation, bad varint and stray byte.
//!
//! A class of `ACCEPTED` is the other half of the corpus: bytes that are valid and must decode. With
//! no such row, a decoder that refused everything satisfied every rule here — which is exactly what
//! one of these fixtures caught when it was added (see `conformance/FREEZE.md`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use synkty_identity::corpus::{decode, Corpus, Verdict, CORPUS_SIZE, TARGETS};

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/malformed")
}

/// The variant name at the head of a `Debug` rendering: `NameLength(0)` -> `NameLength`,
/// `KindMismatch { .. }` -> `KindMismatch`, `Checksum` -> `Checksum`.
fn variant(debug: &str) -> &str {
    debug.split(['(', ' ', '{']).next().unwrap_or("")
}

/// For the path rules the crate reports `Path(<reason>)`; the reason is the rule, so compare it.
fn path_reason(debug: &str) -> Option<&str> {
    let inner = debug.strip_prefix("Path(")?.strip_suffix(')')?;
    Some(inner.split(['(', ' ']).next().unwrap_or(inner))
}

/// Does this refusal satisfy the rule the row names? Deliberately narrower than a prefix: several
/// classes share one variant, and a rule that only checks the variant would let the wrong reason
/// pass.
fn class_accepts(class: &str, debug: &str) -> bool {
    match class {
        // One end-of-buffer answer in this crate, two rules on the wire: nothing to read yet, and a
        // field that promised more bytes than followed.
        "Header" | "Truncated" => debug.starts_with("Decode("),
        "Version" => matches!(variant(debug), "EnvelopeVersion" | "RevocationVersion"),
        "Kind" => variant(debug) == "KindMismatch",
        "Suite" => variant(debug) == "Suite",
        "Trailing" => matches!(variant(debug), "TrailingBytes" | "PayloadTrailing"),
        "NameEmpty" | "NameTooLong" => variant(debug) == "NameLength",
        "NameControl" => variant(debug) == "NameControl",
        "X25519Zero" => variant(debug) == "BadEncryptionKey",
        "EpochZero" => variant(debug) == "EpochZero",
        "Ops" => variant(debug) == "OpsUnknown",
        "PathDotDot" => path_reason(debug) == Some("DotDotSegment"),
        "PathAbsolute" => path_reason(debug) == Some("LeadingSeparator"),
        "PathTrailingSlash" => path_reason(debug) == Some("TrailingSeparator"),
        "PathEmptySegment" => path_reason(debug) == Some("EmptySegment"),
        "PathNotNfc" => path_reason(debug) == Some("NotNfc"),
        "PathControl" => path_reason(debug) == Some("Control"),
        "PathBackslash" => path_reason(debug) == Some("Backslash"),
        "PathDriveLetter" => path_reason(debug) == Some("DriveLetter"),
        "PathComponentTooLong" => path_reason(debug) == Some("ComponentTooLong"),
        "RevocationsUnsorted" | "RevocationsDuplicate" => {
            variant(debug) == "RevocationsNotCanonical"
        }
        "SerialZero" => variant(debug) == "RevocationSerialZero",
        "TargetZero" => variant(debug) == "RevocationTargetZero",
        "Reason" => variant(debug) == "RevocationReason",
        "KeyLength" => variant(debug) == "EncryptionKeyLength",
        "IdLength" => variant(debug) == "Length",
        "IdSymbol" => variant(debug) == "Symbol",
        "IdCheck" => variant(debug) == "Checksum",
        "ZeroDevice" => variant(debug) == "ZeroDevice",
        // The clock lives in log-format.md and reports a trailing byte as its own `Decode`, not as
        // the envelope's `TrailingBytes`; the rule is the same, the vocabulary is not.
        "ClockTrailing" => debug.starts_with("Decode("),
        "Duplicate" => variant(debug) == "Duplicate",
        "Unsorted" => variant(debug) == "Unsorted",
        other => panic!("manifest names a class this test does not know: {other}"),
    }
}

fn load() -> Corpus {
    Corpus::load(corpus_dir()).expect("the corpus loads")
}

#[test]
fn every_malformed_case_is_refused_by_name() {
    let corpus = load();
    let rows = corpus.rows();
    assert_eq!(
        rows.len(),
        CORPUS_SIZE,
        "the corpus is {CORPUS_SIZE} cases; the manifest has {}",
        rows.len()
    );

    let mut seen_ids = BTreeSet::new();
    let mut seen_files = BTreeSet::new();
    let mut failures = Vec::new();

    for row in rows {
        assert!(
            !row.expected.is_empty(),
            "{} names no expected error",
            row.id
        );
        assert!(!row.class.is_empty(), "{} names no class", row.id);
        assert!(seen_ids.insert(row.id.clone()), "duplicate id {}", row.id);
        assert!(
            seen_files.insert(row.file.clone()),
            "duplicate file {}",
            row.file
        );

        let path = corpus_dir().join(&row.file);
        let bytes = std::fs::read(&path)
            .unwrap_or_else(|e| panic!("{}: cannot read {}: {e}", row.id, path.display()));

        match (decode(&row.target, &bytes), row.is_accepted()) {
            // A valid row that refused: over-rejection, which no refusal-only corpus can see.
            (Verdict::Refused(debug), true) => failures.push(format!(
                "{} ({}, {} bytes): valid bytes refused with `{debug}`",
                row.id,
                row.target,
                bytes.len()
            )),
            // A malformed row that decoded: a hole in the decoder.
            (Verdict::Accepted, false) => failures.push(format!(
                "{} ({}, {} bytes): the corpus case decoded successfully",
                row.id,
                row.target,
                bytes.len()
            )),
            (Verdict::Accepted, true) => {}
            // A malformed row that refused for the wrong reason is not a pass: the class is the rule.
            (Verdict::Refused(debug), false) => {
                if !class_accepts(&row.class, &debug) {
                    failures.push(format!(
                        "{} ({}): expected the rule `{}`, got `{debug}`",
                        row.id, row.target, row.class
                    ));
                }
            }
            (Verdict::UnknownDecoder(target), _) => failures.push(format!(
                "{}: the manifest names decoder `{target}`, which this crate does not have",
                row.id
            )),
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
    let corpus = load();
    let rows = corpus.rows();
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
fn every_decoder_the_manifest_names_is_a_decoder_this_crate_has() {
    // An unknown target is reported per row by `Corpus::run`, but that tells you nothing until that
    // row runs. Enumerate the targets up front so a typo fails here, with the whole list in the
    // message.
    let corpus = load();
    let mut targets: Vec<&str> = corpus.rows().iter().map(|r| r.target.as_str()).collect();
    targets.sort_unstable();
    targets.dedup();
    for target in &targets {
        assert!(
            TARGETS.contains(target),
            "manifest uses decoder `{target}`, which this crate does not have (known: {})",
            TARGETS.join(", ")
        );
    }
}

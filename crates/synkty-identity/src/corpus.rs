//! The malformed corpus, as data rather than as a test-only convention.
//!
//! `tests/vectors/malformed/MANIFEST.tsv` is the contract: one row per case, naming the decoder, the
//! bytes on disk and what must come out. The integration test asserts the *class* of each refusal,
//! because a variant name alone is weaker than it looks; `synkty identity vectors --check` only
//! needs the verdict. Both read this loader, so a row cannot mean one thing to the test and another
//! to the command that reports on it.

use std::path::{Path, PathBuf};

use crate::clock::VectorClock;
use crate::revocation::SignedRevocationRecord;
use crate::{DeviceId, EncryptionKey, SignedGrant, SignedRecord, SignedRevocations};

/// 47 cases that must be refused and 7 that must be accepted. The manifest is the record; this
/// constant keeps a silent shrink visible to whoever reads it next.
pub const CORPUS_SIZE: usize = 54;

/// One line of `MANIFEST.tsv`.
#[derive(Debug, Clone)]
pub struct Row {
    pub id: String,
    pub target: String,
    pub expected: String,
    pub class: String,
    pub file: String,
}

impl Row {
    /// The other half of a refusal corpus: bytes that are valid and must decode. Without such a
    /// row, a decoder that refused everything satisfies every rule.
    pub fn is_accepted(&self) -> bool {
        self.class == "ACCEPTED"
    }
}

/// The loaded corpus. Holds its directory so a row's `file` is always resolved against the manifest
/// it came from, never against the caller's working directory.
pub struct Corpus {
    dir: PathBuf,
    rows: Vec<Row>,
}

/// What running the corpus produced.
#[derive(Debug, Default)]
pub struct Report {
    pub valid: usize,
    pub malformed: usize,
    pub failures: Vec<String>,
}

/// What a decoder did with a set of bytes.
#[derive(Debug)]
pub enum Verdict {
    /// The bytes decoded.
    Accepted,
    /// The bytes were refused; the string is the `Debug` rendering of the refusal, kept as evidence.
    Refused(String),
    /// The manifest named a decoder this build does not have. Never silently a refusal: a typo must
    /// not be able to satisfy a malformed row's `Refused` expectation.
    UnknownDecoder(String),
}

impl Corpus {
    /// Read `MANIFEST.tsv` from `dir`. Field count is checked here rather than at the first row that
    /// happens to need the missing field.
    pub fn load(dir: impl Into<PathBuf>) -> Result<Self, String> {
        let dir = dir.into();
        let path = dir.join("MANIFEST.tsv");
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let mut rows = Vec::new();
        for (index, line) in text.lines().enumerate() {
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            if fields.len() != 5 {
                return Err(format!(
                    "{}:{}: a manifest row needs 5 tab-separated fields (id, target, expected, class, file), got {}",
                    path.display(),
                    index + 1,
                    fields.len()
                ));
            }
            rows.push(Row {
                id: fields[0].to_string(),
                target: fields[1].to_string(),
                expected: fields[2].to_string(),
                class: fields[3].to_string(),
                file: fields[4].to_string(),
            });
        }
        Ok(Self { dir, rows })
    }

    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Run every row and count. A row that decodes when it should have been refused — or is refused
    /// when it should have decoded — is a failure with the bytes' own length in the message, because
    /// the length is usually the first thing worth knowing.
    pub fn run(&self) -> Report {
        let mut report = Report::default();
        for row in &self.rows {
            let path = self.dir.join(&row.file);
            let bytes = match std::fs::read(&path) {
                Ok(bytes) => bytes,
                Err(e) => {
                    report.failures.push(format!(
                        "{}: cannot read {}: {e}",
                        row.id,
                        path.display()
                    ));
                    continue;
                }
            };
            match (decode(&row.target, &bytes), row.is_accepted()) {
                (Verdict::Accepted, true) => report.valid += 1,
                (Verdict::Refused(_), false) => report.malformed += 1,
                (Verdict::Accepted, false) => report.failures.push(format!(
                    "{} ({}, {} bytes): a malformed case decoded",
                    row.id,
                    row.target,
                    bytes.len()
                )),
                (Verdict::Refused(why), true) => report.failures.push(format!(
                    "{} ({}, {} bytes): valid bytes refused with `{why}`",
                    row.id,
                    row.target,
                    bytes.len()
                )),
                (Verdict::UnknownDecoder(target), _) => report.failures.push(format!(
                    "{}: the manifest names decoder `{target}`, which this build does not have (known: {})",
                    row.id,
                    TARGETS.join(", ")
                )),
            }
        }
        report
    }
}

/// Decode with the decoder the row names.
pub fn decode(target: &str, bytes: &[u8]) -> Verdict {
    match target {
        "device-record" => match SignedRecord::decode(bytes) {
            Ok(_) => Verdict::Accepted,
            Err(e) => Verdict::Refused(format!("{e:?}")),
        },
        "grant" => match SignedGrant::decode(bytes) {
            Ok(_) => Verdict::Accepted,
            Err(e) => Verdict::Refused(format!("{e:?}")),
        },
        "revocation-list" => match SignedRevocations::decode(bytes) {
            Ok(_) => Verdict::Accepted,
            Err(e) => Verdict::Refused(format!("{e:?}")),
        },
        "revocation-record" => match SignedRevocationRecord::decode(bytes) {
            Ok(_) => Verdict::Accepted,
            Err(e) => Verdict::Refused(format!("{e:?}")),
        },
        "clock" => match VectorClock::decode(bytes) {
            Ok(_) => Verdict::Accepted,
            Err(e) => Verdict::Refused(format!("{e:?}")),
        },
        "encryption-key" => match EncryptionKey::decode(bytes) {
            Ok(_) => Verdict::Accepted,
            Err(e) => Verdict::Refused(format!("{e:?}")),
        },
        "device-id" => {
            let text = match std::str::from_utf8(bytes) {
                Ok(text) => text,
                Err(_) => return Verdict::Refused("not utf-8".to_string()),
            };
            match DeviceId::parse(text) {
                Ok(_) => Verdict::Accepted,
                Err(e) => Verdict::Refused(format!("{e:?}")),
            }
        }
        other => Verdict::UnknownDecoder(other.to_string()),
    }
}

/// The decoders a manifest row may name. A typo fails here, with the whole list in the message,
/// rather than silently becoming a refusal that happens to match a `Refused` expectation.
pub const TARGETS: [&str; 7] = [
    "device-record",
    "grant",
    "revocation-list",
    "revocation-record",
    "clock",
    "encryption-key",
    "device-id",
];

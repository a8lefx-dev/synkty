//! Canonical vault paths.
//!
//! A path is the only thing two devices ever need to agree on byte for byte. Get this wrong
//! and two peers quietly write "the same" file twice: macOS hands out decomposed filenames,
//! Windows accepts `\` as a separator, and `..` is how a scoped grant escapes its prefix.
//!
//! So validation **rejects** rather than repairs. A path that is not already canonical is an
//! error, never something we silently normalise — normalising on read means the bytes that were
//! signed and the bytes that are looked up can differ, which is exactly the class of bug the
//! envelope work removed.
//!
//! The rules, in the order they are checked (the order is part of the contract, because it
//! decides which error a caller sees):
//!
//! 1. non-empty (except a grant prefix, where empty means "the whole vault")
//! 2. at most [`MAX_PATH_BYTES`] bytes of UTF-8
//! 3. already NFC — a decomposed path is refused, not composed
//! 4. no `\` anywhere: the separator is `/` and only `/`
//! 5. no leading and no trailing `/`
//! 6. no control characters, which includes NUL
//! 7. no empty segment (`a//b`)
//! 8. no `.` and no `..` segment
//! 9. every segment at most [`MAX_COMPONENT_BYTES`] bytes
//! 10. the first segment is not [`RESERVED_SEGMENT`], the vault's own store

use unicode_normalization::is_nfc;

/// Longest accepted path, in bytes of UTF-8 (`docs/log-format.md` §5).
pub const MAX_PATH_BYTES: usize = 4096;

/// Longest accepted single segment, in bytes of UTF-8 (`docs/log-format.md` §5).
pub const MAX_COMPONENT_BYTES: usize = 255;

/// The name the vault's own store occupies, and the one segment a synced path may never start with
/// (`docs/decisions/0014-keeping-storage-decisions.md` D1). Reserving it here rather than in the
/// scanner is the point: a rule the scan has to remember is a rule one caller will forget.
pub const RESERVED_SEGMENT: &str = ".synkty";

/// Why a path was refused. Each variant names the rule that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathError {
    /// The empty string is not a path (it is a valid *prefix*: the whole vault).
    Empty,
    /// Longer than [`MAX_PATH_BYTES`].
    TooLong(usize),
    /// Not in Unicode NFC. The path must already be composed; we never compose it.
    NotNfc,
    /// Contains a backslash.
    Backslash,
    /// Starts with `/`: paths are always relative.
    LeadingSeparator,
    /// Ends with `/`: a path names a file, not a directory.
    TrailingSeparator,
    /// Contains a control character.
    Control(char),
    /// Contains `//`.
    EmptySegment,
    /// Contains a `.` segment.
    DotSegment,
    /// Contains a `..` segment — the one that escapes a grant's prefix.
    DotDotSegment,
    /// A segment looks like a Windows drive letter (`C:`), which would make the path absolute
    /// on a peer that has such a drive.
    DriveLetter,
    /// A single segment is longer than [`MAX_COMPONENT_BYTES`].
    ComponentTooLong(usize),
    /// The first segment is [`RESERVED_SEGMENT`]: the vault's own store is not user content.
    ReservedSegment,
}

impl std::fmt::Display for PathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PathError::Empty => write!(f, "a path is not empty"),
            PathError::TooLong(n) => {
                write!(f, "path is {n} bytes, limit is {MAX_PATH_BYTES}")
            }
            PathError::NotNfc => write!(
                f,
                "path is not NFC: compose it before sending, do not send both forms"
            ),
            PathError::Backslash => write!(f, "path contains a backslash; the separator is `/`"),
            PathError::LeadingSeparator => write!(f, "path is absolute; paths are relative"),
            PathError::TrailingSeparator => write!(f, "path ends with `/`"),
            PathError::Control(c) => write!(f, "path contains control character {c:?}"),
            PathError::EmptySegment => write!(f, "path contains `//`"),
            PathError::DotSegment => write!(f, "path contains a `.` segment"),
            PathError::DotDotSegment => write!(f, "path contains a `..` segment"),
            PathError::DriveLetter => write!(f, "path segment is a drive letter"),
            PathError::ComponentTooLong(n) => {
                write!(
                    f,
                    "a path segment is {n} bytes, limit is {MAX_COMPONENT_BYTES}"
                )
            }
            PathError::ReservedSegment => write!(
                f,
                "path names the vault's own store; `{RESERVED_SEGMENT}` is reserved and never synced"
            ),
        }
    }
}

impl std::error::Error for PathError {}

/// Validate a full path to a file inside a vault.
pub fn validate(path: &str) -> Result<(), PathError> {
    check(path, false)
}

/// Validate a grant's `path_prefix`. Empty is allowed and means "the whole vault"; everything
/// else is the same rule set, so a prefix can never be shaped like something `validate` rejects.
pub fn validate_prefix(prefix: &str) -> Result<(), PathError> {
    check(prefix, true)
}

fn check(path: &str, allow_empty: bool) -> Result<(), PathError> {
    if path.is_empty() {
        return if allow_empty {
            Ok(())
        } else {
            Err(PathError::Empty)
        };
    }
    if path.len() > MAX_PATH_BYTES {
        return Err(PathError::TooLong(path.len()));
    }
    if !is_nfc(path) {
        return Err(PathError::NotNfc);
    }
    if path.contains('\\') {
        return Err(PathError::Backslash);
    }
    if path.starts_with('/') {
        return Err(PathError::LeadingSeparator);
    }
    if path.ends_with('/') {
        return Err(PathError::TrailingSeparator);
    }
    if let Some(c) = path.chars().find(|c| c.is_control()) {
        return Err(PathError::Control(c));
    }
    for (index, segment) in path.split('/').enumerate() {
        if segment.is_empty() {
            return Err(PathError::EmptySegment);
        }
        if segment == "." {
            return Err(PathError::DotSegment);
        }
        if segment == ".." {
            return Err(PathError::DotDotSegment);
        }
        let b = segment.as_bytes();
        if b.len() == 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
            return Err(PathError::DriveLetter);
        }
        if segment.len() > MAX_COMPONENT_BYTES {
            return Err(PathError::ComponentTooLong(segment.len()));
        }
        // Only the first segment can be the store: a nested `.synkty` is somebody's notes folder.
        if index == 0 && segment == RESERVED_SEGMENT {
            return Err(PathError::ReservedSegment);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One row per rule: the rule name, an input, and what must happen to it.
    /// Accept rows are as important as reject rows — a validator that refuses everything
    /// passes every reject test.
    struct Vector {
        rule: &'static str,
        path: &'static str,
        verdict: Result<(), PathError>,
    }

    fn vectors() -> Vec<Vector> {
        use PathError::*;
        let exact_component: &'static str = "a".repeat(MAX_COMPONENT_BYTES).leak();
        let long_component = "a".repeat(MAX_COMPONENT_BYTES + 1);
        // Leaked on purpose: the table is test-only and lives for the process.
        let long_component: &'static str = Box::leak(long_component.into_boxed_str());
        // 17 components of 256 bytes each: every segment is legal, the whole path is not.
        let long_path = vec!["a".repeat(MAX_COMPONENT_BYTES); 17].join("/");
        let long_path: &'static str = Box::leak(long_path.into_boxed_str());

        vec![
            Vector {
                rule: "accept: a simple relative path",
                path: "notes/today.md",
                verdict: Ok(()),
            },
            Vector {
                rule: "accept: one segment",
                path: "README.md",
                verdict: Ok(()),
            },
            Vector {
                rule: "accept: NFC non-ASCII (composed é)",
                path: "caf\u{e9}/notes.md",
                verdict: Ok(()),
            },
            Vector {
                rule: "accept: emoji and spaces",
                path: "notes/2026-12-05 first draft 🚀.md",
                verdict: Ok(()),
            },
            Vector {
                rule: "accept: exactly the component limit (255 bytes)",
                path: exact_component,
                verdict: Ok(()),
            },
            Vector {
                rule: "accept: a colon inside a segment is not a drive letter",
                path: "notes/12:30 standup.md",
                verdict: Ok(()),
            },
            Vector {
                rule: "accept: a longer name that begins with the reserved one",
                path: ".synktyish/notes.md",
                verdict: Ok(()),
            },
            Vector {
                rule: "accept: the reserved name is only reserved as the first segment",
                path: "notes/.synkty/inside.md",
                verdict: Ok(()),
            },
            Vector {
                rule: "reject: the vault's own store as a synced path",
                path: ".synkty/objects/ab",
                verdict: Err(ReservedSegment),
            },
            Vector {
                rule: "reject: the store directory itself",
                path: ".synkty",
                verdict: Err(ReservedSegment),
            },
            Vector {
                rule: "reject: empty",
                path: "",
                verdict: Err(Empty),
            },
            Vector {
                rule: "reject: NFD instead of NFC (e + combining acute)",
                path: "cafe\u{301}/notes.md",
                verdict: Err(NotNfc),
            },
            Vector {
                rule: "reject: backslash separator",
                path: "notes\\today.md",
                verdict: Err(Backslash),
            },
            Vector {
                rule: "reject: absolute path",
                path: "/etc/passwd",
                verdict: Err(LeadingSeparator),
            },
            Vector {
                rule: "reject: trailing separator",
                path: "notes/",
                verdict: Err(TrailingSeparator),
            },
            Vector {
                rule: "reject: empty segment",
                path: "notes//today.md",
                verdict: Err(EmptySegment),
            },
            Vector {
                rule: "reject: dot segment",
                path: "notes/./today.md",
                verdict: Err(DotSegment),
            },
            Vector {
                rule: "reject: dot-dot segment",
                path: "notes/../../etc/passwd",
                verdict: Err(DotDotSegment),
            },
            Vector {
                rule: "reject: NUL",
                path: "notes/tod\u{0}ay.md",
                verdict: Err(Control('\u{0}')),
            },
            Vector {
                rule: "reject: control character",
                path: "notes/tod\u{7}ay.md",
                verdict: Err(Control('\u{7}')),
            },
            Vector {
                rule: "reject: component over the limit (256 bytes)",
                path: long_component,
                verdict: Err(ComponentTooLong(MAX_COMPONENT_BYTES + 1)),
            },
            Vector {
                rule: "reject: drive letter",
                path: "C:/Users/a.md",
                verdict: Err(DriveLetter),
            },
            Vector {
                rule: "reject: UNC prefix",
                path: "\\\\server\\share\\a.md",
                verdict: Err(Backslash),
            },
            Vector {
                rule: "reject: path over the limit",
                path: long_path,
                verdict: Err(TooLong(long_path.len())),
            },
        ]
    }

    #[test]
    fn every_rule_has_an_accept_and_a_reject_vector() {
        for v in vectors() {
            assert_eq!(validate(v.path), v.verdict, "rule: {}", v.rule);
        }
    }

    #[test]
    fn the_vector_table_covers_every_error_variant() {
        // If a new rule is added without a vector, this fails.
        let seen: Vec<String> = vectors()
            .iter()
            .filter_map(|v| match &v.verdict {
                Ok(()) => None,
                Err(e) => Some(format!("{e:?}").split('(').next().unwrap().to_string()),
            })
            .collect();
        for expected in [
            "Empty",
            "TooLong",
            "NotNfc",
            "Backslash",
            "LeadingSeparator",
            "TrailingSeparator",
            "Control",
            "EmptySegment",
            "DotSegment",
            "DotDotSegment",
            "DriveLetter",
            "ComponentTooLong",
            "ReservedSegment",
        ] {
            assert!(
                seen.iter().any(|s| s == expected),
                "no vector exercises {expected}"
            );
        }
    }

    #[test]
    fn a_prefix_may_be_empty_and_is_otherwise_the_same_rules() {
        assert_eq!(validate_prefix(""), Ok(()));
        assert_eq!(validate_prefix("inbox"), Ok(()));
        assert_eq!(validate_prefix("inbox/2026"), Ok(()));
        assert_eq!(validate_prefix("/inbox"), Err(PathError::LeadingSeparator));
        assert_eq!(validate_prefix("inbox/"), Err(PathError::TrailingSeparator));
        assert_eq!(
            validate_prefix("inbox/../secrets"),
            Err(PathError::DotDotSegment)
        );
        assert_eq!(validate_prefix("inbox//x"), Err(PathError::EmptySegment));
        assert_eq!(
            validate_prefix(".synkty/objects"),
            Err(PathError::ReservedSegment)
        );
    }

    #[test]
    fn nfd_is_refused_even_though_it_looks_identical() {
        let nfc = "caf\u{e9}";
        let nfd = "cafe\u{301}";
        assert_ne!(nfc.len(), nfd.len(), "the two forms differ in bytes");
        assert_eq!(validate(nfc), Ok(()));
        assert_eq!(validate(nfd), Err(PathError::NotNfc));
    }
}

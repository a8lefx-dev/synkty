//! A vault's own bytes on disk.
//!
//! ADR 0014 **D1** puts the store *inside* the vault, at `.synkty/`, so that a vault is still a
//! folder: copy it, move it, and the history travels with it. `crate::path::validate` refuses that
//! name for user content, so no synced path can ever point here; this module is the only code that
//! reads and writes it.
//!
//! Nothing here decides what a file means. It creates the directory tree, records the schema
//! version the tree was written with, and refuses to adopt a `.synkty/` that is not ours — adopting
//! one would lay this layout over whatever else had the name.
//!
//! The layout is small on purpose:
//!
//! ```text
//! <vault>/.synkty/
//!   schema         the version this tree was written with, one line
//!   objects/       content-addressed blobs
//!   log/           entry segments
//!   checkpoints/   signed checkpoints
//!   trash/         content a user can still get back
//! ```

use std::fmt;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::path::{MAX_COMPONENT_BYTES, RESERVED_SEGMENT};

/// The reserved directory, inside the vault root. Equal to [`RESERVED_SEGMENT`] by construction.
pub const STORE_DIR: &str = RESERVED_SEGMENT;

/// The schema version this binary writes and the only one it will open.
pub const SCHEMA_VERSION: u32 = 1;

/// The file that says which layout a tree was written with.
pub const SCHEMA_FILE: &str = "schema";

/// Everything the first line of [`SCHEMA_FILE`] must say.
const SCHEMA_PREFIX: &str = "synkty-vault";

/// The directories [`Store::open_or_create`] guarantees, in the order it makes them.
pub const DIRS: [&str; 4] = ["objects", "log", "checkpoints", "trash"];

/// Why a vault could not be opened.
#[derive(Debug)]
pub enum StoreError {
    /// A filesystem call failed, named by the path it was called on.
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    /// `.synkty` exists and is not a synkty store. Refused rather than adopted.
    NotAStore { path: PathBuf, why: String },
    /// `.synkty/schema` names a version this binary does not speak.
    Schema { path: PathBuf, found: String },
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Io { path, source } => write!(f, "{}: {source}", path.display()),
            StoreError::NotAStore { path, why } => write!(
                f,
                "{} exists and is not a synkty store ({why}); refusing to adopt it",
                path.display()
            ),
            StoreError::Schema { path, found } => write!(
                f,
                "{} says {found:?}; this binary writes and reads schema {SCHEMA_VERSION}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for StoreError {}

/// An open vault store: the reserved directory, already verified.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    /// The store directory itself, `<vault>/.synkty`.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Path of one of the store's own directories, e.g. `objects`.
    pub fn dir(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// Open the store inside `vault`, creating it if it does not exist yet.
    ///
    /// Returns `(store, created)`. Opening is idempotent: a second open finds the same four
    /// directories, the same schema line, and reports `created = false`. An existing `.synkty`
    /// that is not ours is refused by name; a store missing one of its own directories is refused
    /// too, because recreating it empty would hide the damage that removed it.
    pub fn open_or_create(vault: &Path) -> Result<(Self, bool), StoreError> {
        let root = vault.join(STORE_DIR);
        if root.exists() {
            let store = Self { root };
            store.verify()?;
            return Ok((store, false));
        }
        let store = Self { root };
        store.create(vault)?;
        Ok((store, true))
    }

    fn io(path: &Path, source: std::io::Error) -> StoreError {
        StoreError::Io {
            path: path.to_path_buf(),
            source,
        }
    }

    fn create(&self, vault: &Path) -> Result<(), StoreError> {
        // The vault root may itself be new: `vault init /tmp/v` on a fresh path is the demo.
        if !vault.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(vault)
                .map_err(|e| Self::io(vault, e))?;
        }
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&self.root)
            .map_err(|e| Self::io(&self.root, e))?;
        for name in DIRS {
            let dir = self.dir(name);
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .map_err(|e| Self::io(&dir, e))?;
        }
        let schema = self.root.join(SCHEMA_FILE);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&schema)
            .map_err(|e| Self::io(&schema, e))?;
        writeln!(file, "{SCHEMA_PREFIX}\t{SCHEMA_VERSION}").map_err(|e| Self::io(&schema, e))?;
        file.sync_all().map_err(|e| Self::io(&schema, e))?;
        Ok(())
    }

    fn verify(&self) -> Result<(), StoreError> {
        if !self.root.is_dir() {
            return Err(StoreError::NotAStore {
                path: self.root.clone(),
                why: "it is a file, not a directory".into(),
            });
        }
        let schema = self.root.join(SCHEMA_FILE);
        let text = match fs::read_to_string(&schema) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(StoreError::NotAStore {
                    path: self.root.clone(),
                    why: format!("no {SCHEMA_FILE} file"),
                })
            }
            Err(e) => return Err(Self::io(&schema, e)),
        };
        let first = text.lines().next().unwrap_or("");
        let (prefix, version) = match first.split_once('\t') {
            Some(parts) => parts,
            None => {
                return Err(StoreError::NotAStore {
                    path: self.root.clone(),
                    why: format!("{SCHEMA_FILE} is not `{SCHEMA_PREFIX}\\t<version>`"),
                })
            }
        };
        if prefix != SCHEMA_PREFIX {
            return Err(StoreError::NotAStore {
                path: self.root.clone(),
                why: format!("{SCHEMA_FILE} names {prefix:?}"),
            });
        }
        if version.trim() != SCHEMA_VERSION.to_string() {
            return Err(StoreError::Schema {
                path: schema,
                found: format!("version {version:?}"),
            });
        }
        for name in DIRS {
            let dir = self.dir(name);
            if !dir.is_dir() {
                return Err(StoreError::NotAStore {
                    path: self.root.clone(),
                    why: format!("{name}/ is missing"),
                });
            }
        }
        Ok(())
    }
}

/// A name the store may never create, checked by the same rule user paths face.
///
/// Kept here so a future caller cannot add a directory called `..` or a 300-byte segment without
/// noticing that the store has rules too. `SCHEMA_FILE` and the four [`DIRS`] are the whole list.
pub fn assert_layout_is_legal() {
    let mut names: Vec<&str> = DIRS.to_vec();
    names.push(SCHEMA_FILE);
    for name in names {
        assert!(
            !name.is_empty() && !name.contains('/') && name.len() <= MAX_COMPONENT_BYTES,
            "store name {name:?} is not one legal path segment"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::{validate, PathError};

    fn scratch(name: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!("synkty-store-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn creating_and_reopening_a_vault_is_idempotent() {
        let base = scratch("idempotent");
        let vault = base.join("v");

        let (first, created) = Store::open_or_create(&vault).expect("create");
        assert!(created, "the first open creates the store");
        for name in DIRS {
            assert!(first.dir(name).is_dir(), "{name}/ exists after create");
        }
        let schema = fs::read_to_string(first.root().join(SCHEMA_FILE)).expect("schema");
        assert_eq!(schema, format!("{SCHEMA_PREFIX}\t{SCHEMA_VERSION}\n"));

        let before: Vec<_> = DIRS.iter().map(|n| first.dir(n)).collect();
        let (second, created_again) = Store::open_or_create(&vault).expect("reopen");
        assert!(!created_again, "the second open creates nothing");
        assert_eq!(second.root(), first.root());
        for dir in before {
            assert!(dir.is_dir());
        }
    }

    #[test]
    fn a_vault_that_already_holds_notes_keeps_them() {
        let base = scratch("notes");
        let vault = base.join("v");
        fs::create_dir_all(vault.join("inbox")).expect("notes dir");
        fs::write(vault.join("inbox/first.md"), b"# First note\n").expect("note");

        Store::open_or_create(&vault).expect("create beside notes");
        assert_eq!(
            fs::read(vault.join("inbox/first.md")).expect("note still there"),
            b"# First note\n"
        );
        assert!(vault.join(STORE_DIR).join("objects").is_dir());
    }

    #[test]
    fn a_foreign_store_directory_is_refused_and_left_alone() {
        let base = scratch("foreign");
        let vault = base.join("v");
        let store = vault.join(STORE_DIR);
        fs::create_dir_all(&store).expect("foreign dir");
        fs::write(store.join("someone-elses.txt"), b"keep me").expect("foreign file");

        let err = Store::open_or_create(&vault).expect_err("must refuse");
        let text = err.to_string();
        assert!(
            text.contains(STORE_DIR) && text.contains("refusing to adopt"),
            "{text}"
        );
        // Refused, not repaired: nothing of ours was written over it.
        assert_eq!(
            fs::read(store.join("someone-elses.txt")).unwrap(),
            b"keep me"
        );
        assert!(!store.join(SCHEMA_FILE).exists());
        assert!(!store.join("objects").exists());
    }

    #[test]
    fn a_newer_schema_is_refused_by_name_rather_than_guessed() {
        let base = scratch("schema");
        let vault = base.join("v");
        let (store, _) = Store::open_or_create(&vault).expect("create");
        fs::write(
            store.root().join(SCHEMA_FILE),
            format!("{SCHEMA_PREFIX}\t{}\n", SCHEMA_VERSION + 1),
        )
        .expect("bump schema");

        let err = Store::open_or_create(&vault).expect_err("must refuse");
        let text = err.to_string();
        assert!(
            text.contains("schema 1"),
            "the refusal names what this binary speaks: {text}"
        );
        assert!(text.contains(&(SCHEMA_VERSION + 1).to_string()));
    }

    #[test]
    fn a_store_missing_one_of_its_own_directories_is_not_silently_rebuilt() {
        let base = scratch("damaged");
        let vault = base.join("v");
        let (store, _) = Store::open_or_create(&vault).expect("create");
        fs::remove_dir(store.dir("log")).expect("damage the store");

        let err = Store::open_or_create(&vault).expect_err("must refuse");
        assert!(err.to_string().contains("log"), "{err}");
        assert!(
            !store.dir("log").exists(),
            "nothing was recreated behind the refusal"
        );
    }

    #[test]
    fn the_store_name_is_never_a_synced_path() {
        assert_eq!(validate(STORE_DIR), Err(PathError::ReservedSegment));
        assert_eq!(
            validate(&format!("{STORE_DIR}/objects/ab")),
            Err(PathError::ReservedSegment)
        );
        assert_layout_is_legal();
    }
}

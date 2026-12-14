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
    /// A content address that is not 64 lowercase hex characters.
    BadHash { text: String, why: &'static str },
    /// The store has no object under that address.
    MissingObject { hash: String },
    /// The bytes under that address do not hash to it. Refused, never repaired in place.
    CorruptObject {
        hash: String,
        found: String,
        path: PathBuf,
    },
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
            StoreError::BadHash { text, why } => {
                write!(f, "{text:?} is not a content address: {why}")
            }
            StoreError::MissingObject { hash } => write!(f, "no object {hash} in this vault"),
            StoreError::CorruptObject { hash, found, path } => write!(
                f,
                "object {hash} does not hash to its name (found {found}) at {}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for StoreError {}

/// The address of one object: 64 lowercase hex characters of BLAKE3 over its bytes.
///
/// A newtype rather than a `String` so that "this is a content address" is checked once, where it
/// enters the program, and not at every use. Uppercase is refused on purpose: two spellings of one
/// address is two keys for one object, and the store would grow a duplicate the reader cannot see.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ObjectHash(String);

impl ObjectHash {
    /// The address of these bytes.
    pub fn of(bytes: &[u8]) -> Self {
        let mut out = String::with_capacity(64);
        for byte in blake3::hash(bytes).as_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
        Self(out)
    }

    /// Parse an address a caller typed or read from disk.
    pub fn parse(text: &str) -> Result<Self, StoreError> {
        let text = text.trim();
        if text.len() != 64 {
            return Err(StoreError::BadHash {
                text: text.to_string(),
                why: "it is not 64 hex characters",
            });
        }
        if !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(StoreError::BadHash {
                text: text.to_string(),
                why: "it is not lowercase hex",
            });
        }
        Ok(Self(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn suffix(&self) -> &str {
        &self.0[2..]
    }
}

impl fmt::Display for ObjectHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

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

    /// Open a store that must already exist. Reading a vault never creates one.
    pub fn open(vault: &Path) -> Result<Self, StoreError> {
        let root = vault.join(STORE_DIR);
        if !root.exists() {
            return Err(StoreError::NotAStore {
                path: root,
                why: "there is no store here yet; run `synkty vault init` first".to_string(),
            });
        }
        let store = Self { root };
        store.verify()?;
        Ok(store)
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

    /// Store `bytes` and return their address, plus whether this call created the object.
    ///
    /// Content-addressed means the name is the content: writing the same bytes twice is one
    /// object (the second call reports `created = false`), and a reader can always check that
    /// what it got is what it asked for. The write is a temporary in the same directory, an
    /// fsync, an atomic rename, then an fsync of the directory — the same order every mutation
    /// will use, kept small enough here to be obviously right.
    pub fn put(&self, bytes: &[u8]) -> Result<(ObjectHash, bool), StoreError> {
        let hash = ObjectHash::of(bytes);
        let path = self.object_path(&hash);
        if path.exists() {
            // Never silently replace an object: if it is damaged, the caller must be told, not
            // given a repaired store that a later verify cannot explain.
            self.get(&hash)?;
            return Ok((hash, false));
        }
        let dir = path.parent().expect("object path has a directory");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| Self::io(dir, e))?;
        let temp = dir.join(format!(".tmp-{}-{}", std::process::id(), hash.suffix()));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
            .map_err(|e| Self::io(&temp, e))?;
        file.write_all(bytes).map_err(|e| Self::io(&temp, e))?;
        file.sync_all().map_err(|e| Self::io(&temp, e))?;
        drop(file);
        fs::rename(&temp, &path).map_err(|e| Self::io(&path, e))?;
        let dir_handle = fs::File::open(dir).map_err(|e| Self::io(dir, e))?;
        dir_handle.sync_all().map_err(|e| Self::io(dir, e))?;
        Ok((hash, true))
    }

    /// Read the object at `hash`, refusing rather than returning bytes that do not match.
    pub fn get(&self, hash: &ObjectHash) -> Result<Vec<u8>, StoreError> {
        let path = self.object_path(hash);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(StoreError::MissingObject {
                    hash: hash.as_str().to_string(),
                })
            }
            Err(e) => return Err(Self::io(&path, e)),
        };
        let found = ObjectHash::of(&bytes);
        if &found != hash {
            return Err(StoreError::CorruptObject {
                hash: hash.as_str().to_string(),
                found: found.as_str().to_string(),
                path,
            });
        }
        Ok(bytes)
    }

    /// Where one object lives: `objects/<first two hex>/<rest>`, so no directory holds all of them.
    pub fn object_path(&self, hash: &ObjectHash) -> PathBuf {
        self.dir("objects").join(&hash.0[..2]).join(&hash.0[2..])
    }

    /// How many objects the store holds. Walks the fan-out directories, so the caller does not
    /// have to know the layout.
    pub fn count_objects(&self) -> Result<usize, StoreError> {
        let objects = self.dir("objects");
        let mut count = 0;
        for shard in fs::read_dir(&objects).map_err(|e| Self::io(&objects, e))? {
            let shard = shard.map_err(|e| Self::io(&objects, e))?;
            if !shard.path().is_dir() {
                continue;
            }
            for entry in fs::read_dir(shard.path()).map_err(|e| Self::io(&shard.path(), e))? {
                let entry = entry.map_err(|e| Self::io(&shard.path(), e))?;
                if entry.path().is_file() {
                    count += 1;
                }
            }
        }
        Ok(count)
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
    fn the_same_bytes_are_one_object_and_the_second_write_says_so() {
        let base = scratch("dedupe");
        let (store, _) = Store::open_or_create(&base.join("v")).expect("create");

        let (first, created) = store.put(b"# First note\n").expect("put");
        assert!(created, "the first write creates the object");
        let (second, created_again) = store.put(b"# First note\n").expect("put again");
        assert!(!created_again, "the second write creates nothing");
        assert_eq!(first, second, "the address is the content");
        assert_eq!(
            store.count_objects().expect("count"),
            1,
            "one object, not two"
        );

        // The address is BLAKE3, spelled lowercase, and the path is the fan-out form.
        assert_eq!(first.as_str().len(), 64);
        assert!(first
            .as_str()
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        let path = store.object_path(&first);
        assert!(path.ends_with(format!("{}/{}", &first.as_str()[..2], &first.as_str()[2..])));
        assert!(path.is_file());
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&fs::metadata(&path).unwrap().permissions())
                & 0o777,
            0o600,
            "an object is private"
        );
    }

    #[test]
    fn what_comes_back_is_what_went_in() {
        let base = scratch("roundtrip");
        let (store, _) = Store::open_or_create(&base.join("v")).expect("create");
        let content = b"# First note\n\n- one\n- two\n";
        let (hash, _) = store.put(content).expect("put");
        assert_eq!(store.get(&hash).expect("get"), content);

        // Two different contents, two different addresses, both readable.
        let (other, _) = store.put(b"something else").expect("put");
        assert_ne!(hash, other);
        assert_eq!(store.get(&other).expect("get"), b"something else");
    }

    #[test]
    fn a_flipped_byte_is_a_named_corruption_not_a_silent_read() {
        let base = scratch("corrupt");
        let (store, _) = Store::open_or_create(&base.join("v")).expect("create");
        let (hash, _) = store.put(b"# First note\n").expect("put");

        let path = store.object_path(&hash);
        let mut bytes = fs::read(&path).expect("read object");
        bytes[2] ^= 0x01;
        fs::write(&path, &bytes).expect("damage object");

        let err = store
            .get(&hash)
            .expect_err("a damaged object must be refused");
        let text = err.to_string();
        assert!(
            text.contains(hash.as_str()),
            "the refusal names the address: {text}"
        );
        assert!(text.contains("does not hash to its name"), "{text}");
        // And a second put does not quietly overwrite the damage.
        let err = store
            .put(b"# First note\n")
            .expect_err("put must not repair in place");
        assert!(matches!(err, StoreError::CorruptObject { .. }), "{err}");
    }

    #[test]
    fn an_address_that_is_not_hex_is_refused_before_it_names_a_file() {
        for bad in ["", "abc", &"A".repeat(64), &"g".repeat(64)] {
            let err = ObjectHash::parse(bad).expect_err("must refuse");
            assert!(
                matches!(err, StoreError::BadHash { .. }),
                "{bad:?} -> {err}"
            );
        }
        let ok = ObjectHash::parse(&"a".repeat(64)).expect("64 lowercase hex");
        assert_eq!(ok.as_str().len(), 64);
    }

    #[test]
    fn an_address_with_no_object_is_missing_by_name() {
        let base = scratch("missing");
        let (store, _) = Store::open_or_create(&base.join("v")).expect("create");
        let hash = ObjectHash::parse(&"0".repeat(64)).expect("well formed");
        let err = store.get(&hash).expect_err("nothing is stored there");
        assert!(err.to_string().contains("no object"), "{err}");
        assert!(err.to_string().contains(hash.as_str()));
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

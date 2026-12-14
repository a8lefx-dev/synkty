//! `vault blob put|get`: content addressing through a real process.
//!
//! Item 0.2.0-03 asks for three things a unit test cannot show on its own: the address is the
//! content (same bytes twice is one object), a reader gets back exactly what went in, and a
//! damaged object is refused by name rather than handed over. These run the binary because the
//! refusal is what a user sees, and an error message is part of the interface.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Outcome {
    stdout: Vec<u8>,
    stderr: String,
    ok: bool,
}

fn scratch(name: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("synkty-blob-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn synkty(decoy: &Path, args: &[&str]) -> Outcome {
    let out = Command::new(env!("CARGO_BIN_EXE_synkty"))
        .args(args)
        .env("XDG_CONFIG_HOME", decoy.join("decoy-xdg"))
        .env("HOME", decoy.join("decoy-home"))
        .output()
        .expect("run synkty");
    Outcome {
        stdout: out.stdout,
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        ok: out.status.success(),
    }
}

fn field(stdout: &[u8], name: &str) -> String {
    let text = String::from_utf8_lossy(stdout);
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(name) {
            if rest.starts_with(' ') {
                return rest.trim().to_string();
            }
        }
    }
    panic!("no {name} line in output:\n{text}")
}

fn objects_in(vault: &Path) -> usize {
    let mut count = 0;
    for shard in fs::read_dir(vault.join(".synkty/objects")).expect("objects") {
        for entry in fs::read_dir(shard.expect("shard").path()).expect("shard entries") {
            if entry.expect("entry").path().is_file() {
                count += 1;
            }
        }
    }
    count
}

#[test]
fn the_same_bytes_twice_is_one_object_and_the_same_address() {
    let base = scratch("dedupe");
    let vault = base.join("v");
    let file = base.join("note.md");
    fs::write(&file, b"# First note\n").expect("note");
    let v = vault.to_str().unwrap();
    let f = file.to_str().unwrap();

    let first = synkty(&base, &["--vault", v, "vault", "blob", "put", f]);
    assert!(first.ok, "put failed: {}", first.stderr);
    let hash = field(&first.stdout, "hash");
    assert_eq!(hash.len(), 64);
    assert_eq!(field(&first.stdout, "stored"), "yes");
    assert_eq!(objects_in(&vault), 1);

    let second = synkty(&base, &["--vault", v, "vault", "blob", "put", f]);
    assert!(second.ok, "second put failed: {}", second.stderr);
    assert_eq!(
        field(&second.stdout, "hash"),
        hash,
        "one content, one address"
    );
    assert_eq!(
        field(&second.stdout, "stored"),
        "no",
        "nothing new was written"
    );
    assert_eq!(objects_in(&vault), 1, "the store did not grow a duplicate");
}

#[test]
fn what_comes_back_is_what_went_in() {
    let base = scratch("roundtrip");
    let vault = base.join("v");
    let file = base.join("note.md");
    let content = b"# First note\n\n- one\n- two\n";
    fs::write(&file, content).expect("note");
    let v = vault.to_str().unwrap();

    let put = synkty(
        &base,
        &["--vault", v, "vault", "blob", "put", file.to_str().unwrap()],
    );
    assert!(put.ok, "{}", put.stderr);
    let hash = field(&put.stdout, "hash");

    let get = synkty(&base, &["--vault", v, "vault", "blob", "get", &hash]);
    assert!(get.ok, "get failed: {}", get.stderr);
    assert_eq!(
        get.stdout, content,
        "stdout carries the bytes and nothing else"
    );
}

#[test]
fn a_damaged_object_is_refused_by_name_not_handed_over() {
    let base = scratch("corrupt");
    let vault = base.join("v");
    let file = base.join("note.md");
    fs::write(&file, b"# First note\n").expect("note");
    let v = vault.to_str().unwrap();
    let put = synkty(
        &base,
        &["--vault", v, "vault", "blob", "put", file.to_str().unwrap()],
    );
    assert!(put.ok, "{}", put.stderr);
    let hash = field(&put.stdout, "hash");

    // Flip one byte in the stored object, the way a bad sector would.
    let object = vault
        .join(".synkty/objects")
        .join(&hash[..2])
        .join(&hash[2..]);
    let mut bytes = fs::read(&object).expect("object");
    bytes[1] ^= 0x01;
    fs::write(&object, &bytes).expect("damage");

    let get = synkty(&base, &["--vault", v, "vault", "blob", "get", &hash]);
    assert!(!get.ok, "a damaged object was returned anyway");
    assert!(get.stdout.is_empty(), "no bytes are emitted on a refusal");
    assert!(
        get.stderr.contains(&hash),
        "the refusal names the address: {}",
        get.stderr
    );
    assert!(
        get.stderr.contains("does not hash to its name"),
        "{}",
        get.stderr
    );
}

#[test]
fn an_address_that_is_not_hex_is_refused_before_a_file_is_opened() {
    let base = scratch("badhash");
    let vault = base.join("v");
    assert!(
        synkty(
            &base,
            &["--vault", vault.to_str().unwrap(), "vault", "init"]
        )
        .ok
    );

    let get = synkty(
        &base,
        &[
            "--vault",
            vault.to_str().unwrap(),
            "vault",
            "blob",
            "get",
            "NOT-A-HASH",
        ],
    );
    assert!(!get.ok);
    assert!(
        get.stderr.contains("not a content address"),
        "{}",
        get.stderr
    );
}

#[test]
fn reading_a_directory_that_is_not_a_vault_says_so() {
    let base = scratch("notavault");
    let plain = base.join("plain");
    fs::create_dir_all(&plain).expect("plain dir");
    let get = synkty(
        &base,
        &[
            "--vault",
            plain.to_str().unwrap(),
            "vault",
            "blob",
            "get",
            &"0".repeat(64),
        ],
    );
    assert!(!get.ok);
    assert!(
        get.stderr.contains("no store here yet"),
        "reading must not create a store: {}",
        get.stderr
    );
    assert!(!plain.join(".synkty").exists(), "a read created a store");
}

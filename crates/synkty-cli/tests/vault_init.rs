//! `synkty vault init <dir>`: the store is inside the vault, and `.synkty` is not user content.
//!
//! These run the real binary because the thing under test is a directory on disk and a refusal
//! that has to leave it untouched. ADR 0014 **D1** puts the store at `<vault>/.synkty`, and the
//! item this file proves (0.2.0-02) says three things a test can check and prose cannot: a second
//! run changes nothing, a vault that already holds notes keeps them, and a `.synkty` that is not
//! ours is refused by name rather than adopted.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Outcome {
    stdout: String,
    stderr: String,
    ok: bool,
}

fn scratch(name: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("synkty-init-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// Run the binary with a decoy environment, so nothing can land outside the paths we pass.
fn synkty(decoy: &Path, args: &[&str]) -> Outcome {
    let out = Command::new(env!("CARGO_BIN_EXE_synkty"))
        .args(args)
        .env("XDG_CONFIG_HOME", decoy.join("decoy-xdg"))
        .env("HOME", decoy.join("decoy-home"))
        .output()
        .expect("run synkty");
    Outcome {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        ok: out.status.success(),
    }
}

fn field(stdout: &str, name: &str) -> String {
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix(name) {
            if rest.starts_with(' ') {
                return rest.trim().to_string();
            }
        }
    }
    panic!("no {name} line in output:\n{stdout}")
}

#[test]
fn init_is_idempotent_and_reports_which_run_created_the_store() {
    let base = scratch("twice");
    let vault = base.join("v");
    let dir = vault.to_str().unwrap();

    let first = synkty(&base, &["--vault", dir, "vault", "init"]);
    assert!(first.ok, "first init failed: {}", first.stderr);
    assert_eq!(field(&first.stdout, "created"), "yes");
    assert_eq!(field(&first.stdout, "schema"), "1");
    assert_eq!(field(&first.stdout, "store"), format!("{}/.synkty", dir));

    for name in ["objects", "log", "checkpoints", "trash"] {
        assert!(vault.join(".synkty").join(name).is_dir(), "{name}/ exists");
    }
    let schema = fs::read_to_string(vault.join(".synkty/schema")).expect("schema file");
    assert_eq!(schema, "synkty-vault\t1\n");
    assert_eq!(
        fs::metadata(vault.join(".synkty"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700,
        "the store is private"
    );

    let second = synkty(&base, &["--vault", dir, "vault", "init"]);
    assert!(second.ok, "second init failed: {}", second.stderr);
    assert_eq!(field(&second.stdout, "created"), "no");
    assert_eq!(field(&second.stdout, "store"), format!("{}/.synkty", dir));
    assert_eq!(
        fs::read_to_string(vault.join(".synkty/schema")).unwrap(),
        "synkty-vault\t1\n",
        "the second run rewrote nothing"
    );
}

#[test]
fn a_folder_that_already_holds_notes_keeps_them() {
    let base = scratch("notes");
    let vault = base.join("v");
    fs::create_dir_all(vault.join("inbox")).expect("notes dir");
    fs::write(vault.join("inbox/first.md"), b"# First note\n").expect("note");

    let run = synkty(
        &base,
        &["--vault", vault.to_str().unwrap(), "vault", "init"],
    );
    assert!(run.ok, "init failed: {}", run.stderr);
    assert_eq!(
        fs::read(vault.join("inbox/first.md")).unwrap(),
        b"# First note\n",
        "a vault is a folder: the store sits beside the notes, not over them"
    );
}

#[test]
fn a_synkty_directory_that_is_not_ours_is_refused_by_name() {
    let base = scratch("foreign");
    let vault = base.join("v");
    let store = vault.join(".synkty");
    fs::create_dir_all(&store).expect("foreign store");
    fs::write(store.join("someone-elses.txt"), b"keep me").expect("foreign file");

    let run = synkty(
        &base,
        &["--vault", vault.to_str().unwrap(), "vault", "init"],
    );
    assert!(!run.ok, "init adopted a foreign .synkty:\n{}", run.stdout);
    assert!(
        run.stderr.contains("refusing to adopt"),
        "the refusal must say what it refused: {}",
        run.stderr
    );
    assert!(run.stderr.contains(".synkty"), "{}", run.stderr);
    assert_eq!(
        fs::read(store.join("someone-elses.txt")).unwrap(),
        b"keep me"
    );
    assert!(
        !store.join("schema").exists() && !store.join("objects").exists(),
        "a refusal writes nothing"
    );
}

#[test]
fn a_newer_schema_is_refused_rather_than_guessed_at() {
    let base = scratch("schema");
    let vault = base.join("v");
    let dir = vault.to_str().unwrap();
    assert!(synkty(&base, &["--vault", dir, "vault", "init"]).ok);
    fs::write(vault.join(".synkty/schema"), "synkty-vault\t2\n").expect("bump schema");

    let run = synkty(&base, &["--vault", dir, "vault", "init"]);
    assert!(!run.ok, "a newer schema was accepted:\n{}", run.stdout);
    assert!(run.stderr.contains("schema 1"), "{}", run.stderr);
    assert!(
        run.stderr.contains('2'),
        "the refusal names what it found: {}",
        run.stderr
    );
}

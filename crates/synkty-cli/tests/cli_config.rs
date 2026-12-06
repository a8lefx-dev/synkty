//! `--config <dir>`: the flag is global, and the identity in it survives a restart and a move.
//!
//! These run the real binary, because the thing under test is a process boundary: a key that
//! only works while one process holds it is not an identity file, it is a variable. Each command
//! below is a fresh process, so "restart" costs nothing to test and needs no fixture.
//!
//! `HOME` and `XDG_CONFIG_HOME` are set to a decoy directory in every run: if the flag were being
//! ignored, the files would appear there and the assertions would fail.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use synkty_identity::{DeviceKey, DeviceRecord, EncryptionKey, SignedRecord};

struct Outcome {
    stdout: String,
    stderr: String,
    ok: bool,
}

fn scratch(name: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("synkty-cfg-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// Run the binary with a decoy environment, so only `--config` can explain where files land.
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

fn device_id(stdout: &str) -> String {
    stdout
        .lines()
        .find_map(|l| l.strip_prefix("device id  "))
        .unwrap_or_else(|| panic!("no device id in output:\n{stdout}"))
        .trim()
        .to_string()
}

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

#[test]
fn the_config_flag_decides_where_the_files_go() {
    let base = scratch("where");
    let dir = base.join("id");

    let run = synkty(
        &base,
        &["--config", dir.to_str().unwrap(), "identity", "init"],
    );
    assert!(run.ok, "init failed: {}", run.stderr);

    for file in ["identity.key", "encryption.key"] {
        assert!(
            dir.join(file).exists(),
            "{file} was not written under --config"
        );
        assert_eq!(mode_of(&dir.join(file)), 0o600, "{file} is not 0600");
        assert!(
            !base.join("decoy-xdg").join("synkty").join(file).exists(),
            "{file} went to the environment path, so --config was ignored"
        );
    }
    assert!(
        device_id(&run.stdout).contains('-'),
        "device id not printed"
    );
}

#[test]
fn identity_survives_a_restart_and_a_moved_config_dir() {
    let base = scratch("move");
    let dir = base.join("first");
    let d = dir.to_str().unwrap();

    let init = synkty(&base, &["--config", d, "identity", "init"]);
    assert!(init.ok, "init failed: {}", init.stderr);
    let first = device_id(&init.stdout);

    // "Restart": a second process reads the same directory.
    let again = synkty(&base, &["--config", d, "identity", "show"]);
    assert!(again.ok, "show failed after init: {}", again.stderr);
    assert_eq!(
        device_id(&again.stdout),
        first,
        "the id changed across processes"
    );

    // Move the whole directory: a config dir is a directory, not a recorded path.
    let moved = base.join("second");
    fs::rename(&dir, &moved).expect("move config dir");
    assert!(!dir.exists());

    let after = synkty(
        &base,
        &["--config", moved.to_str().unwrap(), "identity", "show"],
    );
    assert!(after.ok, "show failed after the move: {}", after.stderr);
    assert_eq!(
        device_id(&after.stdout),
        first,
        "the id changed when the dir moved"
    );
    assert_eq!(
        mode_of(&moved.join("identity.key")),
        0o600,
        "mode lost in the move"
    );
}

#[test]
fn the_flag_is_global_before_and_after_the_command() {
    let base = scratch("global");
    let dir = base.join("id");
    let d = dir.to_str().unwrap();

    let init = synkty(&base, &["--config", d, "identity", "init"]);
    assert!(init.ok, "init failed: {}", init.stderr);
    let id = device_id(&init.stdout);

    let before = synkty(&base, &["--config", d, "identity", "show"]);
    let after = synkty(&base, &["identity", "show", "--config", d]);
    let equals = synkty(&base, &[&format!("--config={d}"), "identity", "show"]);

    let expected = format!("key file   {}/identity.key", dir.display());
    for (label, run) in [("before", &before), ("after", &after), ("equals", &equals)] {
        assert!(run.ok, "{label}: show failed: {}", run.stderr);
        assert_eq!(device_id(&run.stdout), id, "{label}: wrong device");
        // The id alone cannot prove the flag was honoured: if it were ignored consistently,
        // every form would read the same fallback directory and still agree. The path the
        // command prints is the evidence.
        assert!(
            run.stdout.contains(&expected),
            "{label}: the command did not use the --config directory; output:\n{}",
            run.stdout
        );
    }
}

/// Put one signed record in `dir/devices.bin`, exactly as pairing would.
fn seed_trust_file(dir: &Path) {
    let seed: [u8; 32] = fs::read(dir.join("identity.key"))
        .expect("identity.key")
        .try_into()
        .expect("32-byte seed");
    let key = DeviceKey::from_seed(&seed);
    let record = DeviceRecord::for_keys(
        &key,
        &EncryptionKey::from_seed(1, &[7u8; 32]),
        "paired-phone",
        1_700_000_000,
    )
    .expect("a fresh record is valid");
    let signed = SignedRecord::sign(&key, &record).expect("sign record");
    let bytes = postcard::to_stdvec(&vec![signed.encode().expect("encode")]).expect("postcard");
    fs::write(dir.join("devices.bin"), bytes).expect("write trust file");
}

#[test]
fn the_flag_reaches_the_trust_file_too_not_only_the_keys() {
    // The tempting half-measure is to honour `--config` for keys and forget the trust file.
    // A non-empty trust file in the configured directory is the only way to see the difference:
    // an empty one looks the same wherever it is read from.
    let base = scratch("trust");
    let dir = base.join("id");
    let d = dir.to_str().unwrap();
    assert!(synkty(&base, &["--config", d, "identity", "init"]).ok);
    seed_trust_file(&dir);

    let listed = synkty(&base, &["--config", d, "devices"]);
    assert!(listed.ok, "devices failed: {}", listed.stderr);
    assert!(
        listed.stdout.contains("paired-phone") && listed.stdout.contains("trusted"),
        "the trusted device in the --config directory was not read:\n{}",
        listed.stdout
    );

    // ...and the same binary pointed at a different directory must not see it.
    let elsewhere = base.join("elsewhere");
    assert!(
        synkty(
            &base,
            &["--config", elsewhere.to_str().unwrap(), "identity", "init"]
        )
        .ok
    );
    let other = synkty(&base, &["--config", elsewhere.to_str().unwrap(), "devices"]);
    assert!(
        other.stdout.contains("no trusted devices yet"),
        "a different --config directory read another directory's trust file:\n{}",
        other.stdout
    );
}

#[test]
fn a_bad_config_flag_is_refused_rather_than_guessed() {
    let base = scratch("bad");

    let missing = synkty(&base, &["identity", "show", "--config"]);
    assert!(!missing.ok, "a --config with no value must fail");
    assert!(
        missing.stderr.contains("needs a directory"),
        "unhelpful message: {}",
        missing.stderr
    );

    let twice = synkty(
        &base,
        &[
            "--config", "/tmp/a", "--config", "/tmp/b", "identity", "show",
        ],
    );
    assert!(!twice.ok, "a duplicated --config must fail");
    assert!(
        twice.stderr.contains("more than once"),
        "unhelpful message: {}",
        twice.stderr
    );

    assert!(
        !base.join("decoy-xdg").join("synkty").exists(),
        "nothing should have been created"
    );
}

#[test]
fn help_separates_global_flags_from_commands() {
    let base = scratch("help");
    let run = synkty(&base, &["--help"]);
    assert!(run.ok);
    assert!(
        run.stdout.contains("--config"),
        "help does not mention --config:\n{}",
        run.stdout
    );
    // A flag listed among the commands reads as a command. The two sections have to be labelled.
    let global = run.stdout.find("Global:").expect("no Global: section");
    let commands = run.stdout.find("Commands:").expect("no Commands: section");
    assert!(global < commands, "Global: must come before Commands:");
    assert!(
        run.stdout[global..commands].contains("--config"),
        "--config is not inside the Global: section:\n{}",
        run.stdout
    );
    assert!(
        run.stdout[commands..].contains("synkty help"),
        "help does not list itself:\n{}",
        run.stdout
    );
    // The same text must come out of the verb, not only the flag.
    let verb = synkty(&base, &["help"]);
    assert!(verb.ok);
    assert_eq!(verb.stdout, run.stdout, "`help` and `--help` disagree");
}

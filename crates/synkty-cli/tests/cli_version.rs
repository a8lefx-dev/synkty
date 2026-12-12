//! The released binary must be able to say which release it is.
//!
//! Release artifacts are named by version, the install/remove drill reinstalls one, and an
//! attestation is only checkable against a file someone can identify. Without this flag the
//! only way to tell two builds apart is a checksum, which says "different" but not "which".

use std::process::Command;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_synkty"))
        .args(args)
        .output()
        .expect("the built binary must run")
}

#[test]
fn version_flags_print_the_package_version() {
    for arg in ["--version", "-V", "version"] {
        let out = run(&[arg]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{arg} must exit 0, stdout was {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            format!("synkty {VERSION}"),
            "{arg} must print exactly the version, no usage text"
        );
        assert!(
            out.stderr.is_empty(),
            "{arg} must not write to stderr on success"
        );
    }
}

#[test]
fn a_wrong_flag_is_still_a_failure() {
    // Guards the new arm: the fallback must keep refusing unknown input with exit 1, so a
    // typo never looks like a successful version check.
    let out = run(&["--not-a-flag"]);
    assert_eq!(out.status.code(), Some(1), "an unknown flag must exit 1");
    assert!(
        String::from_utf8_lossy(&out.stdout).is_empty(),
        "an unknown flag must not claim success on stdout"
    );
}

#[test]
fn the_version_matches_the_manifest_the_release_gate_reads() {
    // The workflow refuses a tag that disagrees with Cargo.toml. This asserts the same fact from
    // inside the binary: the string printed is the one the gate will compare against.
    let manifest =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml"))
            .expect("the workspace manifest must be readable");
    let after = manifest
        .split("[workspace.package]")
        .nth(1)
        .expect("the manifest must have a [workspace.package] table");
    let version_line = after
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("version"))
        .expect("the workspace package must declare a version");
    assert!(
        version_line.contains(VERSION),
        "binary reports {VERSION} but Cargo.toml declares {version_line:?}"
    );
}

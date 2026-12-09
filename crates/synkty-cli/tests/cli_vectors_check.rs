//! `synkty identity vectors --check`: one line, and what that line is allowed to claim.
//!
//! The command has two halves and the test keeps them apart deliberately. The corpus half is this
//! build's own decoders against the frozen fixtures, and it must fail when a fixture disagrees;
//! the independent half is `conformance/`, which needs Python and a third-party signature library,
//! so the tests here force it `absent` and pin that the line still says so rather than rounding up to
//! `pass`. The `pass` case is the conformance job's own business.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Run {
    stdout: String,
    stderr: String,
    ok: bool,
}

fn scratch(name: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("synkty-vectors-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// Run from the repository root so the corpus is found the way a person finds it, with the
/// conformance directory pointed away from so the verifier half is deterministic.
fn check(cwd: &Path, conformance: &Path) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_synkty"))
        .args(["identity", "vectors", "--check"])
        .current_dir(cwd)
        .env("SYNKTY_CONFORMANCE_DIR", conformance)
        .output()
        .expect("run synkty");
    Run {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        ok: out.status.success(),
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

#[test]
fn the_line_names_the_corpus_it_actually_ran() {
    let empty = scratch("no-verifier");
    let run = check(&repo_root(), &empty);
    assert!(run.ok, "expected success, stderr:\n{}", run.stderr);
    let line = run.stdout.lines().next().unwrap_or("");
    // The counts are the manifest's, and the verifier is reported as absent because it was pointed
    // at a directory with no vectors.py. A line that said `pass` here would be a lie the rest of the
    // release process would inherit.
    assert_eq!(
        line, "VECTORS ok device_id_bytes=10 valid=7 malformed=47 independent_verifier=absent",
        "stdout was:\n{}",
        run.stdout
    );
}

#[test]
fn a_fixture_that_disagrees_with_its_row_fails_the_check() {
    // One row, claiming bytes that must decode, holding bytes that cannot. This is the over-rejection
    // direction: a decoder that refuses everything passes a refused-only corpus, so the accepted row
    // is the half that has to fail loudly.
    let dir = scratch("bad-corpus");
    fs::write(
        dir.join("MANIFEST.tsv"),
        "# id\ttarget\texpected\tclass\tfile\nlie\tdevice-record\t-\tACCEPTED\tlie.bin\n",
    )
    .expect("manifest");
    fs::write(dir.join("lie.bin"), [0u8; 3]).expect("fixture");

    let empty = scratch("no-verifier");
    let out = Command::new(env!("CARGO_BIN_EXE_synkty"))
        .args(["identity", "vectors", "--check"])
        .current_dir(repo_root())
        .env("SYNKTY_VECTORS_DIR", &dir)
        .env("SYNKTY_CONFORMANCE_DIR", &empty)
        .output()
        .expect("run synkty");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "a lying corpus must exit 1");
    assert!(
        stdout.starts_with("VECTORS fail 1 of 1 cases"),
        "stdout was:\n{stdout}"
    );
    assert!(
        stderr.contains("lie (device-record, 3 bytes): valid bytes refused"),
        "stderr was:\n{stderr}"
    );
}

#[test]
fn without_check_it_says_what_it_wants() {
    let out = Command::new(env!("CARGO_BIN_EXE_synkty"))
        .args(["identity", "vectors"])
        .current_dir(repo_root())
        .output()
        .expect("run synkty");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("identity vectors needs --check"),
        "stderr was:\n{stderr}"
    );
}

//! The CLI's end of the signed envelope.
//!
//! A grant file that arrives from somewhere else is a `Signed<Grant>`: the command must read
//! the signer from the envelope, look for that device in the local trust file, and say plainly
//! whether the signature checks out. This is the only place where "unverified" is the honest
//! answer, so it is worth a test rather than a comment.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use synkty_identity::{ops, DeviceKey, Grant, SignedGrant};

fn scratch(name: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("synkty-cli-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

struct Run {
    stdout: String,
    stderr: String,
    ok: bool,
}

fn synkty(config: &Path, args: &[&str]) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_synkty"))
        .args(args)
        .env("XDG_CONFIG_HOME", config)
        .env("HOME", config)
        .output()
        .expect("run synkty");
    Run {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        ok: out.status.success(),
    }
}

fn signed_grant_file(config: &Path, key: &DeviceKey) -> PathBuf {
    let grant = Grant {
        subject: "odin".into(),
        subject_pubkey: key.pubkey(),
        vault_id: [2u8; 16],
        path_prefix: "inbox".into(),
        ops: ops::READ | ops::APPEND,
        issued_at: 1_700_000_000,
        expires_at: 1_700_086_400,
        nonce: [7u8; 16],
    };
    let signed = SignedGrant::sign(key, &grant).expect("sign grant");
    let path = config.join("grant.bin");
    fs::write(&path, signed.encode().expect("encode")).expect("write grant");
    path
}

#[test]
fn init_writes_both_secrets_and_reports_the_epoch() {
    let config = scratch("init");
    let run = synkty(&config, &["identity", "init"]);
    assert!(run.ok, "stderr: {}", run.stderr);
    assert!(run.stdout.contains("encryption "), "{}", run.stdout);
    assert!(run.stdout.contains("(epoch 1)"), "{}", run.stdout);

    let dir = config.join("synkty");
    let identity = fs::read(dir.join("identity.key")).expect("identity.key");
    let encryption = fs::read(dir.join("encryption.key")).expect("encryption.key");
    assert_eq!(identity.len(), 32);
    // epoch (4, LE) followed by the 32-byte secret
    assert_eq!(encryption.len(), 36);
    assert_eq!(&encryption[..4], &1u32.to_le_bytes());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in ["identity.key", "encryption.key"] {
            let mode = fs::metadata(dir.join(name)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{name} must be 0600, got {mode:o}");
        }
    }

    // A second init must refuse rather than overwrite either secret.
    let again = synkty(&config, &["identity", "init"]);
    assert!(!again.ok);
    assert!(
        again.stderr.contains("refusing to overwrite"),
        "{}",
        again.stderr
    );

    let _ = fs::remove_dir_all(&config);
}

#[test]
fn a_grant_from_an_unknown_signer_is_reported_unverified() {
    let config = scratch("unverified");
    assert!(synkty(&config, &["identity", "init"]).ok);

    let stranger = DeviceKey::from_seed(&[77u8; 32]);
    let path = signed_grant_file(&config, &stranger);

    let run = synkty(&config, &["grant", "show", path.to_str().unwrap()]);
    assert!(run.ok, "stderr: {}", run.stderr);
    assert!(run.stdout.contains("subject      odin"), "{}", run.stdout);
    assert!(
        run.stdout
            .contains("signature    unverified: signer is not in this device's trust file"),
        "{}",
        run.stdout
    );
    // The signer id printed must be the one the envelope carries, not the reader's own.
    assert!(
        run.stdout.contains(&stranger.device_id().display()),
        "{}",
        run.stdout
    );

    let _ = fs::remove_dir_all(&config);
}

#[test]
fn a_grant_envelope_of_the_wrong_kind_is_refused() {
    let config = scratch("wrong-kind");
    assert!(synkty(&config, &["identity", "init"]).ok);

    let key = DeviceKey::from_seed(&[5u8; 32]);
    let path = signed_grant_file(&config, &key);
    let mut bytes = fs::read(&path).expect("read grant");
    // byte 1 is the envelope's kind; claim it is a device record (0x01) instead of a grant.
    assert_eq!(bytes[1], 0x02);
    bytes[1] = 0x01;
    fs::write(&path, &bytes).expect("rewrite grant");

    let run = synkty(&config, &["grant", "show", path.to_str().unwrap()]);
    assert!(!run.ok, "a wrong-kind envelope must not be read");
    assert!(
        run.stderr.contains("envelope kind 0x01 is not 0x02"),
        "stderr: {}",
        run.stderr
    );

    let _ = fs::remove_dir_all(&config);
}

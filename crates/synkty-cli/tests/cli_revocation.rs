//! `devices revoke` writes a signed record, and a peer that applies it refuses the device in
//! its next exchange.
//!
//! The library tests prove the state machine. This one proves the operator actually gets the
//! artifact: a file on disk, signed by this device's key, that another peer can decode, verify
//! and apply without a new snapshot and without a restart. That is the checklist's "propagates
//! within one exchange", end to end through the real binary.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use synkty_identity::revocation::{Refusal, RevocationSet};
use synkty_identity::{
    revocation, DeviceKey, DeviceRecord, EncryptionKey, SignedRecord, SignedRevocations,
};

struct Outcome {
    stdout: String,
    stderr: String,
    ok: bool,
}

fn scratch(name: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("synkty-rev-{name}-{}", std::process::id()));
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
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        ok: out.status.success(),
    }
}

fn local_key(dir: &Path) -> DeviceKey {
    let seed: [u8; 32] = fs::read(dir.join("identity.key"))
        .expect("identity.key")
        .try_into()
        .expect("32-byte seed");
    DeviceKey::from_seed(&seed)
}

/// A paired device: its own key, its own self-signed record, placed in this device's trust file.
fn seed_trust_file(dir: &Path, paired: &DeviceKey) {
    let record = DeviceRecord::for_keys(
        paired,
        &EncryptionKey::from_seed(1, &[7u8; 32]),
        "paired-phone",
        1_700_000_000,
    )
    .expect("record");
    let signed = SignedRecord::sign(paired, &record).expect("sign");
    let bytes = postcard::to_stdvec(&vec![signed.encode().expect("encode")]).expect("postcard");
    fs::write(dir.join("devices.bin"), bytes).expect("write trust file");
}

#[test]
fn a_revocation_record_reaches_a_peer_in_one_exchange() {
    let base = scratch("exchange");
    let dir = base.join("id");
    let d = dir.to_str().unwrap();
    assert!(
        synkty(&base, &["--config", d, "identity", "init"]).ok,
        "init failed"
    );

    let paired = DeviceKey::from_seed(&[9u8; 32]);
    seed_trust_file(&dir, &paired);

    // Before: this device trusts the pair and would serve it.
    let listed = synkty(&base, &["--config", d, "devices"]);
    assert!(
        listed.stdout.contains("paired-phone") && listed.stdout.contains("trusted"),
        "the paired device should be listed as trusted:\n{}",
        listed.stdout
    );

    let revoked = synkty(
        &base,
        &[
            "--config",
            d,
            "devices",
            "revoke",
            &paired.device_id().display(),
        ],
    );
    assert!(revoked.ok, "revoke failed: {}", revoked.stderr);
    assert!(
        revoked.stdout.contains("revocation serial 1"),
        "the serial was not reported:\n{}",
        revoked.stdout
    );

    // The artifact: one record, on disk, named by its serial.
    let record_path = dir.join("revocation-1.rec");
    assert!(
        record_path.exists(),
        "no revocation record was written; stdout:\n{}",
        revoked.stdout
    );
    assert!(
        revoked.stdout.contains(&record_path.display().to_string()),
        "the record's path was not printed:\n{}",
        revoked.stdout
    );

    // A peer: seeded with nothing, it applies exactly that file — one exchange — and then
    // refuses the device on its next request.
    let owner = local_key(&dir);
    let mut peer = RevocationSet::new();
    assert_eq!(peer.admit(&paired.pubkey()), Ok(()), "not revoked yet");

    let bytes = fs::read(&record_path).expect("read record");
    let applied = peer
        .exchange(&bytes, &owner.pubkey())
        .expect("the record verifies and applies");
    assert_eq!(applied.target, paired.pubkey());
    assert_eq!(applied.reason, revocation::reason::RETIRED);
    assert_eq!(peer.high_water(&owner.pubkey()), 1);
    assert_eq!(
        peer.admit(&paired.pubkey()),
        Err(Refusal::Revoked),
        "the device is still served after its revocation was applied"
    );

    // The snapshot and the record describe the same state, so a peer that got one agrees with
    // a peer that got the other.
    let snapshot_bytes = fs::read(dir.join("revocations.bin")).expect("snapshot");
    let snapshot = SignedRevocations::decode(&snapshot_bytes).expect("decode snapshot");
    let seeded =
        RevocationSet::from_signed(&snapshot, &owner.pubkey()).expect("seed from snapshot");
    assert_eq!(
        seeded.is_revoked(&paired.pubkey()),
        peer.is_revoked(&paired.pubkey())
    );
    assert_eq!(
        seeded.high_water(&owner.pubkey()),
        peer.high_water(&owner.pubkey())
    );

    // Locally the device is no longer trusted either: `devices revoke` removes its record from
    // the trust file, so the list no longer names it. The durable trace of the revocation is the
    // signed snapshot plus the record beside it, which is what a peer applies.
    let after = synkty(&base, &["--config", d, "devices"]);
    assert!(
        !after.stdout.contains("paired-phone"),
        "the revoked device is still in the local trust file:\n{}",
        after.stdout
    );

    // Revoking it twice cannot mint a second record: the device is no longer trusted, and a
    // repeated revoke must not share a serial with a different list.
    let again = synkty(
        &base,
        &[
            "--config",
            d,
            "devices",
            "revoke",
            &paired.device_id().display(),
        ],
    );
    assert!(!again.ok, "a second revoke of the same device must fail");
    assert!(
        !dir.join("revocation-2.rec").exists(),
        "a refused revoke still wrote a record"
    );
}

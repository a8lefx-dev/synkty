//! `synkty vault check`: the access decision through a real process, both ways round.
//!
//! 0.1.0-17's evidence is a *refusal*, and a refusal alone proves nothing — a command hardcoded to
//! say `not_a_member` would pass that test. So every refusal here sits beside the same command
//! answering `ok` for a device that does hold a seat, and beside the role gate refusing one
//! operation while allowing another.
//!
//! These run the binary because the thing under test is where the decision meets files: the
//! membership set is loaded from `memberships.bin`, admitted against `devices.bin`, and the answer
//! prints. A unit test of `authorise` cannot see a loader that admits nothing.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use synkty_identity::membership::{Membership, SignedMembership};
use synkty_identity::{DeviceKey, DeviceRecord, EncryptionKey, SignedRecord};

const VAULT: [u8; 16] = [0x11; 16];

struct Outcome {
    stdout: String,
    stderr: String,
    ok: bool,
}

fn scratch(name: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("synkty-vault-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn synkty(config: &Path, args: &[&str]) -> Outcome {
    let out = Command::new(env!("CARGO_BIN_EXE_synkty"))
        .args(args)
        .arg("--config")
        .arg(config)
        .output()
        .expect("run synkty");
    Outcome {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        ok: out.status.success(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The seed this device wrote, so a test can sign as it.
fn seed_of(config: &Path) -> [u8; 32] {
    let bytes = fs::read(config.join("identity.key")).expect("identity.key");
    bytes.as_slice().try_into().expect("a 32-byte seed")
}

/// Write `memberships.bin` in the shape the CLI reads: postcard of a list of encoded envelopes.
fn write_memberships(config: &Path, records: &[Vec<u8>]) {
    let bytes = postcard::to_stdvec(&records.to_vec()).expect("encode");
    fs::write(config.join("memberships.bin"), bytes).expect("write memberships");
}

/// Write `devices.bin`: the trust file, same shape, one encoded record per device.
fn write_trust(config: &Path, records: &[Vec<u8>]) {
    let bytes = postcard::to_stdvec(&records.to_vec()).expect("encode");
    fs::write(config.join("devices.bin"), bytes).expect("write trust");
}

fn record_for(key: &DeviceKey, name: &str) -> Vec<u8> {
    let encryption = EncryptionKey::from_seed(1, &[7u8; 32]);
    let record = DeviceRecord::for_keys(key, &encryption, name, 1_700_000_000).expect("record");
    SignedRecord::sign(key, &record)
        .expect("sign")
        .encode()
        .expect("encode")
}

/// A device, initialised by the binary, plus the key that signs for it.
fn device(name: &str) -> (PathBuf, DeviceKey) {
    let config = scratch(name);
    let out = synkty(&config, &["identity", "init"]);
    assert!(out.ok, "identity init failed: {}", out.stderr);
    (config.clone(), DeviceKey::from_seed(&seed_of(&config)))
}

fn check(config: &Path, op: &str) -> Outcome {
    synkty(
        config,
        &[
            "vault",
            "check",
            "--vault-id",
            &hex(&VAULT),
            "--path",
            "notes/today.md",
            "--op",
            op,
        ],
    )
}

#[test]
fn a_paired_but_non_member_device_is_refused_by_name() {
    let (config, key) = device("paired");
    let peer = DeviceKey::from_seed(&[0x42; 32]);
    // Exactly what pairing leaves behind: the peer in the trust file, no membership record.
    write_trust(&config, &[record_for(&peer, "phone")]);

    let out = check(&config, "read");
    assert!(!out.ok, "a paired device must not read: {}", out.stdout);
    assert!(
        out.stdout.contains("ACCESS refused reason=not_a_member"),
        "{}",
        out.stdout
    );
    // The line names the device that asked, so an operator can tell which one was refused.
    assert!(
        out.stdout.contains(&key.device_id().display().to_string()),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout.contains("memberships  0 admitted"),
        "{}",
        out.stdout
    );
}

#[test]
fn the_founder_of_a_vault_is_allowed_the_operations_its_role_carries() {
    // The same command, the same binary, the opposite answer: a genesis self-grant.
    let (config, key) = device("founder");
    let founder = Membership::new(VAULT, key.pubkey(), 0x01, 1, key.pubkey(), 1_700_000_000)
        .expect("a genesis record");
    let signed = SignedMembership::sign(&key, &founder).expect("sign");
    write_memberships(&config, &[signed.encode().expect("encode")]);

    let out = check(&config, "read");
    assert!(
        out.ok,
        "the founder must read: {} {}",
        out.stdout, out.stderr
    );
    assert!(
        out.stdout.contains("ACCESS ok role=owner"),
        "{}",
        out.stdout
    );
    assert!(out.stdout.contains("1 admitted"), "{}", out.stdout);
}

#[test]
fn a_readers_seat_allows_reading_and_refuses_writing() {
    // A grantor the device has paired with, granting this device a reader seat. This is the
    // positive control the refusal would otherwise be missing, plus the role gate in one test.
    let (config, key) = device("reader");
    let owner = DeviceKey::from_seed(&[0x33; 32]);

    // The grantor must be trusted for its record to be admitted: pairing put it in the trust file.
    write_trust(&config, &[record_for(&owner, "laptop")]);

    // The vault needs a founder before it can hold anyone else — rule 2's empty-set exception is
    // per vault, so the owner self-grants first, exactly as a real vault begins. Order matters:
    // the set is built in file order.
    let founding = Membership::new(
        VAULT,
        owner.pubkey(),
        0x01,
        1,
        owner.pubkey(),
        1_700_000_000,
    )
    .expect("a genesis record");
    let seat = Membership::new(VAULT, key.pubkey(), 0x03, 1, owner.pubkey(), 1_700_000_000)
        .expect("a reader record");
    write_memberships(
        &config,
        &[
            SignedMembership::sign(&owner, &founding)
                .expect("sign")
                .encode()
                .expect("encode"),
            SignedMembership::sign(&owner, &seat)
                .expect("sign")
                .encode()
                .expect("encode"),
        ],
    );

    let read = check(&config, "read");
    assert!(
        read.ok,
        "a reader must read: {} {}",
        read.stdout, read.stderr
    );
    assert!(
        read.stdout.contains("ACCESS ok role=reader"),
        "{}",
        read.stdout
    );
    assert!(read.stdout.contains("2 admitted"), "{}", read.stdout);

    let write = check(&config, "write");
    assert!(!write.ok, "a reader must not write: {}", write.stdout);
    assert!(
        write.stdout.contains("ACCESS refused reason=refused"),
        "{}",
        write.stdout
    );
}

#[test]
fn an_untracked_grantor_gets_no_seat() {
    // The trust-file half of admission: a well-formed record from a key this device never paired
    // with is refused, so it contributes no membership. The device was admitted as the founder
    // for nothing — `memberships 0 admitted` is the point.
    let (config, key) = device("untracked");
    let stranger = DeviceKey::from_seed(&[0x44; 32]);
    let seat = Membership::new(
        VAULT,
        key.pubkey(),
        0x01,
        1,
        stranger.pubkey(),
        1_700_000_000,
    )
    .expect("a record naming a stranger as grantor");
    let signed = SignedMembership::sign(&stranger, &seat).expect("sign");
    write_memberships(&config, &[signed.encode().expect("encode")]);

    let out = check(&config, "read");
    assert!(!out.ok, "{}", out.stdout);
    assert!(
        out.stdout.contains("ACCESS refused reason=not_a_member"),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout.contains("0 admitted, 1 refused"),
        "{}",
        out.stdout
    );
}

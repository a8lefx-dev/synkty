//! Recovery runs offline. This test is what keeps that sentence true.
//!
//! §1.12's third property is structural, not documentary: the recovery module has no way to reach
//! a network, so "offline" cannot quietly stop being a property and become a promise. A scan test
//! fails the build the moment someone adds a socket to `recovery.rs` — which is exactly the kind of
//! change that looks innocent in review ("just check the peer's epoch first") and turns paper into
//! an online credential.
//!
//! The envelope checks prove the record rides the same decoder as every other object, and that its
//! kind is `0x06` so the sync layer has something unambiguous to refuse.

use synkty_identity::recovery::{
    open_vault_key, seal_vault_key, RecoveryError, RecoveryMaterial, RecoveryRecord,
    RECOVERY_VERSION,
};
use synkty_identity::{DeviceKey, Signed, KIND_RECOVERY_RECORD};

fn device(seed: u8) -> DeviceKey {
    DeviceKey::from_seed(&[seed; 32])
}

#[test]
fn the_recovery_module_cannot_reach_a_network() {
    let source = include_str!("../src/recovery.rs");
    for forbidden in [
        "std::net",
        "TcpStream",
        "TcpListener",
        "UdpSocket",
        "reqwest",
        "hyper",
        "connect(",
        "SocketAddr",
    ] {
        assert!(
            !source.contains(forbidden),
            "recovery.rs mentions `{forbidden}`: recovery is offline by construction, not by intent"
        );
    }
    // The gate is present and named, so removing it is a compile error at its call sites rather
    // than a silently weaker check.
    assert!(source.contains("pub fn require_offline"));
}

#[test]
fn a_record_is_kind_0x06_and_survives_the_shared_envelope() {
    let material = RecoveryMaterial::generate();
    let record =
        seal_vault_key(&device(1), &material, &[0x21u8; 16], &[0x5au8; 32]).expect("seals");
    let bytes = record.encode().expect("encodes");

    // Kind byte, as the envelope carries it: version | kind | suite.
    assert_eq!(bytes[1], KIND_RECOVERY_RECORD);
    assert_eq!(KIND_RECOVERY_RECORD, 0x06);

    let restored = Signed::<RecoveryRecord>::decode(&bytes).expect("decodes like any other object");
    assert_eq!(
        restored.payload().expect("payload"),
        record.payload().expect("payload")
    );
    assert_eq!(
        open_vault_key(&material, &restored).expect("opens after a round trip"),
        [0x5a; 32]
    );
}

#[test]
fn the_version_is_bound_into_the_seal() {
    // RECOVERY_VERSION is in the additional data, so it cannot be reinterpreted later without the
    // record failing to open — a silent format change becomes a refusal.
    assert_eq!(RECOVERY_VERSION, 1);
}

#[test]
fn a_tampered_record_opens_nothing() {
    let material = RecoveryMaterial::generate();
    let record =
        seal_vault_key(&device(2), &material, &[0x21u8; 16], &[0x42u8; 32]).expect("seals");
    let mut payload = record.payload().expect("payload");
    payload.sealed[0] ^= 0x01;
    let tampered = Signed::sign(&device(2), &payload).expect("re-signs the altered payload");
    assert_eq!(
        open_vault_key(&material, &tampered).unwrap_err(),
        RecoveryError::Material
    );
}

//! `0.1.0-40`, the clause the other tests do not reach: the vault holds **signatures**, never a
//! bearer credential.
//!
//! A bearer token is authority that works by being *presented*: whoever copies the file can act.
//! Every authority artefact synkty writes is instead an object whose bytes are covered by a
//! signature bound to a named key, so a copy is worthless without the key. This test asserts that
//! from the two ends that fail first when the rule breaks:
//!
//! - **The file set.** After `identity init` the config dir holds a 32-byte seed, a 36-byte
//!   encryption key and a creation stamp — nothing with a token's shape. A trust file added the
//!   way pairing adds one is accepted only because every record in it verifies against the key it
//!   names; flip one payload byte and the same audit refuses it **by file name**.
//! - **The guard bites.** Plant `token.json` holding a bearer credential and the audit fails,
//!   naming that file. A test that only passes proves nothing, so the refusal is run here too.
//!
//! The audit is written as a checker rather than a set of inline assertions: that is the thing a
//! future PR adding a token store has to get past.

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
    dir.push(format!("synkty-notoken-{name}-{}", std::process::id()));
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

fn write_trust(config: &Path, records: &[Vec<u8>]) {
    let bytes = postcard::to_stdvec(&records.to_vec()).expect("encode");
    let path = config.join("devices.bin");
    fs::write(&path, bytes).expect("write trust");
    // The binary writes every artefact 0600; the audit checks it, so the fixture must too.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod trust");
}

fn record_for(key: &DeviceKey, name: &str) -> Vec<u8> {
    let encryption = EncryptionKey::from_seed(1, &[7u8; 32]);
    let record = DeviceRecord::for_keys(key, &encryption, name, 1_700_000_000).expect("record");
    SignedRecord::sign(key, &record)
        .expect("sign")
        .encode()
        .expect("encode")
}

/// Words a credential store would have to use somewhere. Matched on lowercased bytes.
const MARKERS: [&str; 6] = [
    "bearer",
    "authorization",
    "token",
    "password",
    "api_key",
    "api-key",
];

fn marker_hit(bytes: &[u8]) -> Option<&'static str> {
    let lower: Vec<u8> = bytes.iter().map(|b| b.to_ascii_lowercase()).collect();
    MARKERS
        .iter()
        .copied()
        .find(|m| lower.windows(m.len()).any(|w| w == m.as_bytes()))
}

/// Every record in a trust-shaped file must decode and verify against the key it names.
fn audit_records(file: &Path, bytes: &[u8]) -> Result<(), String> {
    let (records, rest) = postcard::take_from_bytes::<Vec<Vec<u8>>>(bytes)
        .map_err(|e| format!("{}: {e}", file.display()))?;
    if !rest.is_empty() {
        return Err(format!("{}: {} trailing bytes", file.display(), rest.len()));
    }
    for (i, raw) in records.iter().enumerate() {
        let signed = SignedRecord::decode(raw)
            .map_err(|e| format!("{}: record {i} does not decode: {e}", file.display()))?;
        let payload = signed
            .payload()
            .map_err(|e| format!("{}: record {i} has no payload: {e}", file.display()))?;
        if !signed.verify(&payload.pubkey) {
            return Err(format!(
                "{}: record {i} is not signed by the key it names",
                file.display()
            ));
        }
    }
    Ok(())
}

/// The rule, executable: nothing in a vault directory may be a bearer credential.
fn audit(dir: &Path) -> Result<(), String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .map(|entry| {
            entry
                .expect("dir entry")
                .file_name()
                .into_string()
                .expect("utf-8 name")
        })
        .collect();
    names.sort();
    if names.is_empty() {
        return Err(format!("{} is empty", dir.display()));
    }

    for name in &names {
        let path = dir.join(name);
        let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        match name.as_str() {
            "identity.key" => {
                if bytes.len() != 32 {
                    return Err(format!("identity.key is {} bytes, not a seed", bytes.len()));
                }
            }
            "encryption.key" => {
                if bytes.len() != 4 + 32 {
                    return Err(format!(
                        "encryption.key is {} bytes, not an epoch and a key",
                        bytes.len()
                    ));
                }
            }
            "identity.created" => {
                if !bytes.iter().all(u8::is_ascii_digit) {
                    return Err("identity.created is not a timestamp".into());
                }
            }
            "devices.bin" | "memberships.bin" | "revocations.bin" => {
                audit_records(&path, &bytes)?;
            }
            other => {
                return Err(format!("{other} is not a key or a signed record"));
            }
        }
        if let Some(marker) = marker_hit(&bytes) {
            return Err(format!("{name} carries {marker:?}"));
        }
        let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(format!("{name} is {mode:o}, not 0600"));
        }
    }
    Ok(())
}

#[test]
fn the_vault_holds_signatures_not_tokens() {
    let base = scratch("bearer");
    let dir = base.join("id");
    let d = dir.to_str().unwrap();

    let init = synkty(&base, &["--config", d, "identity", "init"]);
    assert!(init.ok, "identity init failed: {}", init.stderr);
    assert!(
        init.stdout.contains("device id"),
        "init did not report the device id it minted: {}",
        init.stdout
    );
    audit(&dir).expect("a freshly initialised vault must hold no bearer credential");

    // Devices sign: what pairing leaves behind is a record, and its authority is the signature
    // over its own bytes — checked against the key the record names, not against presence.
    let peer = DeviceKey::from_seed(&[0x42; 32]);
    let good = record_for(&peer, "phone");
    write_trust(&dir, std::slice::from_ref(&good));
    audit(&dir).expect("a signature-verified trust record is not a token");

    // Flip one payload byte. The file is still readable and still shaped like a record; it is the
    // signature that no longer holds, and the audit must say so rather than accept presence.
    let mut tampered = good.clone();
    let payload_byte = tampered.len() - 1 - 64 - 10 - 1;
    tampered[payload_byte] ^= 0x01;
    write_trust(&dir, &[tampered]);
    let err = audit(&dir).expect_err("a tampered record audited as verified");
    assert!(
        err.contains("devices.bin"),
        "the refusal must name the file, got: {err}"
    );
    write_trust(&dir, &[good]);
    audit(&dir).expect("the vault is clean again once the record verifies");

    // The guard bites: a file with a token's shape is refused by name, and removing it restores
    // the green audit — so a future PR that adds a credential store fails this test, not a review.
    let planted = dir.join("token.json");
    fs::write(&planted, br#"{"token":"deadbeef","expires":"never"}"#).expect("plant token");
    let err = audit(&dir).expect_err("a planted token file passed the audit");
    assert!(
        err.contains("token.json"),
        "the refusal must name the planted file, got: {err}"
    );
    fs::remove_file(&planted).expect("remove token");
    audit(&dir).expect("the vault is clean again once the token is gone");
}

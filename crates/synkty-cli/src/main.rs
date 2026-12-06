//! `synkty` — the command line.
//!
//! M0 surface: identity and the local trust file. Pairing session crypto lands with the
//! next commit; see `docs/protocol.md` §1.7.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::ExitCode;

use synkty_identity::{
    DeviceId, DeviceKey, EncryptionKey, RevocationList, SignedGrant, SignedRecord,
    SignedRevocations,
};

fn config_dir() -> PathBuf {
    let base = std::env::var("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
            PathBuf::from(home).join(".config")
        });
    base.join("synkty")
}

fn key_path() -> PathBuf {
    config_dir().join("identity.key")
}

fn encryption_path() -> PathBuf {
    config_dir().join("encryption.key")
}

fn trust_path() -> PathBuf {
    config_dir().join("devices.bin")
}

fn revocation_path() -> PathBuf {
    config_dir().join("revocations.bin")
}

fn load_key() -> Result<DeviceKey, String> {
    let path = key_path();
    let bytes = fs::read(&path).map_err(|e| format!("no identity at {}: {e}", path.display()))?;
    let seed: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| "identity.key is not a 32-byte seed".to_string())?;
    Ok(DeviceKey::from_seed(&seed))
}

fn load_encryption() -> Result<EncryptionKey, String> {
    let path = encryption_path();
    let bytes =
        fs::read(&path).map_err(|e| format!("no encryption key at {}: {e}", path.display()))?;
    EncryptionKey::decode(&bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// Write a secret file that must not already exist, mode 0600.
fn write_secret(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn init_key() -> Result<(DeviceKey, EncryptionKey), String> {
    let dir = config_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let path = key_path();
    let enc_path = encryption_path();
    for existing in [&path, &enc_path] {
        if existing.exists() {
            return Err(format!(
                "refusing to overwrite an existing identity at {}",
                existing.display()
            ));
        }
    }
    let key = DeviceKey::generate();
    // `Seed` zeroises itself on drop; there is no second copy to forget about.
    write_secret(&path, key.seed().as_bytes())?;

    // The encryption key starts at epoch 1. It is a separate secret from the signing key on
    // purpose: rotating one must never rotate the other.
    let encryption = EncryptionKey::generate(1);
    write_secret(&enc_path, &encryption.encode())?;
    Ok((key, encryption))
}

/// The trust file is a list of signed device records — one envelope per device, exactly
/// the bytes that arrived over pairing. Nothing here is re-signed on load.
fn load_trust() -> Vec<SignedRecord> {
    fs::read(trust_path())
        .ok()
        .and_then(|b| postcard::from_bytes(&b).ok())
        .map(|entries: Vec<Vec<u8>>| {
            entries
                .into_iter()
                .filter_map(|bytes| SignedRecord::decode(&bytes).ok())
                .collect()
        })
        .unwrap_or_default()
}

fn save_trust(entries: &[SignedRecord]) -> Result<(), String> {
    let dir = config_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let encoded: Vec<Vec<u8>> = entries
        .iter()
        .map(|e| e.encode().map_err(|err| err.to_string()))
        .collect::<Result<_, _>>()?;
    let bytes = postcard::to_stdvec(&encoded).map_err(|e| e.to_string())?;
    fs::write(trust_path(), bytes).map_err(|e| e.to_string())
}

fn load_revocations(key: &DeviceKey) -> SignedRevocations {
    fs::read(revocation_path())
        .ok()
        .and_then(|b| SignedRevocations::decode(&b).ok())
        .filter(|s| s.verify(&key.pubkey()))
        .unwrap_or_else(|| {
            // A fresh list, signed here, so even serial 0 arrives as a verifiable object.
            SignedRevocations::sign(key, &RevocationList::new(0))
                .expect("an empty revocation list always encodes")
        })
}

fn save_revocations(list: &SignedRevocations) -> Result<(), String> {
    let dir = config_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let bytes = list.encode().map_err(|e| e.to_string())?;
    fs::write(revocation_path(), bytes).map_err(|e| e.to_string())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn usage() -> String {
    [
        "synkty — local-first notes and file sync",
        "",
        "  synkty identity init          create this device's key (refuses to overwrite)",
        "  synkty identity show          print the device id and public key",
        "  synkty devices                list devices trusted by this one",
        "  synkty devices add <id> <name>  trust a device after comparing fingerprints",
        "  synkty devices revoke <id>    stop trusting a device, and record it",
        "  synkty grant show <file>      print the rights a grant file carries",
        "",
        "M0 surface. No pairing handshake yet: see docs/protocol.md §1.7.",
    ]
    .join("\n")
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("synkty: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let words: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    match words.as_slice() {
        [] => {
            println!("{}", usage());
            Ok(ExitCode::SUCCESS)
        }
        ["identity", "init"] => {
            let (key, encryption) = init_key()?;
            println!("created {}", key_path().display());
            println!("created {}", encryption_path().display());
            println!("device id  {}", key.device_id().display());
            println!(
                "encryption {} (epoch {})",
                hex(&encryption.public()),
                encryption.epoch()
            );
            Ok(ExitCode::SUCCESS)
        }
        ["identity", "show"] => {
            let key = load_key()?;
            let encryption = load_encryption()?;
            println!("device id  {}", key.device_id().display());
            println!("public key {}", hex(&key.pubkey()));
            println!("encryption {}", hex(&encryption.public()));
            println!("key epoch  {}", encryption.epoch());
            println!("key file   {}", key_path().display());
            println!("enc file   {}", encryption_path().display());
            Ok(ExitCode::SUCCESS)
        }
        ["devices"] => {
            let trust = load_trust();
            let key = load_key().ok();
            let revoked = key.as_ref().map(load_revocations);
            if trust.is_empty() {
                println!("no trusted devices yet");
            }
            for entry in &trust {
                let Ok(record) = entry.payload() else {
                    println!("{}  <unreadable record>", entry.signer().display());
                    continue;
                };
                let is_revoked = revoked
                    .as_ref()
                    .and_then(|r| r.payload().ok())
                    .map(|list| list.is_revoked(&record.pubkey))
                    .unwrap_or(false);
                let mark = if is_revoked { "revoked" } else { "trusted" };
                println!("{}  {:<32} {}", record.id().display(), record.name, mark);
            }
            Ok(ExitCode::SUCCESS)
        }
        ["devices", "add", id, _name] => {
            let parsed = DeviceId::parse(id).map_err(|e| e.to_string())?;
            Err(format!(
                "{} parses, but trusting a device needs its public key, which arrives over pairing; \
                 run `synkty pair` (next commit) rather than typing an id",
                parsed.display()
            ))
        }
        ["devices", "revoke", id] => {
            let parsed = DeviceId::parse(id).map_err(|e| e.to_string())?;
            let key = load_key()?;
            let mut trust = load_trust();
            let before = trust.len();
            let mut removed_pubkey: Option<[u8; 32]> = None;
            trust.retain(|e| {
                if e.signer() == parsed {
                    removed_pubkey = e.payload().ok().map(|r| r.pubkey);
                    false
                } else {
                    true
                }
            });
            let Some(pubkey) = removed_pubkey else {
                if trust.len() == before {
                    return Err(format!(
                        "{} is not a trusted device on this machine",
                        parsed.display()
                    ));
                }
                return Err(format!("{} has no readable record", parsed.display()));
            };
            save_trust(&trust)?;
            let current = load_revocations(&key);
            let mut list = current.payload().map_err(|e| e.to_string())?;
            // The serial moves only when the list actually grows: a repeated revoke must
            // not let two different lists share a serial.
            if list.revoke(pubkey) {
                list.serial += 1;
            }
            let signed = SignedRevocations::sign(&key, &list).map_err(|e| e.to_string())?;
            save_revocations(&signed)?;
            println!(
                "revoked {} (revocation serial {})",
                parsed.display(),
                list.serial
            );
            Ok(ExitCode::SUCCESS)
        }
        ["grant", "show", path] => {
            let bytes = fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
            let signed = SignedGrant::decode(&bytes).map_err(|e| e.to_string())?;
            let trust = load_trust();
            let signer = signed.signer();
            let trusted = trust
                .iter()
                .filter_map(|e| e.payload().ok())
                .find(|r| r.id() == signer);
            let verdict = match &trusted {
                Some(record) if signed.verify(&record.pubkey) => "ok".to_string(),
                Some(_) => "FAILS against the trusted record for this signer".to_string(),
                None => "unverified: signer is not in this device's trust file".to_string(),
            };
            let grant = signed.payload().map_err(|e| e.to_string())?;
            println!("subject      {}", grant.subject);
            println!("signer       {}", signer.display());
            println!("signature    {verdict}");
            println!("vault        {}", hex(&grant.vault_id));
            println!("path prefix  {}", grant.path_prefix);
            println!("ops          {:#04x}", grant.ops);
            println!("valid        {} .. {}", grant.issued_at, grant.expires_at);
            Ok(ExitCode::SUCCESS)
        }
        [cmd, ..] if *cmd == "help" || *cmd == "--help" || *cmd == "-h" => {
            println!("{}", usage());
            Ok(ExitCode::SUCCESS)
        }
        _ => {
            eprintln!("{}", usage());
            Ok(ExitCode::FAILURE)
        }
    }
}

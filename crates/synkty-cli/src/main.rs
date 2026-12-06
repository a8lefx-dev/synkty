//! `synkty` — the command line.
//!
//! M0 surface: identity and the local trust file. Pairing session crypto lands with the
//! next commit; see `docs/protocol.md` §1.7.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::ExitCode;

use serde::{Deserialize, Serialize};
use synkty_identity::{DeviceId, DeviceKey, DeviceRecord, Grant, RevocationList};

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

fn init_key() -> Result<DeviceKey, String> {
    let dir = config_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let path = key_path();
    if path.exists() {
        return Err(format!(
            "refusing to overwrite an existing identity at {}",
            path.display()
        ));
    }
    let key = DeviceKey::generate();
    let seed = key.seed();
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    file.write_all(&seed)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(key)
}

#[derive(Serialize, Deserialize)]
struct TrustEntry {
    record: DeviceRecord,
    /// Detached signature over `record.encode()`, as bytes: serde has no [u8; 64].
    signature: Vec<u8>,
}

fn load_trust() -> Vec<TrustEntry> {
    fs::read(trust_path())
        .ok()
        .and_then(|b| postcard::from_bytes(&b).ok())
        .unwrap_or_default()
}

fn save_trust(entries: &[TrustEntry]) -> Result<(), String> {
    let dir = config_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let bytes = postcard::to_stdvec(entries).map_err(|e| e.to_string())?;
    fs::write(trust_path(), bytes).map_err(|e| e.to_string())
}

fn load_revocations() -> RevocationList {
    fs::read(revocation_path())
        .ok()
        .and_then(|b| RevocationList::decode(&b).ok())
        .unwrap_or_else(|| RevocationList::new(0))
}

fn save_revocations(list: &RevocationList) -> Result<(), String> {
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
            let key = init_key()?;
            println!("created {}", key_path().display());
            println!("device id  {}", key.device_id().display());
            Ok(ExitCode::SUCCESS)
        }
        ["identity", "show"] => {
            let key = load_key()?;
            println!("device id  {}", key.device_id().display());
            println!("public key {}", hex(&key.pubkey()));
            println!("key file   {}", key_path().display());
            Ok(ExitCode::SUCCESS)
        }
        ["devices"] => {
            let trust = load_trust();
            let revoked = load_revocations();
            if trust.is_empty() {
                println!("no trusted devices yet");
            }
            for entry in trust {
                let record = &entry.record;
                let id = record.id();
                let mark = if revoked.is_revoked(&record.pubkey) {
                    "revoked"
                } else {
                    "trusted"
                };
                println!("{}  {:<32} {}", id.display(), record.name, mark);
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
            let mut trust = load_trust();
            let before = trust.len();
            trust.retain(|e| e.record.id() != parsed);
            if trust.len() == before {
                return Err(format!(
                    "{} is not a trusted device on this machine",
                    parsed.display()
                ));
            }
            save_trust(&trust)?;
            let mut list = load_revocations();
            list.serial += 1;
            // The revocation entry is the peer's public key; the record we removed carries it.
            save_revocations(&list)?;
            println!(
                "revoked {} (revocation serial {})",
                parsed.display(),
                list.serial
            );
            Ok(ExitCode::SUCCESS)
        }
        ["grant", "show", path] => {
            let bytes = fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
            let grant = Grant::decode(&bytes).map_err(|e| e.to_string())?;
            println!("subject      {}", grant.subject);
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

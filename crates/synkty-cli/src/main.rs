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
    revocation, DeviceId, DeviceKey, EncryptionKey, RevocationList, SignedGrant, SignedRecord,
    SignedRevocations,
};

/// Where this run keeps its files.
///
/// Resolved once, at the start of [`run`], from `--config` or the environment, and then passed
/// everywhere as a parameter. That is deliberate: a second helper that re-reads the environment
/// is how a `--config` flag ends up honoured by half the commands and silently ignored by the
/// rest, which is worse than not having the flag.
struct Config {
    dir: PathBuf,
}

impl Config {
    /// The default: `$XDG_CONFIG_HOME/synkty`, falling back to `$HOME/.config/synkty`.
    fn from_env() -> Self {
        let base = std::env::var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
                PathBuf::from(home).join(".config")
            });
        Self {
            dir: base.join("synkty"),
        }
    }

    /// Pull `--config <dir>` or `--config=<dir>` out of the arguments, wherever it appears.
    ///
    /// Global means global: it works before the subcommand (`synkty --config d identity show`) and
    /// after it (`synkty identity show --config d`). Given twice is a typo, not an intention, so it
    /// is refused rather than resolved last-wins.
    fn from_args(args: &[String]) -> Result<(Self, Vec<String>), String> {
        let mut dir: Option<PathBuf> = None;
        let mut rest: Vec<String> = Vec::new();
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            let value: Option<&str> = if arg == "--config" {
                Some(
                    iter.next()
                        .ok_or_else(|| "--config needs a directory".to_string())?
                        .as_str(),
                )
            } else {
                arg.strip_prefix("--config=")
            };
            match value {
                Some(v) => {
                    if v.is_empty() {
                        return Err("--config needs a directory".into());
                    }
                    if dir.is_some() {
                        return Err("--config was given more than once".into());
                    }
                    dir = Some(PathBuf::from(v));
                }
                None => rest.push(arg.clone()),
            }
        }
        Ok((dir.map_or_else(Self::from_env, |dir| Self { dir }), rest))
    }

    fn key_path(&self) -> PathBuf {
        self.dir.join("identity.key")
    }

    fn encryption_path(&self) -> PathBuf {
        self.dir.join("encryption.key")
    }

    fn trust_path(&self) -> PathBuf {
        self.dir.join("devices.bin")
    }

    fn revocation_path(&self) -> PathBuf {
        self.dir.join("revocations.bin")
    }
}

fn load_key(config: &Config) -> Result<DeviceKey, String> {
    let path = config.key_path();
    let bytes = fs::read(&path).map_err(|e| format!("no identity at {}: {e}", path.display()))?;
    let seed: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| "identity.key is not a 32-byte seed".to_string())?;
    Ok(DeviceKey::from_seed(&seed))
}

fn load_encryption(config: &Config) -> Result<EncryptionKey, String> {
    let path = config.encryption_path();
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

fn init_key(config: &Config) -> Result<(DeviceKey, EncryptionKey), String> {
    let dir = &config.dir;
    fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let path = config.key_path();
    let enc_path = config.encryption_path();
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
fn load_trust(config: &Config) -> Vec<SignedRecord> {
    fs::read(config.trust_path())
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

fn save_trust(config: &Config, entries: &[SignedRecord]) -> Result<(), String> {
    fs::create_dir_all(&config.dir).map_err(|e| e.to_string())?;
    let encoded: Vec<Vec<u8>> = entries
        .iter()
        .map(|e| e.encode().map_err(|err| err.to_string()))
        .collect::<Result<_, _>>()?;
    let bytes = postcard::to_stdvec(&encoded).map_err(|e| e.to_string())?;
    fs::write(config.trust_path(), bytes).map_err(|e| e.to_string())
}

fn load_revocations(config: &Config, key: &DeviceKey) -> SignedRevocations {
    fs::read(config.revocation_path())
        .ok()
        .and_then(|b| SignedRevocations::decode(&b).ok())
        .filter(|s| s.verify(&key.pubkey()))
        .unwrap_or_else(|| {
            // A fresh list, signed here, so even serial 0 arrives as a verifiable object.
            SignedRevocations::sign(key, &RevocationList::new(0))
                .expect("an empty revocation list always encodes")
        })
}

fn save_revocations(config: &Config, list: &SignedRevocations) -> Result<(), String> {
    fs::create_dir_all(&config.dir).map_err(|e| e.to_string())?;
    let bytes = list.encode().map_err(|e| e.to_string())?;
    fs::write(config.revocation_path(), bytes).map_err(|e| e.to_string())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Seconds since the Unix epoch, for `revoked_at`. A clock that cannot be read is not a reason
/// to refuse the revocation: the serial orders the record, and the timestamp is only context.
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn usage() -> String {
    [
        "synkty — local-first notes and file sync",
        "",
        "Global:",
        "  --config <dir>                keep keys and trust files here instead of the default",
        "                                (also --config=<dir>; works before or after the command)",
        "",
        "Commands:",
        "  synkty identity init          create this device's key (refuses to overwrite)",
        "  synkty identity show          print the device id and public key",
        "  synkty devices                list devices trusted by this one",
        "  synkty devices add <id> <name>  trust a device after comparing fingerprints",
        "  synkty devices revoke <id>    stop trusting a device, and write the signed record",
        "  synkty grant show <file>      print the rights a grant file carries",
        "  synkty help                   print this list",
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
    let (config, rest) = Config::from_args(args)?;
    let words: Vec<&str> = rest.iter().map(|s| s.as_str()).collect();
    match words.as_slice() {
        [] => {
            println!("{}", usage());
            Ok(ExitCode::SUCCESS)
        }
        ["identity", "init"] => {
            let (key, encryption) = init_key(&config)?;
            println!("created {}", config.key_path().display());
            println!("created {}", config.encryption_path().display());
            println!("device id  {}", key.device_id().display());
            println!(
                "encryption {} (epoch {})",
                hex(&encryption.public()),
                encryption.epoch()
            );
            Ok(ExitCode::SUCCESS)
        }
        ["identity", "show"] => {
            let key = load_key(&config)?;
            let encryption = load_encryption(&config)?;
            println!("device id  {}", key.device_id().display());
            println!("public key {}", hex(&key.pubkey()));
            println!("encryption {}", hex(&encryption.public()));
            println!("key epoch  {}", encryption.epoch());
            println!("key file   {}", config.key_path().display());
            println!("enc file   {}", config.encryption_path().display());
            Ok(ExitCode::SUCCESS)
        }
        ["devices"] => {
            let trust = load_trust(&config);
            let key = load_key(&config).ok();
            let revoked = key.as_ref().map(|k| load_revocations(&config, k));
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
            let key = load_key(&config)?;
            let mut trust = load_trust(&config);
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
            save_trust(&config, &trust)?;
            let current = load_revocations(&config, &key);
            let mut list = current.payload().map_err(|e| e.to_string())?;
            // The serial moves only when the list actually grows: a repeated revoke must
            // not let two different lists share a serial.
            if list.revoke(pubkey) {
                list.serial += 1;
            }
            let signed = SignedRevocations::sign(&key, &list).map_err(|e| e.to_string())?;
            save_revocations(&config, &signed)?;
            // The delta a peer applies. One record, one serial, one signature: written beside
            // the snapshot so the operator has an artifact to hand over, and a peer that
            // applies it refuses this device from its next request on — no new snapshot, no
            // restart.
            let record = revocation::RevocationRecord::new(
                list.serial,
                pubkey,
                unix_now(),
                revocation::reason::RETIRED,
            )
            .map_err(|e| e.to_string())?;
            let signed_record = revocation::SignedRevocationRecord::sign(&key, &record)
                .map_err(|e| e.to_string())?;
            let record_path = config.dir.join(format!("revocation-{}.rec", list.serial));
            fs::write(
                &record_path,
                signed_record.encode().map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            println!(
                "revoked {} (revocation serial {})",
                parsed.display(),
                list.serial
            );
            println!("record  {}", record_path.display());
            Ok(ExitCode::SUCCESS)
        }
        ["grant", "show", path] => {
            let bytes = fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
            let signed = SignedGrant::decode(&bytes).map_err(|e| e.to_string())?;
            let trust = load_trust(&config);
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

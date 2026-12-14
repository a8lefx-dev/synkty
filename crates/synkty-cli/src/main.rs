//! `synkty` — the command line.
//!
//! M0 surface: identity and the local trust file. Pairing session crypto lands with the
//! next commit; see `docs/protocol.md` §1.7.

use std::fs;
use std::io::{BufRead, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use synkty_identity::access::{authorise, AccessError, AccessRequest};
use synkty_identity::corpus::Corpus;
use synkty_identity::fingerprint::Fingerprint;
use synkty_identity::membership::{MembershipSet, SignedMembership};
use synkty_identity::pairing::{JoinerHandshake, Offer, OffererHandshake, PairCode, PairSession};
use synkty_identity::recovery::{
    self, open_vault_key, seal_vault_key, RecoveryError, RecoveryMaterial, SignedRecovery,
};
use synkty_identity::role::Op;
use synkty_identity::store::{ObjectHash, Store, SCHEMA_VERSION};
use synkty_identity::{
    revocation, DeviceId, DeviceKey, DeviceRecord, EncryptionKey, RevocationList, SignedGrant,
    SignedRecord, SignedRevocations, DEVICE_ID_PAYLOAD_BYTES,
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

/// Pull one `<flag> <dir>` / `<flag>=<dir>` occurrence out of `args`.
///
/// Global means global: the flag works before and after the subcommand. Given twice is a typo, not
/// an intention, so it is refused rather than resolved last-wins. `--config` and `--vault` share
/// this so the two cannot drift in spelling or in how a repeat is handled.
fn take_dir_flag(args: &[String], flag: &str) -> Result<(Option<PathBuf>, Vec<String>), String> {
    let mut dir: Option<PathBuf> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut iter = args.iter();
    let with_value = format!("{flag}=");
    while let Some(arg) = iter.next() {
        let value: Option<&str> = if arg == flag {
            Some(
                iter.next()
                    .ok_or_else(|| format!("{flag} needs a directory"))?
                    .as_str(),
            )
        } else {
            arg.strip_prefix(&with_value)
        };
        match value {
            Some(v) => {
                if v.is_empty() {
                    return Err(format!("{flag} needs a directory"));
                }
                if dir.is_some() {
                    return Err(format!("{flag} was given more than once"));
                }
                dir = Some(PathBuf::from(v));
            }
            None => rest.push(arg.clone()),
        }
    }
    Ok((dir, rest))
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

    /// `--config <dir>`, extracted once, wherever it appears.
    fn from_args(args: &[String]) -> Result<(Self, Vec<String>), String> {
        let (dir, rest) = take_dir_flag(args, "--config")?;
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

    fn memberships_path(&self) -> PathBuf {
        self.dir.join("memberships.bin")
    }

    /// When this identity was created. Part of every record it signs, so it is written once and
    /// never re-derived from the current clock.
    fn created_path(&self) -> PathBuf {
        self.dir.join("identity.created")
    }

    /// The recovery record: a vault key sealed under words that live on paper. §1.12.
    fn recovery_path(&self) -> PathBuf {
        self.dir.join("recovery.record")
    }

    /// Present while the sync daemon runs. Recovery refuses on a live lock — the flag alone says
    /// the operator *intends* to be offline; the lock says whether they actually are.
    fn daemon_lock_path(&self) -> PathBuf {
        self.dir.join("daemon.lock")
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
    // The record's `added_at` is this value, so a fingerprint stays the same from one pairing to
    // the next. Deriving it from "now" would make every pairing produce a different fingerprint
    // for the same device, which defeats the point of asking a human to compare one.
    write_secret(&config.created_path(), unix_now().to_string().as_bytes())?;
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

/// May this key act as a grantor here? **The one place that decides**, because
/// `MembershipSet::admit` takes the decision as a closure and a caller passing `|_| true` would
/// defeat admission's grantor check entirely.
///
/// This device is trusted by itself. That is not a loophole, it is the genesis path: §1.11 has a
/// device found a vault before it has paired with anyone, and founding is a self-grant whose
/// grantor is the founder. The trust file holds *other* devices, so without this clause no device
/// could ever create its first record.
fn trusted(trust: &[SignedRecord], own: &[u8; 32], key: &[u8; 32]) -> bool {
    if key == own {
        return true;
    }
    trust
        .iter()
        .filter_map(|entry| entry.payload().ok())
        .any(|record| record.pubkey == *key)
}

/// Load this device's membership records, admitting each against the trust file. A record that
/// fails admission is skipped rather than aborting the load: the set is a local view, and one bad
/// file should not make every other membership unusable. The count is reported by the caller.
fn load_memberships(
    config: &Config,
    trust: &[SignedRecord],
    own: &[u8; 32],
) -> (MembershipSet, usize, usize) {
    let mut set = MembershipSet::new();
    let bytes = match fs::read(config.memberships_path()) {
        Ok(bytes) => bytes,
        Err(_) => return (set, 0, 0),
    };
    let encoded: Vec<Vec<u8>> = match postcard::from_bytes(&bytes) {
        Ok(encoded) => encoded,
        Err(_) => return (set, 0, 0),
    };
    let (mut admitted, mut refused) = (0, 0);
    for item in encoded {
        let Ok(record) = SignedMembership::decode(&item) else {
            refused += 1;
            continue;
        };
        match set.admit(&record, |key| trusted(trust, own, key)) {
            Ok(_) => admitted += 1,
            Err(_) => refused += 1,
        }
    }
    (set, admitted, refused)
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

/// The identity's creation time, for a record's `added_at`. An `identity.created` written by an
/// older build may be absent: the key file's mtime is the honest fallback, and a clock that cannot
/// be read is 0 rather than a reason to refuse.
fn record_time(config: &Config) -> i64 {
    if let Ok(text) = fs::read_to_string(config.created_path()) {
        if let Ok(seconds) = text.trim().parse::<i64>() {
            return seconds;
        }
    }
    fs::metadata(config.key_path())
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Seconds since the Unix epoch, for `revoked_at`. A clock that cannot be read is not a reason
/// to refuse the revocation: the serial orders the record, and the timestamp is only context.
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Options shared by `pair offer` and `pair join`.
struct PairOptions {
    listen: Option<String>,
    code: Option<String>,
    name: Option<String>,
    confirm: Option<String>,
}

impl PairOptions {
    /// `identity show` takes only `--name`: a fingerprint is over the record, and the record carries
    /// the label, so the label has to be the one the pairing will use.
    fn parse_identity(args: &[&str]) -> Result<Self, String> {
        let mut options = PairOptions {
            listen: None,
            code: None,
            name: None,
            confirm: None,
        };
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            let value = arg
                .strip_prefix("--name=")
                .map(str::to_string)
                .or_else(|| {
                    if *arg == "--name" {
                        iter.next().map(|value| (*value).to_string())
                    } else {
                        None
                    }
                })
                .ok_or_else(|| format!("identity show does not take {arg}"))?;
            options.name = Some(value);
        }
        Ok(options)
    }

    fn parse(args: &[&str]) -> Result<Self, String> {
        let mut options = PairOptions {
            listen: None,
            code: None,
            name: None,
            confirm: None,
        };
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            let (flag, inline) = match arg.split_once('=') {
                Some((flag, value)) => (flag, Some(value.to_string())),
                None => (*arg, None),
            };
            let mut value = || -> Result<String, String> {
                inline
                    .clone()
                    .or_else(|| iter.next().map(|value| (*value).to_string()))
                    .ok_or_else(|| format!("{flag} needs a value"))
            };
            match flag {
                "--listen" => options.listen = Some(value()?),
                "--code" => options.code = Some(value()?),
                "--name" => options.name = Some(value()?),
                "--confirm" => options.confirm = Some(value()?),
                other => return Err(format!("pair does not take {other}")),
            }
        }
        Ok(options)
    }
}

// Frame tags. One byte of type, four of length: the handshake message and the sealed record are
// different things and must never be read as each other.
const TAG_PAKE: u8 = 0x01;
const TAG_SEALED: u8 = 0x02;
const TAG_REFUSED: u8 = 0x03;
const TAG_CONFIRM_FAILED: u8 = 0x04;
const TAG_OK: u8 = 0x05;

fn send_frame(stream: &mut std::net::TcpStream, tag: u8, body: &[u8]) -> Result<(), String> {
    let mut header = [0u8; 5];
    header[0] = tag;
    header[1..].copy_from_slice(&(body.len() as u32).to_be_bytes());
    stream
        .write_all(&header)
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush())
        .map_err(|e| format!("the connection failed while writing: {e}"))
}

fn recv_frame(stream: &mut std::net::TcpStream) -> Result<(u8, Vec<u8>), String> {
    let mut header = [0u8; 5];
    stream
        .read_exact(&mut header)
        .map_err(|e| format!("the connection failed while reading: {e}"))?;
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > 64 * 1024 {
        return Err(format!("the other side sent a {len}-byte frame; refusing"));
    }
    let mut body = vec![0u8; len];
    stream
        .read_exact(&mut body)
        .map_err(|e| format!("the connection ended mid-frame: {e}"))?;
    Ok((header[0], body))
}

/// This device's record, signed by this device. The signature travels with it: the other side stores
/// the bytes that arrived and verifies them, rather than signing on our behalf.
fn own_record(config: &Config, name: &str) -> Result<(DeviceRecord, SignedRecord), String> {
    let key = load_key(config)?;
    let encryption = load_encryption(config)?;
    let record = DeviceRecord::for_keys(&key, &encryption, name, record_time(config))
        .map_err(|e| e.to_string())?;
    let signed = SignedRecord::sign(&key, &record).map_err(|e| e.to_string())?;
    Ok((record, signed))
}

/// The gate from §1.7, in one place: compare the fingerprint of the record that actually arrived
/// against the one the human read out, and refuse on any difference.
fn confirm_peer(
    session: &PairSession,
    received: &SignedRecord,
    shown: &Fingerprint,
    given: Option<&str>,
) -> Result<String, String> {
    let expected = match given {
        Some(text) => Fingerprint::parse(text).map_err(|e| e.to_string())?,
        None => {
            println!("  fingerprint  {}", shown.display());
            print!("  type the fingerprint shown on the other terminal: ");
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            std::io::stdin()
                .lock()
                .read_line(&mut line)
                .map_err(|e| format!("cannot read a confirmation: {e}"))?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return Err("no fingerprint was typed".to_string());
            }
            Fingerprint::parse(trimmed).map_err(|e| e.to_string())?
        }
    };
    session
        .confirm(received, &expected)
        .map_err(|e| e.to_string())?;
    Ok(expected.display())
}

/// Add a peer's record to the trust file, replacing any earlier record from the same signer so the
/// file holds one record per device.
/// The record a peer sent, checked before anything is written: the envelope's signature must verify
/// against the key inside it, and that key must hash to the envelope's own signer id. `decode` checks
/// shape, not the signature, so this is the step that makes `record_verified=true` a measurement.
fn verified_record(record: &SignedRecord) -> Result<DeviceRecord, String> {
    let payload = record.payload().map_err(|e| e.to_string())?;
    if !record.verify(&payload.pubkey) {
        return Err(format!(
            "the record's signature does not verify against its own key ({}); nothing was written",
            record.signer().display()
        ));
    }
    Ok(payload)
}

/// The demo's last line, in the shape `docs/plan.md` asks for. `vault_member` is measured from what
/// pairing actually writes, and pairing writes a device record and nothing else — no membership
/// record exists for it to grant, which is the first half of 0.1.0-17.
fn report_pairing(peer: &DeviceRecord, verified: bool, vault_member: bool) {
    println!(
        "PAIR ok peer={} record_verified={} vault_member={}",
        peer.id().display(),
        verified,
        vault_member
    );
}

fn trust_add(config: &Config, record: &SignedRecord) -> Result<(), String> {
    let mut trust = load_trust(config);
    trust.retain(|entry| entry.signer() != record.signer());
    trust.push(record.clone());
    save_trust(config, &trust)
}

fn pair_offer(config: &Config, options: &PairOptions) -> Result<ExitCode, String> {
    let name = options
        .name
        .clone()
        .unwrap_or_else(|| "this device".to_string());
    let (record, ours) = own_record(config, &name)?;
    let our_fingerprint = Fingerprint::for_record(&record).map_err(|e| e.to_string())?;

    let code = PairCode::generate();
    let mut offer = Offer::new(code.clone(), unix_now());

    let listen = options
        .listen
        .as_deref()
        .ok_or("pair offer needs --listen <addr>")?;
    let listener = std::net::TcpListener::bind(listen)
        .map_err(|e| format!("cannot listen on {listen}: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;

    println!("this device  {}  {}", record.id().display(), record.name);
    println!("fingerprint  {}", our_fingerprint.display());
    println!("pairing code {}", code.to_words());
    println!("valid for    600s");
    println!("listening on {addr}");
    println!(
        "have the other device run:\n  synkty pair join {addr} --code \"{}\"",
        code.to_words()
    );

    loop {
        let (mut stream, peer) = listener
            .accept()
            .map_err(|e| format!("cannot accept a connection: {e}"))?;
        println!("connection   from {peer}");

        // The offer is spent the moment it is taken, before any handshake runs. An attempt that
        // fails has therefore burnt the code, and the next connection is refused by the state.
        let code = match offer.take(unix_now()) {
            Ok(code) => code,
            Err(err) => {
                println!("  refused: {err}");
                let _ = send_frame(&mut stream, TAG_REFUSED, err.to_string().as_bytes());
                return Ok(ExitCode::FAILURE);
            }
        };

        let (handshake, message) = OffererHandshake::start(&code);
        send_frame(&mut stream, TAG_PAKE, &message)?;
        let (tag, body) = recv_frame(&mut stream)?;
        if tag != TAG_PAKE {
            return Err(format!(
                "expected a handshake message, got frame type {tag:#04x}"
            ));
        }
        let session = match handshake.finish(&body) {
            Ok(session) => session,
            Err(err) => {
                println!("  {err}");
                println!("  the code is spent; any further attempt will be refused");
                continue;
            }
        };

        send_frame(
            &mut stream,
            TAG_SEALED,
            &session.seal(&ours).map_err(|e| e.to_string())?,
        )?;
        let (tag, body) = recv_frame(&mut stream)?;
        if tag != TAG_SEALED {
            return Err(format!(
                "expected a sealed record, got frame type {tag:#04x}"
            ));
        }
        // SPAKE2 finishes on both sides even when the codes differ — it has no way to tell, that is
        // the property that makes it safe against a passive listener. The difference surfaces here,
        // when the record will not open under the key this code produced.
        let theirs = match session.open(&body) {
            Ok(theirs) => theirs,
            Err(err) => {
                println!("  {err}: the codes differ, or the exchange was cut");
                println!("  the code is spent; any further attempt will be refused");
                continue;
            }
        };
        let their_record = match verified_record(&theirs) {
            Ok(record) => record,
            Err(err) => {
                println!("  {err}");
                println!("  nothing was written");
                return Ok(ExitCode::FAILURE);
            }
        };
        let their_fingerprint =
            Fingerprint::for_record(&their_record).map_err(|e| e.to_string())?;
        println!(
            "paired with  {}  {}",
            their_record.id().display(),
            their_record.name
        );

        let our_verdict = confirm_peer(
            &session,
            &theirs,
            &their_fingerprint,
            options.confirm.as_deref(),
        );

        // The peer's verdict is read before ours is sent, so a mismatch on either side leaves both
        // trust files untouched. One side writing a record the other refused is not a pairing.
        let (peer_tag, peer_body) = recv_frame(&mut stream)?;
        if peer_tag != TAG_OK && peer_tag != TAG_CONFIRM_FAILED {
            return Err(format!(
                "expected a confirmation, got frame type {peer_tag:#04x}"
            ));
        }
        let peer_ok = peer_tag == TAG_OK;

        match (our_verdict, peer_ok) {
            (Ok(confirmed), true) => {
                send_frame(&mut stream, TAG_OK, b"confirmed")?;
                trust_add(config, &theirs)?;
                println!("confirmed    {confirmed}");
                println!(
                    "trusted      {} (written to {})",
                    their_record.id().display(),
                    config.trust_path().display()
                );
                report_pairing(&their_record, theirs.verify(&their_record.pubkey), false);
                return Ok(ExitCode::SUCCESS);
            }
            (Ok(_), false) => {
                let note = format!(
                    "the other side refused the fingerprint: {}",
                    String::from_utf8_lossy(&peer_body)
                );
                let _ = send_frame(&mut stream, TAG_CONFIRM_FAILED, note.as_bytes());
                println!("  {note}");
                println!("  nothing was written");
                return Ok(ExitCode::FAILURE);
            }
            (Err(err), _) => {
                let _ = send_frame(&mut stream, TAG_CONFIRM_FAILED, err.as_bytes());
                println!("  {err}");
                println!("  nothing was written");
                return Ok(ExitCode::FAILURE);
            }
        }
    }
}

fn pair_join(
    config: &Config,
    addr: &str,
    code_text: &str,
    options: &PairOptions,
) -> Result<ExitCode, String> {
    let code = PairCode::parse(code_text).map_err(|e| e.to_string())?;
    let name = options
        .name
        .clone()
        .unwrap_or_else(|| "this device".to_string());
    let (record, ours) = own_record(config, &name)?;
    let our_fingerprint = Fingerprint::for_record(&record).map_err(|e| e.to_string())?;

    println!("this device  {}  {}", record.id().display(), record.name);
    println!("fingerprint  {}", our_fingerprint.display());

    let mut stream =
        std::net::TcpStream::connect(addr).map_err(|e| format!("cannot reach {addr}: {e}"))?;
    let (tag, body) = recv_frame(&mut stream)?;
    if tag == TAG_REFUSED {
        println!("the other side refused: {}", String::from_utf8_lossy(&body));
        return Ok(ExitCode::FAILURE);
    }
    if tag != TAG_PAKE {
        return Err(format!(
            "expected a handshake message, got frame type {tag:#04x}"
        ));
    }

    let (handshake, message) = JoinerHandshake::start(&code);
    send_frame(&mut stream, TAG_PAKE, &message)?;
    let session = match handshake.finish(&body) {
        Ok(session) => session,
        Err(err) => {
            println!("  {err}");
            println!(
                "  the other side will refuse this code from now on: it was spent on this attempt"
            );
            return Ok(ExitCode::FAILURE);
        }
    };

    send_frame(
        &mut stream,
        TAG_SEALED,
        &session.seal(&ours).map_err(|e| e.to_string())?,
    )?;
    let (tag, body) = recv_frame(&mut stream)?;
    if tag != TAG_SEALED {
        return Err(format!(
            "expected a sealed record, got frame type {tag:#04x}"
        ));
    }
    let theirs = match session.open(&body) {
        Ok(theirs) => theirs,
        Err(err) => {
            println!("  {err}: the key this code produced does not open the record");
            println!("  the codes differ, and the offer is spent — ask for a new code");
            return Ok(ExitCode::FAILURE);
        }
    };
    let their_record = match verified_record(&theirs) {
        Ok(record) => record,
        Err(err) => {
            println!("  {err}");
            println!("  nothing was written");
            return Ok(ExitCode::FAILURE);
        }
    };
    let their_fingerprint = Fingerprint::for_record(&their_record).map_err(|e| e.to_string())?;
    println!(
        "paired with  {}  {}",
        their_record.id().display(),
        their_record.name
    );

    let ours_confirmed = confirm_peer(
        &session,
        &theirs,
        &their_fingerprint,
        options.confirm.as_deref(),
    );

    // Send this side's verdict first, then read the other's: a pairing where only one device
    // confirmed is not a pairing, and this side must not write a record the other side refused.
    match &ours_confirmed {
        Ok(_) => send_frame(&mut stream, TAG_OK, b"confirmed")?,
        Err(err) => send_frame(&mut stream, TAG_CONFIRM_FAILED, err.as_bytes())?,
    }
    let (tag, body) = recv_frame(&mut stream)?;
    let theirs_confirmed = tag == TAG_OK;
    if !theirs_confirmed && tag != TAG_CONFIRM_FAILED {
        return Err(format!(
            "expected a confirmation, got frame type {tag:#04x}"
        ));
    }

    match (ours_confirmed, theirs_confirmed) {
        (Ok(confirmed), true) => {
            trust_add(config, &theirs)?;
            println!("confirmed    {confirmed}");
            println!(
                "trusted      {} (written to {})",
                their_record.id().display(),
                config.trust_path().display()
            );
            report_pairing(&their_record, theirs.verify(&their_record.pubkey), false);
            Ok(ExitCode::SUCCESS)
        }
        (Ok(_), false) => {
            println!(
                "  the other side refused the fingerprint: {}",
                String::from_utf8_lossy(&body)
            );
            println!("  nothing was written");
            Ok(ExitCode::FAILURE)
        }
        (Err(err), _) => {
            println!("  {err}");
            println!("  nothing was written");
            Ok(ExitCode::FAILURE)
        }
    }
}

/// The vault directory a command needs, from the global `--vault`.
fn require_vault<'a>(vault: Option<&'a Path>, what: &str) -> Result<&'a Path, String> {
    vault.ok_or_else(|| format!("{what} needs --vault <dir>"))
}

/// `--vault <dir> vault blob put <file>`: store one file's bytes, addressed by their own hash.
///
/// The address is printed either way; `stored yes|no` says whether this call created the object,
/// so a caller can tell a fresh write from a deduplicated one without hashing anything itself.
fn vault_blob_put(vault: Option<&Path>, args: &[&str]) -> Result<ExitCode, String> {
    let [file] = args else {
        return Err("vault blob put takes exactly one file (and --vault <dir>)".into());
    };
    let dir = require_vault(vault, "vault blob put")?;
    let bytes = fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    let (store, _) = Store::open_or_create(dir).map_err(|e| e.to_string())?;
    let (hash, created) = store.put(&bytes).map_err(|e| e.to_string())?;
    println!("hash         {hash}");
    println!("bytes        {}", bytes.len());
    println!("stored       {}", if created { "yes" } else { "no" });
    Ok(ExitCode::SUCCESS)
}

/// `--vault <dir> vault blob get <hash>`: the object's bytes on stdout, or a refusal by name.
///
/// The bytes are verified against the address before anything is written, so a caller piping this
/// into a restore never receives content the store cannot vouch for.
fn vault_blob_get(vault: Option<&Path>, args: &[&str]) -> Result<ExitCode, String> {
    let [text] = args else {
        return Err("vault blob get takes exactly one hash (and --vault <dir>)".into());
    };
    let dir = require_vault(vault, "vault blob get")?;
    let store = Store::open(dir).map_err(|e| e.to_string())?;
    let hash = ObjectHash::parse(text).map_err(|e| e.to_string())?;
    let bytes = store.get(&hash).map_err(|e| e.to_string())?;
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    out.write_all(&bytes).map_err(|e| format!("stdout: {e}"))?;
    out.flush().map_err(|e| format!("stdout: {e}"))?;
    Ok(ExitCode::SUCCESS)
}

/// `--vault <dir> vault init`: make a vault, or report the one that is already there.
///
/// Idempotent on purpose. A script that runs `init` before every command must not have to check
/// whether it already ran, and a second run that re-created the store would destroy the history it
/// was meant to protect. What the command will not do is adopt a `.synkty/` that is not ours: the
/// refusal names the directory and writes nothing.
fn vault_init(vault: Option<&Path>, args: &[&str]) -> Result<ExitCode, String> {
    if !args.is_empty() {
        return Err("vault init takes no arguments; name the vault with --vault <dir>".into());
    }
    let vault = require_vault(vault, "vault init")?;
    let (store, created) = Store::open_or_create(vault).map_err(|e| e.to_string())?;
    println!("vault        {}", vault.display());
    println!("store        {}", store.root().display());
    println!("schema       {SCHEMA_VERSION}");
    println!("created      {}", if created { "yes" } else { "no" });
    Ok(ExitCode::SUCCESS)
}

/// Options for `vault check`.
struct VaultOptions {
    vault: String,
    path: String,
    op: Op,
}

impl VaultOptions {
    fn parse(args: &[&str]) -> Result<Self, String> {
        let mut vault = None;
        let mut path = None;
        let mut op = None;
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            let (flag, inline) = match arg.split_once('=') {
                Some((flag, value)) => (flag, Some(value.to_string())),
                None => (*arg, None),
            };
            let mut value = || -> Result<String, String> {
                inline
                    .clone()
                    .or_else(|| iter.next().map(|v| (*v).to_string()))
                    .ok_or_else(|| format!("{flag} needs a value"))
            };
            match flag {
                "--vault-id" => vault = Some(value()?),
                "--path" => path = Some(value()?),
                "--op" => {
                    let text = value()?;
                    op = Some(
                        Op::from_name(&text)
                            .ok_or_else(|| format!("--op takes one of read, write, append, move, delete, administer (got {text})"))?,
                    );
                }
                other => return Err(format!("vault check does not take {other}")),
            }
        }
        Ok(VaultOptions {
            vault: vault.ok_or("vault check needs --vault-id <32 hex characters>")?,
            path: path.ok_or("vault check needs --path <path inside the vault>")?,
            op: op.unwrap_or(Op::Read),
        })
    }
}

fn parse_vault_id(text: &str) -> Result<[u8; 16], String> {
    let bytes: Result<Vec<u8>, _> = (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2).unwrap_or("zz"), 16))
        .collect();
    let bytes = bytes.map_err(|_| format!("--vault-id is not hex: {text}"))?;
    bytes.try_into().map_err(|_| {
        format!(
            "--vault-id must be 32 hex characters (16 bytes), got {}",
            text.len()
        )
    })
}

fn vault_check(config: &Config, options: &VaultOptions) -> Result<ExitCode, String> {
    let vault_id = parse_vault_id(&options.vault)?;
    let key = load_key(config)?;
    let trust = load_trust(config);
    let (set, admitted, refused) = load_memberships(config, &trust, &key.pubkey());
    println!(
        "memberships  {admitted} admitted, {refused} refused ({})",
        config.memberships_path().display()
    );

    let request = AccessRequest {
        vault_id: &vault_id,
        member: &key.pubkey(),
        path: &options.path,
        op: options.op,
    };
    match authorise(&set, &request) {
        Ok(role) => {
            println!(
                "ACCESS ok role={} op={} path={}",
                synkty_identity::role::role_wire_name(role).unwrap_or("unknown"),
                options.op.name(),
                options.path
            );
            Ok(ExitCode::SUCCESS)
        }
        Err(err) => {
            println!(
                "ACCESS refused reason={} vault={} member={} op={} path={}",
                err.reason(),
                hex(&vault_id),
                key.device_id().display(),
                options.op.name(),
                options.path
            );
            // The long form on stderr, so the summary line stays greppable and the reason stays
            // readable to a person.
            eprintln!("synkty: {err}");
            let _ = matches!(err, AccessError::NotAMember { .. });
            Ok(ExitCode::FAILURE)
        }
    }
}

/// Options for `recovery record`.
struct RecoveryRecordOptions {
    vault: String,
    key: Option<String>,
    out: Option<String>,
}

impl RecoveryRecordOptions {
    fn parse(args: &[&str]) -> Result<Self, String> {
        let mut vault = None;
        let mut key = None;
        let mut out = None;
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            let (flag, inline) = match arg.split_once('=') {
                Some((flag, value)) => (flag, Some(value.to_string())),
                None => (*arg, None),
            };
            let mut value = || -> Result<String, String> {
                inline
                    .clone()
                    .or_else(|| iter.next().map(|v| (*v).to_string()))
                    .ok_or_else(|| format!("{flag} needs a value"))
            };
            match flag {
                "--vault-id" => vault = Some(value()?),
                "--key" => key = Some(value()?),
                "--out" => out = Some(value()?),
                other => return Err(format!("recovery record does not take {other}")),
            }
        }
        Ok(RecoveryRecordOptions {
            vault: vault.ok_or("recovery record needs --vault-id <32 hex characters>")?,
            key,
            out,
        })
    }
}

/// Options for `recovery open`.
struct RecoveryOpenOptions {
    vault: String,
    record: String,
    words: String,
    offline: bool,
    out: Option<String>,
}

impl RecoveryOpenOptions {
    fn parse(args: &[&str]) -> Result<Self, String> {
        let mut vault = None;
        let mut record = None;
        let mut words = None;
        let mut offline = false;
        let mut out = None;
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            let (flag, inline) = match arg.split_once('=') {
                Some((flag, value)) => (flag, Some(value.to_string())),
                None => (*arg, None),
            };
            let mut value = || -> Result<String, String> {
                inline
                    .clone()
                    .or_else(|| iter.next().map(|v| (*v).to_string()))
                    .ok_or_else(|| format!("{flag} needs a value"))
            };
            match flag {
                "--vault-id" => vault = Some(value()?),
                "--record" => record = Some(value()?),
                // `--words -` reads the phrase from stdin: twenty-four words typed as a command
                // argument are twenty-four words in this machine's process list.
                "--words" => {
                    let text = value()?;
                    if text == "-" {
                        let mut line = String::new();
                        std::io::stdin()
                            .read_line(&mut line)
                            .map_err(|e| format!("cannot read the phrase from stdin: {e}"))?;
                        words = Some(line);
                    } else {
                        words = Some(text);
                    }
                }
                "--offline" => offline = true,
                "--out" => out = Some(value()?),
                other => return Err(format!("recovery open does not take {other}")),
            }
        }
        Ok(RecoveryOpenOptions {
            vault: vault.ok_or("recovery open needs --vault-id <32 hex characters>")?,
            record: record.ok_or("recovery open needs --record <file>")?,
            words: words.ok_or("recovery open needs --words <24 words> (or --words -)")?,
            offline,
            out,
        })
    }
}

/// Seal the vault key under fresh words and write the record.
///
/// The words are printed exactly once, here, and nothing on this machine can print them again:
/// the material is not stored, only used. That is the whole security model — paper is the copy.
fn recovery_record(config: &Config, options: &RecoveryRecordOptions) -> Result<ExitCode, String> {
    let vault_id = parse_vault_id(&options.vault)?;
    let key = load_key(config)?;

    let (vault_key, key_path, generated) = match &options.key {
        Some(path) => {
            let text = fs::read_to_string(path)
                .map_err(|e| format!("cannot read {path}: {e}"))?
                .trim()
                .to_string();
            let bytes: Vec<u8> = (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(text.get(i..i + 2).unwrap_or("zz"), 16))
                .collect::<Result<_, _>>()
                .map_err(|_| format!("{path} is not hex"))?;
            let vault_key: [u8; 32] = bytes
                .try_into()
                .map_err(|_| format!("{path} must hold 64 hex characters"))?;
            (vault_key, PathBuf::from(path), false)
        }
        // Re-sealing an existing vault must reuse its key: minting a second one would produce a
        // record that recovers a key nothing else uses, and the paper for the first would look
        // just as valid. Found by the drill, which is what the drill is for.
        None if config.dir.join("vault.key").exists() => {
            let text = fs::read_to_string(config.dir.join("vault.key"))
                .map_err(|e| e.to_string())?
                .trim()
                .to_string();
            let bytes: Vec<u8> = (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(text.get(i..i + 2).unwrap_or("zz"), 16))
                .collect::<Result<_, _>>()
                .map_err(|_| "vault.key is not hex".to_string())?;
            let vault_key: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "vault.key must hold 64 hex characters".to_string())?;
            (vault_key, config.dir.join("vault.key"), false)
        }
        None => (
            recovery::fresh_vault_key(),
            config.dir.join("vault.key"),
            true,
        ),
    };

    if generated {
        fs::create_dir_all(&config.dir).map_err(|e| e.to_string())?;
        write_secret(&key_path, hex(&vault_key).as_bytes())?;
    }

    let material = RecoveryMaterial::generate();
    let record =
        seal_vault_key(&key, &material, &vault_id, &vault_key).map_err(|e| e.to_string())?;
    let record_path = options
        .out
        .clone()
        .map(PathBuf::from)
        .unwrap_or_else(|| config.recovery_path());
    if let Some(parent) = record_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    // Refuse to overwrite: a second record with fresh words silently retires the paper copy of
    // the first, and "the file was replaced" is not a thing an operator can see after the fact.
    write_secret(&record_path, &record.encode().map_err(|e| e.to_string())?)?;

    println!("vault            {}", hex(&vault_id));
    println!("record           {}", record_path.display());
    println!("vault key        {}", key_path.display());
    println!("key fingerprint  {}", recovery::key_fingerprint(&vault_key));
    println!("signer           {}", key.device_id().display());
    println!();
    println!("Write these down. They are shown once and cannot be printed again.");
    for (i, word) in material.to_words().split_whitespace().enumerate() {
        if i % 4 == 0 {
            if i > 0 {
                println!();
            }
            print!("{:02}  ", i + 1);
        }
        print!("{word:<10} ");
    }
    println!();
    println!();
    println!(
        "Restore on a new machine: synkty recovery open --vault-id {} --record {} --words - --offline",
        hex(&vault_id),
        record_path.display()
    );
    Ok(ExitCode::SUCCESS)
}

/// Get the vault key back from the words. Refuses unless the operator says offline *and* nothing
/// holds the daemon lock.
fn recovery_open(config: &Config, options: &RecoveryOpenOptions) -> Result<ExitCode, String> {
    let vault_id = parse_vault_id(&options.vault)?;

    if let Err(err) = recovery::require_offline(options.offline, Some(&config.daemon_lock_path())) {
        println!("RECOVERY refused reason={}", recovery_reason(&err));
        eprintln!("synkty: {err}");
        return Ok(ExitCode::FAILURE);
    }

    let bytes =
        fs::read(&options.record).map_err(|e| format!("cannot read {}: {e}", options.record))?;
    let record = match SignedRecovery::decode(&bytes) {
        Ok(record) => record,
        Err(err) => {
            println!("RECOVERY refused reason=not_a_recovery_record");
            eprintln!("synkty: {}", options.record);
            eprintln!("synkty: {err}");
            return Ok(ExitCode::FAILURE);
        }
    };

    let material = match RecoveryMaterial::from_words(&options.words) {
        Ok(material) => material,
        Err(err) => {
            println!("RECOVERY refused reason={}", recovery_reason(&err));
            eprintln!("synkty: {err}");
            return Ok(ExitCode::FAILURE);
        }
    };

    let payload = record.payload().map_err(|e| e.to_string())?;
    if payload.vault_id != vault_id {
        // Same refusal as wrong words: the caller does not get to learn which of the two it was.
        println!("RECOVERY refused reason=material");
        eprintln!("synkty: {}", RecoveryError::Material);
        return Ok(ExitCode::FAILURE);
    }

    let vault_key = match open_vault_key(&material, &record) {
        Ok(key) => key,
        Err(err) => {
            println!("RECOVERY refused reason={}", recovery_reason(&err));
            eprintln!("synkty: {err}");
            return Ok(ExitCode::FAILURE);
        }
    };

    let out = options
        .out
        .clone()
        .map(PathBuf::from)
        .unwrap_or_else(|| config.dir.join("recovered.key"));
    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    write_secret(&out, hex(&vault_key).as_bytes())?;
    println!(
        "RECOVERY ok vault={} key_fingerprint={} key_file={}",
        hex(&vault_id),
        recovery::key_fingerprint(&vault_key),
        out.display()
    );
    println!("This device holds the vault key and nothing else: no membership, no grants, no");
    println!("owner authority. An owner still has to sign for it before `vault check` passes.");
    Ok(ExitCode::SUCCESS)
}

/// The stable token a refusal is greppable by, separate from its prose.
fn recovery_reason(err: &RecoveryError) -> &'static str {
    match err {
        RecoveryError::Words { .. } => "words",
        RecoveryError::Checksum => "checksum",
        RecoveryError::Material => "material",
        RecoveryError::Record(_) => "not_a_recovery_record",
        RecoveryError::NeedsOfflineFlag => "needs_offline_flag",
        RecoveryError::DaemonRunning { .. } => "daemon_running",
    }
}

/// `identity vectors --check` — the frozen corpus, then the independent decoder when this tree has
/// one. One line, so §0.1.0's demo is a thing you can run rather than a thing someone remembers
/// printing.
///
/// Two halves, and the difference matters. The corpus is this build's own decoders against bytes a
/// careless or hostile peer could send; the verifier is the separately written decoder in
/// `conformance/`, which imports nothing from these crates. A green corpus with an absent verifier is
/// a smaller claim than a green corpus with a passing one, so the line says which it is.
fn identity_vectors(args: &[&str]) -> Result<ExitCode, String> {
    match args {
        ["--check"] => {}
        [] => return Err("identity vectors needs --check".to_string()),
        other => {
            return Err(format!(
                "identity vectors takes only --check, got `{}`",
                other.join(" ")
            ))
        }
    }

    let dir = vectors_dir()?;
    let corpus = Corpus::load(&dir)?;
    let report = corpus.run();

    if !report.failures.is_empty() {
        println!(
            "VECTORS fail {} of {} cases",
            report.failures.len(),
            corpus.rows().len()
        );
        for failure in &report.failures {
            eprintln!("  {failure}");
        }
        return Ok(ExitCode::FAILURE);
    }
    // A corpus that lost its whole accepted half, or its whole refused half, would agree with itself
    // about nothing. That is a shrink to catch here, not a green line to print.
    if report.valid == 0 || report.malformed == 0 {
        println!(
            "VECTORS fail the corpus has {} accepted and {} refused cases",
            report.valid, report.malformed
        );
        return Ok(ExitCode::FAILURE);
    }

    let verifier = independent_verifier();
    if let Verifier::Fail(why) = &verifier {
        println!("VECTORS fail independent_verifier=fail");
        eprintln!("  {why}");
        return Ok(ExitCode::FAILURE);
    }
    if let Verifier::Absent(why) = &verifier {
        eprintln!("note: independent verifier not run — {why}");
    }

    println!(
        "VECTORS ok device_id_bytes={} valid={} malformed={} independent_verifier={}",
        DEVICE_ID_PAYLOAD_BYTES,
        report.valid,
        report.malformed,
        verifier.label()
    );
    Ok(ExitCode::SUCCESS)
}

/// What running `conformance/` produced, if it ran.
enum Verifier {
    Pass,
    Absent(String),
    Fail(String),
}

impl Verifier {
    fn label(&self) -> &'static str {
        match self {
            Verifier::Pass => "pass",
            Verifier::Absent(_) => "absent",
            Verifier::Fail(_) => "fail",
        }
    }
}

/// The independent decoder is a repository artifact, not a runtime capability: it runs when the
/// tree (or the tarball, which ships it alongside) has one, and is reported absent otherwise rather
/// than pretending to have checked. `SYNKTY_CONFORMANCE_DIR` points at it explicitly.
fn independent_verifier() -> Verifier {
    let dir = match std::env::var_os("SYNKTY_CONFORMANCE_DIR") {
        Some(value) => {
            let given = PathBuf::from(value);
            let dir = if given.is_file() {
                given.parent().map(PathBuf::from).unwrap_or(given)
            } else {
                given
            };
            // Pointed at explicitly but empty is a typo, not a tree without a verifier: say so rather
            // than reporting `absent` for a path someone named on purpose.
            if !dir.join("vectors.py").is_file() {
                return Verifier::Absent(format!(
                    "SYNKTY_CONFORMANCE_DIR={} has no vectors.py",
                    dir.display()
                ));
            }
            dir
        }
        None => match find_above("conformance/vectors.py") {
            Some(found) => match found.parent() {
                Some(parent) => parent.to_path_buf(),
                None => {
                    return Verifier::Absent("the conformance path has no directory".to_string())
                }
            },
            None => return Verifier::Absent("no conformance/ directory in this tree".to_string()),
        },
    };
    // The corpus first: it is the wider of the two, and a signature failure reads better with the
    // row names still on screen above it.
    for script in ["run_corpus.py", "vectors.py"] {
        let run = std::process::Command::new("python3")
            .arg(script)
            .current_dir(&dir)
            .output();
        match run {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                let last = String::from_utf8_lossy(&out.stderr)
                    .lines()
                    .last()
                    .unwrap_or("")
                    .to_string();
                let code = out
                    .status
                    .code()
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".to_string());
                return Verifier::Fail(format!(
                    "conformance/{script} exited {code}{}{last}",
                    if last.is_empty() { "" } else { ": " }
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Verifier::Absent("python3 is not on PATH".to_string())
            }
            Err(e) => return Verifier::Fail(format!("conformance/{script}: {e}")),
        }
    }
    Verifier::Pass
}

/// Where the frozen corpus lives: `--config` does not apply (this reads fixtures, it does not touch
/// keys), so the search is the working directory's ancestors, then the directory this binary sits in.
fn vectors_dir() -> Result<PathBuf, String> {
    if let Some(value) = std::env::var_os("SYNKTY_VECTORS_DIR") {
        let dir = PathBuf::from(value);
        if !dir.join("MANIFEST.tsv").is_file() {
            return Err(format!(
                "SYNKTY_VECTORS_DIR={} has no MANIFEST.tsv",
                dir.display()
            ));
        }
        return Ok(dir);
    }
    match find_above("crates/synkty-identity/tests/vectors/malformed/MANIFEST.tsv") {
        Some(manifest) => Ok(manifest.parent().map(PathBuf::from).unwrap_or(manifest)),
        None => Err(
            "cannot find the frozen vectors: run this in the source tree, or set SYNKTY_VECTORS_DIR"
                .to_string(),
        ),
    }
}

/// Walk up from the working directory, then from the binary's own directory, looking for a
/// relative path. A developer binary run from elsewhere still finds its fixtures this way, and no
/// build-time path is embedded: an absolute path in the artifact leaks the builder's directory and
/// makes two builds of one commit differ byte for byte.
fn find_above(relative: &str) -> Option<PathBuf> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(std::path::Path::to_path_buf));
    for start in std::env::current_dir().ok().into_iter().chain(exe_dir) {
        for ancestor in start.ancestors() {
            let candidate = ancestor.join(relative);
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }
    None
}

fn usage() -> String {
    [
        "synkty — local-first notes and file sync",
        "",
        "Global:",
        "  --config <dir>                keep keys and trust files here instead of the default",
        "                                (also --config=<dir>; works before or after the command)",
        "  --vault <dir>                 the vault directory a vault command works on",
        "                                (also --vault=<dir>; works before or after the command)",
        "  --version, -V                 print the version of this binary",
        "",
        "Commands:",
        "  synkty identity init          create this device's key (refuses to overwrite)",
        "  synkty identity show          print the device id and public key",
        "  synkty identity vectors --check  run the frozen corpus here and, when the tree has it,",
        "                                the independent decoder; one line, exit 1 on any disagreement",
        "  synkty devices                list devices trusted by this one",
        "  synkty devices add <id> <name>  trust a device after comparing fingerprints",
        "  synkty devices revoke <id>    stop trusting a device, and write the signed record",
        "  synkty --vault <dir> vault init    make <dir> a vault, or report the one already there",
        "  synkty --vault <dir> vault blob put <file>  store one file's bytes by their BLAKE3 address",
        "  synkty --vault <dir> vault blob get <hash>  write that object back out, verified, on stdout",
        "  synkty vault check --vault-id <hex> --path <path> [--op read]",
        "                                decide whether this device may act on a vault path",
        "  synkty pair offer --listen <addr>  show a six-word code and wait for one other device",
        "  synkty pair join <addr> --code <six words>  join that offer, then confirm the fingerprint",
        "                                both commands take --name <label> and --confirm <fingerprint>",
        "  synkty recovery record --vault-id <hex> [--key <file>] [--out <file>]",
        "                                seal the vault key under twenty-four words, shown once",
        "  synkty recovery open --vault-id <hex> --record <file> --words <24 words> --offline",
        "                                get the vault key back on a new machine; refuses live",
        "  synkty grant show <file>      print the rights a grant file carries",
        "  synkty help                   print this list",
        "",
        "Pairing: the code is read aloud, never sent; the fingerprint is typed, never assumed.",
        "See docs/protocol.md §1.7.",
        "",
        "Recovery: twenty-four words restore the vault key and nothing else — no membership, no",
        "owner authority. It runs offline only, with the daemon stopped. See §1.12.",
    ]
    .join("\n")
}

/// Restore the SIGPIPE disposition Rust sets to `SIG_IGN` before `main` runs.
///
/// With SIGPIPE ignored, a write to a pipe whose reader has exited returns `EPIPE`, and
/// `println!` turns that into a panic with a backtrace — so `synkty help | head -1` prints a
/// stack dump instead of ending. Restoring the default makes this binary die silently when its
/// reader goes away, which is what every other Unix filter does, and lets a shell see 141.
///
/// This is deliberately the whole fix: the alternative is checking the `Result` of all ~100
/// `println!` calls, which would have to stay correct forever as output is added.
fn restore_default_sigpipe() {
    #[cfg(unix)]
    // SAFETY: `signal` with `SIG_DFL` installs no handler; it only changes a disposition the
    // runtime set, and it runs before any thread other than this one exists.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

fn main() -> ExitCode {
    restore_default_sigpipe();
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
    // `--vault <dir>` is the directory; the vault *id* is `--vault-id` on the commands that check
    // policy. One word for one meaning, so a reader never has to ask which kind of value it holds.
    let (vault, rest) = take_dir_flag(&rest, "--vault")?;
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
        ["identity", "show", rest @ ..] => {
            let options = PairOptions::parse_identity(rest)?;
            let name = options.name.unwrap_or_else(|| "this device".to_string());
            let key = load_key(&config)?;
            let encryption = load_encryption(&config)?;
            let record = DeviceRecord::for_keys(&key, &encryption, &name, record_time(&config))
                .map_err(|e| e.to_string())?;
            let fingerprint = Fingerprint::for_record(&record).map_err(|e| e.to_string())?;
            println!("device id  {}", key.device_id().display());
            println!(
                "fingerprint {} (for the name \"{}\")",
                fingerprint.display(),
                name
            );
            println!("public key {}", hex(&key.pubkey()));
            println!("encryption {}", hex(&encryption.public()));
            println!("key epoch  {}", encryption.epoch());
            println!("key file   {}", config.key_path().display());
            println!("enc file   {}", config.encryption_path().display());
            Ok(ExitCode::SUCCESS)
        }
        ["identity", "vectors", rest @ ..] => identity_vectors(rest),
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
        ["vault", "blob", "put", rest @ ..] => vault_blob_put(vault.as_deref(), rest),
        ["vault", "blob", "get", rest @ ..] => vault_blob_get(vault.as_deref(), rest),
        ["vault", "init", rest @ ..] => vault_init(vault.as_deref(), rest),
        ["vault", "check", rest @ ..] => {
            let options = VaultOptions::parse(rest)?;
            vault_check(&config, &options)
        }
        ["recovery", "record", rest @ ..] => {
            let options = RecoveryRecordOptions::parse(rest)?;
            recovery_record(&config, &options)
        }
        ["recovery", "open", rest @ ..] => {
            let options = RecoveryOpenOptions::parse(rest)?;
            recovery_open(&config, &options)
        }
        ["pair", "offer", rest @ ..] => {
            let options = PairOptions::parse(rest)?;
            pair_offer(&config, &options)
        }
        ["pair", "join", addr, rest @ ..] => {
            let options = PairOptions::parse(rest)?;
            let code = options
                .code
                .as_deref()
                .ok_or("pair join needs --code <six words>")?;
            pair_join(&config, addr, code, &options)
        }
        [cmd, ..] if *cmd == "version" || *cmd == "--version" || *cmd == "-V" => {
            // The released artifacts are named by version and the install drill reinstalls one,
            // so the binary has to be able to say which release it is. Read from the manifest at
            // compile time: a literal here would drift the first time the version moves.
            println!("synkty {}", env!("CARGO_PKG_VERSION"));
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

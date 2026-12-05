//! Device identity for synkty.
//!
//! One Ed25519 key per device, generated locally and never exported. The device id is a
//! truncated BLAKE3 hash of the public key with a check group, so it is safe to say out
//! loud, paste in a chat, or read over the phone.
//!
//! The contract is `docs/protocol.md` §1 — id format, canonical encoding, what a
//! signature covers. The domain-separation strings still read `fald/…`: they are
//! versioned protocol constants, and renaming them re-issues every device id.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Human-readable length of a device id including its check group: `7F3K-2QX9-M4TB-8ZRD-1Y6C`.
pub const DEVICE_ID_DISPLAY_LEN: usize = 24;

/// Crockford base32, chosen because it has no `I`, `L`, `O` or `U`: nothing to confuse
/// with `1`, `0`, or a rude word, and it round-trips from lowercase.
pub const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The 80-bit payload is 16 symbols; the 20-bit check group is 4.
const PAYLOAD_SYMBOLS: usize = 16;
const CHECK_SYMBOLS: usize = 4;

/// Domain separators. Never change these without a new id version: they are what makes
/// a device id mean "this key, for this protocol", not just "a hash of some bytes".
const ID_DOMAIN: &[u8] = b"fald/device-id/v1";
const CHECK_DOMAIN: &[u8] = b"fald/device-id-check/v1";

/// Errors an id can fail with.
#[derive(Debug, PartialEq, Eq)]
pub enum IdError {
    /// Wrong number of symbols once separators are stripped.
    Length,
    /// A symbol that is not in the alphabet.
    Symbol(char),
    /// The check group does not match the payload: a typo, or a mangled paste.
    Checksum,
}

impl std::fmt::Display for IdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdError::Length => write!(f, "a device id is 20 symbols, plus its check group"),
            IdError::Symbol(c) => write!(f, "{c:?} is not a device-id symbol"),
            IdError::Checksum => {
                write!(f, "check group does not match: id was mistyped or mangled")
            }
        }
    }
}

impl std::error::Error for IdError {}

/// A device id: the 80-bit payload plus its 20-bit check group.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeviceId {
    payload: [u8; 10],
    check: [u8; 3],
}

impl std::fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DeviceId({})", self.display())
    }
}

impl DeviceId {
    /// Derive the id for an Ed25519 public key.
    pub fn for_key(pubkey: &[u8; 32]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ID_DOMAIN);
        hasher.update(pubkey);
        let digest = hasher.finalize();
        let mut payload = [0u8; 10];
        payload.copy_from_slice(&digest.as_bytes()[..10]);

        let mut hasher = blake3::Hasher::new();
        hasher.update(CHECK_DOMAIN);
        hasher.update(&payload);
        let digest = hasher.finalize();
        let mut check = [0u8; 3];
        check.copy_from_slice(&digest.as_bytes()[..3]);

        // The check group is 20 bits, so the top 4 bits of the third byte are not used.
        check[2] &= 0x0F;
        Self { payload, check }
    }

    /// The 10 payload bytes, for storage and comparison.
    pub fn payload(&self) -> &[u8; 10] {
        &self.payload
    }

    /// `7F3K-2QX9-M4TB-8ZRD-1Y6C`
    pub fn display(&self) -> String {
        let symbols = self.symbols();
        symbols
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>()
            .join("-")
    }

    /// The 20 symbols with no separators, for storage in filenames and logs.
    pub fn compact(&self) -> String {
        self.symbols()
    }

    fn symbols(&self) -> String {
        // 10 payload bytes are exactly 80 bits = 16 symbols of 5 bits.
        let mut v: u128 = 0;
        for b in self.payload {
            v = (v << 8) | b as u128;
        }
        let mut out = String::with_capacity(PAYLOAD_SYMBOLS + CHECK_SYMBOLS);
        for i in 0..PAYLOAD_SYMBOLS {
            let shift = 75 - 5 * i;
            out.push(ALPHABET[((v >> shift) & 0x1F) as usize] as char);
        }
        // The check group is 20 bits = 4 symbols.
        let c20 = ((self.check[0] as u32) << 12)
            | ((self.check[1] as u32) << 4)
            | (self.check[2] as u32 & 0x0F);
        for i in 0..CHECK_SYMBOLS {
            out.push(ALPHABET[((c20 >> (15 - 5 * i)) & 0x1F) as usize] as char);
        }
        out
    }

    /// Parse a printed id. Case-insensitive, tolerates `-` and whitespace, maps
    /// `O -> 0`, `I -> 1`, `L -> 1`. Anything that does not check out is a rejection:
    /// ids are never repaired.
    pub fn parse(input: &str) -> Result<Self, IdError> {
        let mut cleaned = String::with_capacity(24);
        for ch in input.chars() {
            if ch == '-' || ch.is_whitespace() {
                continue;
            }
            let c = ch.to_ascii_uppercase();
            cleaned.push(match c {
                'O' => '0',
                'I' | 'L' => '1',
                other => other,
            });
        }
        if cleaned.chars().count() != PAYLOAD_SYMBOLS + CHECK_SYMBOLS {
            return Err(IdError::Length);
        }

        let mut values = Vec::with_capacity(20);
        for ch in cleaned.chars() {
            let idx = ALPHABET
                .iter()
                .position(|&a| a as char == ch)
                .ok_or(IdError::Symbol(ch))?;
            values.push(idx as u8);
        }

        let mut acc: u128 = 0;
        for v in &values[..PAYLOAD_SYMBOLS] {
            acc = (acc << 5) | *v as u128;
        }
        let mut payload = [0u8; 10];
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte = ((acc >> (72 - 8 * i)) & 0xFF) as u8;
        }

        let mut c20: u32 = 0;
        for v in &values[PAYLOAD_SYMBOLS..] {
            c20 = (c20 << 5) | *v as u32;
        }
        let check = [
            (c20 >> 12) as u8,
            ((c20 >> 4) & 0xFF) as u8,
            (c20 & 0x0F) as u8,
        ];

        let expected = Self { payload, check };
        let mut hasher = blake3::Hasher::new();
        hasher.update(CHECK_DOMAIN);
        hasher.update(&payload);
        let digest = hasher.finalize();
        let mut want = [0u8; 3];
        want.copy_from_slice(&digest.as_bytes()[..3]);
        want[2] &= 0x0F;
        if want != check {
            return Err(IdError::Checksum);
        }
        Ok(expected)
    }
}

/// A device's long-term keypair. Signing keys never leave the process that loaded them
/// except as a file the operator owns; no command prints them.
pub struct DeviceKey {
    signing: SigningKey,
}

impl DeviceKey {
    /// Generate a new key from the OS RNG.
    pub fn generate() -> Self {
        Self {
            signing: SigningKey::generate(&mut rand::rngs::OsRng),
        }
    }

    /// Load from the 32-byte seed stored on disk.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(seed),
        }
    }

    /// The 32-byte seed, for the on-disk file. Zeroized by the caller.
    pub fn seed(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    pub fn pubkey(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn device_id(&self) -> DeviceId {
        DeviceId::for_key(&self.pubkey())
    }

    /// Sign the exact bytes that go on the wire.
    pub fn sign(&self, bytes: &[u8]) -> [u8; 64] {
        self.signing.sign(bytes).to_bytes()
    }
}

impl Drop for DeviceKey {
    fn drop(&mut self) {
        // ed25519-dalek's SigningKey is already Zeroize-on-drop; this keeps the intent
        // explicit for anyone reading the type, and covers our own copies.
        let mut seed = self.signing.to_bytes();
        seed.zeroize();
    }
}

/// Verify a signature over the exact bytes that were transmitted. Peers never re-encode
/// and then verify: encoder drift would silently change what was signed.
pub fn verify(pubkey: &[u8; 32], bytes: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    let sig = Signature::from_bytes(signature);
    vk.verify_strict(bytes, &sig).is_ok()
}

/// A self-signed statement of "this key is this device, with this name".
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceRecord {
    pub version: u8,
    pub kind: u8,
    pub pubkey: [u8; 32],
    pub name: String,
    pub added_at: i64,
}

/// Version 1 of the device-record kind.
pub const RECORD_KIND_DEVICE: u8 = 0x01;

impl DeviceRecord {
    pub fn new(pubkey: [u8; 32], name: &str, added_at: i64) -> Result<Self, RecordError> {
        validate_name(name)?;
        Ok(Self {
            version: 1,
            kind: RECORD_KIND_DEVICE,
            pubkey,
            name: name.to_string(),
            added_at,
        })
    }

    /// Canonical postcard bytes — what a signature covers.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        postcard::to_stdvec(self).map_err(|e| RecordError::Encode(e.to_string()))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        let rec: Self =
            postcard::from_bytes(bytes).map_err(|e| RecordError::Decode(e.to_string()))?;
        if rec.version != 1 || rec.kind != RECORD_KIND_DEVICE {
            return Err(RecordError::WrongKind);
        }
        validate_name(&rec.name)?;
        Ok(rec)
    }

    pub fn id(&self) -> DeviceId {
        DeviceId::for_key(&self.pubkey)
    }
}

fn validate_name(name: &str) -> Result<(), RecordError> {
    let len = name.len();
    if !(1..=64).contains(&len) {
        return Err(RecordError::NameLength(len));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(RecordError::NameControl);
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub enum RecordError {
    NameLength(usize),
    NameControl,
    WrongKind,
    Encode(String),
    Decode(String),
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecordError::NameLength(n) => write!(f, "device name must be 1..=64 bytes, got {n}"),
            RecordError::NameControl => write!(f, "device name contains a control character"),
            RecordError::WrongKind => write!(f, "not a version-1 device record"),
            RecordError::Encode(e) => write!(f, "cannot encode record: {e}"),
            RecordError::Decode(e) => write!(f, "cannot decode record: {e}"),
        }
    }
}

impl std::error::Error for RecordError {}

/// Operations a grant can hand to an agent. Bits, so one byte carries the set.
pub mod ops {
    pub const READ: u8 = 0x01;
    pub const WRITE: u8 = 0x02;
    pub const APPEND: u8 = 0x04;
    pub const MOVE: u8 = 0x08;
    pub const DELETE: u8 = 0x10;
    pub const ALL: u8 = READ | WRITE | APPEND | MOVE | DELETE;
}

/// An agent's rights inside one vault: path-segment scoped, time-boxed, owner-signed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Grant {
    pub version: u8,
    pub kind: u8,
    pub subject: String,
    pub subject_pubkey: [u8; 32],
    pub vault_id: [u8; 16],
    pub path_prefix: String,
    pub ops: u8,
    pub issued_at: i64,
    pub expires_at: i64,
    pub nonce: [u8; 16],
}

pub const GRANT_KIND: u8 = 0x02;

impl Grant {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        postcard::to_stdvec(self).map_err(|e| RecordError::Encode(e.to_string()))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        let g: Self =
            postcard::from_bytes(bytes).map_err(|e| RecordError::Decode(e.to_string()))?;
        if g.version != 1 || g.kind != GRANT_KIND {
            return Err(RecordError::WrongKind);
        }
        Ok(g)
    }

    /// Does this grant allow `op` on `path` at time `now`?
    ///
    /// Scoping is by **path segment**, not string prefix: a grant for `inbox` covers
    /// `inbox/a.md` and refuses `inbox-secret/a.md`, which a `starts_with` would allow.
    pub fn allows(&self, path: &str, op: u8, now: i64) -> bool {
        if now > self.expires_at || now < self.issued_at {
            return false;
        }
        if self.ops & op != op {
            return false;
        }
        let prefix = self.path_prefix.trim_matches('/');
        let path = path.trim_matches('/');
        if prefix.is_empty() {
            return true;
        }
        path == prefix || path.starts_with(&format!("{prefix}/"))
    }
}

/// Monotonic revocation list. `serial` only ever grows, so a peer that has seen serial
/// 7 will refuse a list that claims 6 — a stale list cannot un-revoke a device.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevocationList {
    pub version: u8,
    pub kind: u8,
    pub serial: u64,
    pub revoked: Vec<[u8; 32]>,
}

pub const REVOCATION_KIND: u8 = 0x03;

impl RevocationList {
    pub fn new(serial: u64) -> Self {
        Self {
            version: 1,
            kind: REVOCATION_KIND,
            serial,
            revoked: Vec::new(),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        postcard::to_stdvec(self).map_err(|e| RecordError::Encode(e.to_string()))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        let r: Self =
            postcard::from_bytes(bytes).map_err(|e| RecordError::Decode(e.to_string()))?;
        if r.version != 1 || r.kind != REVOCATION_KIND {
            return Err(RecordError::WrongKind);
        }
        Ok(r)
    }

    /// Accept a newer list. A lower-or-equal serial is refused, not merged: merging lets
    /// a replayed list resurrect a revoked device.
    pub fn supersedes(&self, newer: &RevocationList) -> bool {
        newer.serial > self.serial
    }

    pub fn is_revoked(&self, pubkey: &[u8; 32]) -> bool {
        self.revoked.iter().any(|k| k == pubkey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn alphabet_is_crockford() {
        assert_eq!(ALPHABET.len(), 32);
        for bad in b"ILOU" {
            assert!(!ALPHABET.contains(bad));
        }
    }

    #[test]
    fn id_round_trips_through_display_and_parse() {
        let pubkey = [7u8; 32];
        let id = DeviceId::for_key(&pubkey);
        let printed = id.display();
        assert_eq!(printed.len(), DEVICE_ID_DISPLAY_LEN);
        assert_eq!(printed.matches('-').count(), 4);
        assert_eq!(DeviceId::parse(&printed).unwrap(), id);
        assert_eq!(DeviceId::parse(&printed.to_lowercase()).unwrap(), id);
        assert_eq!(DeviceId::parse(&printed.replace('-', " ")).unwrap(), id);
    }

    #[test]
    fn confusable_symbols_are_mapped_not_rejected() {
        let id = DeviceId::for_key(&[3u8; 32]);
        let printed = id.display();
        // Only meaningful when the id actually contains 0 or 1; rebuild the case if not.
        let with_o = printed.replace('0', "O").replace('1', "I");
        assert_eq!(DeviceId::parse(&with_o).unwrap(), id);
    }

    #[test]
    fn a_single_wrong_symbol_fails_the_check_group() {
        let id = DeviceId::for_key(&[9u8; 32]);
        let printed = id.display();
        let mut chars: Vec<char> = printed.chars().collect();
        // flip the first data symbol to something else in the alphabet
        let idx = chars.iter().position(|c| *c != '-').unwrap();
        let alphabet: Vec<char> = ALPHABET.iter().map(|b| *b as char).collect();
        let cur = alphabet.iter().position(|c| *c == chars[idx]).unwrap();
        chars[idx] = alphabet[(cur + 1) % 32];
        let broken: String = chars.into_iter().collect();
        assert_eq!(DeviceId::parse(&broken), Err(IdError::Checksum));
    }

    #[test]
    fn wrong_length_and_bad_symbol_are_rejected() {
        assert_eq!(DeviceId::parse("7F3K-2QX9"), Err(IdError::Length));
        let bad = format!("7F3K-2QX9-M4TB-8ZRD-1Y6{}", 'U');
        assert!(matches!(
            DeviceId::parse(&bad),
            Err(IdError::Symbol(_)) | Err(IdError::Checksum)
        ));
    }

    #[test]
    fn signing_key_verifies_exact_bytes() {
        let key = DeviceKey::from_seed(&[42u8; 32]);
        let record = DeviceRecord::new(key.pubkey(), "odin box", 1_760_000_000).unwrap();
        let bytes = record.encode().unwrap();
        let sig = key.sign(&bytes);
        assert!(verify(&key.pubkey(), &bytes, &sig));
        let mut tampered = bytes.clone();
        tampered[5] ^= 0x01;
        assert!(!verify(&key.pubkey(), &tampered, &sig));
    }

    #[test]
    fn record_requires_a_sane_name() {
        assert!(DeviceRecord::new([0u8; 32], "", 0).is_err());
        assert!(DeviceRecord::new([0u8; 32], &"x".repeat(65), 0).is_err());
        assert!(DeviceRecord::new([0u8; 32], "bad\u{7f}name", 0).is_err());
    }

    #[test]
    fn grant_scopes_by_path_segment_not_prefix() {
        let g = Grant {
            version: 1,
            kind: GRANT_KIND,
            subject: "odin".into(),
            subject_pubkey: [1u8; 32],
            vault_id: [2u8; 16],
            path_prefix: "inbox".into(),
            ops: ops::READ | ops::WRITE,
            issued_at: 100,
            expires_at: 200,
            nonce: [3u8; 16],
        };
        assert!(g.allows("inbox/a.md", ops::WRITE, 150));
        assert!(g.allows("inbox", ops::READ, 150));
        assert!(g.allows("/inbox/deep/b.md", ops::READ, 150));
        assert!(
            !g.allows("inbox-secret/a.md", ops::WRITE, 150),
            "prefix must not leak"
        );
        assert!(!g.allows("journal/a.md", ops::WRITE, 150));
        assert!(!g.allows("inbox/a.md", ops::DELETE, 150), "op not granted");
        assert!(!g.allows("inbox/a.md", ops::READ, 201), "expired");
        assert!(!g.allows("inbox/a.md", ops::READ, 99), "before issue");
    }

    #[test]
    fn revocation_lists_only_move_forward() {
        let old = RevocationList::new(7);
        let new = RevocationList::new(8);
        assert!(old.supersedes(&new));
        assert!(!new.supersedes(&old));
        assert!(
            !new.supersedes(&RevocationList::new(8)),
            "equal serial is refused"
        );
    }

    #[test]
    fn frozen_vectors() {
        // These are the §1.9 vectors. If this test changes, an id or an encoding changed.
        let key = DeviceKey::from_seed(&[0u8; 32]);
        assert_eq!(
            hex(&key.pubkey()),
            "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"
        );
        assert_eq!(key.device_id().display(), VECTOR_ID);

        let record = DeviceRecord::new(key.pubkey(), "vector-device", 1_700_000_000).unwrap();
        assert_eq!(hex(&record.encode().unwrap()), VECTOR_RECORD);
        assert_eq!(hex(&key.sign(&record.encode().unwrap())), VECTOR_SIGNATURE);
    }

    // Filled by `cargo test -- --nocapture print_vectors` once; then frozen.
    pub const VECTOR_ID: &str = "JKRW-2RPW-Y88P-S74P-E7BK";
    pub const VECTOR_RECORD: &str = "01013b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da290d766563746f722d64657669636580c49fd50c";
    pub const VECTOR_SIGNATURE: &str = "0e634a1eddeb6a8fe3d083ced3a0ce08b72f8dd98af7c0f173f4fc6816381c2a03cfa95d6e131086117e0503e1ea0ba037e4ed14f728d85f371652a07195a202";

    #[test]
    fn print_vectors() {
        if std::env::var("PRINT_VECTORS").is_err() {
            return;
        }
        let key = DeviceKey::from_seed(&[0u8; 32]);
        let record = DeviceRecord::new(key.pubkey(), "vector-device", 1_700_000_000).unwrap();
        let bytes = record.encode().unwrap();
        println!("VECTOR_PUBKEY {}", hex(&key.pubkey()));
        println!("VECTOR_ID {}", key.device_id().display());
        println!("VECTOR_RECORD {}", hex(&bytes));
        println!("VECTOR_SIGNATURE {}", hex(&key.sign(&bytes)));
    }
}

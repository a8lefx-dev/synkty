//! Device identity for synkty.
//!
//! One Ed25519 key per device, generated locally and never exported. The device id is a
//! truncated BLAKE3 hash of the public key with a check group, so it is safe to say out
//! loud, paste in a chat, or read over the phone.
//!
//! The contract is `docs/protocol.md` §1 — id format, canonical encoding, what a
//! signature covers. The domain-separation strings are `synkty/…`: they are versioned
//! protocol constants, and renaming one re-issues every device id.
//!
//! Every signed object travels as one envelope, [`Signed<P>`]:
//! `version ‖ kind ‖ suite ‖ payload ‖ signer ‖ signature`. The payload is the canonical
//! postcard bytes of the object; the signature covers a domain string and the transmitted
//! bytes *before* the signature field, so a verifier never re-encodes. The decision and
//! its consequences are recorded in `docs/decisions/0002-signed-envelope.md`.

pub mod access;
pub mod clock;
pub mod corpus;
pub mod fingerprint;
pub mod membership;
pub mod pairing;
pub mod path;
pub mod recovery;
pub mod revocation;
pub mod role;
pub mod store;
pub mod wordlist;
pub mod wrapping;

pub use access::{authorise, AccessError, AccessRequest};
pub use fingerprint::{confirm_fingerprint, Fingerprint, PairError, ParseFingerprintError};
pub use role::{permits, permits_wire, permits_with_grant, role_from_wire, role_to_wire, Op, Role};

use std::marker::PhantomData;

use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Human-readable length of a device id including its check group: `7F3K-2QX9-M4TB-8ZRD-1Y6C`.
pub const DEVICE_ID_DISPLAY_LEN: usize = 24;

/// The transmitted payload of a device id: 80 bits. Named so `identity vectors --check` prints the
/// number the bytes actually are rather than a literal repeated in a second place.
pub const DEVICE_ID_PAYLOAD_BYTES: usize = 10;

/// Crockford base32, chosen because it has no `I`, `L`, `O` or `U`: nothing to confuse
/// with `1`, `0`, or a rude word, and it round-trips from lowercase.
pub const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The 80-bit payload is 16 symbols; the 20-bit check group is 4.
const PAYLOAD_SYMBOLS: usize = 16;
const CHECK_SYMBOLS: usize = 4;

/// The 20-bit check group for a 10-byte identifier payload.
///
/// One derivation for every printed identifier: a device id and a record fingerprint differ in what
/// they hash, never in how the check group is computed. The top 4 bits of the third byte are unused.
pub(crate) fn id_check(payload: &[u8; 10]) -> [u8; 3] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CHECK_DOMAIN);
    hasher.update(payload);
    let digest = hasher.finalize();
    let mut check = [0u8; 3];
    check.copy_from_slice(&digest.as_bytes()[..3]);
    check[2] &= 0x0F;
    check
}

/// Render 10 payload bytes plus a 20-bit check group as 20 Crockford symbols.
///
/// One renderer for every printed identifier here: a device id and a record fingerprint must not
/// be able to drift into two different alphabets or group lengths, because a human reads both
/// aloud to compare them.
pub(crate) fn render_groups(payload: &[u8; 10], check: &[u8; 3]) -> String {
    // 10 payload bytes are exactly 80 bits = 16 symbols of 5 bits.
    let mut v: u128 = 0;
    for b in payload {
        v = (v << 8) | *b as u128;
    }
    let mut out = String::with_capacity(PAYLOAD_SYMBOLS + CHECK_SYMBOLS);
    for i in 0..PAYLOAD_SYMBOLS {
        let shift = 75 - 5 * i;
        out.push(ALPHABET[((v >> shift) & 0x1F) as usize] as char);
    }
    // The check group is 20 bits = 4 symbols.
    let c20 = ((check[0] as u32) << 12) | ((check[1] as u32) << 4) | (check[2] as u32 & 0x0F);
    for i in 0..CHECK_SYMBOLS {
        out.push(ALPHABET[((c20 >> (15 - 5 * i)) & 0x1F) as usize] as char);
    }
    out
}

/// Domain separators. Never change these without a new id version: they are what makes
/// a device id mean "this key, for this protocol", not just "a hash of some bytes".
const ID_DOMAIN: &[u8] = b"synkty/device-id/v1";
const CHECK_DOMAIN: &[u8] = b"synkty/device-id-check/v1";

/// What the signature actually covers. A separate domain string, not a hash of the
/// payload: Ed25519 already hashes, and a prehash would only add a second thing to get
/// wrong. `docs/log-format.md` OPEN-2 asked this question; ADR 0002 answers it.
const SIG_DOMAIN: &[u8] = b"synkty/sig/v1";

/// Envelope format version. A new envelope layout is a new version here, not a silent
/// reinterpretation of the same bytes.
pub const ENVELOPE_VERSION: u8 = 1;

/// Signature suites. One today; the field exists so a second one is additive.
pub const SUITE_ED25519: u8 = 0x01;

/// Object kinds, carried once — in the envelope — never repeated inside a payload.
pub const KIND_DEVICE_RECORD: u8 = 0x01;
pub const KIND_GRANT: u8 = 0x02;
pub const KIND_REVOCATION: u8 = 0x03;
/// Reserved for membership records; no code produces it yet.
pub const KIND_MEMBERSHIP: u8 = 0x04;
/// One revocation record, per target. `0x03` stays the snapshot list.
pub const KIND_REVOCATION_RECORD: u8 = 0x05;
/// An owner recovery record: a vault key sealed under words that live on paper. §1.12.
///
/// The sync layer must refuse to transmit this kind. A recovery record that travels is an
/// encrypted vault key in a stranger's log, and the whole point of the words is that they are
/// somewhere the network is not.
pub const KIND_RECOVERY_RECORD: u8 = 0x06;

/// Largest payload an envelope will accept. Revocation lists are the only object that
/// grows, at 32 bytes per device: 64 KiB is 2,048 devices, far past any M0 vault, and
/// still far under the 1 MiB frame cap in `docs/protocol.md` §1.8.
pub const MAX_PAYLOAD_BYTES: usize = 65_536;

/// An Ed25519 signature is a fixed 64 bytes; fixed size is what makes the transmitted
/// bytes a prefix of the signed bytes.
const SIG_LEN: usize = 64;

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

        let check = id_check(&payload);
        Self { payload, check }
    }

    /// Rebuild an id from its 10 transmitted bytes, recomputing the check group. Used
    /// when reading the signer field of an envelope: the bytes on the wire are the
    /// payload, and the check group is derived, never trusted from input.
    pub fn from_payload(payload: [u8; 10]) -> Self {
        let check = id_check(&payload);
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
        render_groups(&self.payload, &self.check)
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

/// A signing seed on its way to or from disk.
///
/// The raw `[u8; 32]` that [`DeviceKey::seed`] used to hand out was a footgun: an array cannot
/// zeroise itself on drop, cannot refuse to be printed, and carries no type-level marker that it
/// is secret. This wrapper is the smallest thing that has all three, so a caller can move a seed
/// around without being one `{:?}` away from writing a private key into a log.
pub struct Seed([u8; 32]);

impl Seed {
    /// The bytes, for writing the key file. Borrowed, not copied, so there is no second copy to
    /// forget to zeroise.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for Seed {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl Zeroize for Seed {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for Seed {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl std::fmt::Debug for Seed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Seed(<redacted>)")
    }
}

/// A device's long-term keypair. Signing keys never leave the process that loaded them
/// except as a file the operator owns; no command prints them.
pub struct DeviceKey {
    signing: SigningKey,
}

impl std::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Deliberately not delegating to `SigningKey`'s own `Debug`: that would make this type's
        // redaction depend on a dependency's impl staying safe across versions. Public data only:
        // the device id and the verifying key are the things a person needs to identify a device.
        f.debug_struct("DeviceKey")
            .field("device_id", &DeviceId::for_key(&self.pubkey()).display())
            .finish_non_exhaustive()
    }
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

    /// The 32-byte seed, for the on-disk file, wrapped so it cannot be printed and is zeroised
    /// when it goes out of scope.
    pub fn seed(&self) -> Seed {
        Seed(self.signing.to_bytes())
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

/// Verify a signature over the exact bytes that were transmitted. Peers never re-encode
/// and then verify: encoder drift would silently change what was signed.
pub fn verify(pubkey: &[u8; 32], bytes: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    let sig = Signature::from_bytes(signature);
    vk.verify_strict(bytes, &sig).is_ok()
}

/// On-disk length of the encryption key file: `epoch (4, little endian) ‖ secret (32)`.
pub const ENCRYPTION_KEY_LEN: usize = 4 + 32;

/// A device's X25519 keypair, kept separate from the signing key on purpose.
///
/// `docs/v1-contract.md` requires a **separately rotatable** encryption key and an epoch, so
/// this is not derived from the Ed25519 scalar: deriving it would tie DH to signing and make
/// rotating one rotate the other. The epoch lives in the same file as the secret so the two
/// cannot drift — a key with the wrong epoch cannot be constructed by accident.
pub struct EncryptionKey {
    epoch: u32,
    secret: [u8; 32],
}

impl EncryptionKey {
    /// A fresh key at `epoch`. Epoch 0 is reserved for "no key" and rejected.
    pub fn generate(epoch: u32) -> Self {
        let mut secret = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut secret);
        Self { epoch, secret }
    }

    /// Fixed-seed constructor, for vectors and tests only.
    pub fn from_seed(epoch: u32, seed: &[u8; 32]) -> Self {
        Self {
            epoch,
            secret: *seed,
        }
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// The public half, as it appears in a `DeviceRecord`.
    ///
    /// X25519 clamps the scalar and multiplies the base point; `mul_base_clamped` is exactly
    /// that, in constant time.
    pub fn public(&self) -> [u8; 32] {
        MontgomeryPoint::mul_base_clamped(self.secret).to_bytes()
    }

    /// X25519 with a peer's public half: the shared secret a vault key is wrapped under.
    ///
    /// `None` for a peer key whose product is the all-zero point — a low-order key that would
    /// otherwise yield a shared secret an attacker knows. X25519 itself cannot signal this
    /// (RFC 7748 §6.1), so the check lives here rather than at every call site.
    pub fn diffie_hellman(&self, peer_public: &[u8; 32]) -> Option<[u8; 32]> {
        let shared = MontgomeryPoint(*peer_public)
            .mul_clamped(self.secret)
            .to_bytes();
        if shared == [0u8; 32] {
            None
        } else {
            Some(shared)
        }
    }

    /// The file layout, verbatim: 36 bytes, no framing, no padding.
    pub fn encode(&self) -> [u8; ENCRYPTION_KEY_LEN] {
        let mut out = [0u8; ENCRYPTION_KEY_LEN];
        out[..4].copy_from_slice(&self.epoch.to_le_bytes());
        out[4..].copy_from_slice(&self.secret);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        if bytes.len() != ENCRYPTION_KEY_LEN {
            return Err(RecordError::EncryptionKeyLength(bytes.len()));
        }
        let mut epoch_bytes = [0u8; 4];
        epoch_bytes.copy_from_slice(&bytes[..4]);
        let epoch = u32::from_le_bytes(epoch_bytes);
        if epoch == 0 {
            return Err(RecordError::EpochZero);
        }
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&bytes[4..]);
        if secret == [0u8; 32] {
            return Err(RecordError::BadEncryptionKey);
        }
        Ok(Self { epoch, secret })
    }
}

impl Drop for EncryptionKey {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl std::fmt::Debug for EncryptionKey {
    /// Never derived. A derived `Debug` would print the secret, and the first person to debug a
    /// key-handling path would paste it into an issue.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptionKey")
            .field("epoch", &self.epoch)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// An object that can be signed. `KIND` is the envelope's declaration of what the payload
/// is, so a payload can never claim a kind that disagrees with its envelope.
pub trait Payload: Serialize + DeserializeOwned + Sized {
    const KIND: u8;

    /// Structural checks that do not need a key: name rules, canonical ordering, field
    /// ranges. `decode` runs this before handing the payload back.
    fn validate(&self) -> Result<(), RecordError> {
        Ok(())
    }
}

/// A 64-byte signature, encoded as 64 raw bytes. serde's built-in array support stops at
/// 32 elements, and a length-prefixed `Vec<u8>` would put a byte *before* the signature
/// instead of leaving it flush at the end — which is what lets the signed region be a
/// plain truncation of the transmitted bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sig64([u8; SIG_LEN]);

impl Serialize for Sig64 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut t = s.serialize_tuple(SIG_LEN)?;
        for b in self.0.iter() {
            t.serialize_element(b)?;
        }
        t.end()
    }
}

impl<'de> Deserialize<'de> for Sig64 {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct SigVisitor;

        impl<'de> serde::de::Visitor<'de> for SigVisitor {
            type Value = Sig64;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{SIG_LEN} signature bytes")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Sig64, A::Error> {
                let mut out = [0u8; SIG_LEN];
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element::<u8>()?
                        .ok_or_else(|| serde::de::Error::invalid_length(i, &self))?;
                }
                if seq.next_element::<u8>()?.is_some() {
                    return Err(serde::de::Error::invalid_length(SIG_LEN + 1, &self));
                }
                Ok(Sig64(out))
            }
        }

        d.deserialize_tuple(SIG_LEN, SigVisitor)
    }
}

/// The wire layout, exactly as it is encoded. Kept separate from [`Signed`] so encoding
/// and decoding never depend on the payload type's own serde shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RawEnvelope {
    version: u8,
    kind: u8,
    suite: u8,
    payload: Vec<u8>,
    signer: [u8; 10],
    signature: Sig64,
}

/// One signed object: the only shape any signed thing travels in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed<P: Payload> {
    raw: RawEnvelope,
    _payload: PhantomData<P>,
}

impl<P: Payload> Signed<P> {
    /// Encode `payload` canonically, then sign the domain string and the envelope bytes
    /// that precede the signature field.
    pub fn sign(key: &DeviceKey, payload: &P) -> Result<Self, RecordError> {
        payload.validate()?;
        let bytes = postcard::to_stdvec(payload).map_err(encode_err)?;
        if bytes.len() > MAX_PAYLOAD_BYTES {
            return Err(RecordError::PayloadTooLarge(bytes.len()));
        }
        let signer = *key.device_id().payload();
        let mut raw = RawEnvelope {
            version: ENVELOPE_VERSION,
            kind: P::KIND,
            suite: SUITE_ED25519,
            payload: bytes,
            signer,
            signature: Sig64([0u8; SIG_LEN]),
        };
        let unsigned = raw.encode_prefix()?;
        raw.signature = Sig64(key.sign(&signed_bytes(&unsigned)));
        Ok(Self {
            raw,
            _payload: PhantomData,
        })
    }

    /// The transmitted bytes. The signed region is this minus the trailing signature.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        self.raw.encode()
    }

    /// Parse an envelope and check everything that does not need a public key: envelope
    /// version, declared kind, suite, payload size, trailing bytes, payload shape.
    /// A signature is *not* checked here — that needs the signer's key.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        let (raw, rest) = postcard::take_from_bytes::<RawEnvelope>(bytes).map_err(decode_err)?;
        if !rest.is_empty() {
            return Err(RecordError::TrailingBytes(rest.len()));
        }
        if raw.version != ENVELOPE_VERSION {
            return Err(RecordError::EnvelopeVersion(raw.version));
        }
        if raw.kind != P::KIND {
            return Err(RecordError::KindMismatch {
                expected: P::KIND,
                got: raw.kind,
            });
        }
        if raw.suite != SUITE_ED25519 {
            return Err(RecordError::Suite(raw.suite));
        }
        if raw.payload.len() > MAX_PAYLOAD_BYTES {
            return Err(RecordError::PayloadTooLarge(raw.payload.len()));
        }
        let signed = Self {
            raw,
            _payload: PhantomData,
        };
        // Shape checks on the payload itself, so a caller never holds an invalid object.
        signed.payload()?;
        Ok(signed)
    }

    /// True when the signature verifies against `signer_pubkey` **and** that key really
    /// hashes to the signer id in the envelope. The second half is what stops a valid
    /// signature by some other key from being relabelled as this device.
    pub fn verify(&self, signer_pubkey: &[u8; 32]) -> bool {
        if DeviceId::for_key(signer_pubkey).payload() != &self.raw.signer {
            return false;
        }
        let Ok(prefix) = self.raw.encode_prefix() else {
            return false;
        };
        verify(signer_pubkey, &signed_bytes(&prefix), &self.raw.signature.0)
    }

    /// The decoded payload. Cheap enough to call repeatedly; every call re-checks shape
    /// so a tampered payload cannot slip through as a valid object.
    ///
    /// Trailing bytes *inside* the payload are refused, not ignored. `postcard::from_bytes`
    /// accepts them, which would give one signed object two encodings — and the protocol's
    /// claim is one. The envelope level already refuses trailing bytes for the same reason;
    /// this closes the same hole one level down.
    pub fn payload(&self) -> Result<P, RecordError> {
        let (p, rest) = postcard::take_from_bytes::<P>(&self.raw.payload).map_err(decode_err)?;
        if !rest.is_empty() {
            return Err(RecordError::PayloadTrailing(rest.len()));
        }
        p.validate()?;
        Ok(p)
    }

    /// Who claims to have signed it. Trust in that claim comes from [`Signed::verify`]
    /// against a key you already decided to trust.
    pub fn signer(&self) -> DeviceId {
        DeviceId::from_payload(self.raw.signer)
    }

    pub fn kind(&self) -> u8 {
        self.raw.kind
    }

    pub fn suite(&self) -> u8 {
        self.raw.suite
    }

    /// The 64 signature bytes, for storage or for a caller that verifies elsewhere.
    pub fn signature(&self) -> &[u8; 64] {
        &self.raw.signature.0
    }
}

impl RawEnvelope {
    fn encode(&self) -> Result<Vec<u8>, RecordError> {
        postcard::to_stdvec(self).map_err(encode_err)
    }

    /// The transmitted bytes without the signature: what the signature covers, once the
    /// domain string is prefixed. Fixed-size signature means this is a plain truncation,
    /// never a second encoding of the same fields.
    fn encode_prefix(&self) -> Result<Vec<u8>, RecordError> {
        let mut bytes = self.encode()?;
        let keep = bytes.len().checked_sub(SIG_LEN).ok_or(RecordError::Encode(
            "envelope shorter than its signature".into(),
        ))?;
        bytes.truncate(keep);
        Ok(bytes)
    }
}

/// domain ‖ envelope prefix. The domain stops a signature made for one protocol context
/// from being replayed in another.
fn signed_bytes(prefix: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SIG_DOMAIN.len() + prefix.len());
    out.extend_from_slice(SIG_DOMAIN);
    out.extend_from_slice(prefix);
    out
}

fn encode_err(e: postcard::Error) -> RecordError {
    RecordError::Encode(e.to_string())
}

fn decode_err(e: postcard::Error) -> RecordError {
    RecordError::Decode(e.to_string())
}

/// A self-signed statement of "this key is this device, with this name, at this epoch".
///
/// Field order is the contract's: signing key, encryption key, epoch, then the human fields.
/// The encryption key is the device's X25519 public half and the epoch is the generation it
/// belongs to, so a peer can tell a rotated key from a stale one without any other state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceRecord {
    pub pubkey: [u8; 32],
    pub x25519_pub: [u8; 32],
    pub key_epoch: u32,
    pub name: String,
    pub added_at: i64,
}

impl DeviceRecord {
    pub fn new(
        pubkey: [u8; 32],
        x25519_pub: [u8; 32],
        key_epoch: u32,
        name: &str,
        added_at: i64,
    ) -> Result<Self, RecordError> {
        let rec = Self {
            pubkey,
            x25519_pub,
            key_epoch,
            name: name.to_string(),
            added_at,
        };
        rec.validate()?;
        Ok(rec)
    }

    /// Build the record for a device key and its encryption key.
    pub fn for_keys(
        key: &DeviceKey,
        encryption: &EncryptionKey,
        name: &str,
        added_at: i64,
    ) -> Result<Self, RecordError> {
        Self::new(
            key.pubkey(),
            encryption.public(),
            encryption.epoch(),
            name,
            added_at,
        )
    }

    pub fn id(&self) -> DeviceId {
        DeviceId::for_key(&self.pubkey)
    }
}

impl Payload for DeviceRecord {
    const KIND: u8 = KIND_DEVICE_RECORD;

    fn validate(&self) -> Result<(), RecordError> {
        validate_name(&self.name)?;
        if self.x25519_pub == [0u8; 32] {
            return Err(RecordError::BadEncryptionKey);
        }
        if self.key_epoch == 0 {
            return Err(RecordError::EpochZero);
        }
        Ok(())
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
    EnvelopeVersion(u8),
    KindMismatch {
        expected: u8,
        got: u8,
    },
    Suite(u8),
    PayloadTooLarge(usize),
    TrailingBytes(usize),
    PayloadTrailing(usize),
    EncryptionKeyLength(usize),
    BadEncryptionKey,
    EpochZero,
    Path(crate::path::PathError),
    OpsUnknown(u8),
    RevocationsNotCanonical,
    Signature,
    RevocationVersion(u8),
    RevocationSerialZero,
    RevocationTargetZero,
    RevocationReason(u8),
    RevocationStale {
        serial: u64,
        high_water: u64,
    },
    RevocationGap {
        serial: u64,
        expected: u64,
    },
    /// §1.11: `0x00` is "not stated" and is not a role; anything outside 0x01..=0x03 is refused at
    /// decode rather than defaulted or clamped.
    UnknownRole(u8),
    /// §1.11 rule 2: the grantor does not hold owner for this vault in the local view.
    MembershipNotOwner {
        grantor: [u8; 32],
    },
    /// §1.11 rule 1: the grantor's key is not a device this peer trusts.
    UntrustedGrantor {
        grantor: [u8; 32],
    },
    /// An empty vault admits exactly one self-grant (§1.11 genesis), and this record is not it.
    MembershipGenesis,
    /// §1.11 rule 3: an epoch at or below the one held is a replay, not a new grant.
    MembershipStale {
        epoch: u64,
        held: u64,
    },
    /// §1.11 rule 4: two different records at one epoch. The held one stays; an owner must issue
    /// `epoch + 1`.
    MembershipFork {
        epoch: u64,
    },
    Encode(String),
    Decode(String),
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecordError::NameLength(n) => write!(f, "device name must be 1..=64 bytes, got {n}"),
            RecordError::NameControl => write!(f, "device name contains a control character"),
            RecordError::WrongKind => write!(f, "not a version-1 device record"),
            RecordError::EnvelopeVersion(v) => write!(f, "unsupported envelope version {v}"),
            RecordError::KindMismatch { expected, got } => {
                write!(f, "envelope kind {got:#04x} is not {expected:#04x}")
            }
            RecordError::Suite(s) => write!(f, "unsupported signature suite {s:#04x}"),
            RecordError::PayloadTooLarge(n) => {
                write!(f, "payload is {n} bytes, limit is {MAX_PAYLOAD_BYTES}")
            }
            RecordError::TrailingBytes(n) => write!(f, "{n} bytes follow a complete envelope"),
            RecordError::PayloadTrailing(n) => {
                write!(f, "{n} bytes follow a complete payload inside the envelope")
            }
            RecordError::EncryptionKeyLength(n) => {
                write!(
                    f,
                    "encryption key file must be {ENCRYPTION_KEY_LEN} bytes, got {n}"
                )
            }
            RecordError::BadEncryptionKey => write!(f, "encryption key is all zero"),
            RecordError::EpochZero => write!(f, "key epoch 0 is reserved for \"no key\""),
            RecordError::Path(path::PathError::DotDotSegment) => {
                write!(f, "path prefix contains a `..` segment")
            }
            RecordError::Path(e) => write!(f, "invalid path prefix: {e}"),
            RecordError::OpsUnknown(b) => write!(f, "unknown op bits {b:#04x}"),
            RecordError::RevocationsNotCanonical => {
                write!(f, "revocation list is not sorted and deduplicated")
            }
            RecordError::Signature => write!(f, "signature does not verify against that key"),
            RecordError::RevocationVersion(v) => {
                write!(f, "unsupported revocation record version {v}")
            }
            RecordError::RevocationSerialZero => {
                write!(f, "revocation serial 0 is the empty snapshot, not a record")
            }
            RecordError::RevocationTargetZero => write!(f, "revocation target is all zero"),
            RecordError::RevocationReason(r) => write!(f, "unknown revocation reason {r:#04x}"),
            RecordError::RevocationStale { serial, high_water } => write!(
                f,
                "revocation serial {serial} is not newer than {high_water}"
            ),
            RecordError::RevocationGap { serial, expected } => write!(
                f,
                "revocation serial {serial} skips {expected}: ask for the snapshot"
            ),
            RecordError::UnknownRole(role) => write!(f, "unknown membership role {role:#04x}"),
            RecordError::MembershipNotOwner { grantor } => write!(
                f,
                "grantor {:?} does not own this vault",
                DeviceId::for_key(grantor)
            ),
            RecordError::UntrustedGrantor { grantor } => write!(
                f,
                "grantor {:?} is not a device this peer trusts",
                DeviceId::for_key(grantor)
            ),
            RecordError::MembershipGenesis => {
                write!(
                    f,
                    "an empty vault admits only a self-granted owner at epoch 1"
                )
            }
            RecordError::MembershipStale { epoch, held } => {
                write!(f, "membership epoch {epoch} is not above the held {held}")
            }
            RecordError::MembershipFork { epoch } => write!(
                f,
                "two membership records claim epoch {epoch}; the held one stays"
            ),
            RecordError::Encode(e) => write!(f, "cannot encode: {e}"),
            RecordError::Decode(e) => write!(f, "cannot decode: {e}"),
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
    pub subject: String,
    pub subject_pubkey: [u8; 32],
    pub vault_id: [u8; 16],
    pub path_prefix: String,
    pub ops: u8,
    pub issued_at: i64,
    pub expires_at: i64,
    pub nonce: [u8; 16],
}

impl Grant {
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

impl Payload for Grant {
    const KIND: u8 = KIND_GRANT;

    fn validate(&self) -> Result<(), RecordError> {
        if self.ops & !ops::ALL != 0 {
            return Err(RecordError::OpsUnknown(self.ops));
        }
        // One validator for every path and prefix in the protocol.
        path::validate_prefix(&self.path_prefix).map_err(RecordError::Path)?;
        validate_name(&self.subject)
    }
}

/// Monotonic revocation list. `serial` only ever grows, so a peer that has seen serial
/// 7 will refuse a list that claims 6 — a stale list cannot un-revoke a device.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevocationList {
    pub serial: u64,
    pub revoked: Vec<[u8; 32]>,
}

impl RevocationList {
    pub fn new(serial: u64) -> Self {
        Self {
            serial,
            revoked: Vec::new(),
        }
    }

    /// Accept a newer list. A lower-or-equal serial is refused, not merged: merging lets
    /// a replayed list resurrect a revoked device.
    pub fn supersedes(&self, newer: &RevocationList) -> bool {
        newer.serial > self.serial
    }

    pub fn is_revoked(&self, pubkey: &[u8; 32]) -> bool {
        self.revoked.iter().any(|k| k == pubkey)
    }

    /// Add a key and keep the list canonical. Returns false when it was already there,
    /// so the caller can decide whether that warrants a new serial.
    pub fn revoke(&mut self, pubkey: [u8; 32]) -> bool {
        if self.is_revoked(&pubkey) {
            return false;
        }
        self.revoked.push(pubkey);
        self.revoked.sort_unstable();
        true
    }
}

impl Payload for RevocationList {
    const KIND: u8 = KIND_REVOCATION;

    fn validate(&self) -> Result<(), RecordError> {
        // Sorted and deduplicated is the only accepted order: two peers must produce the
        // same bytes for the same set, or the same list would have two signatures.
        if self.revoked.windows(2).any(|w| w[0] >= w[1]) {
            return Err(RecordError::RevocationsNotCanonical);
        }
        Ok(())
    }
}

/// The three signed objects the M0 code produces, named so call sites read clearly.
pub type SignedRecord = Signed<DeviceRecord>;
pub type SignedGrant = Signed<Grant>;
pub type SignedRevocations = Signed<RevocationList>;

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// A hex string back to bytes, for round-tripping a frozen vector through the decoder.
    fn unhex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks(2)
            .map(|pair| {
                u8::from_str_radix(std::str::from_utf8(pair).expect("ascii hex"), 16)
                    .expect("two hex digits")
            })
            .collect()
    }

    fn hex_bytes(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
            out[i] = u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap();
        }
        out
    }

    fn seed_key() -> DeviceKey {
        DeviceKey::from_seed(&[0u8; 32])
    }

    /// The encryption key every vector and most tests use: epoch 1, fixed seed.
    fn vector_encryption() -> EncryptionKey {
        EncryptionKey::from_seed(1, &[0x55u8; 32])
    }

    fn record(key: &DeviceKey, name: &str, added_at: i64) -> DeviceRecord {
        DeviceRecord::for_keys(key, &vector_encryption(), name, added_at).expect("record")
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
        // Rebuilt from the transmitted payload it must be the same id, check group and all.
        assert_eq!(DeviceId::from_payload(*id.payload()), id);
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
        let record = record(&key, "odin box", 1_760_000_000);
        let bytes = record.encode_for_test();
        let sig = key.sign(&bytes);
        assert!(verify(&key.pubkey(), &bytes, &sig));
        let mut tampered = bytes.clone();
        tampered[5] ^= 0x01;
        assert!(!verify(&key.pubkey(), &tampered, &sig));
    }

    #[test]
    fn record_requires_a_sane_name() {
        assert!(DeviceRecord::new([0u8; 32], [1u8; 32], 1, "", 0).is_err());
        assert!(DeviceRecord::new([0u8; 32], [1u8; 32], 1, &"x".repeat(65), 0).is_err());
        assert!(DeviceRecord::new([0u8; 32], [1u8; 32], 1, "bad\u{7f}name", 0).is_err());
    }

    #[test]
    fn grant_scopes_by_path_segment_not_prefix() {
        let g = Grant {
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
    fn a_grant_cannot_smuggle_unknown_op_bits() {
        let g = Grant {
            subject: "odin".into(),
            subject_pubkey: [1u8; 32],
            vault_id: [2u8; 16],
            path_prefix: "".into(),
            ops: 0x80,
            issued_at: 0,
            expires_at: 1,
            nonce: [0u8; 16],
        };
        assert_eq!(g.validate(), Err(RecordError::OpsUnknown(0x80)));
        let mut traversal = g.clone();
        traversal.ops = ops::READ;
        traversal.path_prefix = "inbox/../../etc".into();
        assert_eq!(
            traversal.validate(),
            Err(RecordError::Path(path::PathError::DotDotSegment))
        );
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
    fn revocation_lists_are_kept_canonical() {
        let mut list = RevocationList::new(1);
        assert!(list.revoke([9u8; 32]));
        assert!(list.revoke([1u8; 32]));
        assert!(!list.revoke([9u8; 32]), "already revoked, no second serial");
        assert_eq!(list.revoked, vec![[1u8; 32], [9u8; 32]]);
        assert_eq!(list.validate(), Ok(()));

        let unsorted = RevocationList {
            serial: 2,
            revoked: vec![[9u8; 32], [1u8; 32]],
        };
        assert_eq!(
            unsorted.validate(),
            Err(RecordError::RevocationsNotCanonical)
        );
        let duplicated = RevocationList {
            serial: 3,
            revoked: vec![[1u8; 32], [1u8; 32]],
        };
        assert_eq!(
            duplicated.validate(),
            Err(RecordError::RevocationsNotCanonical)
        );
    }

    #[test]
    fn envelope_round_trips_and_verifies() {
        let key = DeviceKey::from_seed(&[7u8; 32]);
        let record = record(&key, "laptop", 1_700_000_001);
        let signed = SignedRecord::sign(&key, &record).unwrap();

        assert_eq!(signed.kind(), KIND_DEVICE_RECORD);
        assert_eq!(signed.suite(), SUITE_ED25519);
        assert_eq!(signed.signer(), key.device_id());
        assert_eq!(signed.payload().unwrap(), record);
        assert!(signed.verify(&key.pubkey()));

        let bytes = signed.encode().unwrap();
        let back = SignedRecord::decode(&bytes).unwrap();
        assert_eq!(back.encode().unwrap(), bytes);
        assert!(back.verify(&key.pubkey()));
        assert_eq!(back.payload().unwrap(), record);
    }

    #[test]
    fn every_transmitted_prefix_byte_is_covered_by_the_signature() {
        let key = DeviceKey::from_seed(&[11u8; 32]);
        let record = record(&key, "phone", 1_700_000_002);
        let bytes = SignedRecord::sign(&key, &record).unwrap().encode().unwrap();
        // Every byte before the signature, flipped one at a time, must fail to verify.
        for i in 0..bytes.len() - SIG_LEN {
            let mut tampered = bytes.clone();
            tampered[i] ^= 0x01;
            let ok = match SignedRecord::decode(&tampered) {
                Ok(s) => s.verify(&key.pubkey()),
                Err(_) => false,
            };
            assert!(!ok, "byte {i} is not covered by the signature");
        }
    }

    /// A key that appears in a diagnostic is a key that appears in a bug report.
    ///
    /// This asserts on the *absence* of the secret in every rendering we own, and on the presence
    /// of a redaction marker so the test cannot pass by formatting nothing.
    #[test]
    fn no_secret_reaches_a_diagnostic() {
        let seed = [0x5au8; 32];
        let seed_hex = hex(&seed);
        let seed_decimal = format!("{:?}", seed.to_vec());

        let encryption = EncryptionKey::from_seed(3, &seed);
        let device = DeviceKey::from_seed(&seed);

        let rendered = [
            format!("{encryption:?}"),
            format!("{device:?}"),
            format!("{:?}", device.seed()),
            format!("{:?}", (&encryption,)),
            format!("{:?}", Some(device.seed())),
            format!("{:?}", vec![encryption.epoch(), 0]),
        ];
        for text in &rendered {
            assert!(
                !text.contains(&seed_hex),
                "a diagnostic leaked the seed in hex: {text}"
            );
            assert!(
                !text.contains(&seed_decimal),
                "a diagnostic leaked the seed as numbers: {text}"
            );
        }

        // ...and it is redacted rather than merely unprintable.
        assert!(format!("{encryption:?}").contains("<redacted>"));
        assert_eq!(format!("{:?}", device.seed()), "Seed(<redacted>)");
        // The device key still identifies itself: redaction must not make the type useless.
        let id = DeviceId::for_key(&device.pubkey()).display();
        assert!(
            format!("{device:?}").contains(&id),
            "debug should name the device id"
        );
    }

    #[test]
    fn a_decode_error_never_quotes_the_key_it_refused() {
        let seed = [0x5au8; 32];
        let seed_hex = hex(&seed);

        let mut too_long = 3u32.to_le_bytes().to_vec();
        too_long.extend(seed);
        too_long.push(0);

        let wrong_length = EncryptionKey::decode(&too_long).unwrap_err();
        let all_zero = EncryptionKey::decode(&[
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0,
        ])
        .unwrap_err();

        for err in [&wrong_length, &all_zero] {
            let text = format!("{err} {err:?}");
            assert!(!text.contains(&seed_hex), "an error quoted the key: {text}");
        }
    }

    #[test]
    fn the_seed_wrapper_carries_the_same_bytes_it_was_built_from() {
        let seed = [7u8; 32];
        let device = DeviceKey::from_seed(&seed);
        assert_eq!(device.seed().as_bytes(), &seed);
    }

    fn assert_zeroize<T: Zeroize>() {}

    #[test]
    fn secret_types_zeroize_on_drop() {
        assert_zeroize::<Seed>();
    }

    #[test]
    fn a_signature_is_bound_to_its_signer_id() {
        let key = DeviceKey::from_seed(&[5u8; 32]);
        let other = DeviceKey::from_seed(&[6u8; 32]);
        let record = record(&key, "tablet", 1_700_000_003);
        let signed = SignedRecord::sign(&key, &record).unwrap();
        assert!(signed.verify(&key.pubkey()));
        assert!(
            !signed.verify(&other.pubkey()),
            "another key must not satisfy this envelope"
        );
    }

    #[test]
    fn wrong_envelope_version_suite_or_kind_is_rejected() {
        let key = seed_key();
        let record = record(&key, "vector-device", 1_700_000_000);
        let signed = SignedRecord::sign(&key, &record).unwrap();

        let mut bad_version = signed.clone();
        bad_version.raw.version = 9;
        let bytes = bad_version.raw.encode().unwrap();
        assert_eq!(
            SignedRecord::decode(&bytes),
            Err(RecordError::EnvelopeVersion(9))
        );

        let mut bad_suite = signed.clone();
        bad_suite.raw.suite = 0x42;
        let bytes = bad_suite.raw.encode().unwrap();
        assert_eq!(SignedRecord::decode(&bytes), Err(RecordError::Suite(0x42)));

        // The same bytes read as a grant must be refused on kind, not reinterpreted.
        let bytes = signed.encode().unwrap();
        assert_eq!(
            SignedGrant::decode(&bytes),
            Err(RecordError::KindMismatch {
                expected: KIND_GRANT,
                got: KIND_DEVICE_RECORD,
            })
        );
    }

    #[test]
    fn oversize_payloads_and_trailing_bytes_are_rejected() {
        let key = seed_key();
        let mut raw = RawEnvelope {
            version: ENVELOPE_VERSION,
            kind: KIND_DEVICE_RECORD,
            suite: SUITE_ED25519,
            payload: vec![0u8; MAX_PAYLOAD_BYTES + 1],
            signer: *key.device_id().payload(),
            signature: Sig64([0u8; SIG_LEN]),
        };
        assert_eq!(
            SignedRecord::decode(&raw.encode().unwrap()),
            Err(RecordError::PayloadTooLarge(MAX_PAYLOAD_BYTES + 1))
        );

        let record = record(&key, "phone", 0);
        let mut bytes = SignedRecord::sign(&key, &record).unwrap().encode().unwrap();
        bytes.push(0x00);
        assert_eq!(
            SignedRecord::decode(&bytes),
            Err(RecordError::TrailingBytes(1))
        );

        // Keep clippy honest about the unused mut in the construction above.
        raw.payload.clear();
    }

    #[test]
    fn grant_and_revocation_envelopes_verify() {
        let owner = DeviceKey::from_seed(&[21u8; 32]);
        let grant = Grant {
            subject: "odin".into(),
            subject_pubkey: [4u8; 32],
            vault_id: [2u8; 16],
            path_prefix: "inbox".into(),
            ops: ops::READ | ops::APPEND,
            issued_at: 1_700_000_000,
            expires_at: 1_700_086_400,
            nonce: [8u8; 16],
        };
        let signed_grant = SignedGrant::sign(&owner, &grant).unwrap();
        assert!(signed_grant.verify(&owner.pubkey()));
        assert_eq!(
            SignedGrant::decode(&signed_grant.encode().unwrap())
                .unwrap()
                .payload()
                .unwrap(),
            grant
        );

        let mut list = RevocationList::new(3);
        list.revoke([4u8; 32]);
        let signed_list = SignedRevocations::sign(&owner, &list).unwrap();
        assert!(signed_list.verify(&owner.pubkey()));
        let back = SignedRevocations::decode(&signed_list.encode().unwrap()).unwrap();
        assert_eq!(back.payload().unwrap(), list);
        assert!(back.payload().unwrap().is_revoked(&[4u8; 32]));
    }

    #[test]
    fn x25519_public_key_matches_rfc_7748() {
        // RFC 7748 §6.1, Alice's private key and the public key it must produce.
        let alice_sk =
            hex_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pk =
            hex_bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let key = EncryptionKey::from_seed(1, &alice_sk);
        assert_eq!(key.public(), alice_pk);
    }

    #[test]
    fn encryption_key_file_is_the_documented_36_bytes() {
        let key = EncryptionKey::from_seed(7, &[0xABu8; 32]);
        let bytes = key.encode();
        assert_eq!(bytes.len(), ENCRYPTION_KEY_LEN);
        assert_eq!(&bytes[..4], &7u32.to_le_bytes());
        assert_eq!(&bytes[4..], &[0xABu8; 32]);

        let back = EncryptionKey::decode(&bytes).expect("round trip");
        assert_eq!(back.epoch(), 7);
        assert_eq!(back.public(), key.public());

        assert_eq!(
            EncryptionKey::decode(&bytes[..35]).err(),
            Some(RecordError::EncryptionKeyLength(35))
        );
        let mut zero_epoch = bytes;
        zero_epoch[..4].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            EncryptionKey::decode(&zero_epoch).err(),
            Some(RecordError::EpochZero)
        );
        let mut zero_secret = bytes;
        zero_secret[4..].fill(0);
        assert_eq!(
            EncryptionKey::decode(&zero_secret).err(),
            Some(RecordError::BadEncryptionKey)
        );
    }

    #[test]
    fn a_record_refuses_a_missing_or_stale_encryption_key() {
        let key = DeviceKey::from_seed(&[9u8; 32]);
        let enc = EncryptionKey::from_seed(1, &[0x10u8; 32]);
        assert!(DeviceRecord::for_keys(&key, &enc, "box", 0).is_ok());

        assert_eq!(
            DeviceRecord::new(key.pubkey(), [0u8; 32], 1, "box", 0),
            Err(RecordError::BadEncryptionKey)
        );
        assert_eq!(
            DeviceRecord::new(key.pubkey(), enc.public(), 0, "box", 0),
            Err(RecordError::EpochZero)
        );
    }

    #[test]
    fn rotating_the_key_changes_the_record_but_not_the_device_id() {
        let key = DeviceKey::from_seed(&[13u8; 32]);
        let first = record(&key, "box", 1_700_000_000);
        let later = DeviceRecord::for_keys(
            &key,
            &EncryptionKey::from_seed(2, &[0x66u8; 32]),
            "box",
            1_700_000_000,
        )
        .expect("record");

        assert_eq!(
            first.id(),
            later.id(),
            "the device id never depends on DH keys"
        );
        assert_ne!(first.x25519_pub, later.x25519_pub);
        assert_ne!(first.key_epoch, later.key_epoch);

        let a = SignedRecord::sign(&key, &first).unwrap().encode().unwrap();
        let b = SignedRecord::sign(&key, &later).unwrap().encode().unwrap();
        assert_ne!(a, b, "a rotated key must not produce the same signed bytes");
        assert_eq!(
            SignedRecord::decode(&b)
                .unwrap()
                .payload()
                .unwrap()
                .key_epoch,
            2
        );
    }

    /// The spec and the code cannot drift apart: every frozen value appears in §1.9 verbatim, and
    /// every class the exit criterion names has at least one row there.
    ///
    /// This is the test that makes 0.1.0-22 a claim rather than a list. Adding a ninth class and
    /// forgetting the spec fails here; editing a §1.9 value without regenerating fails here too,
    /// because the bytes are compared, not the prose around them.
    #[test]
    fn the_spec_carries_every_vector() {
        let spec = include_str!("../../../docs/protocol.md");
        let section = spec
            .split("### 1.9 Test vectors")
            .nth(1)
            .and_then(|rest| rest.split("### 1.10").next())
            .expect("§1.9 exists");

        let rows: [(&str, &str); 14] = [
            ("ids", VECTOR_ID),
            ("ids", VECTOR_ID_PAYLOAD),
            ("records", VECTOR_RECORD_ENVELOPE),
            ("records", VECTOR_RECORD_SIGNATURE),
            ("grants", VECTOR_GRANT_ENVELOPE),
            ("membership", VECTOR_MEMBERSHIP_ENVELOPE),
            ("revocations", VECTOR_REVOCATION_ENVELOPE),
            ("revocations", VECTOR_REVOCATION_RECORD_ENVELOPE),
            ("wrapping", VECTOR_WRAP_KEY),
            ("wrapping", VECTOR_WRAP_NONCE),
            ("wrapping", VECTOR_WRAP_AAD),
            ("clocks", VECTOR_CLOCK),
            ("paths", VECTOR_PATH_INPUT),
            ("paths", VECTOR_PATH_ACCEPTED),
        ];
        for (class, value) in rows {
            assert!(
                section.contains(value),
                "§1.9 has no {class} vector containing {value}"
            );
        }

        let mut seen: Vec<&str> = rows.iter().map(|(class, _)| *class).collect();
        seen.sort_unstable();
        seen.dedup();
        let mut expected = vec![
            "clocks",
            "grants",
            "ids",
            "membership",
            "paths",
            "records",
            "revocations",
            "wrapping",
        ];
        expected.sort_unstable();
        assert_eq!(
            seen, expected,
            "a class was added to or dropped from the vector table without being named here"
        );
    }

    #[test]
    fn frozen_vectors() {
        // The §1.9 vectors. If this test changes, an id or an encoding changed.
        let key = DeviceKey::from_seed(&[0u8; 32]);
        assert_eq!(
            hex(&key.pubkey()),
            "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"
        );
        assert_eq!(key.device_id().display(), VECTOR_ID);

        let record = record(&key, "vector-device", 1_700_000_000);
        let signed = SignedRecord::sign(&key, &record).unwrap();
        assert_eq!(hex(&signed.encode().unwrap()), VECTOR_RECORD_ENVELOPE);

        let grant = Grant {
            subject: "vector-agent".into(),
            subject_pubkey: [0x11u8; 32],
            vault_id: [0x22u8; 16],
            path_prefix: "notes".into(),
            ops: ops::READ | ops::APPEND,
            issued_at: 1_700_000_000,
            expires_at: 1_700_086_400,
            nonce: [0x33u8; 16],
        };
        let signed_grant = SignedGrant::sign(&key, &grant).unwrap();
        assert_eq!(hex(&signed_grant.encode().unwrap()), VECTOR_GRANT_ENVELOPE);

        let mut list = RevocationList::new(1);
        list.revoke([0x44u8; 32]);
        let signed_list = SignedRevocations::sign(&key, &list).unwrap();
        assert_eq!(
            hex(&signed_list.encode().unwrap()),
            VECTOR_REVOCATION_ENVELOPE
        );

        let revoked = revocation::RevocationRecord::new(
            1,
            [0x44u8; 32],
            1_700_000_100,
            revocation::reason::RETIRED,
        )
        .expect("revocation record");
        let signed_revoked = revocation::SignedRevocationRecord::sign(&key, &revoked).unwrap();
        assert_eq!(
            hex(&signed_revoked.encode().unwrap()),
            VECTOR_REVOCATION_RECORD_ENVELOPE
        );

        // 0.1.0-22: the classes that had no row. Each of these is a byte string another
        // implementation must produce exactly, or the two cannot be compared at all.
        assert_eq!(hex(key.device_id().payload()), VECTOR_ID_PAYLOAD);

        let membership = membership::Membership::new(
            [0x22u8; 16],
            [0x11u8; 32],
            role::ROLE_WRITER,
            1,
            key.pubkey(),
            1_700_000_000,
        )
        .expect("membership");
        let signed_membership = membership::SignedMembership::sign(&key, &membership).unwrap();
        assert_eq!(
            hex(&signed_membership.encode().unwrap()),
            VECTOR_MEMBERSHIP_ENVELOPE
        );
        // The spec says the payload is 87 bytes for this vector and refuses to promise a number
        // for any other; assert the arithmetic rather than a remembered constant.
        assert_eq!(signed_membership.encode().unwrap().len(), 4 + 87 + 10 + 64);

        let (wrap_key, wrap_nonce, wrap_aad) = wrapping::wrap_derivation(
            &[0x66u8; 32],
            &[0x77u8; 32],
            &[0x22u8; 16],
            &[0x11u8; 32],
            1,
        );
        assert_eq!(hex(&wrap_key), VECTOR_WRAP_KEY);
        assert_eq!(hex(&wrap_nonce), VECTOR_WRAP_NONCE);
        assert_eq!(hex(&wrap_aad), VECTOR_WRAP_AAD);

        let clock = clock::VectorClock::new(vec![
            clock::ClockEntry {
                dev: [0xaau8; 10],
                epoch: 1,
                seq: 0,
            },
            clock::ClockEntry {
                dev: [0xbbu8; 10],
                epoch: 2,
                seq: 7,
            },
        ])
        .expect("clock");
        assert_eq!(hex(&clock.encode().unwrap()), VECTOR_CLOCK);
        assert_eq!(
            hex(&clock::VectorClock::decode(&unhex(VECTOR_CLOCK))
                .expect("decodes")
                .encode()
                .unwrap()),
            VECTOR_CLOCK
        );

        // Paths are not signed, so what a peer must reproduce is the bytes a path becomes.
        assert_eq!(
            hex("notes/Caf\u{65}\u{301}.md".as_bytes()),
            VECTOR_PATH_INPUT
        );
        let accepted: String =
            unicode_normalization::UnicodeNormalization::nfc("notes/Caf\u{65}\u{301}.md").collect();
        assert_eq!(hex(accepted.as_bytes()), VECTOR_PATH_ACCEPTED);
        assert_eq!(accepted, VECTOR_PATH_ACCEPTED_TEXT);
        crate::path::validate(&accepted).expect("the composed form is canonical");
        assert_eq!(
            crate::path::validate("notes/Caf\u{65}\u{301}.md"),
            Err(crate::path::PathError::NotNfc),
            "the decomposed input is refused, not repaired"
        );
    }

    // Filled by `PRINT_VECTORS=1 cargo test -- --nocapture print_vectors` once; then frozen.
    pub const VECTOR_ID: &str = "RTND-J104-0Y6X-YFTW-TX6K";
    pub const VECTOR_RECORD_ENVELOPE: &str = "010101543b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da2938ab664bd86f77d7e66bdd9ae0792913a94fd8b33a1260027e4b46c1f4884c67010d766563746f722d64657669636580c49fd50cc6aad90404078ddf3f5c660fa08cc5860eb3558f78238afc110e36e16a8443361ccae11f9716921e01172a7da970beea0815dff82ab09ac82b12ae18d3eccd1deb94f48fb13d2f486305";
    pub const VECTOR_GRANT_ENVELOPE: &str = "0102015e0c766563746f722d6167656e74111111111111111111111111111111111111111111111111111111111111111122222222222222222222222222222222056e6f7465730580c49fd50c808aaad50c33333333333333333333333333333333c6aad90404078ddf3f5c50a8cd9fb9b1559e85a110ae57304bf314704f0ebf0d02518dbfd6b52a6d24d32dc7d2a72248d9e6f6f0985bb556f01c0164ac753ede182f48d7762b62e9d301";
    pub const VECTOR_REVOCATION_ENVELOPE: &str = "0103012201014444444444444444444444444444444444444444444444444444444444444444c6aad90404078ddf3f5cee4b885897ba6c2f500b237eac3635776a26fcfa5049940ae67dbd7cf284cf371029f71ac7861c7ce02c68577a762ca982435cb04cf5d705bd3b7b1a8581b30f";
    pub const VECTOR_REVOCATION_RECORD_ENVELOPE: &str = "0105012801014444444444444444444444444444444444444444444444444444444444444444c8c59fd50c01c6aad90404078ddf3f5c25bf597ed1cd8579665f575d329b7d9f42a015a50537c6a0b70a5948ae710f736a2738204d287b50f3808a9bb28d08761391ba3899e53b0b6d2cb4b689709302";
    pub const VECTOR_RECORD_SIGNATURE: &str = "660fa08cc5860eb3558f78238afc110e36e16a8443361ccae11f9716921e01172a7da970beea0815dff82ab09ac82b12ae18d3eccd1deb94f48fb13d2f486305";
    pub const VECTOR_ID_PAYLOAD: &str = "c6aad90404078ddf3f5c";
    pub const VECTOR_MEMBERSHIP_ENVELOPE: &str = "0104015722222222222222222222222222222222111111111111111111111111111111111111111111111111111111111111111102013b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da2980c49fd50cc6aad90404078ddf3f5c131f2b01dd85e4b2413ddd9c750e053e1a60e9f74ff4eec64617e82943fe3169cb5a95e6d2c8c11660152fbc28f7a47fdb108d480562bb7b47292fa02634f104";
    pub const VECTOR_WRAP_KEY: &str =
        "f4bb3bcf205d469d562e92f3dcb6b473174ec023fdb2eb9b84eaa9fef69f69f8";
    pub const VECTOR_WRAP_NONCE: &str = "91f8ed8643434564f1590613";
    pub const VECTOR_WRAP_AAD: &str = "012222222222222222222222222222222211111111111111111111111111111111111111111111111111111111111111110100000000000000";
    pub const VECTOR_CLOCK: &str = "02aaaaaaaaaaaaaaaaaaaa0100bbbbbbbbbbbbbbbbbbbb0207";
    pub const VECTOR_PATH_INPUT: &str = "6e6f7465732f43616665cc812e6d64";
    pub const VECTOR_PATH_ACCEPTED: &str = "6e6f7465732f436166c3a92e6d64";
    pub const VECTOR_PATH_ACCEPTED_TEXT: &str = "notes/Café.md";

    #[test]
    fn print_vectors() {
        if std::env::var("PRINT_VECTORS").is_err() {
            return;
        }
        let key = DeviceKey::from_seed(&[0u8; 32]);
        let record = record(&key, "vector-device", 1_700_000_000);
        let signed = SignedRecord::sign(&key, &record).unwrap();
        println!("VECTOR_PUBKEY {}", hex(&key.pubkey()));
        println!("VECTOR_ID {}", key.device_id().display());
        println!("VECTOR_RECORD_ENVELOPE {}", hex(&signed.encode().unwrap()));
        println!(
            "VECTOR_RECORD_SIGNATURE {}",
            hex(signed.signature().as_slice())
        );

        let grant = Grant {
            subject: "vector-agent".into(),
            subject_pubkey: [0x11u8; 32],
            vault_id: [0x22u8; 16],
            path_prefix: "notes".into(),
            ops: ops::READ | ops::APPEND,
            issued_at: 1_700_000_000,
            expires_at: 1_700_086_400,
            nonce: [0x33u8; 16],
        };
        let signed_grant = SignedGrant::sign(&key, &grant).unwrap();
        println!(
            "VECTOR_GRANT_ENVELOPE {}",
            hex(&signed_grant.encode().unwrap())
        );

        let mut list = RevocationList::new(1);
        list.revoke([0x44u8; 32]);
        let signed_list = SignedRevocations::sign(&key, &list).unwrap();
        println!(
            "VECTOR_REVOCATION_ENVELOPE {}",
            hex(&signed_list.encode().unwrap())
        );

        let revoked = revocation::RevocationRecord::new(
            1,
            [0x44u8; 32],
            1_700_000_100,
            revocation::reason::RETIRED,
        )
        .expect("revocation record");
        let signed_revoked = revocation::SignedRevocationRecord::sign(&key, &revoked).unwrap();
        println!(
            "VECTOR_REVOCATION_RECORD_ENVELOPE {}",
            hex(&signed_revoked.encode().unwrap())
        );

        // 0.1.0-22: the four classes that had no row.
        println!("VECTOR_ID_PAYLOAD {}", hex(key.device_id().payload()));

        let membership = membership::Membership::new(
            [0x22u8; 16],
            [0x11u8; 32],
            role::ROLE_WRITER,
            1,
            key.pubkey(),
            1_700_000_000,
        )
        .expect("membership");
        let signed_membership = membership::SignedMembership::sign(&key, &membership).unwrap();
        println!(
            "VECTOR_MEMBERSHIP_ENVELOPE {}",
            hex(&signed_membership.encode().unwrap())
        );

        let (wrap_key, wrap_nonce, wrap_aad) = wrapping::wrap_derivation(
            &[0x66u8; 32],
            &[0x77u8; 32],
            &[0x22u8; 16],
            &[0x11u8; 32],
            1,
        );
        println!("VECTOR_WRAP_KEY {}", hex(&wrap_key));
        println!("VECTOR_WRAP_NONCE {}", hex(&wrap_nonce));
        println!("VECTOR_WRAP_AAD {}", hex(&wrap_aad));

        let clock = clock::VectorClock::new(vec![
            clock::ClockEntry {
                dev: [0xaau8; 10],
                epoch: 1,
                seq: 0,
            },
            clock::ClockEntry {
                dev: [0xbbu8; 10],
                epoch: 2,
                seq: 7,
            },
        ])
        .expect("clock");
        println!("VECTOR_CLOCK {}", hex(&clock.encode().unwrap()));

        // Paths are not signed; what a peer must reproduce is the exact bytes a path becomes.
        let decomposed = "notes/Caf\u{65}\u{301}.md";
        let composed: String =
            unicode_normalization::UnicodeNormalization::nfc(decomposed).collect();
        println!("VECTOR_PATH_INPUT {}", hex(decomposed.as_bytes()));
        println!("VECTOR_PATH_ACCEPTED {}", hex(composed.as_bytes()));
        println!("VECTOR_PATH_ACCEPTED_TEXT {composed}");
    }

    impl DeviceRecord {
        /// Test-only canonical bytes, for checking the low-level `verify` helper still
        /// behaves on raw postcard output.
        fn encode_for_test(&self) -> Vec<u8> {
            postcard::to_stdvec(self).unwrap()
        }
    }
}

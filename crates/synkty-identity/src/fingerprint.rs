//! The fingerprint two people read aloud to each other, and the gate that refuses to proceed when
//! they read different ones.
//!
//! `docs/protocol.md` §1.7: pairing succeeds, each side receives the other's `DeviceRecord`, and
//! **both display the other's fingerprint for a human confirmation**. This module is that
//! fingerprint and that confirmation. It is deliberately not the device id: an id names the signing
//! key, so it cannot notice a record whose name, encryption key or key epoch was swapped, and those
//! are exactly the fields a person is being asked to vouch for.
//!
//! Shape: 80 bits of `BLAKE3("synkty/fingerprint/v1" ‖ payload bytes)` plus a 20-bit check group
//! derived from `BLAKE3("synkty/fingerprint-check/v1" ‖ payload)`, rendered as 20 Crockford symbols
//! in 5 groups of 4 — the same shape as a device id, through the same renderer, so a mis-typed
//! digit is caught by the check group rather than by a person's patience.
//!
//! The bytes hashed are the **canonical postcard payload** of the record, not the envelope: the
//! signature is deterministic over the payload, so including it would add no strength and would tie
//! the fingerprint to an encoding decision made elsewhere.

use crate::id_check;
use crate::{DeviceRecord, ALPHABET};

/// Domain separator for the fingerprint payload. A protocol constant: changing it re-issues every
/// fingerprint, so it is versioned rather than edited.
const FINGERPRINT_DOMAIN: &[u8] = b"synkty/fingerprint/v1";

/// Payload length in bytes (80 bits), and the check group's length (20 bits).
const FINGERPRINT_PAYLOAD: usize = 10;
const FINGERPRINT_CHECK: usize = 3;

/// What went wrong before a record could be trusted.
#[derive(Debug, PartialEq, Eq)]
pub enum PairError {
    /// The record on this side does not produce the fingerprint the human confirmed on the other.
    FingerprintMismatch {
        /// What this side computed from the record it actually received.
        computed: Fingerprint,
        /// What the human read out and this side was told to expect.
        expected: Fingerprint,
    },
    /// The record could not be encoded, so no fingerprint could be computed for it.
    Unencodable(postcard::Error),
}

impl std::fmt::Display for PairError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PairError::FingerprintMismatch { computed, expected } => write!(
                f,
                "fingerprints do not match: this device computed {}, the other side read {}. \
                 Nothing was written to the trust file.",
                computed.display(),
                expected.display()
            ),
            PairError::Unencodable(err) => write!(f, "the record could not be encoded: {err}"),
        }
    }
}

impl std::error::Error for PairError {}

/// A record's fingerprint: 10 payload bytes and a 20-bit check group, printed in 5 groups of 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fingerprint {
    payload: [u8; FINGERPRINT_PAYLOAD],
    check: [u8; FINGERPRINT_CHECK],
}

impl Fingerprint {
    /// Compute the fingerprint of a record from the record itself, never from a caller-supplied
    /// byte slice: the value being confirmed has to be the value that was received.
    pub fn for_record(record: &DeviceRecord) -> Result<Self, PairError> {
        let bytes = postcard::to_stdvec(record).map_err(PairError::Unencodable)?;
        Ok(Self::for_payload_bytes(&bytes))
    }

    /// The derivation, over canonical payload bytes.
    pub(crate) fn for_payload_bytes(bytes: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(FINGERPRINT_DOMAIN);
        hasher.update(bytes);
        let digest = hasher.finalize();
        let mut payload = [0u8; FINGERPRINT_PAYLOAD];
        payload.copy_from_slice(&digest.as_bytes()[..FINGERPRINT_PAYLOAD]);

        let check = id_check(&payload);
        Self { payload, check }
    }

    /// Parse a fingerprint a person typed or read out. Same tolerance as a device id: case
    /// insensitive, `-` and whitespace ignored, `O`→`0`, `I`/`L`→`1`; a wrong check group is a
    /// rejection, never a repair.
    pub fn parse(input: &str) -> Result<Self, ParseFingerprintError> {
        let mut cleaned = String::with_capacity(20);
        for ch in input.chars() {
            if ch == '-' || ch.is_whitespace() {
                continue;
            }
            let upper = ch.to_ascii_uppercase();
            let mapped = match upper {
                'O' => '0',
                'I' | 'L' => '1',
                other => other,
            };
            if !ALPHABET.contains(&(mapped as u8)) {
                return Err(ParseFingerprintError::NotAlphabet(mapped));
            }
            cleaned.push(mapped);
        }
        if cleaned.len() != 20 {
            return Err(ParseFingerprintError::WrongLength(cleaned.len()));
        }
        let symbols: Vec<u8> = cleaned.bytes().collect();
        let payload = decode_five(&symbols[..16]);
        let check = decode_check(&symbols[16..]);
        let expected = id_check(&payload);
        if expected != check {
            return Err(ParseFingerprintError::CheckGroup);
        }
        Ok(Self { payload, check })
    }

    /// `RTND-J104-0Y6X-YFTW-TX6K`.
    pub fn display(&self) -> String {
        let symbols = crate::render_groups(&self.payload, &self.check);
        symbols
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>()
            .join("-")
    }

    /// The 20 symbols with no separators.
    pub fn compact(&self) -> String {
        crate::render_groups(&self.payload, &self.check)
    }
}

/// Why a typed fingerprint was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseFingerprintError {
    /// A character that is not in the alphabet.
    NotAlphabet(char),
    /// Not 20 symbols.
    WrongLength(usize),
    /// The check group does not match the payload: one of the symbols is wrong.
    CheckGroup,
}

impl std::fmt::Display for ParseFingerprintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseFingerprintError::NotAlphabet(ch) => {
                write!(f, "{ch:?} is not a fingerprint symbol")
            }
            ParseFingerprintError::WrongLength(len) => {
                write!(f, "a fingerprint is 20 symbols, got {len}")
            }
            ParseFingerprintError::CheckGroup => {
                write!(f, "the check group does not match: one symbol is wrong")
            }
        }
    }
}

impl std::error::Error for ParseFingerprintError {}

/// The item this module exists for: compute what was received, compare it with what the human
/// confirmed, and refuse — with both values named — when they differ.
///
/// A caller writes the record to the trust file only on `Ok`, so a mismatch leaves nothing behind.
pub fn confirm_fingerprint(
    received: &DeviceRecord,
    confirmed: &Fingerprint,
) -> Result<Fingerprint, PairError> {
    let computed = Fingerprint::for_record(received)?;
    if computed != *confirmed {
        return Err(PairError::FingerprintMismatch {
            computed,
            expected: *confirmed,
        });
    }
    Ok(computed)
}

/// 16 symbols of 5 bits each → 10 bytes.
fn decode_five(symbols: &[u8]) -> [u8; 10] {
    let mut v: u128 = 0;
    for symbol in symbols {
        let value = ALPHABET
            .iter()
            .position(|c| c == symbol)
            .expect("caller checked the alphabet") as u128;
        v = (v << 5) | value;
    }
    let mut out = [0u8; 10];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = ((v >> (72 - 8 * i)) & 0xFF) as u8;
    }
    out
}

/// 4 symbols of 5 bits each → the 20-bit check group, in the 3-byte form the derivation returns.
fn decode_check(symbols: &[u8]) -> [u8; 3] {
    let mut v: u32 = 0;
    for symbol in symbols {
        let value = ALPHABET
            .iter()
            .position(|c| c == symbol)
            .expect("caller checked the alphabet") as u32;
        v = (v << 5) | value;
    }
    [
        ((v >> 12) & 0xFF) as u8,
        ((v >> 4) & 0xFF) as u8,
        (v & 0x0F) as u8,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceKey, EncryptionKey};

    fn record(seed: u8, name: &str) -> DeviceRecord {
        let key = DeviceKey::from_seed(&[seed; 32]);
        let encryption = EncryptionKey::from_seed(1, &[seed.wrapping_add(7); 32]);
        DeviceRecord::for_keys(&key, &encryption, name, 1_700_000_000)
            .expect("a well-formed record")
    }

    #[test]
    fn both_sides_compute_the_same_fingerprint_for_the_same_record() {
        let record = record(0x21, "kitchen laptop");

        // Two sides, each computing from the record it received — the same bytes, so the same
        // value a human reads out twice.
        let here = Fingerprint::for_record(&record).expect("encodable");
        let there = Fingerprint::for_record(&record).expect("encodable");
        assert_eq!(here, there);
        assert_eq!(here.display(), there.display());

        // And the printed form round-trips through what a person types.
        let typed = Fingerprint::parse(&here.display()).expect("a printed fingerprint parses");
        assert_eq!(typed, here);
        assert_eq!(here.compact().len(), 20);
        assert_eq!(here.display().split('-').count(), 5);
    }

    #[test]
    fn a_tampered_record_changes_the_fingerprint_and_the_pair_aborts() {
        let received = record(0x21, "kitchen laptop");
        let confirmed_on_the_other_side = Fingerprint::for_record(&received).expect("encodable");

        // The record that arrives here carries a different name: one field, nothing else.
        let mut tampered = received.clone();
        tampered.name = "kitchen laptop ".to_string();
        let tampered = DeviceRecord::new(
            tampered.pubkey,
            tampered.x25519_pub,
            tampered.key_epoch,
            &tampered.name,
            tampered.added_at,
        )
        .expect("still structurally valid");

        let err = confirm_fingerprint(&tampered, &confirmed_on_the_other_side)
            .expect_err("a tampered record must not confirm");
        match &err {
            PairError::FingerprintMismatch { computed, expected } => {
                assert_ne!(computed, expected);
                assert_eq!(*expected, confirmed_on_the_other_side);
            }
            other => panic!("expected FingerprintMismatch, got {other:?}"),
        }
        // The error names both values, because that is what a person can act on.
        let text = err.to_string();
        assert!(
            text.contains(&confirmed_on_the_other_side.display()),
            "{text}"
        );
    }

    #[test]
    fn every_field_of_the_record_moves_the_fingerprint() {
        let base = record(0x21, "kitchen laptop");
        let fingerprint = Fingerprint::for_record(&base).expect("encodable");

        let mut other_key = base.clone();
        other_key.pubkey = DeviceKey::from_seed(&[0x31; 32]).pubkey();
        let mut other_x25519 = base.clone();
        other_x25519.x25519_pub = [0x44; 32];
        let mut other_epoch = base.clone();
        other_epoch.key_epoch = 2;
        let mut other_name = base.clone();
        other_name.name = "kitchen desktop".to_string();
        let mut other_added = base.clone();
        other_added.added_at = base.added_at + 1;

        for (label, candidate) in [
            ("pubkey", other_key),
            ("x25519_pub", other_x25519),
            ("key_epoch", other_epoch),
            ("name", other_name),
            ("added_at", other_added),
        ] {
            let moved = Fingerprint::for_record(&candidate).expect("encodable");
            assert_ne!(
                moved, fingerprint,
                "changing {label} must change the fingerprint"
            );
        }
    }

    #[test]
    fn the_fingerprint_is_not_the_device_id() {
        let record = record(0x21, "kitchen laptop");
        let fingerprint = Fingerprint::for_record(&record).expect("encodable");
        let id = record.id().display();
        assert_ne!(fingerprint.display(), id);
        // Same shape, different value: the id names the signing key, the fingerprint the record.
        assert_eq!(fingerprint.display().len(), id.len());
    }

    #[test]
    fn a_mistyped_fingerprint_is_refused_not_repaired() {
        let record = record(0x21, "kitchen laptop");
        let printed = Fingerprint::for_record(&record).expect("encodable");

        // Swap one symbol for another: the check group catches it.
        let mut symbols: Vec<char> = printed.compact().chars().collect();
        symbols[3] = if symbols[3] == '0' { '1' } else { '0' };
        let mistyped: String = symbols.into_iter().collect();
        assert_eq!(
            Fingerprint::parse(&mistyped),
            Err(ParseFingerprintError::CheckGroup)
        );

        assert_eq!(
            Fingerprint::parse("RTND-J104"),
            Err(ParseFingerprintError::WrongLength(8))
        );
        assert_eq!(
            Fingerprint::parse("UUUU-UUUU-UUUU-UUUU-UUUU"),
            Err(ParseFingerprintError::NotAlphabet('U'))
        );
    }
}

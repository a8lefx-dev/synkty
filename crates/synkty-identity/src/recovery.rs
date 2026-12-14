//! Offline owner recovery: a vault key sealed under twenty-four words that live on paper.
//!
//! `docs/plan.md`'s 0.1.0 item 21, and §1.12 in `docs/protocol.md`. The promise is narrow on
//! purpose: **the vault key comes back, and nothing else does.** No membership record, no owner
//! authority, no trust in any device. A recovered machine holds the key and still gets
//! `not_a_member` from `access::authorise` until an owner signs for it — which is the honest shape,
//! because paper that mints authority is paper that a thief can spend.
//!
//! Three properties, each with a test that can fail:
//!
//! 1. **Recoverable without the old device.** The material is independent of every key on it; the
//!    seal is opened with the words alone.
//! 2. **Wrong material opens nothing, and says nothing.** One AEAD failure for every wrong input —
//!    no oracle that distinguishes "right words, wrong vault" from "wrong words".
//! 3. **Only offline.** The gate refuses without an explicit `--offline`, and refuses while a
//!    daemon lock exists. This module contains no networking symbols at all, and a test in
//!    `tests/recovery_offline.rs` scans it to keep that true.
//!
//! **Why the words are BIP39.** Twenty-four BIP39 words carry 256 bits plus an 8-bit checksum, and
//! the list is already vendored for pairing (§1.7) with its hash pinned. A transcription error is
//! caught at the checksum instead of surfacing later as "the record would not open", which is the
//! one message this design cannot make more specific.
//!
//! **The record is signed, and the signature opens nothing.** It reuses the §1.3 envelope so it
//! decodes like every other object, and its signature says which device wrote it — provenance, not
//! authority. `open` never looks at the signature: the words are the only way in, so a lost or
//! revoked device's record still recovers, which is the entire point.

use std::path::Path;

use chacha20poly1305::aead::{Aead, Payload as AeadPayload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::wordlist;
use crate::{DeviceKey, Payload as ObjectKind, RecordError, Signed};

/// Twenty-four words of eleven bits: 256 bits of entropy and an 8-bit checksum.
pub const RECOVERY_WORDS: usize = 24;
/// The material itself.
pub const RECOVERY_BYTES: usize = 32;
/// Domain separator for the seal key. Changing it re-issues every recovery record.
const RECOVERY_KDF_DOMAIN: &str = "synkty/recover/v1";
/// Record layout version, part of the additional data.
pub const RECOVERY_VERSION: u8 = 1;

/// Why recovery did not happen.
#[derive(Debug, PartialEq, Eq)]
pub enum RecoveryError {
    /// Not twenty-four words from the list.
    Words { words: usize },
    /// Twenty-four real words that do not carry a valid checksum: a transcription error.
    Checksum,
    /// The record did not open. Deliberately one variant for every cause — wrong words, wrong
    /// vault, tampered record — because telling them apart is an oracle.
    Material,
    /// The record is not a recovery record, or its payload is malformed.
    Record(String),
    /// `--offline` was not given.
    NeedsOfflineFlag,
    /// Something holds the vault lock; recovery only runs with the daemon stopped.
    DaemonRunning { lock: String },
}

impl std::fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecoveryError::Words { words } => write!(
                f,
                "a recovery phrase is {RECOVERY_WORDS} words from the list, got {words}"
            ),
            RecoveryError::Checksum => write!(
                f,
                "the recovery words do not add up: twenty-four words, bad checksum — check the copy"
            ),
            RecoveryError::Material => write!(
                f,
                "the recovery record did not open with these words and this vault; nothing was written"
            ),
            RecoveryError::Record(detail) => write!(f, "the recovery record is not readable: {detail}"),
            RecoveryError::NeedsOfflineFlag => write!(
                f,
                "recovery runs offline only: pass --offline, with the sync daemon stopped"
            ),
            RecoveryError::DaemonRunning { lock } => write!(
                f,
                "the sync daemon holds {lock}; stop it before recovering — recovery never runs live"
            ),
        }
    }
}

impl std::error::Error for RecoveryError {}

impl From<RecordError> for RecoveryError {
    fn from(err: RecordError) -> Self {
        RecoveryError::Record(err.to_string())
    }
}

/// The thing on paper: 32 bytes, shown as twenty-four words, redacted in every diagnostic.
#[derive(Clone)]
pub struct RecoveryMaterial([u8; RECOVERY_BYTES]);

impl std::fmt::Debug for RecoveryMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryMaterial(<redacted>)")
    }
}

impl Drop for RecoveryMaterial {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl RecoveryMaterial {
    /// Fresh material from the OS RNG.
    pub fn generate() -> Self {
        let mut bytes = [0u8; RECOVERY_BYTES];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Build from twenty-four words, checking the BIP39 checksum. Case and spacing are tolerated;
    /// a word outside the list, or a checksum that does not match, is refused rather than guessed.
    pub fn from_words(text: &str) -> Result<Self, RecoveryError> {
        let words: Vec<String> = text
            .split_whitespace()
            .map(|w| {
                w.trim_matches(|c: char| c == ',' || c == '.' || c == ';')
                    .to_ascii_lowercase()
            })
            .filter(|w| !w.is_empty())
            .collect();
        if words.len() != RECOVERY_WORDS {
            return Err(RecoveryError::Words { words: words.len() });
        }
        let mut bits = Vec::with_capacity(RECOVERY_WORDS * 11);
        for word in &words {
            let Some(index) = wordlist::index_of(word) else {
                return Err(RecoveryError::Words {
                    words: RECOVERY_WORDS,
                });
            };
            for shift in (0..11).rev() {
                bits.push(((index >> shift) & 1) as u8);
            }
        }
        let mut entropy = [0u8; RECOVERY_BYTES];
        for (i, byte) in entropy.iter_mut().enumerate() {
            for bit in 0..8 {
                *byte = (*byte << 1) | bits[i * 8 + bit];
            }
        }
        let checksum = bits[RECOVERY_BYTES * 8..]
            .iter()
            .fold(0u8, |acc, bit| (acc << 1) | bit);
        if checksum != Self::checksum(&entropy) {
            return Err(RecoveryError::Checksum);
        }
        Ok(Self(entropy))
    }

    /// The words, in order — the only place this value is meant to be read out.
    pub fn to_words(&self) -> String {
        let mut bits = Vec::with_capacity(RECOVERY_WORDS * 11);
        for byte in self.0 {
            for shift in (0..8).rev() {
                bits.push((byte >> shift) & 1);
            }
        }
        let checksum = Self::checksum(&self.0);
        for shift in (0..8).rev() {
            bits.push((checksum >> shift) & 1);
        }
        let mut words = Vec::with_capacity(RECOVERY_WORDS);
        for chunk in bits.chunks(11) {
            let index = chunk
                .iter()
                .fold(0usize, |acc, bit| (acc << 1) | *bit as usize);
            words.push(wordlist::word(index));
        }
        words.join(" ")
    }

    /// BIP39's checksum: the first eight bits of SHA-256 over the entropy.
    fn checksum(entropy: &[u8; RECOVERY_BYTES]) -> u8 {
        let digest = Sha256::digest(entropy);
        digest[0]
    }

    /// The seal key: a `derive_key` over the material and the vault id, so one phrase cannot be
    /// replayed against a different vault even by someone holding it.
    fn seal_key(&self, vault_id: &[u8; 16]) -> [u8; 32] {
        let mut input = Vec::with_capacity(RECOVERY_BYTES + 16);
        input.extend_from_slice(&self.0);
        input.extend_from_slice(vault_id);
        blake3::derive_key(RECOVERY_KDF_DOMAIN, &input)
    }
}

/// The payload of a recovery record, kind `0x06`.
///
/// `sealed` and `tag` are separate fields because serde's array support stops at 32 elements: a
/// `[u8; 48]` does not serialize, and a `Vec<u8>` would put a length prefix inside a fixed-size
/// field. Splitting them keeps the layout literal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryRecord {
    /// The vault this record opens. Also bound into the key derivation and the additional data.
    pub vault_id: [u8; 16],
    /// ChaCha20-Poly1305 nonce, fresh per record.
    pub nonce: [u8; 12],
    /// The sealed 32-byte vault key.
    pub sealed: [u8; 32],
    /// The Poly1305 tag.
    pub tag: [u8; 16],
}

impl ObjectKind for RecoveryRecord {
    const KIND: u8 = crate::KIND_RECOVERY_RECORD;
}

/// A signed recovery record: provenance in the envelope, no authority in the signature.
pub type SignedRecovery = Signed<RecoveryRecord>;

/// Seal `vault_key` under `material` for `vault_id`, signed by `device` so the file says who wrote
/// it. The signature is not a gate: `open_vault_key` never reads it.
pub fn seal_vault_key(
    device: &DeviceKey,
    material: &RecoveryMaterial,
    vault_id: &[u8; 16],
    vault_key: &[u8; 32],
) -> Result<SignedRecovery, RecoveryError> {
    let cipher = ChaCha20Poly1305::new((&material.seal_key(vault_id)).into());
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let mut aad = Vec::with_capacity(17);
    aad.push(RECOVERY_VERSION);
    aad.extend_from_slice(vault_id);
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            AeadPayload {
                msg: vault_key,
                aad: &aad,
            },
        )
        .map_err(|_| RecoveryError::Material)?;
    if sealed.len() != 48 {
        return Err(RecoveryError::Record("unexpected ciphertext length".into()));
    }
    let mut body = [0u8; 32];
    let mut tag = [0u8; 16];
    body.copy_from_slice(&sealed[..32]);
    tag.copy_from_slice(&sealed[32..]);
    let record = RecoveryRecord {
        vault_id: *vault_id,
        nonce,
        sealed: body,
        tag,
    };
    Signed::sign(device, &record).map_err(RecoveryError::from)
}

/// Open a recovery record with the words. One error for every failure: the caller learns "no",
/// never which input was wrong.
pub fn open_vault_key(
    material: &RecoveryMaterial,
    record: &SignedRecovery,
) -> Result<[u8; 32], RecoveryError> {
    let payload = record.payload().map_err(RecoveryError::from)?;
    let cipher = ChaCha20Poly1305::new((&material.seal_key(&payload.vault_id)).into());
    let mut aad = Vec::with_capacity(17);
    aad.push(RECOVERY_VERSION);
    aad.extend_from_slice(&payload.vault_id);
    let mut body = Vec::with_capacity(48);
    body.extend_from_slice(&payload.sealed);
    body.extend_from_slice(&payload.tag);
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&payload.nonce),
            AeadPayload {
                msg: &body,
                aad: &aad,
            },
        )
        .map_err(|_| RecoveryError::Material)?;
    let key: [u8; 32] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| RecoveryError::Material)?;
    Ok(key)
}

/// A fresh vault key from the OS RNG. Lives here so a caller sealing a record does not need its
/// own RNG dependency edge for one line of code.
pub fn fresh_vault_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    key
}

/// A short, public digest of a vault key: sixteen hex characters, so two machines can agree on
/// "same key" without either one printing it. Named a fingerprint on purpose — an operator who
/// reads it as a hash of the key rather than the key itself is reading it correctly.
pub fn key_fingerprint(vault_key: &[u8; 32]) -> String {
    let digest = blake3::hash(vault_key);
    digest.to_hex()[..16].to_string()
}

/// The offline gate: an explicit flag, and no daemon holding the vault.
///
/// Both halves are required. The flag makes "offline" an act the operator takes rather than an
/// assumption; the lock check makes it true even when the operator forgets the daemon is running.
pub fn require_offline(offline_flag: bool, lock: Option<&Path>) -> Result<(), RecoveryError> {
    if !offline_flag {
        return Err(RecoveryError::NeedsOfflineFlag);
    }
    if let Some(lock) = lock {
        if lock.exists() {
            return Err(RecoveryError::DaemonRunning {
                lock: lock.display().to_string(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(seed: u8) -> DeviceKey {
        DeviceKey::from_seed(&[seed; 32])
    }

    const VAULT: [u8; 16] = [0x21; 16];

    #[test]
    fn the_words_round_trip_and_carry_a_checksum() {
        for _ in 0..8 {
            let material = RecoveryMaterial::generate();
            let words = material.to_words();
            assert_eq!(words.split_whitespace().count(), RECOVERY_WORDS);
            let back = RecoveryMaterial::from_words(&words).expect("its own words parse");
            assert_eq!(back.to_words(), words);
        }

        // A real phrase from the same generator, one word swapped for another real word: the
        // checksum is what catches it, and the error says so rather than "would not open".
        let material = RecoveryMaterial::generate();
        let mut words: Vec<String> = material
            .to_words()
            .split_whitespace()
            .map(str::to_string)
            .collect();
        let replacement = if words[23] == "zoo" { "abandon" } else { "zoo" };
        words[23] = replacement.to_string();
        assert_eq!(
            RecoveryMaterial::from_words(&words.join(" ")).unwrap_err(),
            RecoveryError::Checksum
        );
    }

    #[test]
    fn a_phrase_of_the_wrong_length_or_with_a_stranger_word_is_refused() {
        let material = RecoveryMaterial::generate();
        let words = material.to_words();
        let short: Vec<&str> = words.split_whitespace().take(23).collect();
        assert_eq!(
            RecoveryMaterial::from_words(&short.join(" ")).unwrap_err(),
            RecoveryError::Words { words: 23 }
        );

        let mut with_stranger: Vec<&str> = words.split_whitespace().collect();
        with_stranger[0] = "notaword";
        assert_eq!(
            RecoveryMaterial::from_words(&with_stranger.join(" ")).unwrap_err(),
            RecoveryError::Words {
                words: RECOVERY_WORDS
            }
        );
    }

    #[test]
    fn the_vault_key_comes_back_from_the_words_alone() {
        // No device key is involved in opening: that is "recoverable without the old device".
        let vault_key = [0x5au8; 32];
        let material = RecoveryMaterial::generate();
        let record =
            seal_vault_key(&device(1), &material, &VAULT, &vault_key).expect("seals a key");
        let opened = open_vault_key(&material, &record).expect("opens with the same words");
        assert_eq!(opened, vault_key);
    }

    #[test]
    fn a_record_signed_by_another_device_still_opens_but_proves_nothing() {
        // Provenance, not authority: the signature names who wrote the record and is never read
        // by `open`. Two different devices, one phrase, the same key back.
        let vault_key = [0x33u8; 32];
        let material = RecoveryMaterial::generate();
        let a = seal_vault_key(&device(2), &material, &VAULT, &vault_key).expect("seals");
        assert!(a.verify(&device(2).pubkey()));
        assert!(!a.verify(&device(3).pubkey()));
        assert_eq!(open_vault_key(&material, &a).expect("opens"), vault_key);
    }

    #[test]
    fn wrong_words_open_nothing_and_the_error_names_no_key() {
        let vault_key = [0x11u8; 32];
        let right = RecoveryMaterial::generate();
        let wrong = RecoveryMaterial::generate();
        let record = seal_vault_key(&device(4), &right, &VAULT, &vault_key).expect("seals");

        let err = open_vault_key(&wrong, &record).expect_err("wrong words must not open");
        assert_eq!(err, RecoveryError::Material);
        let text = err.to_string();
        assert!(!text.contains("0x11"), "{text}");
        assert!(text.contains("did not open"), "{text}");
        assert!(text.contains("nothing was written"), "{text}");
    }

    #[test]
    fn a_record_for_another_vault_does_not_open_either() {
        // The vault id is in the derivation and in the additional data, so a phrase cannot be
        // carried sideways between vaults.
        let material = RecoveryMaterial::generate();
        let record = seal_vault_key(&device(5), &material, &VAULT, &[0x77u8; 32]).expect("seals");
        // Re-home the payload at another vault id without re-sealing: the AAD no longer matches.
        let mut moved = record.payload().expect("payload");
        moved.vault_id = [0x22; 16];
        let other = Signed::sign(&device(5), &moved).expect("signs");
        assert_eq!(
            open_vault_key(&material, &other).unwrap_err(),
            RecoveryError::Material
        );
    }

    #[test]
    fn the_material_never_appears_in_a_diagnostic() {
        let material = RecoveryMaterial::generate();
        let words = material.to_words();
        let rendered = format!("{material:?}");
        // The rendering is one fixed string: nothing of the material, and nothing that varies with
        // it. Asserted exactly rather than by scanning the rendering for words, because the type's
        // own name carries English words — "over" sits inside "Recovery" — and a substring scan
        // therefore fails on a random phrase containing one of them. It did, once, on a phrase whose
        // third word was "over": the test reported its own type name as a leak.
        assert_eq!(rendered, "RecoveryMaterial(<redacted>)");
        assert!(
            !words.is_empty(),
            "a generated phrase is never empty, so the rendering above is the only output"
        );
    }

    #[test]
    fn the_gate_needs_the_flag_and_a_free_lock() {
        assert_eq!(
            require_offline(false, None).unwrap_err(),
            RecoveryError::NeedsOfflineFlag
        );

        let dir = std::env::temp_dir().join(format!("synkty-recovery-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch");
        let lock = dir.join("daemon.lock");

        require_offline(true, Some(&lock)).expect("no lock, flag given");
        std::fs::write(&lock, b"pid 1234\n").expect("write lock");
        match require_offline(true, Some(&lock)) {
            Err(RecoveryError::DaemonRunning { lock: named }) => {
                assert!(named.ends_with("daemon.lock"), "{named}")
            }
            other => panic!("a live lock must refuse recovery, got {other:?}"),
        }
        std::fs::remove_file(&lock).expect("cleanup");
    }
}

//! Vault key wrapping: the vault key, sealed to one member's encryption key at one epoch.
//!
//! Checklist 0.1.0-20, ADR 0011. A membership record (checklist 0.1.0-18) says *who* may be in a
//! vault; it carries no key, because a record that carried the key would hand it to everyone who
//! stores the record. The key travels separately, once per member, sealed so only that member's
//! X25519 secret opens it.
//!
//! Shape of one wrap:
//!
//! ```text
//! key   = BLAKE3::derive_key("synkty/wrap/v1", X25519(ephemeral, recipient_x25519_pub))
//! nonce = BLAKE3(ephemeral_pub ‖ vault_id ‖ recipient ‖ wrap_epoch)[0..12]
//! aad   = version ‖ vault_id ‖ recipient ‖ wrap_epoch
//! sealed = ChaCha20-Poly1305(key, nonce, aad, vault_key)   // 32 + 16 = 48 bytes
//! ```
//!
//! The ephemeral secret is fresh for every wrap, so the nonce is unique without a random number
//! generator at unwrap time and without a counter that could repeat after a restore. `wrap_epoch`
//! is the **membership epoch** the record was issued at: rotating a member's access re-wraps, and
//! an old wrap is then refused rather than merely stale (ADR 0011).
//!
//! The AAD deliberately names `recipient`, so a wrap cannot be re-pointed at another member even
//! if two members happened to share an encryption key; and it names `vault_id`, so a wrap cannot
//! be replayed into another vault. Both are tested by name below.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use curve25519_dalek::montgomery::MontgomeryPoint;
use rand::RngCore;
use zeroize::Zeroizing;

use crate::membership::Membership;
use crate::{DeviceRecord, EncryptionKey};

/// The only wrap format this implementation writes. Unknown versions are refused, never guessed.
pub const WRAP_VERSION: u8 = 1;

/// Domain-separation string for the wrap key. A protocol constant: renaming it re-wraps every
/// vault key, so it is versioned rather than edited.
const WRAP_CONTEXT: &str = "synkty/wrap/v1";

/// Bytes a sealed vault key occupies: 32 bytes of key plus the 16-byte AEAD tag.
pub const SEALED_LEN: usize = 32 + 16;

/// One vault key, sealed to one member at one membership epoch.
///
/// `recipient` is the member's **Ed25519 identity key** — the same key a membership record's
/// `member` field names — while the bytes actually doing the DH are the member's `x25519_pub`
/// from their `DeviceRecord`. Two keys, and the wrap names the identity so a recipient can tell
/// whose wrap this is before trying to open it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedKey {
    pub version: u8,
    pub vault_id: [u8; 16],
    pub recipient: [u8; 32],
    /// Public half of the one-off secret used for this wrap. Not secret; the shared secret is.
    pub ephemeral: [u8; 32],
    pub wrap_epoch: u64,
    pub nonce: [u8; 12],
    pub sealed: [u8; SEALED_LEN],
}

/// Why a wrap was refused. Every variant names the check that failed, because "decryption failed"
/// alone sends a person looking at the wrong thing — an epoch is the common case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapError {
    /// A version this implementation does not write.
    Version(u8),
    /// The wrap was made at a different membership epoch than the record the reader holds.
    EpochMismatch { wrap: u64, membership: u64 },
    /// The wrap names another vault.
    VaultMismatch,
    /// The wrap names another member.
    NotTheRecipient,
    /// The recipient's recorded X25519 key produces an all-zero shared secret.
    WeakPeerKey,
    /// ChaCha20-Poly1305 refused the ciphertext: wrong key, or a tampered AAD or body.
    Open,
}

impl std::fmt::Display for WrapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WrapError::Version(v) => write!(f, "unknown wrap version {v}"),
            WrapError::EpochMismatch { wrap, membership } => write!(
                f,
                "wrapped at epoch {wrap}, but the membership record is epoch {membership}"
            ),
            WrapError::VaultMismatch => write!(f, "wrapped for another vault"),
            WrapError::NotTheRecipient => write!(f, "wrapped for another member"),
            WrapError::WeakPeerKey => {
                write!(f, "the recipient's encryption key is a low-order point")
            }
            WrapError::Open => write!(f, "the wrap does not open: wrong key, or it was altered"),
        }
    }
}

impl std::error::Error for WrapError {}

/// Seal `vault_key` to the member described by `record`, at membership `wrap_epoch`.
pub fn wrap_to(
    record: &DeviceRecord,
    vault_id: [u8; 16],
    vault_key: &[u8; 32],
    wrap_epoch: u64,
) -> Result<WrappedKey, WrapError> {
    let (ephemeral_secret, ephemeral) = ephemeral_pair();
    let shared =
        diffie_hellman(&ephemeral_secret, &record.x25519_pub).ok_or(WrapError::WeakPeerKey)?;

    let key = wrap_key(&shared, &vault_id, &record.pubkey, wrap_epoch);
    let nonce = wrap_nonce(&ephemeral, &vault_id, &record.pubkey, wrap_epoch);
    let aad = additional_data(WRAP_VERSION, &vault_id, &record.pubkey, wrap_epoch);

    let cipher = ChaCha20Poly1305::new((&key).into());
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: vault_key,
                aad: &aad,
            },
        )
        .map_err(|_| WrapError::Open)?;

    let mut body = [0u8; SEALED_LEN];
    body.copy_from_slice(&sealed);

    Ok(WrappedKey {
        version: WRAP_VERSION,
        vault_id,
        recipient: record.pubkey,
        ephemeral,
        wrap_epoch,
        nonce,
        sealed: body,
    })
}

/// The three values §1.5 derives from one shared secret: the AEAD key, the nonce and the
/// additional data. Exposed because they are the part another implementation has to reproduce
/// byte-for-byte, and a conformance test needs to pin them without building a whole wrap — which
/// would draw its ephemeral from the OS and prove nothing twice.
///
/// Nothing in this module calls this for real work; [`wrap_to`] derives the same three values
/// inline. If the two ever disagree, the §1.9 vector fails and this doc comment is a lie.
pub fn wrap_derivation(
    shared: &[u8; 32],
    ephemeral: &[u8; 32],
    vault_id: &[u8; 16],
    recipient: &[u8; 32],
    wrap_epoch: u64,
) -> ([u8; 32], [u8; 12], Vec<u8>) {
    (
        wrap_key(shared, vault_id, recipient, wrap_epoch),
        wrap_nonce(ephemeral, vault_id, recipient, wrap_epoch),
        additional_data(WRAP_VERSION, vault_id, recipient, wrap_epoch),
    )
}

/// Open a wrap, and refuse it unless it belongs to this membership record and this epoch.
///
/// The three refusals before the AEAD are not redundant with it: the AAD covers `vault_id`,
/// `recipient` and `wrap_epoch`, so a wrong one would fail to open anyway — but it would fail as
/// "wrong key", which is the wrong thing to tell someone whose access was simply rotated.
pub fn unwrap_with(
    encryption: &EncryptionKey,
    membership: &Membership,
    wrapped: &WrappedKey,
) -> Result<Zeroizing<[u8; 32]>, WrapError> {
    if wrapped.version != WRAP_VERSION {
        return Err(WrapError::Version(wrapped.version));
    }
    if wrapped.wrap_epoch != membership.epoch {
        return Err(WrapError::EpochMismatch {
            wrap: wrapped.wrap_epoch,
            membership: membership.epoch,
        });
    }
    if wrapped.vault_id != membership.vault_id {
        return Err(WrapError::VaultMismatch);
    }
    if wrapped.recipient != membership.member {
        return Err(WrapError::NotTheRecipient);
    }

    let shared = encryption
        .diffie_hellman(&wrapped.ephemeral)
        .ok_or(WrapError::WeakPeerKey)?;
    let key = wrap_key(
        &shared,
        &wrapped.vault_id,
        &wrapped.recipient,
        wrapped.wrap_epoch,
    );
    let aad = additional_data(
        wrapped.version,
        &wrapped.vault_id,
        &wrapped.recipient,
        wrapped.wrap_epoch,
    );

    let cipher = ChaCha20Poly1305::new((&key).into());
    let opened = cipher
        .decrypt(
            Nonce::from_slice(&wrapped.nonce),
            Payload {
                msg: &wrapped.sealed,
                aad: &aad,
            },
        )
        .map_err(|_| WrapError::Open)?;

    let mut vault_key = Zeroizing::new([0u8; 32]);
    if opened.len() != 32 {
        return Err(WrapError::Open);
    }
    vault_key.copy_from_slice(&opened);
    Ok(vault_key)
}

/// A fresh X25519 keypair for one wrap: `(secret, public)`.
fn ephemeral_pair() -> ([u8; 32], [u8; 32]) {
    let mut secret = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    let public = MontgomeryPoint::mul_base_clamped(secret).to_bytes();
    (secret, public)
}

/// X25519, refusing the all-zero shared secret (RFC 7748 §6.1).
fn diffie_hellman(secret: &[u8; 32], peer_public: &[u8; 32]) -> Option<[u8; 32]> {
    let shared = MontgomeryPoint(*peer_public)
        .mul_clamped(*secret)
        .to_bytes();
    if shared == [0u8; 32] {
        None
    } else {
        Some(shared)
    }
}

/// The AEAD key: `BLAKE3::derive_key` over the shared secret, not `keyed_hash`.
///
/// `derive_key` is the function BLAKE3 documents for keying material, and the context string is
/// its domain separation: a shared secret reused for some future purpose cannot produce this key.
/// The vault, recipient and epoch are mixed in here as well as into the AAD — belt and braces,
/// so a wrap mislabelled in one field still fails to open rather than opening into the wrong
/// vault.
fn wrap_key(
    shared: &[u8; 32],
    vault_id: &[u8; 16],
    recipient: &[u8; 32],
    wrap_epoch: u64,
) -> [u8; 32] {
    let mut transcript = Vec::with_capacity(16 + 32 + 8);
    transcript.extend_from_slice(vault_id);
    transcript.extend_from_slice(recipient);
    transcript.extend_from_slice(&wrap_epoch.to_le_bytes());
    let mut material = Vec::with_capacity(32 + transcript.len());
    material.extend_from_slice(shared);
    material.extend_from_slice(&transcript);
    blake3::derive_key(WRAP_CONTEXT, &material)
}

/// A nonce that cannot repeat for a given ephemeral key.
///
/// Derived, not random: the ephemeral secret is fresh per wrap, so hashing its public half with
/// the binding context gives a unique nonce even if the process is restored from a snapshot with
/// a weak RNG. A counter would have to be stored; this does not.
fn wrap_nonce(
    ephemeral: &[u8; 32],
    vault_id: &[u8; 16],
    recipient: &[u8; 32],
    wrap_epoch: u64,
) -> [u8; 12] {
    let mut input = Vec::with_capacity(32 + 16 + 32 + 8);
    input.extend_from_slice(ephemeral);
    input.extend_from_slice(vault_id);
    input.extend_from_slice(recipient);
    input.extend_from_slice(&wrap_epoch.to_le_bytes());
    let digest = blake3::hash(&input);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&digest.as_bytes()[..12]);
    nonce
}

/// The additional authenticated data: `version ‖ vault_id ‖ recipient ‖ wrap_epoch`.
fn additional_data(
    version: u8,
    vault_id: &[u8; 16],
    recipient: &[u8; 32],
    wrap_epoch: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(1 + 16 + 32 + 8);
    aad.push(version);
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(recipient);
    aad.extend_from_slice(&wrap_epoch.to_le_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT: [u8; 16] = [0x44; 16];
    const OTHER_VAULT: [u8; 16] = [0x55; 16];
    const VAULT_KEY: [u8; 32] = [0x9a; 32];

    fn member(seed: u8, epoch: u32) -> (DeviceRecord, EncryptionKey) {
        let device = crate::DeviceKey::from_seed(&[seed; 32]);
        let encryption = EncryptionKey::from_seed(epoch, &[seed.wrapping_add(1); 32]);
        let record = DeviceRecord::for_keys(&device, &encryption, "a laptop", 1_700_000_000)
            .expect("a well-formed record");
        (record, encryption)
    }

    fn membership_for(record: &DeviceRecord, vault_id: [u8; 16], epoch: u64) -> Membership {
        Membership::new(
            vault_id,
            record.pubkey,
            crate::membership::ROLE_READER,
            epoch,
            record.pubkey,
            1_700_000_000,
        )
        .expect("a well-formed membership")
    }

    #[test]
    fn a_wrapped_key_opens_only_for_its_recipient() {
        let (owner, _owner_encryption) = member(0x11, 1);
        let (recipient, recipient_encryption) = member(0x22, 1);
        let (stranger, stranger_encryption) = member(0x33, 1);

        let wrapped = wrap_to(&recipient, VAULT, &VAULT_KEY, 3).expect("wrap");
        let membership = membership_for(&recipient, VAULT, 3);

        let opened = unwrap_with(&recipient_encryption, &membership, &wrapped).expect("opens");
        assert_eq!(&opened[..], &VAULT_KEY);

        // The stranger's own membership record, naming itself, does not help: the seal is bound
        // to the recipient's X25519 key.
        let stranger_membership = membership_for(&stranger, VAULT, 3);
        let mut impersonating = wrapped.clone();
        impersonating.recipient = stranger.pubkey;
        assert_eq!(
            unwrap_with(&stranger_encryption, &stranger_membership, &impersonating),
            Err(WrapError::Open),
            "a wrap re-pointed at another member must not open"
        );

        // And the stranger cannot read the original wrap, because it names the recipient.
        assert_eq!(
            unwrap_with(&stranger_encryption, &stranger_membership, &wrapped),
            Err(WrapError::NotTheRecipient)
        );

        // Nor can the owner: wrapping is one-way. An owner who forgot the key cannot recover it.
        assert!(unwrap_with(
            &_owner_encryption,
            &membership_for(&owner, VAULT, 3),
            &wrapped
        )
        .is_err());
    }

    #[test]
    fn a_wrap_from_an_older_membership_epoch_is_refused() {
        let (recipient, recipient_encryption) = member(0x22, 1);

        let wrapped = wrap_to(&recipient, VAULT, &VAULT_KEY, 3).expect("wrap");

        // The same member, re-granted at epoch 4: the old wrap is refused, by epoch, not by AEAD.
        let newer = membership_for(&recipient, VAULT, 4);
        assert_eq!(
            unwrap_with(&recipient_encryption, &newer, &wrapped),
            Err(WrapError::EpochMismatch {
                wrap: 3,
                membership: 4
            })
        );

        // A re-wrap at the new epoch opens.
        let rewrapped = wrap_to(&recipient, VAULT, &VAULT_KEY, 4).expect("re-wrap");
        let opened = unwrap_with(&recipient_encryption, &newer, &rewrapped).expect("opens");
        assert_eq!(&opened[..], &VAULT_KEY);
    }

    #[test]
    fn a_wrap_for_another_vault_is_refused() {
        let (recipient, recipient_encryption) = member(0x22, 1);

        let wrapped = wrap_to(&recipient, VAULT, &VAULT_KEY, 3).expect("wrap");
        let other = membership_for(&recipient, OTHER_VAULT, 3);
        assert_eq!(
            unwrap_with(&recipient_encryption, &other, &wrapped),
            Err(WrapError::VaultMismatch)
        );

        // Flipping the vault id and the AAD together still fails: the key derivation is bound to
        // the vault too, so a re-labelled wrap cannot be moved between vaults.
        let mut relabelled = wrapped.clone();
        relabelled.vault_id = OTHER_VAULT;
        assert_eq!(
            unwrap_with(&recipient_encryption, &other, &relabelled),
            Err(WrapError::Open)
        );
    }

    #[test]
    fn the_vault_key_never_appears_in_a_diagnostic() {
        let (recipient, _encryption) = member(0x22, 1);
        let wrapped = wrap_to(&recipient, VAULT, &VAULT_KEY, 3).expect("wrap");

        let hex: String = VAULT_KEY.iter().map(|b| format!("{b:02x}")).collect();
        let decimal = format!("{:?}", VAULT_KEY.to_vec());
        let rendered = [
            format!("{wrapped:?}"),
            format!("{:?}", vec![wrapped.clone()]),
        ];
        for text in &rendered {
            assert!(
                !text.contains(&hex),
                "a diagnostic leaked the vault key in hex: {text}"
            );
            assert!(
                !text.contains(&decimal),
                "a diagnostic leaked the vault key as decimal bytes: {text}"
            );
        }

        // The sealed body is the key plus a tag, and a wrap names who it is for so a person can
        // tell whose it is without opening it.
        assert_eq!(wrapped.sealed.len(), SEALED_LEN);
        assert_eq!(wrapped.recipient, recipient.pubkey);
        assert_ne!(
            &wrapped.sealed[..32],
            &VAULT_KEY[..],
            "the body is not the key"
        );
    }
}

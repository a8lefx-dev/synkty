//! Pairing: the six-word code, the SPAKE2 exchange it keys, and the sealed record exchange.
//!
//! `docs/protocol.md` §1.7. Four properties, and each one has a test that can fail:
//!
//! 1. **The code is secret in transit.** SPAKE2 is symmetric: a passive listener learns nothing they
//!    can test offline, and an active man-in-the-middle gets exactly one guess per handshake. 66 bits
//!    of code entropy (`wordlist::CODE_BITS`) is what makes that guess not worth taking.
//! 2. **The code is single-use and short-lived.** `CODE_TTL_SECONDS` bounds the window, and taking the
//!    code consumes the offer — a replay is refused by the state, not by the crypto.
//! 3. **The records are sealed with the PAKE key**, so a record is readable only by the party that
//!    completed the handshake. No second key agreement, no second dependency.
//! 4. **Each side confirms the other's fingerprint** before anything is written to the trust file,
//!    which is `fingerprint::confirm_fingerprint`.
//!
//! The code never appears in `Debug` or in an error: it is a secret with a ten-minute life, and a
//! diagnostic that prints it is a diagnostic that leaks a pairing.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use rand::RngCore;
use spake2::{Ed25519Group, Identity, Password, Spake2};

use crate::fingerprint::{confirm_fingerprint, Fingerprint};
use crate::wordlist::{self, CODE_TTL_SECONDS, CODE_WORDS, WORDLIST_LEN};
use crate::SignedRecord;

/// Version tag mixed into both derivations, so a future pairing protocol cannot be fed these bytes.
const PAIR_DOMAIN: &[u8] = b"synkty/pair/v1";
const PAIR_CODE_DOMAIN: &str = "synkty/pair-code/v1";
const PAIR_SEAL_DOMAIN: &str = "synkty/pair-seal/v1";

/// Role labels, used as SPAKE2 identities so a reflected message cannot complete a handshake.
const OFFERER_IDENTITY: &[u8] = b"synkty/pair/offerer";
const JOINER_IDENTITY: &[u8] = b"synkty/pair/joiner";

/// Why a pairing did not complete.
#[derive(Debug)]
pub enum PairError {
    /// The words are not six words from the list, or a word is not a member of it.
    BadCode { words: usize },
    /// The offer's ten minutes are up.
    Expired { expires_at: i64, now: i64 },
    /// The code has already been used once.
    AlreadyUsed,
    /// The other side's handshake message did not produce a shared key: a wrong code or an
    /// interrupted exchange. Deliberately does not say which.
    Handshake,
    /// The sealed record would not open: a different key, or an altered message.
    Unseal,
    /// The sealed payload was not a `DeviceRecord`.
    Record,
    /// The fingerprints did not match — see [`crate::fingerprint::PairError`].
    Fingerprint(String),
}

impl std::fmt::Display for PairError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PairError::BadCode { words } => write!(
                f,
                "a pairing code is {CODE_WORDS} words from the list, got {words}"
            ),
            PairError::Expired { expires_at, now } => write!(
                f,
                "this code expired at {expires_at} (now {now}); ask for a new one"
            ),
            PairError::AlreadyUsed => write!(f, "this code was already used once"),
            PairError::Handshake => write!(
                f,
                "the handshake produced no shared key: the codes differ, or the exchange was cut"
            ),
            PairError::Unseal => write!(f, "the sealed record would not open"),
            PairError::Record => write!(f, "the sealed payload is not a device record"),
            PairError::Fingerprint(text) => write!(f, "{text}"),
        }
    }
}

impl std::error::Error for PairError {}

impl From<crate::fingerprint::PairError> for PairError {
    fn from(err: crate::fingerprint::PairError) -> Self {
        PairError::Fingerprint(err.to_string())
    }
}

/// Six words from the list. Redacted in `Debug`: a code is a secret for ten minutes.
#[derive(Clone, PartialEq, Eq)]
pub struct PairCode {
    indices: [usize; CODE_WORDS],
}

impl std::fmt::Debug for PairCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairCode(<redacted>)")
    }
}

impl PairCode {
    /// A fresh code from the OS RNG. 66 bits, read out as six words.
    pub fn generate() -> Self {
        let mut indices = [0usize; CODE_WORDS];
        for slot in indices.iter_mut() {
            let mut bytes = [0u8; 2];
            rand::rngs::OsRng.fill_bytes(&mut bytes);
            // 2048 divides 65536 exactly, so masking is unbiased.
            *slot = (u16::from_le_bytes(bytes) as usize) & (WORDLIST_LEN - 1);
        }
        Self { indices }
    }

    /// Parse what a person typed. Case-insensitive and whitespace-tolerant, but every word must be
    /// an exact member of the list: a near-miss is refused rather than resolved to a neighbour.
    pub fn parse(input: &str) -> Result<Self, PairError> {
        let words: Vec<&str> = input
            .split_whitespace()
            .map(|w| w.trim_matches(|c: char| c == ',' || c == '.'))
            .filter(|w| !w.is_empty())
            .collect();
        if words.len() != CODE_WORDS {
            return Err(PairError::BadCode { words: words.len() });
        }
        let lowered: Vec<String> = words.iter().map(|w| w.to_ascii_lowercase()).collect();
        let refs: Vec<&str> = lowered.iter().map(String::as_str).collect();
        let indices =
            wordlist::indices_of(&refs).ok_or(PairError::BadCode { words: CODE_WORDS })?;
        let mut fixed = [0usize; CODE_WORDS];
        fixed.copy_from_slice(&indices);
        Ok(Self { indices: fixed })
    }

    /// The words, in order, space separated — the form a person reads out.
    pub fn to_words(&self) -> String {
        wordlist::words_for(&self.indices).join(" ")
    }

    /// The SPAKE2 password: the canonical words, under a versioned domain.
    ///
    /// Hashing first means the value handed to the PAKE is fixed-length and cannot be confused with
    /// any other use of these words; the domain means a future protocol cannot be fed this secret.
    fn password(&self) -> [u8; 32] {
        blake3::derive_key(PAIR_CODE_DOMAIN, self.to_words().as_bytes())
    }
}

/// An offer: the code, when it dies, and whether it has been spent.
#[derive(Debug)]
pub struct Offer {
    code: PairCode,
    expires_at: i64,
    used: bool,
}

impl Offer {
    /// A new offer, alive for ten minutes from `now`.
    pub fn new(code: PairCode, now: i64) -> Self {
        Self {
            code,
            expires_at: now + CODE_TTL_SECONDS,
            used: false,
        }
    }

    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }

    /// Take the code for one handshake. Expiry is checked first, then single use — and a spent code
    /// stays spent, because the refusal is state, not a timestamp.
    ///
    /// Taking it burns it even if the handshake then fails: an attacker who can abort an exchange
    /// must not thereby get a fresh guess at the same code. That is why this returns the code rather
    /// than lending it.
    pub fn take(&mut self, now: i64) -> Result<PairCode, PairError> {
        if now > self.expires_at {
            return Err(PairError::Expired {
                expires_at: self.expires_at,
                now,
            });
        }
        if self.used {
            return Err(PairError::AlreadyUsed);
        }
        self.used = true;
        Ok(self.code.clone())
    }
}

/// The offerer's half of the handshake.
pub struct OffererHandshake {
    state: spake2::Spake2<spake2::Ed25519Group>,
}

/// The joiner's half.
pub struct JoinerHandshake {
    state: spake2::Spake2<spake2::Ed25519Group>,
}

/// A completed handshake: the shared key, and the two calls that use it.
pub struct PairSession {
    key: [u8; 32],
}

impl OffererHandshake {
    /// First message, to be sent to the joiner.
    pub fn start(code: &PairCode) -> (Self, Vec<u8>) {
        let (state, message) = Spake2::<Ed25519Group>::start_a(
            &Password::new(code.password()),
            &Identity::new(OFFERER_IDENTITY),
            &Identity::new(JOINER_IDENTITY),
        );
        (Self { state }, message)
    }

    /// Finish with the joiner's message.
    pub fn finish(self, joiner_message: &[u8]) -> Result<PairSession, PairError> {
        let key = self
            .state
            .finish(joiner_message)
            .map_err(|_| PairError::Handshake)?;
        PairSession::from_key(&key)
    }
}

impl JoinerHandshake {
    /// First message, to be sent to the offerer.
    pub fn start(code: &PairCode) -> (Self, Vec<u8>) {
        let (state, message) = Spake2::<Ed25519Group>::start_b(
            &Password::new(code.password()),
            &Identity::new(OFFERER_IDENTITY),
            &Identity::new(JOINER_IDENTITY),
        );
        (Self { state }, message)
    }

    pub fn finish(self, offerer_message: &[u8]) -> Result<PairSession, PairError> {
        let key = self
            .state
            .finish(offerer_message)
            .map_err(|_| PairError::Handshake)?;
        PairSession::from_key(&key)
    }
}

impl PairSession {
    fn from_key(key: &[u8]) -> Result<Self, PairError> {
        let mut shared = [0u8; 32];
        if key.len() != 32 {
            return Err(PairError::Handshake);
        }
        shared.copy_from_slice(key);
        // One derivation for the sealing key, distinct from the code derivation.
        Ok(Self {
            key: blake3::derive_key(PAIR_SEAL_DOMAIN, &shared),
        })
    }

    /// Seal this device's signed record for the other side.
    ///
    /// The payload is the **signed envelope**, not the bare record: the receiving side stores exactly
    /// the bytes that arrived, and its signature is what the trust file later verifies. Sealing the
    /// bare record would leave the receiver to sign on the sender's behalf, which it cannot do.
    ///
    /// Random nonce, prepended; `synkty/pair/v1` as additional data, so a sealed blob cannot be
    /// replayed into another protocol context.
    pub fn seal(&self, record: &SignedRecord) -> Result<Vec<u8>, PairError> {
        let plaintext = record.encode().map_err(|_| PairError::Record)?;
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let cipher = ChaCha20Poly1305::new((&self.key).into());
        let sealed = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: PAIR_DOMAIN,
                },
            )
            .map_err(|_| PairError::Unseal)?;
        let mut out = Vec::with_capacity(12 + sealed.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Open the other side's sealed record. The envelope's own signature is checked by `decode`, so a
    /// sender cannot hand over a record it does not hold the key for.
    pub fn open(&self, sealed: &[u8]) -> Result<SignedRecord, PairError> {
        if sealed.len() < 12 + 16 {
            return Err(PairError::Unseal);
        }
        let (nonce, body) = sealed.split_at(12);
        let cipher = ChaCha20Poly1305::new((&self.key).into());
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: body,
                    aad: PAIR_DOMAIN,
                },
            )
            .map_err(|_| PairError::Unseal)?;
        // The envelope has its own canonical encoding; `decode` also checks the signature, so a
        // sender cannot hand over a record it does not hold the key for.
        SignedRecord::decode(&plaintext).map_err(|_| PairError::Record)
    }

    /// The item's gate: confirm the record that actually arrived.
    pub fn confirm(
        &self,
        received: &SignedRecord,
        confirmed: &Fingerprint,
    ) -> Result<(), PairError> {
        let record = received.payload().map_err(|_| PairError::Record)?;
        confirm_fingerprint(&record, confirmed)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceKey, DeviceRecord, EncryptionKey};

    fn record(seed: u8, name: &str) -> SignedRecord {
        let key = DeviceKey::from_seed(&[seed; 32]);
        let encryption = EncryptionKey::from_seed(1, &[seed.wrapping_add(5); 32]);
        let bare = DeviceRecord::for_keys(&key, &encryption, name, 1_700_000_000)
            .expect("a well-formed record");
        SignedRecord::sign(&key, &bare).expect("a signed record")
    }

    /// Run both halves of the handshake with the two codes given.
    fn handshake(offerer_code: &PairCode, joiner_code: &PairCode) -> (PairSession, PairSession) {
        let (offerer, offerer_msg) = OffererHandshake::start(offerer_code);
        let (joiner, joiner_msg) = JoinerHandshake::start(joiner_code);
        let offerer_session = offerer.finish(&joiner_msg).expect("offerer finishes");
        let joiner_session = joiner.finish(&offerer_msg).expect("joiner finishes");
        (offerer_session, joiner_session)
    }

    #[test]
    fn both_sides_derive_the_same_session_from_one_code() {
        let code = PairCode::parse("abandon ability able about above absent").expect("valid words");
        let (offerer, joiner) = handshake(&code, &code);

        // The joiner seals its record; the offerer opens it — one key, two sides.
        let joiner_record = record(0x11, "kitchen laptop");
        let sealed = joiner.seal(&joiner_record).expect("seal");
        let opened = offerer.open(&sealed).expect("open");
        assert_eq!(opened, joiner_record);
    }

    #[test]
    fn a_different_code_cannot_open_the_record() {
        let offerer_code =
            PairCode::parse("abandon ability able about above absent").expect("valid");
        let joiner_code =
            PairCode::parse("abandon ability able about above absorb").expect("valid");
        assert_ne!(offerer_code, joiner_code);

        let (offerer, joiner) = handshake(&offerer_code, &joiner_code);
        let sealed = joiner.seal(&record(0x22, "phone")).expect("seal");
        match offerer.open(&sealed) {
            Err(PairError::Unseal) => {}
            other => panic!("a wrong code must not open the record, got {other:?}"),
        }
    }

    #[test]
    fn an_expired_code_is_refused() {
        let code = PairCode::generate();
        let mut offer = Offer::new(code, 1_000);
        assert_eq!(offer.expires_at(), 1_000 + CODE_TTL_SECONDS);

        // Still inside the ten minutes.
        let mut fresh = Offer::new(PairCode::generate(), 1_000);
        assert!(fresh.take(1_000 + CODE_TTL_SECONDS).is_ok());

        match offer.take(1_001 + CODE_TTL_SECONDS) {
            Err(PairError::Expired { expires_at, now }) => {
                assert_eq!(expires_at, 1_000 + CODE_TTL_SECONDS);
                assert_eq!(now, 1_001 + CODE_TTL_SECONDS);
            }
            other => panic!("an expired code must be refused, got {other:?}"),
        }
    }

    #[test]
    fn a_replayed_code_is_refused() {
        let mut offer = Offer::new(PairCode::generate(), 1_000);
        assert!(offer.take(1_000).is_ok(), "first use is allowed");
        match offer.take(1_001) {
            Err(PairError::AlreadyUsed) => {}
            other => panic!("a second use must be refused, got {other:?}"),
        }
    }

    #[test]
    fn the_code_never_appears_in_a_diagnostic() {
        let code = PairCode::parse("abandon ability able about above absent").expect("valid");
        let rendered = format!("{code:?}");
        assert!(rendered.contains("<redacted>"));
        for word in code.to_words().split(' ') {
            assert!(
                !rendered.contains(word),
                "the diagnostic leaked {word}: {rendered}"
            );
        }
        // Nor through an offer's Debug, which holds the code.
        let offer = Offer::new(code, 1_000);
        let offer_rendered = format!("{offer:?}");
        assert!(!offer_rendered.contains("abandon"), "{offer_rendered}");
    }

    #[test]
    fn a_code_needs_six_real_words() {
        assert_eq!(
            PairCode::parse("abandon ability").unwrap_err().to_string(),
            "a pairing code is 6 words from the list, got 2"
        );
        // A word outside the list is refused, not resolved.
        assert!(PairCode::parse("abandon ability able about above notaword").is_err());
        // Case and stray punctuation are tolerated; the words are not guessed at.
        assert!(PairCode::parse("Abandon, Ability able about above absent.").is_ok());
    }
}

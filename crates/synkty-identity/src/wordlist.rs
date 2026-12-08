//! The pairing wordlist: BIP39 English, 2048 words, and the code that maps entropy to six of them.
//!
//! `docs/protocol.md` §1.7 asks for "6 words from a 2048-word list: 66 bits". The list was never
//! named there; naming it matters, because two implementations that vendor different lists produce
//! codes nobody can type at each other. This module is the single source of the list, the index
//! mapping, and the integrity checks that keep the file from drifting.
//!
//! **Why this list.** It is BIP39 English: exactly 2048 words, sorted, no duplicates, and every word
//! is unambiguous in its first four letters — the property that lets a person speak a code aloud
//! without spelling it. BIP 39 states "This BIP falls under the MIT License", so vendoring it in an
//! AGPL project is permitted with attribution, which is why the file carries a header and why the
//! hash is pinned below.
//!
//! **What this module does not do.** It does not make the code secret on its own: 66 bits of entropy
//! is the offline bound for a *recorded* handshake, and SPAKE2 (§ `pairing`) is what stops a passive
//! listener from attacking it at all. Entropy without the PAKE, or PAKE over a short code without
//! this much entropy, would each be too weak — the two halves are chosen together.

/// The vendored list. `include_str!` makes the file part of the binary, so a deployment cannot run
/// with a different list than the one the hash below pins.
pub const WORDLIST_TEXT: &str = include_str!("../assets/bip39-english.txt");

/// SHA-256 of the vendored file, byte for byte. BIP39 English as published; a change to the file
/// without a change here is caught by `the_wordlist_is_the_published_one`.
pub const WORDLIST_SHA256: &str =
    "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";

/// Words in the list, and the number of words in one code.
pub const WORDLIST_LEN: usize = 2048;
pub const CODE_WORDS: usize = 6;

/// Bits of entropy in one code: `log2(2048^6)`.
pub const CODE_BITS: f64 = 66.0;

/// How long an offer stays alive.
pub const CODE_TTL_SECONDS: i64 = 600;

/// The parsed list, built once.
fn words() -> &'static [&'static str] {
    use std::sync::OnceLock;
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        let list: Vec<&'static str> = WORDLIST_TEXT
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();
        assert_eq!(
            list.len(),
            WORDLIST_LEN,
            "the vendored wordlist must hold exactly {WORDLIST_LEN} words"
        );
        list
    })
}

/// The word at `index`. Panics only on an index a caller should have bounded.
pub fn word(index: usize) -> &'static str {
    words()[index]
}

/// The index of a word, or `None`. Exact match: a code is read aloud, never guessed at, and a
/// near-miss that "helpfully" resolves to another word is how two people confirm different codes.
pub fn index_of(word: &str) -> Option<usize> {
    words().iter().position(|candidate| *candidate == word)
}

/// The indices of a whole code, left to right.
pub fn indices_of(code: &[&str]) -> Option<Vec<usize>> {
    code.iter().map(|w| index_of(w)).collect()
}

/// Encode `CODE_WORDS` indices as the words a person reads out.
pub fn words_for(indices: &[usize; CODE_WORDS]) -> [&'static str; CODE_WORDS] {
    let mut out = [""; CODE_WORDS];
    for (slot, index) in out.iter_mut().zip(indices) {
        *slot = word(*index);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wordlist_is_the_published_one() {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(WORDLIST_TEXT.as_bytes());
        let digest = hasher.finalize();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex, WORDLIST_SHA256,
            "the vendored wordlist is not the published BIP39 English list"
        );
    }

    #[test]
    fn the_list_is_2048_sorted_unique_words_with_unique_prefixes() {
        let list = words();
        assert_eq!(list.len(), WORDLIST_LEN);
        assert!(
            list.windows(2).all(|pair| pair[0] < pair[1]),
            "the list must be sorted and free of duplicates"
        );
        // BIP39's guarantee is that the first four letters identify a word: a three-letter word is
        // its own prefix, so the slice must not assume every word is longer than four.
        let mut prefixes: Vec<&str> = list.iter().map(|w| &w[..w.len().min(4)]).collect();
        prefixes.sort_unstable();
        let before = prefixes.len();
        prefixes.dedup();
        assert_eq!(
            prefixes.len(),
            before,
            "every word must be unambiguous in its first four letters"
        );
        for word in list {
            assert!(
                word.is_ascii() && word.chars().all(|c| c.is_ascii_lowercase()),
                "{word} is not plain lowercase ASCII"
            );
        }
    }

    #[test]
    fn indices_round_trip_and_a_miss_is_a_miss() {
        let indices = [0usize, 1, 2047, 42, 1000, 7];
        let printed = words_for(&indices);
        assert_eq!(indices_of(&printed).as_deref(), Some(&indices[..]));

        assert_eq!(index_of("abandon"), Some(0));
        assert_eq!(index_of("zoo"), Some(2047));
        // Near-misses are not resolved to a neighbour: a code is read, not guessed.
        assert_eq!(index_of("abando"), None);
        assert_eq!(index_of("Abandon"), None);
        assert_eq!(index_of(" abandon"), None);
    }
}

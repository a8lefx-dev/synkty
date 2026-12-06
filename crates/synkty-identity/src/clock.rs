//! Sorted vector clocks.
//!
//! `seen` in a log entry is a vector clock: what the author had observed when writing. It is the
//! ordering mechanism of the whole protocol — `ts` only ever looks like one. Because a clock is
//! what a verifier reasons over, its **encoding must be unique**: the same knowledge must have
//! exactly one byte sequence, or two peers can hold the same clock and disagree about whether they
//! do.
//!
//! So the shape is a vector sorted strictly ascending by `(dev, epoch)`, with no duplicates, and a
//! clock that arrives unsorted or duplicated is **refused**, never sorted on the receiver's behalf.
//! Sorting it would silently change what the author attested to: an entry that claimed to have
//! seen `A@3` before `A@5` would be rewritten as if it had seen them in the other order, and a
//! duplicate would collapse two claims into one. That is the same rule as canonical paths
//! ([`crate::path`]): a decoder that repairs is a decoder that accepts non-canonical bytes, which
//! is a bug even when the repaired value looks identical.
//!
//! Comparison — dominance, concurrency, merge — is deliberately **not** here. This module decides
//! only whether a clock is canonical; a merge produces a new clock that must itself pass
//! [`VectorClock::new`].

use serde::{Deserialize, Serialize};

/// Most pairs a clock may carry. `seen` is attacker-controlled input from a peer, so it needs a
/// bound: without one, a clock is an unbounded allocation.
pub const MAX_CLOCK_ENTRIES: usize = 4096;

/// One device's position in a clock.
///
/// `epoch` is the device's key epoch, so a rotated key starts a new chain rather than continuing a
/// sequence under a different key (ADR 0003). `seq` is the last sequence number observed for that
/// pair and may be 0 — a device that has written one entry has written `seq = 0`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClockEntry {
    pub dev: [u8; 10],
    pub epoch: u32,
    pub seq: u64,
}

/// Why a clock was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClockError {
    /// More than [`MAX_CLOCK_ENTRIES`] pairs.
    TooManyEntries(usize),
    /// Two pairs for the same `(dev, epoch)`. Refused rather than collapsed.
    Duplicate {
        dev: [u8; 10],
        epoch: u32,
        first: usize,
        again: usize,
    },
    /// Out of order: the pair at `index + 1` sorts before the pair at `index`.
    Unsorted {
        index: usize,
    },
    /// A pair with epoch 0, which ADR 0003 reserves for "no key".
    EpochZero {
        index: usize,
    },
    /// A pair whose device id is all zeros, which no key can derive.
    ZeroDevice {
        index: usize,
    },
    Encode(String),
    Decode(String),
}

impl std::fmt::Display for ClockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClockError::TooManyEntries(n) => {
                write!(f, "clock has {n} entries, limit is {MAX_CLOCK_ENTRIES}")
            }
            ClockError::Duplicate {
                epoch,
                first,
                again,
                ..
            } => write!(
                f,
                "clock repeats device/epoch {epoch} at entries {first} and {again}; \
                 duplicates are refused, not collapsed"
            ),
            ClockError::Unsorted { index } => write!(
                f,
                "clock is not sorted at entry {index}; entries are refused, not sorted for you"
            ),
            ClockError::EpochZero { index } => {
                write!(
                    f,
                    "clock entry {index} has epoch 0, reserved for \"no key\""
                )
            }
            ClockError::ZeroDevice { index } => {
                write!(f, "clock entry {index} has an all-zero device id")
            }
            ClockError::Encode(e) => write!(f, "could not encode clock: {e}"),
            ClockError::Decode(e) => write!(f, "could not decode clock: {e}"),
        }
    }
}

impl std::error::Error for ClockError {}

/// A vector clock in canonical form: strictly ascending by `(dev, epoch)`, no duplicates.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VectorClock {
    entries: Vec<ClockEntry>,
}

impl VectorClock {
    /// Build a clock, refusing anything that is not already canonical.
    pub fn new(entries: Vec<ClockEntry>) -> Result<Self, ClockError> {
        let clock = Self { entries };
        clock.validate()?;
        Ok(clock)
    }

    /// Check every rule without consuming the clock. `new`, `encode` and `decode` all end here, so
    /// there is one definition of canonical, not three.
    pub fn validate(&self) -> Result<(), ClockError> {
        if self.entries.len() > MAX_CLOCK_ENTRIES {
            return Err(ClockError::TooManyEntries(self.entries.len()));
        }
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.epoch == 0 {
                return Err(ClockError::EpochZero { index });
            }
            if entry.dev == [0u8; 10] {
                return Err(ClockError::ZeroDevice { index });
            }
        }
        for index in 0..self.entries.len().saturating_sub(1) {
            let a = &self.entries[index];
            let b = &self.entries[index + 1];
            let ka = (a.dev, a.epoch);
            let kb = (b.dev, b.epoch);
            if ka == kb {
                return Err(ClockError::Duplicate {
                    dev: a.dev,
                    epoch: a.epoch,
                    first: index,
                    again: index + 1,
                });
            }
            if ka > kb {
                return Err(ClockError::Unsorted { index });
            }
        }
        Ok(())
    }

    /// The pairs, in order.
    pub fn entries(&self) -> &[ClockEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// What this clock says about one device pair.
    pub fn get(&self, dev: &[u8; 10], epoch: u32) -> Option<u64> {
        self.entries
            .iter()
            .find(|e| e.dev == *dev && e.epoch == epoch)
            .map(|e| e.seq)
    }

    /// Canonical bytes. Refuses to encode a clock that is not canonical, so a peer can never be
    /// sent something our own decoder would reject.
    pub fn encode(&self) -> Result<Vec<u8>, ClockError> {
        self.validate()?;
        postcard::to_stdvec(self).map_err(|e| ClockError::Encode(e.to_string()))
    }

    /// Decode bytes that a peer sent. Rejects trailing bytes and then applies the same rules as
    /// [`VectorClock::new`] — decoding and validating are separate steps, in that order.
    pub fn decode(bytes: &[u8]) -> Result<Self, ClockError> {
        let (clock, rest) = postcard::take_from_bytes::<Self>(bytes)
            .map_err(|e| ClockError::Decode(e.to_string()))?;
        if !rest.is_empty() {
            return Err(ClockError::Decode(format!(
                "{} bytes follow a complete clock",
                rest.len()
            )));
        }
        clock.validate()?;
        Ok(clock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(n: u8) -> [u8; 10] {
        [n; 10]
    }

    fn entry(n: u8, epoch: u32, seq: u64) -> ClockEntry {
        ClockEntry {
            dev: dev(n),
            epoch,
            seq,
        }
    }

    #[test]
    fn a_canonical_clock_round_trips() {
        let clock = VectorClock::new(vec![entry(1, 1, 3), entry(1, 2, 0), entry(2, 1, 7)])
            .expect("sorted and distinct");
        let bytes = clock.encode().expect("encodes");
        assert_eq!(VectorClock::decode(&bytes).unwrap(), clock);
        assert_eq!(clock.len(), 3);
        assert_eq!(clock.get(&dev(2), 1), Some(7));
        assert_eq!(clock.get(&dev(2), 2), None);
    }

    #[test]
    fn the_empty_clock_is_canonical() {
        let clock = VectorClock::new(vec![]).unwrap();
        assert!(clock.is_empty());
        assert_eq!(
            VectorClock::decode(&clock.encode().unwrap()).unwrap(),
            clock
        );
    }

    #[test]
    fn a_rotation_is_two_pairs_for_one_device_in_epoch_order() {
        let clock = VectorClock::new(vec![entry(1, 1, 9), entry(1, 2, 1)]).unwrap();
        assert_eq!(clock.get(&dev(1), 1), Some(9));
        assert_eq!(clock.get(&dev(1), 2), Some(1));
    }

    #[test]
    fn unsorted_is_refused_not_sorted() {
        let err = VectorClock::new(vec![entry(2, 1, 1), entry(1, 1, 1)]).unwrap_err();
        assert_eq!(err, ClockError::Unsorted { index: 0 });
        assert!(err.to_string().contains("not sorted for you"));
    }

    #[test]
    fn an_out_of_order_epoch_for_one_device_is_unsorted() {
        assert_eq!(
            VectorClock::new(vec![entry(1, 2, 0), entry(1, 1, 0)]).unwrap_err(),
            ClockError::Unsorted { index: 0 }
        );
    }

    #[test]
    fn a_duplicate_pair_is_refused_not_collapsed() {
        let err = VectorClock::new(vec![entry(1, 1, 4), entry(1, 1, 5)]).unwrap_err();
        assert_eq!(
            err,
            ClockError::Duplicate {
                dev: dev(1),
                epoch: 1,
                first: 0,
                again: 1
            }
        );
    }

    #[test]
    fn epoch_zero_and_a_zero_device_are_refused() {
        assert_eq!(
            VectorClock::new(vec![entry(1, 0, 1)]).unwrap_err(),
            ClockError::EpochZero { index: 0 }
        );
        assert_eq!(
            VectorClock::new(vec![entry(0, 1, 1)]).unwrap_err(),
            ClockError::ZeroDevice { index: 0 }
        );
    }

    #[test]
    fn seq_zero_is_legal_because_a_writer_starts_at_zero() {
        assert!(VectorClock::new(vec![entry(1, 1, 0)]).is_ok());
    }

    #[test]
    fn an_oversized_clock_is_refused_before_it_is_read_in_full() {
        let many: Vec<_> = (0..=MAX_CLOCK_ENTRIES)
            .map(|i| ClockEntry {
                // distinct pairs, already sorted
                dev: {
                    let mut d = [0u8; 10];
                    d[..8].copy_from_slice(&(i as u64).to_be_bytes());
                    d
                },
                epoch: 1,
                seq: 0,
            })
            .collect();
        assert_eq!(
            VectorClock::new(many).unwrap_err(),
            ClockError::TooManyEntries(MAX_CLOCK_ENTRIES + 1)
        );
    }

    #[test]
    fn encode_refuses_a_clock_that_was_built_by_hand() {
        // `VectorClock` fields are private, but a decoded value could still be smuggled in; the
        // point of this test is that `encode` re-validates rather than trusting construction.
        let clock = VectorClock {
            entries: vec![entry(2, 1, 1), entry(1, 1, 1)],
        };
        assert_eq!(
            clock.encode().unwrap_err(),
            ClockError::Unsorted { index: 0 }
        );
    }

    #[test]
    fn trailing_bytes_are_refused() {
        let mut bytes = VectorClock::new(vec![entry(1, 1, 1)])
            .unwrap()
            .encode()
            .unwrap();
        bytes.push(0);
        let err = VectorClock::decode(&bytes).unwrap_err();
        assert!(matches!(err, ClockError::Decode(ref m) if m.contains("follow a complete clock")));
    }

    /// Regenerate the corpus: `PRINT_VECTORS=1 cargo test -p synkty-identity print_clock_vectors`.
    /// The bytes are then committed to `tests/vectors/clock/`, and `clock_vectors.rs` asserts them.
    #[test]
    fn print_clock_vectors() {
        if std::env::var("PRINT_VECTORS").is_err() {
            return;
        }
        let cases: Vec<(&str, Vec<ClockEntry>)> = vec![
            (
                "clock-sorted",
                vec![entry(1, 1, 3), entry(1, 2, 0), entry(2, 1, 7)],
            ),
            ("clock-unsorted", vec![entry(2, 1, 7), entry(1, 1, 3)]),
            ("clock-duplicate", vec![entry(1, 1, 4), entry(1, 1, 5)]),
            ("clock-epoch-zero", vec![entry(1, 0, 1)]),
            ("clock-device-zero", vec![entry(0, 1, 1)]),
        ];
        for (id, entries) in cases {
            // Built without validation on purpose: the corpus must contain the bytes a careless
            // or hostile peer would send, not bytes our own encoder would emit.
            let clock = VectorClock { entries };
            let hex: String = postcard::to_stdvec(&clock)
                .unwrap()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            println!("{id} {hex}");
        }
    }
}

//! Revocation, per target: one signed record per device, and the state a running peer
//! applies those records to.
//!
//! Two objects with two jobs. [`RevocationList`](crate::RevocationList) is the **snapshot**:
//! a serial plus every key revoked as of that serial, cheap to hand a peer that has been
//! away. A [`RevocationRecord`] is the **delta**: one target, one serial under the same
//! issuer's sequence, one signature — small enough that a live exchange carries it as it
//! happens rather than shipping a list that grows with every revocation.
//!
//! The rule that makes a delta safe is the serial. It is contiguous with the snapshot's
//! serial: a record is applied only when it is exactly the next one, and a gap is refused
//! rather than skipped, because skipping loses a target silently and the peer would go on
//! answering that device. A peer that sees a gap asks for the snapshot again.
//!
//! The decision and what it costs are recorded in
//! `docs/decisions/0007-revocation-records.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{Payload, RecordError, Signed, SignedRevocations};

/// Format version of the record payload. It sits *inside* the signed bytes, not only in the
/// envelope, so a peer can refuse a record it does not understand without first guessing
/// whether the payload after the header is a shape it knows.
pub const REVOCATION_RECORD_VERSION: u8 = 1;

/// Envelope kind for a single revocation record. `0x03` stays the snapshot list, so an old
/// peer that receives a record refuses it on the kind check instead of reading a list and
/// finding a different meaning in the same bytes.
pub const KIND_REVOCATION_RECORD: u8 = 0x05;

/// Why a device was revoked. A code, not prose: the reason is signed, so free text would let
/// two operators produce different bytes for the same fact, and no peer can act on a sentence
/// anyway. Unknown codes are refused, which is what makes adding one a versioned change.
pub mod reason {
    pub const UNSPECIFIED: u8 = 0x00;
    pub const RETIRED: u8 = 0x01;
    pub const LOST: u8 = 0x02;
    pub const COMPROMISED: u8 = 0x03;

    /// Every code this version defines.
    pub const ALL: [u8; 4] = [UNSPECIFIED, RETIRED, LOST, COMPROMISED];

    pub fn is_known(code: u8) -> bool {
        ALL.contains(&code)
    }
}

/// One device revoked by one issuer, at one position in that issuer's sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationRecord {
    /// Format version, [`REVOCATION_RECORD_VERSION`] today.
    pub version: u8,
    /// Position in the issuer's revocation sequence. Starts at 1: serial 0 is the empty
    /// snapshot, so a record can never claim the serial a peer's fresh state already holds.
    pub serial: u64,
    /// The revoked device's Ed25519 public key.
    pub target: [u8; 32],
    /// When the issuer decided this, as a Unix timestamp. Not used for ordering — the serial
    /// orders — so a skewed clock cannot reorder or replay a revocation.
    pub revoked_at: i64,
    /// One of [`reason`]'s codes.
    pub reason: u8,
}

impl RevocationRecord {
    /// Build a record at this version. The shape is checked here, so an invalid record cannot
    /// be signed in the first place.
    pub fn new(
        serial: u64,
        target: [u8; 32],
        revoked_at: i64,
        reason: u8,
    ) -> Result<Self, RecordError> {
        let record = Self {
            version: REVOCATION_RECORD_VERSION,
            serial,
            target,
            revoked_at,
            reason,
        };
        record.validate()?;
        Ok(record)
    }
}

impl Payload for RevocationRecord {
    const KIND: u8 = KIND_REVOCATION_RECORD;

    fn validate(&self) -> Result<(), RecordError> {
        if self.version != REVOCATION_RECORD_VERSION {
            return Err(RecordError::RevocationVersion(self.version));
        }
        if self.serial == 0 {
            return Err(RecordError::RevocationSerialZero);
        }
        if self.target == [0u8; 32] {
            return Err(RecordError::RevocationTargetZero);
        }
        if !reason::is_known(self.reason) {
            return Err(RecordError::RevocationReason(self.reason));
        }
        Ok(())
    }
}

/// A revocation record as it travels: the one envelope every signed object uses.
pub type SignedRevocationRecord = Signed<RevocationRecord>;

/// The named reason a peer withholds an answer. A refusal is an outcome, not an error: the
/// bytes arrived intact and the peer simply does not serve that device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The device's key is in the deny set.
    Revoked,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Revoked => write!(f, "device is revoked"),
        }
    }
}

impl std::error::Error for Refusal {}

/// What a running peer knows about revocations: for each issuer, the last serial it has applied
/// from that issuer, and the keys it will not serve.
///
/// The serial is **per issuer**, not one sequence shared by everyone. Two owners keep two
/// independent counters; a peer that has applied issuer A's third record must still accept issuer
/// B's first, or B could never revoke anything until it caught up with A. Before this was scoped,
/// the second issuer's first record was refused as stale and the device it named stayed served
/// (finding C-02, S1).
#[derive(Debug, Clone, Default)]
pub struct RevocationSet {
    high_water: BTreeMap<[u8; 32], u64>,
    targets: BTreeSet<[u8; 32]>,
}

impl RevocationSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed from the signed snapshot. Verifying here means a caller can never start from a list
    /// that some other key signed.
    pub fn from_signed(
        snapshot: &SignedRevocations,
        issuer: &[u8; 32],
    ) -> Result<Self, RecordError> {
        if !snapshot.verify(issuer) {
            return Err(RecordError::Signature);
        }
        let list = snapshot.payload()?;
        let mut set = Self::new();
        // The snapshot is signed by one issuer, so it advances that issuer's sequence only.
        set.high_water.insert(*issuer, list.serial);
        set.targets.extend(list.revoked.iter().copied());
        Ok(set)
    }

    /// The last serial applied **from this issuer**. `0` means nothing from it yet.
    pub fn high_water(&self, issuer: &[u8; 32]) -> u64 {
        self.high_water.get(issuer).copied().unwrap_or(0)
    }

    /// The serial this peer expects next from this issuer.
    pub fn next_serial(&self, issuer: &[u8; 32]) -> u64 {
        self.high_water(issuer).saturating_add(1)
    }

    pub fn len(&self) -> usize {
        self.targets.len()
    }

    /// How many issuers this peer has a sequence for. A refused record must not change this: an
    /// entry created by a bad signature would let a stranger occupy a slot in the map.
    pub fn issuers_tracked(&self) -> usize {
        self.high_water.len()
    }

    pub fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    pub fn is_revoked(&self, target: &[u8; 32]) -> bool {
        self.targets.contains(target)
    }

    /// Apply one record that arrived in one exchange. The whole receive path is here: verify,
    /// check the serial, then record — so a caller cannot apply a record it did not verify.
    pub fn exchange(
        &mut self,
        frame: &[u8],
        issuer: &[u8; 32],
    ) -> Result<RevocationRecord, RecordError> {
        let signed = SignedRevocationRecord::decode(frame)?;
        self.accept(&signed, issuer)
    }

    /// Verify and apply. Refused records change nothing: a replayed, skipped or forged record
    /// must not leave the set half-updated, or the peer's next answer would be wrong.
    ///
    /// The signature is checked first, before any read or write of the per-issuer map, so a record
    /// whose signature does not verify against the nominated issuer cannot create an entry or
    /// advance one. **Which keys are issuers is the caller's decision, not this type's** — the CLI
    /// nominates the owners in the trust file. What is enforced here is that one accepted issuer
    /// gets one contiguous sequence and nothing else can touch it.
    pub fn accept(
        &mut self,
        record: &SignedRevocationRecord,
        issuer: &[u8; 32],
    ) -> Result<RevocationRecord, RecordError> {
        if !record.verify(issuer) {
            return Err(RecordError::Signature);
        }
        let decoded = record.payload()?;
        let seen = self.high_water(issuer);
        if decoded.serial <= seen {
            return Err(RecordError::RevocationStale {
                serial: decoded.serial,
                high_water: seen,
            });
        }
        let expected = self.next_serial(issuer);
        if decoded.serial != expected {
            return Err(RecordError::RevocationGap {
                serial: decoded.serial,
                expected,
            });
        }
        self.high_water.insert(*issuer, decoded.serial);
        self.targets.insert(decoded.target);
        Ok(decoded)
    }

    /// The check a peer makes before it answers anything from `device`.
    pub fn admit(&self, device: &[u8; 32]) -> Result<(), Refusal> {
        if self.is_revoked(device) {
            return Err(Refusal::Revoked);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ops, DeviceKey, EncryptionKey, Grant, RevocationList, SignedGrant, SignedRecord};
    use crate::{DeviceRecord, KIND_REVOCATION_RECORD};

    fn owner() -> DeviceKey {
        DeviceKey::from_seed(&[0u8; 32])
    }

    fn device(seed: u8) -> DeviceKey {
        DeviceKey::from_seed(&[seed; 32])
    }

    fn record_for(key: &DeviceKey) -> SignedRecord {
        let rec = DeviceRecord::for_keys(
            key,
            &EncryptionKey::from_seed(1, &[0x55u8; 32]),
            "phone",
            1_700_000_000,
        )
        .expect("record");
        SignedRecord::sign(key, &rec).expect("sign")
    }

    fn signed_record(serial: u64, target: [u8; 32]) -> SignedRevocationRecord {
        let rec = RevocationRecord::new(serial, target, 1_700_000_100, reason::RETIRED)
            .expect("record shape");
        SignedRevocationRecord::sign(&owner(), &rec).expect("sign")
    }

    #[test]
    fn a_record_is_signed_and_versioned() {
        let target = device(2).pubkey();
        let rec = RevocationRecord::new(1, target, 1_700_000_100, reason::LOST).expect("record");
        assert_eq!(rec.version, REVOCATION_RECORD_VERSION);

        let signed = SignedRevocationRecord::sign(&owner(), &rec).expect("sign");
        assert_eq!(signed.kind(), KIND_REVOCATION_RECORD);
        assert!(signed.verify(&owner().pubkey()));

        let back =
            SignedRevocationRecord::decode(&signed.encode().expect("encode")).expect("decode");
        assert_eq!(back.payload().expect("payload"), rec);

        // A version this code does not implement cannot even be signed, which is the point:
        // the version is inside the signed bytes, so nobody can relabel one afterwards.
        let future = RevocationRecord {
            version: REVOCATION_RECORD_VERSION + 1,
            ..rec
        };
        assert_eq!(
            SignedRevocationRecord::sign(&owner(), &future).err(),
            Some(RecordError::RevocationVersion(
                REVOCATION_RECORD_VERSION + 1
            ))
        );
    }

    #[test]
    fn a_revoked_device_is_refused_in_the_next_exchange() {
        // A running peer: it has the device's record and serves it.
        let peer_device = device(3);
        let presented = record_for(&peer_device);
        assert!(presented.verify(&peer_device.pubkey()));

        let mut peer = RevocationSet::new();
        assert_eq!(peer.admit(&peer_device.pubkey()), Ok(()), "not revoked yet");

        // One exchange: the record arrives as its bytes, is verified, and is applied.
        let record = signed_record(1, peer_device.pubkey());
        let applied = peer
            .exchange(&record.encode().expect("encode"), &owner().pubkey())
            .expect("a well-formed next record is applied");
        assert_eq!(applied.target, peer_device.pubkey());
        assert_eq!(peer.high_water(&owner().pubkey()), 1);

        // The very next request from that device is refused — same peer, no restart, no
        // second delivery.
        assert_eq!(peer.admit(&peer_device.pubkey()), Err(Refusal::Revoked));

        // ...and another device is still served, so the refusal is about the target.
        assert_eq!(peer.admit(&device(4).pubkey()), Ok(()));
    }

    #[test]
    fn a_replayed_record_is_refused_and_changes_nothing() {
        let target = device(5).pubkey();
        let mut peer = RevocationSet::new();
        let record = signed_record(2, target);

        // Out of order on the first try: serial 2 where 1 is expected is a gap, not a start.
        assert_eq!(
            peer.accept(&record, &owner().pubkey()).err(),
            Some(RecordError::RevocationGap {
                serial: 2,
                expected: 1
            })
        );
        assert!(
            !peer.is_revoked(&target),
            "a refused record applied its target"
        );
        assert_eq!(peer.high_water(&owner().pubkey()), 0);

        let first = signed_record(1, target);
        peer.accept(&first, &owner().pubkey())
            .expect("first record");
        assert!(peer.is_revoked(&target));

        // The same record again is stale, not a second revocation.
        assert_eq!(
            peer.accept(&first, &owner().pubkey()).err(),
            Some(RecordError::RevocationStale {
                serial: 1,
                high_water: 1
            })
        );
    }

    #[test]
    fn a_gap_is_refused_not_skipped() {
        let missed = device(6).pubkey();
        let later = device(7).pubkey();
        let mut peer = RevocationSet::new();
        peer.accept(&signed_record(1, missed), &owner().pubkey())
            .expect("serial 1");

        // Serial 3 arrives with serial 2 missing. Applying it would silently lose whatever
        // serial 2 revoked, so the peer refuses and the caller has to ask for the snapshot.
        assert_eq!(
            peer.accept(&signed_record(3, later), &owner().pubkey())
                .err(),
            Some(RecordError::RevocationGap {
                serial: 3,
                expected: 2
            })
        );
        assert!(!peer.is_revoked(&later));
        assert_eq!(peer.high_water(&owner().pubkey()), 1);

        // The snapshot route recovers: seeding from the list moves the high-water to the
        // snapshot's serial, and the next contiguous record then applies.
        let mut list = RevocationList::new(3);
        list.revoke(missed);
        list.revoke(later);
        let snapshot = SignedRevocations::sign(&owner(), &list).expect("snapshot");
        let mut recovered = RevocationSet::from_signed(&snapshot, &owner().pubkey()).expect("seed");
        assert!(recovered.is_revoked(&missed) && recovered.is_revoked(&later));
        assert_eq!(recovered.high_water(&owner().pubkey()), 3);
        recovered
            .accept(&signed_record(4, device(8).pubkey()), &owner().pubkey())
            .expect("the sequence continues after a snapshot");
    }

    #[test]
    fn a_record_signed_by_another_key_is_refused() {
        let target = device(9).pubkey();
        let rec = RevocationRecord::new(1, target, 1_700_000_100, reason::RETIRED).expect("record");
        let forged = SignedRevocationRecord::sign(&device(10), &rec).expect("sign");

        let mut peer = RevocationSet::new();
        assert_eq!(
            peer.accept(&forged, &owner().pubkey()).err(),
            Some(RecordError::Signature)
        );
        assert!(!peer.is_revoked(&target));
        assert_eq!(peer.high_water(&owner().pubkey()), 0);
    }

    #[test]
    fn a_record_cannot_smuggle_an_unknown_reason_or_a_zero_target() {
        assert_eq!(
            RevocationRecord::new(1, [0u8; 32], 0, reason::RETIRED).err(),
            Some(RecordError::RevocationTargetZero)
        );
        assert_eq!(
            RevocationRecord::new(0, [1u8; 32], 0, reason::RETIRED).err(),
            Some(RecordError::RevocationSerialZero)
        );
        assert_eq!(
            RevocationRecord::new(1, [1u8; 32], 0, 0x7F).err(),
            Some(RecordError::RevocationReason(0x7F))
        );
    }

    #[test]
    fn the_snapshot_and_the_record_agree_on_the_target() {
        // The same revocation in both shapes: the snapshot says the set, the record says the
        // event. A peer that gets one must not disagree with a peer that gets the other.
        let target = device(11).pubkey();
        let mut list = RevocationList::new(1);
        list.revoke(target);
        let snapshot = SignedRevocations::sign(&owner(), &list).expect("snapshot");
        let from_snapshot = RevocationSet::from_signed(&snapshot, &owner().pubkey()).expect("seed");

        let mut from_record = RevocationSet::new();
        from_record
            .accept(&signed_record(1, target), &owner().pubkey())
            .expect("record");

        assert_eq!(
            from_snapshot.is_revoked(&target),
            from_record.is_revoked(&target)
        );
        assert_eq!(
            from_snapshot.high_water(&owner().pubkey()),
            from_record.high_water(&owner().pubkey())
        );
        assert_eq!(
            from_snapshot.admit(&target).err(),
            from_record.admit(&target).err()
        );
    }

    #[test]
    fn a_grant_beside_a_revocation_still_parses() {
        // Guard against an accidental kind collision: a grant and a record must not decode
        // as each other, or a revoked device could be served a grant shaped like a record.
        let grant = Grant {
            subject: "agent".into(),
            subject_pubkey: [4u8; 32],
            vault_id: [2u8; 16],
            path_prefix: "inbox".into(),
            ops: ops::READ,
            issued_at: 1_700_000_000,
            expires_at: 1_700_086_400,
            nonce: [8u8; 16],
        };
        let signed_grant = SignedGrant::sign(&owner(), &grant).expect("grant");
        assert!(
            SignedRevocationRecord::decode(&signed_grant.encode().expect("encode")).is_err(),
            "a grant must not decode as a revocation record"
        );
    }

    #[test]
    fn two_issuers_keep_separate_sequences() {
        // C-02. A peer that is up to date with issuer A must still accept issuer B's first
        // record, and B's revocation must take effect. Before the sequence was per issuer,
        // B/1 came back Stale { serial: 1, high_water: 3 } and B's target stayed served.
        let a = owner();
        let b = device(12);
        let named_by_b = device(13).pubkey();

        let mut peer = RevocationSet::new();
        for serial in 1..=3u64 {
            let target = device(20 + serial as u8).pubkey();
            let rec = RevocationRecord::new(serial, target, 1_700_000_100, reason::RETIRED)
                .expect("shape");
            let signed = SignedRevocationRecord::sign(&a, &rec).expect("sign");
            peer.accept(&signed, &a.pubkey()).expect("A's sequence");
        }
        assert_eq!(peer.high_water(&a.pubkey()), 3);
        assert_eq!(peer.high_water(&b.pubkey()), 0, "B has issued nothing yet");

        let first_from_b =
            RevocationRecord::new(1, named_by_b, 1_700_000_200, reason::LOST).expect("shape");
        let signed_b = SignedRevocationRecord::sign(&b, &first_from_b).expect("sign");
        peer.accept(&signed_b, &b.pubkey())
            .expect("B's first record is not a gap because A is at 3");

        assert!(
            peer.is_revoked(&named_by_b),
            "B's revocation must take effect"
        );
        assert_eq!(peer.admit(&named_by_b), Err(Refusal::Revoked));
        assert_eq!(peer.high_water(&b.pubkey()), 1);
        assert_eq!(peer.high_water(&a.pubkey()), 3, "A's progress is untouched");
    }

    #[test]
    fn a_stale_serial_is_judged_against_its_own_issuer() {
        // The same serial number means different things to different issuers, so staleness is
        // a per-issuer question: A's replay is stale against A, and says nothing about B.
        let a = owner();
        let b = device(14);
        let mut peer = RevocationSet::new();

        let a1 = SignedRevocationRecord::sign(
            &a,
            &RevocationRecord::new(1, device(21).pubkey(), 1_700_000_100, reason::RETIRED)
                .expect("shape"),
        )
        .expect("sign");
        peer.accept(&a1, &a.pubkey()).expect("A/1");

        let a1_again = SignedRevocationRecord::sign(
            &a,
            &RevocationRecord::new(1, device(22).pubkey(), 1_700_000_100, reason::RETIRED)
                .expect("shape"),
        )
        .expect("sign");
        assert_eq!(
            peer.accept(&a1_again, &a.pubkey()).err(),
            Some(RecordError::RevocationStale {
                serial: 1,
                high_water: 1
            }),
            "A/1 twice is stale against A's own high-water"
        );

        let b1 = SignedRevocationRecord::sign(
            &b,
            &RevocationRecord::new(1, device(23).pubkey(), 1_700_000_100, reason::RETIRED)
                .expect("shape"),
        )
        .expect("sign");
        peer.accept(&b1, &b.pubkey())
            .expect("B/1 is not stale: B has applied nothing");
        assert_eq!(peer.high_water(&b.pubkey()), 1);
    }
    #[test]
    fn a_forged_record_leaves_the_map_untouched() {
        // Offered as if it came from the trusted issuer, but signed by someone else. The signature
        // is checked before the map is read or written, so nothing is created and nothing advances.
        let victim = owner();
        let stranger = device(15);
        let target = device(16).pubkey();

        let mut peer = RevocationSet::new();
        let forged = RevocationRecord::new(1, target, 1_700_000_100, reason::LOST).expect("shape");
        let signed_by_stranger = SignedRevocationRecord::sign(&stranger, &forged).expect("sign");

        assert_eq!(
            peer.accept(&signed_by_stranger, &victim.pubkey()).err(),
            Some(RecordError::Signature)
        );
        assert!(
            !peer.is_revoked(&target),
            "a refused record applied its target"
        );
        assert_eq!(peer.high_water(&victim.pubkey()), 0);
        assert_eq!(
            peer.issuers_tracked(),
            0,
            "a refused signature created an issuer entry"
        );
        assert_eq!(peer.high_water(&stranger.pubkey()), 0);

        // Not merely empty: the victim's first legitimate record is still the first, so the refused
        // attempt did not consume serial 1 for that issuer either.
        let first = SignedRevocationRecord::sign(
            &victim,
            &RevocationRecord::new(1, target, 1_700_000_200, reason::RETIRED).expect("shape"),
        )
        .expect("sign");
        peer.accept(&first, &victim.pubkey())
            .expect("serial 1 is still the first from this issuer");
        assert!(peer.is_revoked(&target));
        assert_eq!(peer.issuers_tracked(), 1);
    }

    #[test]
    fn one_issuers_sequence_cannot_advance_anothers() {
        // A stranger with a well-formed sequence of its own — signed by itself, offered under its
        // own key — must leave the victim's sequence and the target set where they were.
        let victim = owner();
        let stranger = device(17);
        let mut peer = RevocationSet::new();

        for serial in 1..=2u64 {
            let rec = RevocationRecord::new(
                serial,
                device(30 + serial as u8).pubkey(),
                1_700_000_100,
                reason::RETIRED,
            )
            .expect("shape");
            let signed = SignedRevocationRecord::sign(&stranger, &rec).expect("sign");
            peer.accept(&signed, &stranger.pubkey())
                .expect("the stranger's own sequence is well formed");
        }
        assert_eq!(peer.issuers_tracked(), 1);
        assert_eq!(peer.high_water(&victim.pubkey()), 0, "the victim moved");

        // The victim's serial 1 is untouched by the stranger having reached 2.
        let target = device(18).pubkey();
        let first = SignedRevocationRecord::sign(
            &victim,
            &RevocationRecord::new(1, target, 1_700_000_300, reason::LOST).expect("shape"),
        )
        .expect("sign");
        peer.accept(&first, &victim.pubkey())
            .expect("the victim's first record is still first");
        assert!(peer.is_revoked(&target));
        assert_eq!(peer.issuers_tracked(), 2);
    }
}

//! Membership: what a device may do inside one vault, and at which epoch.
//!
//! `docs/protocol.md` §1.11, ADR 0010. A membership record binds an access right to a **key**
//! (`member`), not to a printed device id, and it is granted by an owner's key (`granted_by`).
//! The set below decides whether a record may be admitted; it does not decide what a role may do —
//! that is one matrix (checklist 0.1.0-19) so a call site cannot grow its own opinion.
//!
//! The epoch rule is C-02's lesson applied to membership: `epoch` is per `(vault_id, member)`, not
//! one counter for the whole vault. Two owners granting *different* members at epoch 1 must both be
//! admitted; only a second record for the *same* pair at the same epoch is a fork.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::role::{permits_wire, role_from_wire, Op};
use crate::{DeviceKey, Payload, RecordError, Signed, KIND_MEMBERSHIP};

/// Roles. `0x00` is "not stated" and is not a role; anything outside these three is refused at
/// decode, exactly as an unknown op bit is refused in §1.5. The values live in [`crate::role`],
/// where the matrix that reads them lives too.
pub use crate::role::{ROLE_OWNER, ROLE_READER, ROLE_WRITER};

/// One signed membership record: `Signed<Membership>`.
pub type SignedMembership = Signed<Membership>;

/// The payload of §1.11. `version`, `kind` and `suite` live in the envelope, not here.
///
/// The payload has **no fixed length**: `epoch` and `issued_at` are postcard varints, so the
/// encoded size is 87 bytes for the §1.9 vector and something else for a larger epoch. Decoders
/// read the envelope's length prefix; nothing may assume a number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Membership {
    pub vault_id: [u8; 16],
    pub member: [u8; 32],
    pub role: u8,
    pub epoch: u64,
    pub granted_by: [u8; 32],
    pub issued_at: i64,
}

impl Membership {
    pub fn new(
        vault_id: [u8; 16],
        member: [u8; 32],
        role: u8,
        epoch: u64,
        granted_by: [u8; 32],
        issued_at: i64,
    ) -> Result<Self, RecordError> {
        let record = Self {
            vault_id,
            member,
            role,
            epoch,
            granted_by,
            issued_at,
        };
        record.validate()?;
        Ok(record)
    }

    /// The vault's first record: a device granting itself ownership of a vault it is founding.
    /// `granted_by == member`, `role = owner`, `epoch = 1` — the one shape §1.11 admits into an
    /// empty set, and the only admission that does not have to satisfy rule 2 (there is nobody
    /// who could have granted it).
    pub fn genesis(
        key: &DeviceKey,
        vault_id: [u8; 16],
        issued_at: i64,
    ) -> Result<SignedMembership, RecordError> {
        let record = Self::new(
            vault_id,
            key.pubkey(),
            ROLE_OWNER,
            1,
            key.pubkey(),
            issued_at,
        )?;
        Signed::sign(key, &record)
    }
}

impl Payload for Membership {
    const KIND: u8 = KIND_MEMBERSHIP;

    fn validate(&self) -> Result<(), RecordError> {
        validate_role(self.role)?;
        if self.epoch == 0 {
            return Err(RecordError::EpochZero);
        }
        Ok(())
    }
}

/// `0x01`/`0x02`/`0x03`, or a decode error. Not a default, not a clamp: an unknown role would
/// otherwise be readable as "some rights" by one implementation and "none" by another.
///
/// Delegates to [`role_from_wire`] so the table of roles exists once ([`crate::role`]).
pub fn validate_role(role: u8) -> Result<(), RecordError> {
    role_from_wire(role).map(|_| ())
}

/// What [`MembershipSet::admit`] did with a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// New, and now held.
    Admitted { epoch: u64 },
    /// The same bytes at the same epoch as the record already held: a re-delivery, applied once.
    Idempotent { epoch: u64 },
}

/// The membership records one peer holds, keyed by `(vault, member key)`.
#[derive(Debug, Default)]
pub struct MembershipSet {
    held: BTreeMap<([u8; 16], [u8; 32]), Held>,
}

#[derive(Debug)]
struct Held {
    role: u8,
    epoch: u64,
    /// The transmitted envelope bytes, for rule 4's identity test. Equal bytes are a re-delivery;
    /// different bytes at one epoch are two records claiming one slot.
    bytes: Vec<u8>,
}

impl MembershipSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// The role held for this member in this vault, if any.
    pub fn role(&self, vault_id: &[u8; 16], member: &[u8; 32]) -> Option<u8> {
        self.held.get(&(*vault_id, *member)).map(|h| h.role)
    }

    /// The epoch held for this pair, if any.
    pub fn epoch(&self, vault_id: &[u8; 16], member: &[u8; 32]) -> Option<u64> {
        self.held.get(&(*vault_id, *member)).map(|h| h.epoch)
    }

    /// Rule 2's question, asked of the local view: does this key own this vault?
    ///
    /// "Owns" is rule 6's `administer`, asked at the choke point — not a comparison here, so
    /// granting cannot drift away from the matrix.
    pub fn is_owner(&self, vault_id: &[u8; 16], key: &[u8; 32]) -> bool {
        self.role(vault_id, key)
            .is_some_and(|role| permits_wire(role, Op::Administer))
    }

    pub fn len(&self) -> usize {
        self.held.len()
    }

    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// How many members this vault has, which is not the same as `len()` once a peer holds more
    /// than one vault.
    pub fn members_in(&self, vault_id: &[u8; 16]) -> usize {
        self.held.keys().filter(|(v, _)| v == vault_id).count()
    }

    /// Admit one record, in the order §1.11 states: signature, grantor, then epoch.
    ///
    /// `trusted` answers "is this key one I already trust as a device?" — the trust file's
    /// question, not this set's. A membership record names a key that must be a device the peer
    /// already knows, or a stranger could populate the set with keys nobody has ever paired.
    pub fn admit(
        &mut self,
        record: &SignedMembership,
        trusted: impl Fn(&[u8; 32]) -> bool,
    ) -> Result<Admission, RecordError> {
        // Rule 5 first, and cheaply: the payload's shape is refused before any key work.
        let incoming = record.payload()?;

        // Rule 1: the signature is checked against `granted_by` itself. `Signed::verify` also
        // requires the envelope's signer to hash to that key, so a record cannot name a grantor
        // who did not sign it.
        if !record.verify(&incoming.granted_by) {
            return Err(RecordError::Signature);
        }
        if !trusted(&incoming.granted_by) {
            return Err(RecordError::UntrustedGrantor {
                grantor: incoming.granted_by,
            });
        }

        let bytes = record.encode()?;

        // Rule 2, with genesis as its single exception. "Is an owner" is rule 6's `administer`,
        // asked at the choke point rather than compared here.
        if self.members_in(&incoming.vault_id) == 0 {
            let is_genesis = incoming.granted_by == incoming.member
                && permits_wire(incoming.role, Op::Administer)
                && incoming.epoch == 1;
            if !is_genesis {
                return Err(RecordError::MembershipGenesis);
            }
        } else if !self.is_owner(&incoming.vault_id, &incoming.granted_by) {
            return Err(RecordError::MembershipNotOwner {
                grantor: incoming.granted_by,
            });
        }

        // Rules 3 and 4: the epoch advances, and one epoch holds one record.
        let key = (incoming.vault_id, incoming.member);
        if let Some(held) = self.held.get(&key) {
            if incoming.epoch < held.epoch {
                return Err(RecordError::MembershipStale {
                    epoch: incoming.epoch,
                    held: held.epoch,
                });
            }
            if incoming.epoch == held.epoch {
                if held.bytes == bytes {
                    return Ok(Admission::Idempotent { epoch: held.epoch });
                }
                // Two records claim one slot. Keep the held one, refuse this one, and name the
                // epoch so an owner can issue `epoch + 1`.
                return Err(RecordError::MembershipFork {
                    epoch: incoming.epoch,
                });
            }
        }

        self.held.insert(
            key,
            Held {
                role: incoming.role,
                epoch: incoming.epoch,
                bytes,
            },
        );
        Ok(Admission::Admitted {
            epoch: incoming.epoch,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceId, KIND_MEMBERSHIP};

    const VAULT: [u8; 16] = [0x22; 16];
    const OTHER_VAULT: [u8; 16] = [0x33; 16];

    fn key(seed: u8) -> DeviceKey {
        DeviceKey::from_seed(&[seed; 32])
    }

    fn anyone(_: &[u8; 32]) -> bool {
        true
    }

    fn grant(grantor: &DeviceKey, member: &DeviceKey, role: u8, epoch: u64) -> SignedMembership {
        let record = Membership::new(
            VAULT,
            member.pubkey(),
            role,
            epoch,
            grantor.pubkey(),
            1_700_000_000,
        )
        .expect("record shape");
        Signed::sign(grantor, &record).expect("sign")
    }

    fn founded() -> (DeviceKey, MembershipSet) {
        let owner = key(0);
        let mut set = MembershipSet::new();
        let genesis = Membership::genesis(&owner, VAULT, 1_700_000_000).expect("genesis");
        set.admit(&genesis, anyone).expect("genesis admits");
        (owner, set)
    }

    #[test]
    fn a_membership_round_trips_and_verifies() {
        let owner = key(0);
        let member = key(7);
        let signed = grant(&owner, &member, ROLE_WRITER, 1);

        assert_eq!(signed.kind(), KIND_MEMBERSHIP);
        assert!(signed.verify(&owner.pubkey()));
        assert_eq!(signed.signer(), DeviceId::for_key(&owner.pubkey()));

        let back = SignedMembership::decode(&signed.encode().expect("encode")).expect("decode");
        let payload = back.payload().expect("payload");
        assert_eq!(payload.vault_id, VAULT);
        assert_eq!(payload.member, member.pubkey());
        assert_eq!(payload.role, ROLE_WRITER);
        assert_eq!(payload.epoch, 1);
        assert_eq!(payload.granted_by, owner.pubkey());
        assert!(back.verify(&owner.pubkey()));
    }

    #[test]
    fn a_membership_signed_by_a_non_owner_is_refused() {
        let (owner, mut set) = founded();
        let writer = key(9);
        // The owner makes `writer` a writer at epoch 1 — legal.
        set.admit(&grant(&owner, &writer, ROLE_WRITER, 1), anyone)
            .expect("owner may grant");
        // That writer now tries to mint a third device. Rule 2 refuses before the epoch is read.
        let stranger = key(11);
        assert_eq!(
            set.admit(&grant(&writer, &stranger, ROLE_WRITER, 1), anyone)
                .err(),
            Some(RecordError::MembershipNotOwner {
                grantor: writer.pubkey()
            })
        );
        assert_eq!(set.role(&VAULT, &stranger.pubkey()), None);
    }

    #[test]
    fn an_older_epoch_is_refused_not_applied() {
        let (owner, mut set) = founded();
        let member = key(7);
        set.admit(&grant(&owner, &member, ROLE_READER, 3), anyone)
            .expect("epoch 3 after genesis");
        // A replay of an earlier grant: the record that made this device a writer once.
        assert_eq!(
            set.admit(&grant(&owner, &member, ROLE_WRITER, 2), anyone)
                .err(),
            Some(RecordError::MembershipStale { epoch: 2, held: 3 })
        );
        assert_eq!(set.role(&VAULT, &member.pubkey()), Some(ROLE_READER));
        assert_eq!(set.epoch(&VAULT, &member.pubkey()), Some(3));
    }

    #[test]
    fn an_unknown_role_is_a_decode_error() {
        let owner = key(0);
        let member = key(7);
        // Built by hand: `Membership::new` refuses the role, which is the constructor's job.
        let raw = Membership {
            vault_id: VAULT,
            member: member.pubkey(),
            role: 0x07,
            epoch: 1,
            granted_by: owner.pubkey(),
            issued_at: 1_700_000_000,
        };
        assert_eq!(
            raw.validate().err(),
            Some(RecordError::UnknownRole(0x07)),
            "0x07 is not a role"
        );
        assert_eq!(
            Membership::new(VAULT, member.pubkey(), 0x00, 1, owner.pubkey(), 0).err(),
            Some(RecordError::UnknownRole(0x00)),
            "0x00 is not stated, and not a default"
        );

        // And on the wire: a hand-built payload with an unknown role is refused at decode.
        let payload = postcard::to_stdvec(&raw).expect("encode");
        let envelope = {
            let mut bytes = vec![
                crate::ENVELOPE_VERSION,
                KIND_MEMBERSHIP,
                crate::SUITE_ED25519,
            ];
            bytes.extend_from_slice(&postcard::to_stdvec(&payload[..]).expect("len"));
            bytes.extend_from_slice(DeviceId::for_key(&owner.pubkey()).payload());
            bytes.extend_from_slice(&[0u8; 64]);
            bytes
        };
        assert_eq!(
            SignedMembership::decode(&envelope).err(),
            Some(RecordError::UnknownRole(0x07))
        );
    }

    #[test]
    fn trailing_bytes_are_refused() {
        let owner = key(0);
        let member = key(7);
        let signed = grant(&owner, &member, ROLE_READER, 1);
        let mut bytes = signed.encode().expect("encode");

        // One more byte after a complete envelope.
        bytes.push(0x00);
        assert_eq!(
            SignedMembership::decode(&bytes).err(),
            Some(RecordError::TrailingBytes(1))
        );

        // One more byte inside the payload: the same hole, one level down. `postcard::from_bytes`
        // would accept it, which would give one signed object two encodings.
        let mut payload = postcard::to_stdvec(&signed.payload().expect("payload")).expect("encode");
        payload.push(0x00);
        let mut inner = vec![
            crate::ENVELOPE_VERSION,
            KIND_MEMBERSHIP,
            crate::SUITE_ED25519,
        ];
        inner.extend_from_slice(&postcard::to_stdvec(&payload[..]).expect("len"));
        inner.extend_from_slice(DeviceId::for_key(&owner.pubkey()).payload());
        inner.extend_from_slice(&[0u8; 64]);
        assert_eq!(
            SignedMembership::decode(&inner).err(),
            Some(RecordError::PayloadTrailing(1))
        );
    }

    #[test]
    fn genesis_founds_a_vault_and_the_next_record_needs_an_owner() {
        let owner = key(0);
        let mut set = MembershipSet::new();
        let genesis = Membership::genesis(&owner, VAULT, 1_700_000_000).expect("genesis");
        assert_eq!(
            set.admit(&genesis, anyone),
            Ok(Admission::Admitted { epoch: 1 })
        );
        assert!(set.is_owner(&VAULT, &owner.pubkey()));

        // A second self-grant is no longer genesis, so rule 2 applies: the set is not empty.
        let second = key(1);
        let rogue = Membership::genesis(&second, VAULT, 1_700_000_001).expect("self-grant");
        assert_eq!(
            set.admit(&rogue, anyone).err(),
            Some(RecordError::MembershipNotOwner {
                grantor: second.pubkey()
            })
        );
        assert_eq!(set.role(&VAULT, &second.pubkey()), None);
    }

    #[test]
    fn an_empty_set_admits_nothing_but_a_well_formed_genesis() {
        let owner = key(0);
        let member = key(7);
        let mut set = MembershipSet::new();
        // A grant to somebody else in a vault with no record yet: refused, not "genesis by default".
        assert_eq!(
            set.admit(&grant(&owner, &member, ROLE_WRITER, 1), anyone)
                .err(),
            Some(RecordError::MembershipGenesis)
        );
        // A self-grant with the wrong epoch is not genesis either.
        let wrong_epoch = Membership::new(
            VAULT,
            owner.pubkey(),
            ROLE_OWNER,
            2,
            owner.pubkey(),
            1_700_000_000,
        )
        .expect("shape");
        assert_eq!(
            set.admit(&Signed::sign(&owner, &wrong_epoch).expect("sign"), anyone)
                .err(),
            Some(RecordError::MembershipGenesis)
        );
        assert!(set.is_empty());
    }

    #[test]
    fn a_same_epoch_fork_is_refused_and_the_held_record_stays() {
        let (owner, mut set) = founded();
        let member = key(7);
        let first = grant(&owner, &member, ROLE_READER, 1);
        set.admit(&first, anyone).expect("first record");

        // Same epoch, different bytes: two records claim one slot.
        let rival = grant(&owner, &member, ROLE_OWNER, 1);
        assert_eq!(
            set.admit(&rival, anyone).err(),
            Some(RecordError::MembershipFork { epoch: 1 })
        );
        assert_eq!(
            set.role(&VAULT, &member.pubkey()),
            Some(ROLE_READER),
            "the held record is kept"
        );

        // The identical bytes again are a re-delivery, not a fork.
        assert_eq!(
            set.admit(&first, anyone),
            Ok(Admission::Idempotent { epoch: 1 })
        );

        // And the repair is epoch + 1, which is admitted.
        assert_eq!(
            set.admit(&grant(&owner, &member, ROLE_OWNER, 2), anyone),
            Ok(Admission::Admitted { epoch: 2 })
        );
        assert_eq!(set.role(&VAULT, &member.pubkey()), Some(ROLE_OWNER));
    }

    #[test]
    fn epochs_are_per_member_so_one_grant_cannot_block_another() {
        // C-02's scenario, one layer up: an owner grants two devices at the same epoch.
        let (owner, mut set) = founded();
        let (a, b) = (key(7), key(8));
        set.admit(&grant(&owner, &a, ROLE_WRITER, 1), anyone)
            .expect("A at 1");
        set.admit(&grant(&owner, &b, ROLE_WRITER, 1), anyone)
            .expect("B at 1 is its own sequence");
        assert_eq!(set.members_in(&VAULT), 3);

        // A second owner granting the same device is the fork rule, not a vote.
        let co_owner = key(5);
        set.admit(&grant(&owner, &co_owner, ROLE_OWNER, 1), anyone)
            .expect("co-owner");
        assert_eq!(
            set.admit(&grant(&co_owner, &a, ROLE_READER, 1), anyone)
                .err(),
            Some(RecordError::MembershipFork { epoch: 1 })
        );
    }

    #[test]
    fn an_untrusted_grantor_is_refused_even_with_a_valid_signature() {
        let owner = key(0);
        let member = key(7);
        let mut set = MembershipSet::new();
        let genesis = Membership::genesis(&owner, VAULT, 1_700_000_000).expect("genesis");
        set.admit(&genesis, anyone).expect("genesis");

        // The signature is real; the key is simply not one this peer trusts as a device.
        let record = grant(&owner, &member, ROLE_WRITER, 1);
        assert!(record.verify(&owner.pubkey()));
        assert_eq!(
            set.admit(&record, |k| k != &owner.pubkey()).err(),
            Some(RecordError::UntrustedGrantor {
                grantor: owner.pubkey()
            })
        );
        assert_eq!(set.role(&VAULT, &member.pubkey()), None);
    }

    #[test]
    fn a_record_that_names_another_grantor_than_its_signer_is_refused() {
        let (owner, mut set) = founded();
        let member = key(7);
        // Signed by the member, but claiming the owner granted it: verify() checks the envelope's
        // signer against granted_by, so this cannot pass.
        let payload = Membership::new(
            VAULT,
            member.pubkey(),
            ROLE_WRITER,
            1,
            owner.pubkey(),
            1_700_000_000,
        )
        .expect("shape");
        let forged = Signed::sign(&member, &payload).expect("sign");
        assert!(!forged.verify(&owner.pubkey()));
        assert_eq!(
            set.admit(&forged, anyone).err(),
            Some(RecordError::Signature)
        );
    }

    #[test]
    fn a_vault_id_keeps_its_own_members() {
        let (owner, mut set) = founded();
        let member = key(7);
        let elsewhere = Membership::new(
            OTHER_VAULT,
            member.pubkey(),
            ROLE_WRITER,
            1,
            owner.pubkey(),
            1_700_000_000,
        )
        .expect("shape");
        // The owner owns VAULT, not OTHER_VAULT. A vault this peer holds nothing for is admitted
        // only by its genesis, so the grant is refused before rule 2 is even asked: an owner of one
        // vault grants nothing in another, and there is nothing there to grant into yet.
        assert_eq!(
            set.admit(&Signed::sign(&owner, &elsewhere).expect("sign"), anyone)
                .err(),
            Some(RecordError::MembershipGenesis)
        );
    }
}

//! One question, one place: may this device do this thing in this vault?
//!
//! `docs/plan.md`'s 0.1.0 exit criterion, verbatim: **pairing alone cannot read, write or administer
//! a vault.** This module is where that sentence becomes a refusal with a name. Pairing puts a
//! device's record in the trust file; nothing about that record says what it may do. What says that
//! is a signed membership record (§1.11), and this function reads the local set of them.
//!
//! **Membership decides, and trust was already spent.** A record enters the set through
//! `MembershipSet::admit`, which refuses a grantor that is not a trusted device *before* it looks at
//! roles or epochs (`membership.rs`, the `trusted(&incoming.granted_by)` check). So by the time this
//! module looks, the grantor chain has been checked once, at the door. Looking for trust a second
//! time here would not add a check — it would add a second opinion about the same fact, and two
//! opinions about one fact is how the two drift apart.
//!
//! **There is exactly one order, and it is deliberate:** validate the path, then look up the
//! membership, then ask the role table. A paired-but-not-a-member device therefore gets
//! [`AccessError::NotAMember`] — the distinction the exit criterion is about — rather than a
//! generic refusal or a role error it could not have acquired.
//!
//! **What this does not do.** It does not check revocation, because trusting a device and holding a
//! membership are different facts: removing a device from the trust file does not retract a record
//! already admitted to it. Retraction is the revocation record's job (§1.6), and it belongs at the
//! call site that applies those records to this set. It also does not decrypt anything: there is no
//! vault storage yet, so this decides *permission*, not *possibility* — say so when reporting on it.

use crate::membership::MembershipSet;
use crate::path::{self, PathError};
use crate::role::{permits_wire, Op};

/// A question about one path in one vault, asked on behalf of one key.
#[derive(Debug, Clone)]
pub struct AccessRequest<'a> {
    pub vault_id: &'a [u8; 16],
    pub member: &'a [u8; 32],
    pub path: &'a str,
    pub op: Op,
}

/// Why access was refused. Every variant names the fact that decided it.
#[derive(Debug, PartialEq, Eq)]
pub enum AccessError {
    /// This vault holds no membership record for this key. A trusted device with no membership
    /// record lands here, which is the exit criterion: pairing grants nothing.
    NotAMember {
        vault_id: [u8; 16],
        member: [u8; 32],
    },
    /// There is a membership record, but the role does not carry this operation. `role` is the wire
    /// value from the set, so the message can name what the device actually holds. The operation is
    /// carried by name because `Op` deliberately has no `PartialEq` — equality is how a call site
    /// starts deciding for itself, and this module is the one place that is allowed to.
    Refused {
        role: u8,
        op: &'static str,
        path: String,
    },
    /// The path is not a legal vault path. Refused before any membership work, so the check is total
    /// on every input, not only on well-formed ones.
    Path(PathError),
}

impl std::fmt::Display for AccessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AccessError::NotAMember { vault_id, member } => write!(
                f,
                "not_a_member: {} holds no membership record in vault {}",
                crate::DeviceId::for_key(member).display(),
                hex(vault_id)
            ),
            AccessError::Refused { role, op, path } => write!(
                f,
                "refused: role {} does not permit {op} on {path}",
                role_name(*role)
            ),
            AccessError::Path(err) => write!(f, "the path is not a vault path: {err}"),
        }
    }
}

impl std::error::Error for AccessError {}

/// The machine-readable reason, for a caller printing a summary line.
impl AccessError {
    pub fn reason(&self) -> &'static str {
        match self {
            AccessError::NotAMember { .. } => "not_a_member",
            AccessError::Refused { .. } => "refused",
            AccessError::Path(_) => "bad_path",
        }
    }
}

/// Answer the question. `Ok(role)` carries the wire role that allowed it, so a caller can log why.
pub fn authorise(set: &MembershipSet, request: &AccessRequest<'_>) -> Result<u8, AccessError> {
    // 1. The path, cheaply and first: an illegal path is illegal for everyone, and deciding that
    //    before consulting any authority keeps this function total on every input.
    path::validate(request.path).map_err(AccessError::Path)?;

    // 2. Membership. This is the whole exit criterion: no record, no rights — however trusted the
    //    device is, and however recently it paired.
    let Some(role) = set.role(request.vault_id, request.member) else {
        return Err(AccessError::NotAMember {
            vault_id: *request.vault_id,
            member: *request.member,
        });
    };

    // 3. The role table, at the choke point rather than a comparison here.
    if !permits_wire(role, request.op) {
        return Err(AccessError::Refused {
            role,
            op: request.op.name(),
            path: request.path.to_string(),
        });
    }
    Ok(role)
}

/// The role's name, for a message. An unrecognised wire value is not hidden: a role this build does
/// not know is a fact the caller should see, not a name invented here.
fn role_name(role: u8) -> String {
    // `role_from_wire` is the single validator. An unknown value keeps its number: inventing a
    // name for a role this build does not know would hide the only interesting fact about it.
    match crate::role_from_wire(role) {
        Ok(crate::Role::Owner) => "owner".to_string(),
        Ok(crate::Role::Writer) => "writer".to_string(),
        Ok(crate::Role::Reader) => "reader".to_string(),
        Err(_) => format!("0x{role:02x}"),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::{Membership, MembershipSet, SignedMembership};
    use crate::role::{ROLE_OWNER, ROLE_READER, ROLE_WRITER};
    use crate::DeviceKey;

    const VAULT: [u8; 16] = [0x11; 16];

    fn key(seed: u8) -> DeviceKey {
        DeviceKey::from_seed(&[seed; 32])
    }

    /// A set that holds exactly what `records` say, admitted with every signer trusted. Each
    /// record is signed by the key it names as `granted_by` — admission verifies exactly that, so
    /// the fixture cannot cheat its way past rule 1. The trust decision is `admit`'s; these tests
    /// are about what comes after it.
    fn set_with(records: &[(&DeviceKey, &Membership)]) -> MembershipSet {
        let mut set = MembershipSet::new();
        for (signer, record) in records {
            // The signer must be the key the record names as its grantor: admission verifies the
            // signature against `granted_by`, and a fixture that signed with anything else would
            // be testing rule 1, not this module.
            assert_eq!(
                signer.pubkey(),
                record.granted_by,
                "fixture signed by the wrong key"
            );
            let signed = SignedMembership::sign(signer, record).expect("signs");
            set.admit(&signed, |_| true)
                .expect("admission succeeds for a well-formed record");
        }
        set
    }

    fn membership(member: &DeviceKey, role: u8, granted_by: &DeviceKey, epoch: u64) -> Membership {
        Membership {
            vault_id: VAULT,
            member: member.pubkey(),
            role,
            epoch,
            granted_by: granted_by.pubkey(),
            issued_at: 1_700_000_000,
        }
    }

    fn request<'a>(member: &'a [u8; 32], path: &'a str, op: Op) -> AccessRequest<'a> {
        AccessRequest {
            vault_id: &VAULT,
            member,
            path,
            op,
        }
    }

    #[test]
    fn a_paired_device_with_no_membership_record_is_refused_read() {
        // The exit criterion, in one test. The set is not empty — it holds this vault's owner —
        // and the device asking is a perfectly good key that simply holds nothing.
        let owner = key(1);
        let paired = key(2);
        let founder = membership(&owner, ROLE_OWNER, &owner, 1);
        let set = set_with(&[(&owner, &founder)]);

        let refusal = authorise(&set, &request(&paired.pubkey(), "notes/today.md", Op::Read))
            .expect_err("pairing alone must not read");
        assert_eq!(
            refusal,
            AccessError::NotAMember {
                vault_id: VAULT,
                member: paired.pubkey()
            }
        );
        assert_eq!(refusal.reason(), "not_a_member");
        // And the message names the fact rather than the role it wishes it had.
        let text = refusal.to_string();
        assert!(text.starts_with("not_a_member:"), "{text}");
        assert!(text.contains("no membership record"), "{text}");
    }

    #[test]
    fn the_owner_is_allowed_and_the_reader_is_allowed_to_read() {
        let owner = key(3);
        let reader = key(4);
        let (founder, reader_seat) = (
            membership(&owner, ROLE_OWNER, &owner, 1),
            membership(&reader, ROLE_READER, &owner, 1),
        );
        let set = set_with(&[(&owner, &founder), (&owner, &reader_seat)]);
        assert_eq!(
            authorise(&set, &request(&owner.pubkey(), "a.md", Op::Read)).expect("owner reads"),
            ROLE_OWNER
        );
        assert_eq!(
            authorise(&set, &request(&reader.pubkey(), "a.md", Op::Read)).expect("reader reads"),
            ROLE_READER
        );
    }

    #[test]
    fn a_reader_cannot_write_and_a_writer_cannot_administer() {
        let owner = key(5);
        let reader = key(6);
        let writer = key(7);
        let (founder, reader_seat, writer_seat) = (
            membership(&owner, ROLE_OWNER, &owner, 1),
            membership(&reader, ROLE_READER, &owner, 1),
            membership(&writer, ROLE_WRITER, &owner, 1),
        );
        let set = set_with(&[
            (&owner, &founder),
            (&owner, &reader_seat),
            (&owner, &writer_seat),
        ]);

        let refused = authorise(&set, &request(&reader.pubkey(), "a.md", Op::Write))
            .expect_err("a reader must not write");
        assert_eq!(
            refused,
            AccessError::Refused {
                role: ROLE_READER,
                op: "write",
                path: "a.md".to_string()
            }
        );
        assert_eq!(refused.reason(), "refused");

        // Administer is a role-only operation: `writer` holds no bit for it, and the refusal says so.
        let refused = authorise(&set, &request(&writer.pubkey(), "a.md", Op::Administer))
            .expect_err("a writer must not administer");
        assert_eq!(refused.reason(), "refused");
    }

    #[test]
    fn an_illegal_path_is_refused_before_any_authority_is_consulted() {
        let owner = key(8);
        let stranger = key(9);
        let founder = membership(&owner, ROLE_OWNER, &owner, 1);
        let set = set_with(&[(&owner, &founder)]);
        for bad in ["../escape", "/absolute", "a//b", "", "a/./b"] {
            let refusal = authorise(&set, &request(&stranger.pubkey(), bad, Op::Read))
                .expect_err("an illegal path is refused for everyone");
            assert_eq!(
                refusal.reason(),
                "bad_path",
                "expected a path refusal for {bad:?}, got {refusal:?}"
            );
        }
    }

    #[test]
    fn a_membership_in_another_vault_does_not_leak_across() {
        let owner = key(10);
        let other = key(11);
        let mut set = MembershipSet::new();
        let founder = membership(&owner, ROLE_OWNER, &owner, 1);
        set.admit(
            &SignedMembership::sign(&owner, &founder).expect("signs"),
            |_| true,
        )
        .expect("genesis");

        // `other` holds a record in a *different* vault; asking here must not find it. That vault
        // needs its own genesis first — the empty-set rule is per vault, and this is it working.
        let elsewhere_founder = Membership {
            vault_id: [0x22; 16],
            member: owner.pubkey(),
            role: ROLE_OWNER,
            epoch: 1,
            granted_by: owner.pubkey(),
            issued_at: 1_700_000_000,
        };
        set.admit(
            &SignedMembership::sign(&owner, &elsewhere_founder).expect("signs"),
            |_| true,
        )
        .expect("genesis in the second vault");
        let elsewhere = Membership {
            vault_id: [0x22; 16],
            member: other.pubkey(),
            role: ROLE_READER,
            epoch: 1,
            granted_by: owner.pubkey(),
            issued_at: 1_700_000_000,
        };
        set.admit(
            &SignedMembership::sign(&owner, &elsewhere).expect("signs"),
            |_| true,
        )
        .expect("admitted in its own vault");

        let refusal = authorise(&set, &request(&other.pubkey(), "a.md", Op::Read))
            .expect_err("a membership in vault 0x22 grants nothing in vault 0x11");
        assert_eq!(refusal.reason(), "not_a_member");
    }

    #[test]
    fn the_name_in_a_refusal_is_the_role_that_was_held() {
        // Guards the message, not the decision: a refusal that names the wrong role sends a person
        // to ask for the wrong grant.
        assert_eq!(role_name(ROLE_READER), "reader");
        assert_eq!(role_name(ROLE_WRITER), "writer");
        assert_eq!(role_name(ROLE_OWNER), "owner");
        assert_eq!(role_name(0x7f), "0x7f");
    }
}

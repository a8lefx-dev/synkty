//! The role matrix: §1.11 rule 6, in one function.
//!
//! A membership record says *who* a device is (checklist 0.1.0-18). This module says what that
//! buys it, and it is the **only** place that answers. A call site that writes its own
//! `if role == owner` test is a second matrix — the drift this item exists to prevent — so the
//! matrix is one `match`, `Role` deliberately does not derive `PartialEq`, and a test scans the
//! sources for comparisons outside this file.
//!
//! Two halves, and an operation needs both (rule 6, last paragraph):
//!
//! - the **role** bounds what anyone in that seat may do — [`permits`];
//! - the **grant** (§1.5) narrows it further — [`permits_with_grant`]. A reader holding a grant
//!   with `write` set still cannot write.
//!
//! `Administer` is not an op bit. Administration is membership, revocation, vault-key rotation
//! and trust-file repair; it comes from `role = 0x01` alone. There is no `Grant.ops` value for it,
//! so a grant can neither confer it nor take it away — which is why [`Op::bit`] returns `None` and
//! [`permits_with_grant`] asks the role only.

use crate::{ops, RecordError};

/// Wire value of `owner` (§1.11 rule 6). `0x00` is "not stated" and is not a role.
pub const ROLE_OWNER: u8 = 0x01;
/// Wire value of `writer`.
pub const ROLE_WRITER: u8 = 0x02;
/// Wire value of `reader`.
pub const ROLE_READER: u8 = 0x03;

/// A seat in a vault.
///
/// No `PartialEq`, on purpose: equality is how a call site starts deciding for itself. Convert
/// from the wire with [`role_from_wire`] and ask [`permits`].
#[derive(Debug, Clone, Copy)]
pub enum Role {
    Owner,
    Writer,
    Reader,
}

/// An operation. The first five are the op bits of §1.5; the sixth is not a bit at all.
#[derive(Debug, Clone, Copy)]
pub enum Op {
    Read,
    Write,
    Append,
    Move,
    Delete,
    /// Membership, revocation, key rotation, trust repair. Role-only.
    Administer,
}

impl Op {
    /// The `Grant.ops` bit for this operation, or `None` for `Administer`, which has none.
    pub fn bit(self) -> Option<u8> {
        match self {
            Op::Read => Some(ops::READ),
            Op::Write => Some(ops::WRITE),
            Op::Append => Some(ops::APPEND),
            Op::Move => Some(ops::MOVE),
            Op::Delete => Some(ops::DELETE),
            Op::Administer => None,
        }
    }

    /// Every op that carries a grant bit, in bit order. Tests use it to prove the table is
    /// complete; `Administer` is absent because it has no bit to carry.
    pub const GRANTABLE: [Op; 5] = [Op::Read, Op::Write, Op::Append, Op::Move, Op::Delete];

    /// The name an operator types and a refusal prints. One spelling per operation, so a message
    /// and a `--op` argument cannot disagree.
    pub fn name(self) -> &'static str {
        match self {
            Op::Read => "read",
            Op::Write => "write",
            Op::Append => "append",
            Op::Move => "move",
            Op::Delete => "delete",
            Op::Administer => "administer",
        }
    }

    /// Parse a typed operation. `None` for anything else — a command line that accepted a
    /// near-miss would decide an operation nobody wrote.
    pub fn from_name(text: &str) -> Option<Self> {
        match text {
            "read" => Some(Op::Read),
            "write" => Some(Op::Write),
            "append" => Some(Op::Append),
            "move" => Some(Op::Move),
            "delete" => Some(Op::Delete),
            "administer" | "admin" => Some(Op::Administer),
            _ => None,
        }
    }
}

/// Does this role, on its own, permit this operation? §1.11 rule 6's table.
///
/// This is exhaustive by construction: a new `Role` or `Op` variant fails to compile until it
/// gets a row here. That is the point.
pub fn permits(role: Role, op: Op) -> bool {
    match (role, op) {
        // Owner: every op, and administration.
        (Role::Owner, Op::Read) => true,
        (Role::Owner, Op::Write) => true,
        (Role::Owner, Op::Append) => true,
        (Role::Owner, Op::Move) => true,
        (Role::Owner, Op::Delete) => true,
        (Role::Owner, Op::Administer) => true,
        // Writer: the write class, but never administration.
        (Role::Writer, Op::Read) => true,
        (Role::Writer, Op::Write) => true,
        (Role::Writer, Op::Append) => true,
        (Role::Writer, Op::Move) => true,
        (Role::Writer, Op::Delete) => true,
        (Role::Writer, Op::Administer) => false,
        // Reader: read, and nothing else.
        (Role::Reader, Op::Read) => true,
        (Role::Reader, Op::Write) => false,
        (Role::Reader, Op::Append) => false,
        (Role::Reader, Op::Move) => false,
        (Role::Reader, Op::Delete) => false,
        (Role::Reader, Op::Administer) => false,
    }
}

/// The two halves together: the role must permit the op **and** the grant must carry its bit.
///
/// For `Administer` the grant is not consulted, because there is no bit for it: an owner whose
/// grant says nothing at all still administers, and no grant ever hands administration to a
/// writer or a reader.
pub fn permits_with_grant(role: Role, op: Op, grant_ops: u8) -> bool {
    if !permits(role, op) {
        return false;
    }
    match op.bit() {
        Some(bit) => grant_ops & bit == bit,
        None => true,
    }
}

/// [`permits`] for a role still in its wire form, as a stored membership record holds it.
///
/// An unknown role permits nothing — it is already refused at decode (§1.11 rule 5), and if one
/// reaches here anyway the answer must not be "some rights".
pub fn permits_wire(role: u8, op: Op) -> bool {
    match role_from_wire(role) {
        Ok(role) => permits(role, op),
        Err(_) => false,
    }
}

/// Decode a wire role. `0x01`/`0x02`/`0x03`, or [`RecordError::UnknownRole`].
///
/// Not a default and not a clamp: an unknown role read as "some rights" by one implementation and
/// "none" by another is exactly the ambiguity rule 5 forbids.
pub fn role_from_wire(role: u8) -> Result<Role, RecordError> {
    match role {
        ROLE_OWNER => Ok(Role::Owner),
        ROLE_WRITER => Ok(Role::Writer),
        ROLE_READER => Ok(Role::Reader),
        other => Err(RecordError::UnknownRole(other)),
    }
}

/// The name of a wire role, or `None` for a value this build does not know.
///
/// Naming lives here for the same reason deciding does: a `match` on role variants anywhere else
/// is a second map, and the scan test in `tests/role_matrix.rs` refuses one — it caught exactly
/// this when the access module first tried to name the role in its own refusal message.
pub fn role_wire_name(role: u8) -> Option<&'static str> {
    match role {
        ROLE_OWNER => Some("owner"),
        ROLE_WRITER => Some("writer"),
        ROLE_READER => Some("reader"),
        _ => None,
    }
}

/// Encode a role for the wire.
pub fn role_to_wire(role: Role) -> u8 {
    match role {
        Role::Owner => ROLE_OWNER,
        Role::Writer => ROLE_WRITER,
        Role::Reader => ROLE_READER,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_values_round_trip_and_strangers_are_refused() {
        for (role, wire) in [
            (Role::Owner, ROLE_OWNER),
            (Role::Writer, ROLE_WRITER),
            (Role::Reader, ROLE_READER),
        ] {
            assert_eq!(role_to_wire(role), wire);
            // `Role` has no `PartialEq`; compare the wire value it was decoded from.
            assert_eq!(
                role_to_wire(role_from_wire(wire).expect("known role")),
                wire
            );
        }
        for bad in [0x00u8, 0x04, 0x7f, 0xff] {
            assert!(role_from_wire(bad).is_err(), "{bad:#04x} is not a role");
            assert!(!permits_wire(bad, Op::Read), "{bad:#04x} permits nothing");
        }
    }

    #[test]
    fn administer_has_no_bit_so_no_grant_can_confer_it() {
        assert_eq!(Op::Administer.bit(), None);
        for op in Op::GRANTABLE {
            assert!(op.bit().is_some(), "grantable ops carry a bit");
        }
        // Every bit of §1.5 is represented exactly once.
        let mut bits: Vec<u8> = Op::GRANTABLE.iter().filter_map(|o| o.bit()).collect();
        bits.sort_unstable();
        assert_eq!(bits, vec![0x01, 0x02, 0x04, 0x08, 0x10]);
    }
}

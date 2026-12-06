# 0007 — A revocation is a signed record per target, beside the snapshot

- **Status:** proposed
- **Date:** 2026-12-05
- **Supersedes:** none
- **Touches:** `docs/protocol.md` §1.6, §1.9; `crates/synkty-identity/src/revocation.rs`; `synkty devices revoke`

## Context

The M0 code carried one object: `RevocationList { serial, revoked: [[u8; 32]] }`, a monotonic
snapshot. It answers "is this key revoked" well and answers "what happened" not at all — no target,
no time, no reason — and it grows 32 bytes with every revocation, so the object a peer needs in
order to learn about one new revocation is the whole set. `docs/protocol.md` §1.6 named a
per-target record in an earlier draft and recorded it as an open question rather than a silent
difference; the checklist item for it (0.1.0-12) stayed unticked.

Two facts forced the decision. First, a peer that is already running does not need the set, only
the delta — and it needs it in the exchange it arrives in, not after a restart, because until then
it is still answering a device that its owner has revoked. Second, an archive of "who was revoked,
when, and why" is what an operator needs when a device is lost months later, and a set of public
keys cannot carry it.

## Decision

Keep both shapes, with two jobs.

- `RevocationList` (kind `0x03`, unchanged bytes) stays the **snapshot**: serial plus every revoked
  key as of that serial. It is what a peer gets when it has been away, and its frozen §1.9 vector is
  untouched.
- `RevocationRecord` (kind `0x05`, new) is the **delta**: `version`, `serial`, `target`,
  `revoked_at`, `reason`. One signature covers one revocation.
- Both are positions in **one sequence** owned by the issuer. A record applies only when its serial
  is exactly one past the peer's high-water mark. A stale serial is refused (a replay cannot
  un-revoke or re-apply), and a gap is refused rather than skipped: skipping would silently keep
  serving a device whose revocation message was lost, while a refusal sends the caller to the
  snapshot, which can always be applied whole.
- `revoked_at` is context, never ordering. Ordering by a clock lets a rolled-back clock replay or
  reorder revocations; the serial exists so the clock never has to be trusted.
- `reason` is a small code (unspecified, retired, lost, compromised). It is signed, so free text
  would let two operators produce different bytes for the same fact; unknown codes are refused, so
  adding one is a versioned change.
- A peer applies records through one receive path (`RevocationSet::exchange`) that decodes,
  verifies, checks the serial and only then records the target. A record that fails any check
  changes nothing, so the peer's next answer is never based on a half-applied revocation.
- `synkty devices revoke` writes the snapshot and the record: `revocations.bin` and
  `revocation-<serial>.rec`, printing both paths, so the operator has something to hand a peer.

## Consequences

Buys: a running peer refuses a revoked device in the next exchange; a revocation is auditable
(target, when, why); a peer that missed messages has a defined recovery path (snapshot) instead of a
silent hole; the frozen snapshot vector and every existing peer's bytes stay valid, because nothing
about `0x03` changed.

Costs: two objects instead of one, so a peer must hold both a snapshot path and a delta path — a
small state machine, and a second thing to test. Serials are owned by one issuer device: with two
owners revoking concurrently, `(serial)` alone would not order them, and the record would need an
issuer-qualified sequence. That is a v2 concern and is named here rather than pre-solved. The
record also does not yet carry the `vault_id`, `key_epoch` and `cutoff` that
`docs/v1-contract.md` §4.7 says a revocation carries: M0 has no vault identity and no log, so
those fields arrive with the shapes they depend on, at `version = 2`. The protocol records that
difference beside the rule.

## Enforcement

- Rust: `RevocationRecord::validate` (version, serial ≠ 0, target ≠ 0, known reason) runs at sign
  time, at decode, and on every `payload()` call, so a caller never holds an object the code would
  not sign.
- Rust: `RevocationSet::accept` refuses a forged record (`signature does not verify`), a replay
  (`serial 1 is not newer than 1`), and a gap (`serial 3 skips 2: ask for the snapshot`), and the
  tests assert the target is *not* revoked after each refusal — the vacuous version of this test
  passes on an empty set.
- Rust: `a_revoked_device_is_refused_in_the_next_exchange` drives the whole path — admit, one
  `exchange`, then `Err(Revocation)` — on the same object, with no restart.
- CLI: `a_revocation_record_reaches_a_peer_in_one_exchange` runs the real binary, reads
  `revocation-1.rec` off disk, verifies it against the device's key, applies it to a fresh
  `RevocationSet`, and asserts the refusal; it also asserts the snapshot and the record agree.
- Docs: the §1.9 record vector is frozen, so a change to the payload layout fails a test rather than
  shipping quietly.

If these are weakened: dropping the signature check lets any peer revoke anyone; dropping the
serial checks lets a replay resurrect a device; dropping the "refused records apply nothing" rule
makes the next answer depend on the order messages arrived in. The first two are the attacks this
item exists for.

## Alternatives considered

- **Keep only the list.** Simplest, and it is already frozen. Lost because a running peer must
  re-receive and re-verify the growing set per revocation, and because a set cannot say who, when,
  or why — the checklist item could not be met, only re-deferred.
- **Keep only the record, drop the list.** Symmetric-looking and wrong: a peer starting from nothing
  would need every record ever issued, in order, with no way to know it had them all. The snapshot
  is what makes catch-up bounded.
- **Order records by `revoked_at` instead of a serial.** Fewer fields, and it fails on the first
  clock skew: a device with a clock behind the others could keep re-revoking, and a replayed old
  record would look newer or older depending on the machine reading it.
- **Accept a gap and apply what arrives.** One fewer error path, and it leaves the peer silently
  serving whatever the missing record revoked. A refusal plus the snapshot is the same amount of
  code and states the truth.
- **Put `vault_id`, `key_epoch` and `cutoff` in now, to match the v1 contract early.** Rejected for
  this slice: there is no vault identity to write into the field, and inventing one here would
  settle a decision the vault genesis record owns.

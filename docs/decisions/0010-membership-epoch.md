# 0010 — Membership is per (vault, device) at an epoch, and a same-epoch fork is refused

- **Status:** proposed
- **Date:** 2026-12-07
- **Supersedes:** none
- **Touches:** `docs/protocol.md` §1.11 (new), `KIND_MEMBERSHIP = 0x04`, the role matrix, key wrapping

## Context

0.1.0-18 asks for a signed membership record and says nothing about how one version of it beats
another. Three facts force the choice:

1. **More than one owner exists.** Any owner may grant. Two of them can grant the same device while
   out of contact, and both records will reach a third device.
2. **C-02 already showed what a global counter costs.** Revocation serials were a single sequence,
   so one issuer's progress refused another issuer's first record; a revoked device stayed revoked
   from the second issuer's point of view. The fix is per-issuer state, and the lesson generalises:
   state that two independent writers share must be scoped to the writer or be prepared to fork.
3. **`vault_id` had no size for membership.** `Grant` (§1.5) froze `[u8; 16]`; the draft plan for
   membership assumed 32.

## Decision

**One record per `(vault_id, device_id)`, carrying a `u64` epoch that must strictly increase.**
Admission requires: valid signature, grantor holds `owner` in the local view, epoch greater than the
one held for that pair, strict decoding, and role within the three defined values.

**A same-epoch record must be byte-identical.** Identical bytes are an idempotent re-delivery.
Different bytes at the same epoch are an equivocation: the record is refused, the one already held is
kept, and the caller is told the pair has forked so an owner can issue `epoch + 1`.

**Genesis is a self-grant, admitted only into an empty set.** The first owner has nobody to sign for
them. The first record is `granted_by == device_id`, `role = 0x01`, `epoch = 1`, and it is admitted
only while the local set holds nothing at all for that vault — so two "first" records cannot both
land, and a late arrival cannot claim to have founded a vault that already exists. A vault-creation
object was the alternative; it does not exist in v1 and inventing one to carry a single flag is a
larger change than the rule it replaces.

**`epoch >= 1`; `0` is refused.** Not a wildcard, not "first". The same convention as an unknown
role: a value that means nothing is an error, not a default.

**The role is a ceiling on grants, not a substitute for them.** §1.5 makes a `Grant` the
allow-condition for an operation; this record says what the device may do at all. Both must permit.
Stated here because the two sections previously each sounded like the only rule, and a reader could
implement either and believe they had read the document.

**Both device fields are 32-byte public keys.** `member` and `granted_by` bind keys, not display ids.
`Grant.subject_pubkey` is already `[32]`, a revocation's `target` is `[32]`, and the wrapping record's
recipient will be `[32]` (ADR 0011); a membership that named a device by its 10-byte id would be the
only object here granting a right to a reference instead of a key, and every role check would first
have to resolve id → record → key. It also makes verification direct: the signature is checked
against `granted_by` itself, and the trusted-record check runs on the id derived from that key. The
printed id remains derivable for logs and error text; it is not what the record binds.

**`vault_id` is 16 bytes, chosen at random when the vault is created, and recorded here.**
Uniform with `Grant`, which is already frozen at 16 and whose vectors exist. 128 random bits give a
collision probability no one will ever reach for a value drawn once per vault by its owner, and the
id is compared, never brute-forced. A 32-byte id would have meant re-cutting every grant vector to
buy nothing.

## Consequences

- Two owners can grant the same device concurrently without either silently overwriting the other:
  the fork is visible instead of resolved by arrival order.
- A record that names a grantor who did not sign it is refused: the envelope's `signer` must equal
  `granted_by`, so "who signed" and "who is claimed" cannot diverge.
- Identity for the same-epoch test is over the transmitted envelope bytes, because a payload-level
  comparison would accept two encodings of one record — the second accepted encoding §1.3 forbids.
- The cost is that a fork needs a human or an owner to repair with `epoch + 1`; there is no automatic
  convergence. That is deliberate — automatic convergence here means picking a role nobody asked for.
- Epoch is not a vault-wide clock. Two devices' membership epochs are unrelated numbers, so no code
  may compare them across devices.
- 16-byte `vault_id` keeps `Grant` and `Membership` on one size; the wrap record (ADR 0011) inherits
  it.
- A membership record names a 32-byte key where the draft named a 10-byte id: 22 more payload bytes
  per device field, 44 for the record, in exchange for binding the key directly and needing no id
  lookup before a role comparison. The payload is 87 bytes for the §1.9 vector and is not a
  constant — `epoch` and `issued_at` are varints — so nothing may assume its length.
- The frozen membership vector Prin produced from the 10-byte draft is void; he re-derives it from the
  text that names keys, and the two encoders must agree before 0.1.0-22 freezes anything.
- Nothing here constrains M0, which has no vault record at all (§1.5).

## Enforcement

- The decoder refuses unknown `version`, unknown `kind`, `role` outside `0x01..=0x03`, and trailing
  bytes; the tests in `crates/synkty-identity` carry one case per clause.
- The epoch rule is enforced at `admit()`, the only place a record enters the set — not at call
  sites, for the same reason the role matrix lives in `permits()`.
- If the same-epoch check is ever weakened to "last writer wins", the failure is silent and looks
  like normal operation: a device quietly loses write access. The test that refuses a divergent
  same-epoch record is the only thing standing between this design and that outcome.

## Alternatives considered

- **Lowest grantor id wins.** Deterministic and needs no repair step. Rejected: it picks a role
  silently, hides the fork from everyone, and lets an owner pin a lower role by racing.
- **Highest role wins.** Rejected: "owner beats writer" makes escalation the resolution rule, which
  is the wrong default for a permission system.
- **A vault-wide epoch counter.** Rejected by C-02's lesson: any device that advances the counter
  blocks every other device's records.
- **32-byte vault id.** Rejected: it re-cuts frozen grant vectors and the id is drawn once, not
  searched, so the extra 16 bytes buy no security.
- **10-byte device ids in the record.** Rejected: it would bind a right to a truncated hash and force
  an id→key lookup before any permission check, against the pattern of every other object here, for 44
  bytes saved per record.

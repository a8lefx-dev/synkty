# 0004 — A path that is not canonical is refused, not repaired

- **Status:** proposed
- **Date:** 2026-12-06
- **Supersedes:** none
- **Touches:** `docs/protocol.md` §1.10, `docs/log-format.md` §5, `crates/synkty-identity/src/path.rs`, `Grant::validate`

## Context

Two devices only converge if they agree on the bytes of a path. Three real platforms break that
agreement for free:

- macOS stores and returns **decomposed** (NFD) filenames. A file created on a Mac and one created
  on Linux can be visually identical, compare unequal, and sync as two files.
- Windows accepts a backslash as a separator, so `notes\today.md` and `notes/today.md` name the
  same file there and different things in the protocol.
- `..` in a grant's `path_prefix` (or in any path a grant is checked against) escapes the scope the
  owner signed — the difference between an agent that can write `inbox/` and an agent that can
  write the vault.

The tempting fix is to normalise on read: compose to NFC, rewrite `\` to `/`, collapse `.` and
`..`. That is what most filesystem libraries do, and it is wrong here for a reason this repository
has already paid for once: **the bytes that were signed must be the bytes that are checked**. If a
verifier composes a path, it can accept a signature over bytes the author never signed, and two
peers that normalise differently (or at different versions of the tables) disagree about what a
grant covers while both believe they are correct.

## Decision

A path is validated against one rule table and either accepted or refused. Nothing is rewritten.

1. non-empty (a grant **prefix** may be empty: the whole vault)
2. at most 4096 bytes of UTF-8
3. already NFC — a decomposed path is `NotNfc`, not composed
4. `/` is the only separator; a backslash anywhere is refused
5. no leading `/` (paths are relative)
6. no trailing `/` (a path names a file)
7. no control characters, NUL included
8. no empty segment
9. no `.` segment
10. no `..` segment
11. no drive-letter segment (`C:`)
12. each segment at most 255 bytes

The rules are checked in that order, and the order is part of the contract because it decides
which error a caller sees. `Grant::path_prefix` goes through the same validator (`validate_prefix`,
which differs only in permitting empty), so a prefix cannot be shaped like something a full path
would refuse.

The NFC check needs the Unicode decomposition tables; `unicode-normalization` (unicode-rs,
MIT/Apache-2.0, no `unsafe`) is the only added dependency, and it is used for `is_nfc` only — not
for composing.

## Consequences

- Two devices cannot write "the same" path under different byte sequences: one of them is refused.
- A peer that receives an NFD path gets a named error it can act on (compose it at the source),
  instead of a silent duplicate file that only shows up as a merge conflict weeks later.
- Cost: the protocol now refuses filenames some systems allow. A user with a decomposed filename on
  a Mac gets an error rather than a working sync until the client composes names it creates. That
  is a deliberate trade — a clear refusal is cheap, a duplicate vault is not.
- Cost: rules 2 and 12 are limits, so a legitimate deep path is refused. Both come from
  `docs/log-format.md` §5 and are restated once in §1.10 rather than duplicated.
- Rule 11 is a heuristic: `C:` is refused as a whole segment, but a colon inside a segment stays
  legal, so `12:30 standup.md` still works.

## Enforcement

`crates/synkty-identity/src/path.rs` holds a vector table with an accept **and** a reject row per
rule, asserted by `every_rule_has_an_accept_and_a_reject_vector`. A second test,
`the_vector_table_covers_every_error_variant`, fails when a variant is added without a vector — so
a new rule cannot land unvectorised. `Grant::validate` calls the same function, which means the
grant tests exercise the shared validator rather than a copy of it.

What breaks first if this is weakened: if the validator is ever replaced by a normalising one,
signature checks over paths stop meaning what they meant (rule 3), and grants silently widen (rule
10). The vector tests would still pass, because they test the validator, not its use — so the
review question is "is anything normalising before validating", not "do the tests pass".

## Alternatives considered

- **Normalise on read** (compose, rewrite separators, resolve `..`). Rejected: the signed bytes and
  the checked bytes diverge, and the divergence is invisible — the failure mode is a scope escape
  that looks like a working sync.
- **Accept both forms and treat them as equal.** Rejected: then a device must know every peer's
  normalisation version to decide what a path means, and a lookup key that depends on the reader is
  not a key.
- **Reject all non-ASCII.** Rejected: it refuses real names (accents, emoji) to avoid a problem
  that NFC solves. The cost lands on users who did nothing wrong.
- **Hand-roll the decomposition tables.** Rejected outright: a hand-maintained Unicode table is a
  correctness bug with a schedule.
- **Put this in the log format instead.** Rejected: the grant prefix needs the same rules, and the
  grant is identity, not log. One table in the protocol, referenced by the log format.

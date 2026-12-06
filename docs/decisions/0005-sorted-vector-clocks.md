# 0005 — A vector clock is refused, not sorted

- **Status:** accepted
- **Date:** 2026-12-06
- **Supersedes:** none
- **Touches:** `docs/log-format.md` §2 and §12, `crates/synkty-identity/src/clock.rs`, `crates/synkty-identity/tests/clock_vectors.rs`, `crates/synkty-identity/tests/vectors/clock/`

## Context

`seen` is a vector clock: what the author had observed when writing. It is the only ordering
mechanism in the protocol — `ts` is advisory and can be skewed by anyone with a clock.

A clock arrives from a peer as a vector of `(dev, epoch, seq)` pairs. Two encodings of the same
knowledge are a real hazard: if `A` sends `[(B,1,3),(C,1,4)]` and `D` sends `[(C,1,4),(B,1,3)]`,
both peers hold the same information but the bytes differ, so anything that hashes or signs a clock
— and a log entry signs one — produces two different histories for one state. Duplicates add a
worse case: `[(B,1,3),(B,1,5)]` claims two positions for one chain, and collapsing it to the larger
silently upgrades what the author attested to.

The other tempting fix is to sort and deduplicate on receive. That is what most map-backed libraries
do for free, because a map cannot represent the ambiguity in the first place — which is exactly why
the protocol forbids maps: a map's encoding is not unique across implementations.

## Decision

`seen` is a **sorted vector**, strictly ascending by `(dev, epoch)`, with one pair per pair. A clock
that arrives unsorted or duplicated is refused with a named error, never repaired.

The rules, enforced in one place (`VectorClock::validate`) and reached by `new`, `encode` and
`decode` alike:

1. at most 4,096 pairs — a peer must not choose our allocation size
2. strictly ascending by `(dev, epoch)`
3. a repeated `(dev, epoch)` is `Duplicate`, refused rather than collapsed
4. `epoch != 0` — 0 is reserved for "no key" (ADR 0003)
5. `dev` is not all zeros — no key derives that id

`seq = 0` is legal: a device that has written one entry has written sequence 0, so refusing 0 would
refuse every device that ever wrote exactly one entry. Canonical also means the encoding is unique,
so an accepted clock must re-encode to the exact bytes that arrived; the corpus test asserts that in
addition to the accept.

Comparison — dominance, concurrency, merge — is deliberately out of scope. A merge produces a new
clock, and that new clock must pass the same validator; the operation is where `Unordered` gets
decided, and it belongs with the log code that needs it rather than in the encoding module.

## Consequences

- One state, one byte sequence: signing a clock is meaningful, and two peers cannot disagree about
  what a peer had seen while both being "correct".
- A peer with a sloppy encoder gets a named refusal it can fix at the source, instead of silent
  divergence that only surfaces as a merge conflict weeks later.
- Cost: the encoder must sort before it writes. That is one line at the producer and it is the
  producer's job — the bytes on the wire are what the author attests to.
- Cost: an unbounded vector is refused, so a vault with more than 4,096 devices in one clock cannot
  be represented. That is a limit worth having; 4,096 devices is far past "family and a few agents".
- A clock is not a CRDT by itself: nothing here decides concurrency. That is honest, and it is why
  `log-seen-*` vectors still name a whole-entry vector as future work.

## Enforcement

- Unit tests in `crates/synkty-identity/src/clock.rs` cover each rule separately, plus the guard that
  `encode` re-validates instead of trusting construction.
- `crates/synkty-identity/tests/vectors/clock/` holds the bytes for `clock-sorted`,
  `clock-unsorted`, `clock-duplicate`, `clock-epoch-zero` and `clock-device-zero`, listed in
  `MANIFEST.tsv` with the verdict each must produce.
- `crates/synkty-identity/tests/clock_vectors.rs` walks the manifest: a row without bytes fails, a
  refusal with the wrong variant name fails, and an accept whose bytes do not re-encode identically
  fails. The corpus is executed, not just committed.
- What breaks first if this is weakened: replacing the validator with a sort would keep every vector
  passing (they test the validator, not its use), while the signature over a log entry would cover
  bytes that no longer match what the author wrote. The review question is "does anything sort
  before validating", not "do the tests pass".

## Alternatives considered

- **Sort and deduplicate on receive.** Rejected: it rewrites the attestation. The receiver ends up
  holding a clock the author never signed.
- **Encode as a map.** Rejected by an earlier review for the same reason: map iteration order is not
  part of the wire format, so two encoders produce two byte strings for one state.
- **Allow duplicates and keep the larger `seq`.** Rejected: that is a silent upgrade of the author's
  claim, and the case where it matters (a forked chain) is exactly the one that must be visible.
- **Refuse `seq = 0`.** Rejected: it makes the first entry of every chain unrepresentable.
- **No entry bound.** Rejected: an unbounded `Vec` decoded from peer input is an allocation attack.

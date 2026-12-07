# 0009 — The device-id check group is the low 20 bits

- **Status:** proposed
- **Date:** 2026-12-07
- **Supersedes:** none
- **Touches:** `docs/protocol.md` §1.2, every printed device id, the frozen device-id vector in §1.9

## Context

Prin's independent decoder, written from this document alone, produced a different device id for the
same key than the crate does. The cause was one sentence: §1.2 called the check group "first 20
bits" of `BLAKE3(...)[0..3]`, while the implementation takes `check[2] & 0x0F` and packs the group as
`(check[0] << 12) | (check[1] << 4) | (check[2] & 0x0F)`.

Both readings are 20 bits. They differ in bit order: "first 20 bits" read big-endian is
`(b0 << 12) | (b1 << 4) | (b2 >> 4)` — the *high* nibble of the third byte — so a spec-faithful
decoder accepts ids the crate rejects and rejects ids it accepts. This is a real interop defect
(finding C-01, S2), not a documentation nit.

## Decision

**The mask is normative and the sentence was wrong.** The check group is the low 20 bits, packed as
byte 0 → bits 19..12, byte 1 → 11..4, low nibble of byte 2 → 3..0, top nibble of byte 2 unused.
§1.2 now states the packing explicitly and says the check group is never transmitted.

Nothing else moves: no vector is regenerated, no device id changes, no stored record re-encodes.

A second defect fell out of the same review: §1.2's worked example, `7F3K-2QX9-M4TB-8ZRD-1Y6C`, is
not a valid id under *either* reading — its check group does not match its payload, and the crate
refuses it with `Checksum`. It was decorative. Every example in the document must now parse, and the
one in §1.2 is a real id.

## Consequences

- A spec-only decoder now reproduces `RTND-J104-0Y6X-YFTW-TX6K`, the id already frozen in §1.9.
- The document and the code agree on bit order for the first time; a future reader cannot re-derive
  the wrong answer from the text.
- Cost: the protocol now carries a formula where it previously carried a phrase. That is the trade
  for a phrase that was measurably ambiguous.
- Nothing about the wire format changes, so no migration, no version bump.

## Enforcement

The frozen device-id vector in §1.9 and its assertion in `crates/synkty-identity/src/lib.rs` are the
gate: a decoder that reads the nibble the wrong way produces a different id and fails the vector.
Prin's decoder in `conformance/` is the second witness, written without reading `crates/`, which is
exactly why it caught this. If the vector is ever regenerated from the implementation, this decision
loses its teeth — the vector must stay the artifact both sides are measured against.

## Alternatives considered

- **Read the spec literally and change the code to the high nibble.** Rejected: it changes every
  printed id and every stored record, and the frozen vector is what peers already match. A spec
  sentence does not outrank the artifact.
- **Leave both and document the ambiguity.** Rejected: two implementations that disagree on identity
  are exactly what a protocol document exists to prevent.

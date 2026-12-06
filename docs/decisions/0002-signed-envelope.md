# 0002 — one `Signed<T>` envelope for every signed object

- **Status:** proposed (owner acceptance pending; an agent may only draft)
- **Date:** 2026-12-05
- **Supersedes:** none
- **Touches:** `docs/protocol.md` §1.3–1.6 and §1.9, `crates/synkty-identity`, checklist 0.1.0-03

## Context

At M0 there were three signed shapes and no single one: a `DeviceRecord` that carried its own
`version` and `kind` fields and was signed as bare postcard bytes, a `Grant` with the same
duplicated header and no signature code at all, and a `RevocationList` that was never signed.
`docs/v1-contract.md` requires **one** `Signed<T>` envelope with version, kind, suite, canonical
payload, signer identifier and signature, and requires peers to verify the bytes they received
without re-encoding. Three ad-hoc signers is three places for a field to drift.

## Decision

Every signed object travels in exactly one shape:

```
Signed {
  version:   u8 = 1,        // envelope format
  kind:      u8,            // 0x01 record, 0x02 grant, 0x03 revocation, 0x04 membership (reserved)
  suite:     u8 = 0x01,     // Ed25519
  payload:   bytes,         // canonical postcard of the object, with no version/kind inside
  signer:    [u8; 10],      // the signer's device-id payload
  signature: [u8; 64],
}
```

1. **The signature covers `"synkty/sig/v1" || the transmitted bytes up to the signature field`.**
   A separate domain string, not a BLAKE3 prehash: Ed25519 already hashes, and a prehash adds a
   second thing to get wrong without adding a property. The domain stops a signature made in one
   protocol context from being replayed as another.
2. **The signed region is a truncation, not a re-encoding.** The signature is a fixed 64 bytes and
   sits last, so the signed bytes are `transmitted[..len-64]` prefixed by the domain. This is
   implemented with a hand-written serde impl (`Sig64`) precisely so no length prefix sneaks in
   front of the signature and breaks that property.
3. **`version` and `kind` live once, in the envelope.** Payloads carry neither. A payload therefore
   cannot claim a kind that disagrees with the envelope it arrived in, and `decode::<P>` rejects a
   kind mismatch instead of reinterpreting bytes.
4. **The verifier resolves the signer, then checks the binding.** `verify(pubkey)` requires both
   that `BLAKE3("synkty/device-id/v1" || pubkey)` truncated to 10 bytes equals the `signer` field
   *and* that the signature verifies. A valid signature by some other key cannot be relabelled as
   this device.
5. **Limits are refused, not clamped.** Payload over 65,536 bytes, unknown envelope version, unknown
   kind, unknown suite, and any trailing byte after a complete envelope are errors.

## Consequences

- **The device record bytes change once more.** Dropping `version`/`kind` from the payload and
  adding the envelope changes every signed object's bytes. The device **id does not change** — it
  is derived from the public key and its own domain string, and the frozen id vector
  `RTND-J104-0Y6X-YFTW-TX6K` still asserts. This is the last byte-level change before peer code;
  any later change to the envelope is a new `version`, not a reinterpretation.
- A `Signed<T>` carries its payload as opaque bytes. Reading it costs a decode per call
  (`payload()`), which re-runs the payload's own `validate()`. At M0 object sizes this is noise;
  if profiling ever says otherwise the decoded value can be cached behind the same method.
- Membership records get an envelope for free when they exist: `KIND_MEMBERSHIP` is reserved and
  no code produces it.

## What this does not decide

- `docs/log-format.md` OPEN-1..OPEN-4 are untouched. OPEN-2 asks whether a checkpoint leaf covers
  its signature; the envelope answers *what* a signature covers, not how the tree hashes it.
- Two spec/code disagreements were found while writing this and are **not** resolved here:
  §1.5 says a grant is valid from `issued_at - 300` (five minutes of skew) while `Grant::allows`
  refuses anything before `issued_at`; and §1.6 specifies a single-target `Revocation` record
  while the M0 code carries a monotonic `RevocationList`. Both need a decision, not a quiet edit.

## Alternatives rejected

- **Keep per-type signing, add a header.** Same drift problem, three copies of the header.
- **Sign a BLAKE3 digest of the envelope.** Adds a hash that buys nothing Ed25519 does not already
  do, and makes "what was signed" a value that has to be recomputed to be checked.
- **Put the signature first, or length-prefix it.** Both destroy the truncation property, and with
  it the "verify what you received" rule that §1.3 already demands.

## Enforcement

The `frozen_vectors` test asserts envelope bytes for a record, a grant and a revocation list.
`every_transmitted_prefix_byte_is_covered_by_the_signature` flips each byte before the signature in
turn and requires every one to fail; `a_signature_is_bound_to_its_signer_id` requires a different
key to fail even though its signature is valid for its own key.

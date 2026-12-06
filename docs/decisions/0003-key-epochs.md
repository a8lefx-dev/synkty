# 0003 — the record carries its encryption key and epoch

- **Status:** proposed (owner acceptance pending; an agent may only draft)
- **Date:** 2026-12-05
- **Supersedes:** none
- **Touches:** `docs/protocol.md` §1.1, §1.4, §1.9; `crates/synkty-identity`; checklist 0.1.0-05

## Context

A device needed one key for everything. That works until two things are needed at once: the
signing key must never leave the device, and the key exchange key has to be usable by a peer that
only has a record. `docs/v1-contract.md` already requires "a **separately rotatable** X25519
encryption public key, a key epoch" in the record, and revocation and log chains key off
`(device_id, key_epoch)`, so the epoch has to exist before any of that can be built.

The obvious shortcut — derive the X25519 scalar from the Ed25519 seed — fails the word
*separately*: rotating the signing key would rotate the DH key and invalidate every wrap, and
reusing one scalar across signing and key agreement couples the two protocols for no gain.

## Decision

1. **`DeviceRecord` payload gains two fields, in this order:** `pubkey` (Ed25519), `x25519_pub`
   (X25519), `key_epoch: u32`, then `name`, `added_at`. Field order is the contract's.
2. **The encryption key is a separate secret file**, `$XDG_CONFIG_HOME/synkty/encryption.key`,
   mode `0600`, exactly 36 bytes: `key_epoch u32 little endian ‖ secret [u8; 32]`.
3. **The epoch lives in the same file as the secret.** One file, one generation: a key can never be
   stored with an epoch it does not belong to, and rotation is a single atomic write of 36 bytes.
4. **Epoch 0 is not valid.** It is reserved for "no encryption key", so a zeroed or truncated file
   fails closed instead of producing a plausible record.
5. **The public half is `MontgomeryPoint::mul_base_clamped(secret)`** — X25519's clamp-and-multiply,
   in constant time, from `curve25519-dalek`. No hand-rolled field arithmetic.
6. **Decode refuses an all-zero `x25519_pub` and `key_epoch = 0`.** Those are the two shapes that
   can only come from a bug or an attack; everything else is a valid point.

## Consequences

- **Signed record bytes change a third and final time.** No peer exists, 0.1.0 is unreleased, and
  the record shape is now frozen: any later change is a new envelope `version`, not a quiet edit.
  The device id does not change — it is still `BLAKE3("synkty/device-id/v1" ‖ pubkey)[0..10]`, and
  `frozen_vectors` still asserts `RTND-J104-0Y6X-YFTW-TX6K`.
- One more file in the config directory, and one more thing `identity init` must not overwrite
  halfway: if the signing key is written and the encryption key is not, the identity is broken. The
  CLI writes the signing key first and refuses to start if either file already exists, so a partial
  init is a loud failure rather than a silent one.
- `curve25519-dalek` is now a direct dependency. It was already in the tree as a dependency of
  `ed25519-dalek`, at the same pinned version, so this adds no new code and no new fetch.
- Rotating the key is *possible* but not yet *exposed*: there is no `identity rotate-encryption`
  command. That belongs with the code that consumes it, and it is not in this change.

## What this does not decide

- **Small-order points are not rejected at the record.** Only all-zero is. The real defence against
  a low-order public key is at the exchange: after the DH, refuse a zero shared secret, which is
  what X25519 implementations are told to do and what this project will do in the KEX code. Baking
  a guessed list of curve constants into a record validator would be worse than the honest gap.
- **How the epoch is carried in revocation and log chains.** The contract says `(device_id,
  key_epoch, seq)`; the log format's open items still decide the wire shape. The record now carries
  the field those will reference.
- Nothing about pairing. `spake2` is still an undecided dependency.

## Alternatives rejected

- **Derive X25519 from the Ed25519 seed.** Violates *separately rotatable*, couples signing to DH,
  and makes a signing-key rotation silently break every wrapped data key.
- **Epoch as a separate metadata file or a config field.** Two files that must agree is a bug
  waiting for a crash between writes; the epoch is a property of the key, so it lives with it.
- **`x25519-dalek` instead of `curve25519-dalek`.** Ergonomically nicer, but it is a new crate in the
  graph; `curve25519-dalek` is already pinned here by `ed25519-dalek`, and the one call needed is
  `mul_base_clamped`.

## Enforcement

`x25519_public_key_matches_rfc_7748` pins the derivation to RFC 7748 §6.1's published vector, so a
wrong call (or a wrong curve) fails the build. `encryption_key_file_is_the_documented_36_bytes`
pins the file layout, including that epoch 0 and an all-zero secret are refused.
`rotating_the_key_changes_the_record_but_not_the_device_id` requires rotated bytes to differ while
the id stays fixed. The CLI test asserts both files land `0600` with the right lengths, and that a
second `init` refuses.

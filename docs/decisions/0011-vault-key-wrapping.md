# 0011 — The vault key is wrapped per member, at the membership epoch, under an ephemeral X25519 secret

- **Status:** proposed
- **Date:** 2026-12-08
- **Supersedes:** none
- **Touches:** `docs/protocol.md` §1.11 (what a membership record does *not* carry), key wrapping, `KIND_*` reserved for the wrap object

## Context

A membership record says who may be in a vault and carries no key: a record that carried the vault
key would hand it to everyone who stores the record, including a relay that keeps a copy. So the key
travels separately — one sealed copy per member — and three questions have to be answered once:

1. **Which DH does the sealing use?** Each device already has a separately rotatable X25519 key and
   an epoch (§1.4), kept apart from its signing key on purpose.
2. **How does the KDF name its output?** `blake3::keyed_hash` and `blake3::derive_key` are both
   available and are not interchangeable: `derive_key` takes a context string and is the function
   BLAKE3 documents for turning key material into a key.
3. **How is a wrap tied to the access it was issued for?** Without a tie, a member removed at epoch 4
   could keep opening the wrap issued at epoch 3.

## Decision

**A wrap is `version ‖ vault_id ‖ recipient ‖ ephemeral ‖ wrap_epoch ‖ nonce ‖ sealed`.**

- `recipient` is the member's **Ed25519 identity key** — the key a membership record's `member`
  field names — while the DH uses the `x25519_pub` from that device's `DeviceRecord`. Two keys, so
  a wrap identifies its member before anyone tries to open it.
- `ephemeral` is the public half of a **fresh X25519 secret per wrap**. The recipient's unwrap is
  `X25519(recipient_secret, ephemeral)`; nothing about the wrapper's long-term key is needed, so an
  owner who has since rotated their own encryption key can still have issued the wrap.
- An all-zero shared secret is refused (`WeakPeerKey`). X25519 cannot report a low-order peer key
  (RFC 7748 §6.1), so the check is explicit.

**Key derivation: `BLAKE3::derive_key("synkty/wrap/v1", shared ‖ vault_id ‖ recipient ‖ wrap_epoch)`.**
`derive_key`, not `keyed_hash`: the context string *is* the domain separation, so a shared secret
reused for another purpose in a later version cannot land on this key.

**AEAD: ChaCha20-Poly1305**, 32-byte key and 16-byte tag, with

```text
aad = version ‖ vault_id ‖ recipient ‖ wrap_epoch     (1 + 16 + 32 + 8 = 57 bytes)
```

**The nonce is derived, not random:** `BLAKE3(ephemeral ‖ vault_id ‖ recipient ‖ wrap_epoch)[0..12]`.
A random nonce would depend on the RNG at wrap time only; a derived one is additionally stable across
a process restored from a snapshot with a weak RNG, and needs no stored counter that a restore could
repeat.

**`wrap_epoch` is the membership epoch the record was issued at, and a mismatch is refused by name.**
The AAD already covers it, so a stale wrap would fail to open regardless — but it would fail as
"wrong key", which is the wrong diagnosis for someone whose access was simply re-granted. Rotation
therefore re-wraps, and an old wrap is *useless*, not merely old.

## Consequences

- Membership rotation has a cost: one new wrap per member per epoch, and old wraps must not be
  served after the epoch moves. That is the point of the tie.
- An owner cannot recover a vault key they no longer hold: wrapping is one-way by construction. A
  lost owner key is a recovery problem, and recovery is ADR 0012, not a property of wrapping.
- A device that rotates its own X25519 key (§1.4) must be re-wrapped: wraps name `x25519_pub`
  implicitly, through the shared secret, so a rotation silently breaks every existing wrap for that
  device. That is correct — the old secret is gone — and the failure is `Open`, not a wrong key read.
- A wrap is not signed. Integrity comes from the AEAD tag; authenticity of *who* issued it does not,
  because a wrap is addressed to one member and readable only by them. A relay may hold and forward
  wraps it cannot read, which is the intended transport property.

## Alternatives considered

- **Static-static ECDH (owner key × member key).** Fewer bytes, no ephemeral field — but the wrapper's
  public key would have to travel for the recipient to derive the same secret, which is the same
  field by another name, and it couples wrap validity to the owner's own key rotation.
- **`blake3::keyed_hash` with the shared secret as the key.** Equivalent in strength here, but the
  key is the *input* and there is no context string: a later use of the same shared secret has to
  rely on a separate domain constant someone remembers to change. `derive_key` makes that structural.
- **A random nonce.** One fresh ephemeral already guarantees uniqueness; a random nonce adds a second
  RNG dependency for no gain, and a stored counter is a state file that a restore can duplicate.
- **Putting the vault key in the AAD.** It is the message, not context. Authenticating it twice would
  be harmless and would also print it into any diagnostic that renders AAD — exactly what ADR 0006
  forbids.

# 0012 — Recovery returns the vault key and nothing else, from words kept offline

- **Status:** proposed
- **Date:** 2026-12-07
- **Supersedes:** none
- **Touches:** `docs/protocol.md` §1.12, `crates/synkty-identity/src/recovery.rs`, the `recovery` CLI
  verbs, `KIND_RECOVERY_RECORD` (`0x06`)

## Context

A vault key is wrapped per member (§1.5, ADR 0011) and unwrapping is one-way. That is the right
property for transport and the wrong one for the owner whose only device is in a river: with every
holder gone, nothing in the protocol can reconstruct the key. A vault therefore needs exactly one copy
that survives the machines, and it has to survive somewhere that no device, relay or log can reach.

Three questions had to be answered, and each has a cheaper answer that loses.

1. **What does recovery return?** The vault key, or the key plus the authority to use it?
2. **What is the material?** Raw hex bytes, or words?
3. **How is "offline" enforced?** A flag the operator passes, or something the code can check?

## Decision

**The key only.** A recovery record seals a 32-byte vault key. Recovering it produces a device that
holds a key and no rights: `access::authorise` still answers `not_a_member` until an owner signs a
membership record for it. Recovery never mints a role, a grant or trust.

**Twenty-four BIP39 words.** 256 bits of entropy with an 8-bit SHA-256 checksum, from the wordlist
already vendored for pairing (§1.7, hash-pinned). A transcription error becomes `checksum` at entry
time instead of `material` at open time.

**An explicit flag and a lock file, both required.** The operator must pass the offline flag, and the
vault's daemon lock must be absent. The recovery module contains no networking symbols at all, and a
source-scanning test fails if one is added.

**The record is signed, and its signature opens nothing.** It rides the `Signed<T>` envelope so it
decodes like every other object, and the signature names the writing device. `open` never verifies it,
deliberately: a record that needed its signer would not survive the case it exists for.

**A record is not synced.** The sync layer refuses kind `0x06`.

## Consequences

What it buys: a vault survives total device loss with one sheet of paper; the recovered machine cannot
act until an owner re-admits it, so a stolen piece of paper plus the record file still yields no
access; and "offline" is a property of the build rather than a sentence in a manual.

What it costs: a second long-lived secret exists, and it is outside every control this system has —
no revocation, no rotation, no expiry. Paper can be photographed, and a phrase typed into a terminal is
in a shell history unless the operator uses `--words -`. Losing the paper while losing the devices is
still losing the vault; that is unavoidable rather than a gap.

What it makes harder: rotating the vault key now means re-sealing a record and re-writing the paper, and
nothing reminds anyone. A re-seal reuses the existing vault key (found by the drill: minting a fresh one
made the first sheet look just as valid while opening a key nothing else used), so rotation is an
operator decision, never a side effect.

## Enforcement

The promise is held by tests that can fail, not by this paragraph:

- `the_recovery_module_cannot_reach_a_network` scans `recovery.rs` for network symbols and for the
  presence of `require_offline`.
- `wrong_words_open_nothing_and_the_error_names_no_key` requires one refusal for every wrong input.
- `the_vault_key_comes_back_from_the_words_alone` opens a record without the signing device's key.
- `a_record_for_another_vault_does_not_open_either` re-homes a payload without re-sealing and still
  fails, proving the vault id is in the KDF and not only in a field.
- The drill (`crates/synkty-cli/tests/recovery-drill.py`) proves the same on two config directories
  and asserts the absence of the key file after every refusal.

Weakened first if someone adds "just check the peer's epoch first" to the recovery path: the scan test
fails, and it is the only check that would notice.

## Alternatives considered

- **Recovery mints owner authority** — refused. It makes paper a bearer credential, and a stolen phrase
  becomes a stolen vault with no second signature needed. The extra step (an owner re-admits the new
  device) is one action in the normal flow and is the whole of the safety margin.
- **Raw hex instead of words** — refused for usability, accepted as a compatibility cost: a 64-character
  hex string cannot be read aloud, checked visually, or transcribed without a checksum. BIP39 is the
  only form with an error-detecting check built in.
- **A flag only, no lock check** — refused: the operator running recovery with the daemon up is the
  ordinary mistake, so the state has to be checked rather than declared.
- **A lock check only, no flag** — refused: recovery is an act with consequences (a new key file, a
  vault key on a possibly-untrusted machine), and it should be a sentence the operator types.
- **Unsigned payload with its own header** — refused: a second container for one object means a second
  decoder to keep canonical, and the envelope already carries version, kind, suite and trailing bytes.
- **Storing the material in the config directory** — refused: a phrase on disk is a phrase stolen by
  copying a file, and it removes the property that paper is the only copy.

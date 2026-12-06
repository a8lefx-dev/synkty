# 0006 — a secret is never formatted

- **Status:** accepted
- **Date:** 2026-12-06
- **Supersedes:** none
- **Touches:** `docs/protocol.md` §1.1, `crates/synkty-identity` (`DeviceKey`, `EncryptionKey`, `Seed`), checklist 0.1.0-13

## Context

Every key-handling program eventually prints a key. The mechanism is never malice — it is a
`{:?}` in a log line, a `dbg!` left in a branch, a `panic!` that formats the struct it was holding,
or an `unwrap()` on a `Result<Key, E>` whose `Ok` type derives `Debug`. Once the key is in a
terminal it is in a scrollback, a screenshot, a pasted issue, or CI output that outlives the
machine.

Rust makes this worse in one specific way: `#[derive(Debug)]` is the default reach for a new struct
— it is how a type becomes usable in errors and test failures — and deriving it on a type that
holds `[u8; 32]` of secret prints the bytes. The safe behaviour and the convenient behaviour point
in opposite directions, so the convenient one wins unless the type refuses.

There is also a subtler trap, which this repository had: `DeviceKey::seed()` returned a plain
`[u8; 32]`. An array cannot refuse to be printed, cannot zeroise itself on drop, and carries no
marker that it is secret. The caller was trusted to be careful; the type said nothing.

## Decision

A secret never reaches a diagnostic. Concretely, for every type that holds key material:

1. No derived `Debug` and no `Display`. `Debug` is written by hand and prints public fields plus a
   redaction marker (`<redacted>`), so the type stays usable in errors and tests.
2. No dependency's `Debug` is relied on for redaction. `DeviceKey` does not delegate to
   `SigningKey`'s `Debug`; it formats the device id, which is public and is what a person actually
   needs to identify a device.
3. Errors quote a length or a reason, never the bytes they refused.
4. A secret is moved between functions only inside a wrapper that redacts itself and zeroises on
   drop (`Seed`); no plain `[u8; 32]` of secret is handed out.
5. The rule is normative in `docs/protocol.md` §1.1, not only a convention inside one crate.

## Consequences

- A key cannot appear in a log because a type asked to be printed; it can only appear if someone
  deliberately reaches into the bytes, which is now a visible act (`as_bytes`, `encode`).
- Cost: a hand-written `Debug` per secret type, and one more type (`Seed`) in the API. Both are
  small and both are paid once.
- Cost: debugging a key-handling path is slightly less convenient — you see `<redacted>` where a
  derive would have shown bytes. That is the point; the alternative is showing them to whoever
  reads the ticket.
- A copy of a secret outside these types (a `Vec<u8>` read from a file, a test fixture) is not
  covered. The rule constrains the types this crate owns, and the honest boundary is stated rather
  than implied.

## Enforcement

- `no_secret_reaches_a_diagnostic` (in `crates/synkty-identity/src/lib.rs`) uses a fixed seed — 32
  bytes of `0x5a`, so its hex *and* its decimal rendering are unmistakable — and asserts neither
  appears in the `Debug` of `EncryptionKey`, `DeviceKey`, `Seed`, a tuple holding them, or an
  `Option`. It also asserts the redaction marker **is** present, so a type that printed nothing
  would fail rather than pass quietly.
- `a_decode_error_never_quotes_the_key_it_refused` covers the error path with a buffer that
  contains the seed and is then rejected for length.
- `secret_types_zeroize_on_drop` is a compile-time bound (`assert_zeroize::<Seed>()`), so removing
  the zeroising impl fails to build rather than failing silently.
- Non-vacuous, proven: planting a derived-style `Debug` on `EncryptionKey` fails the suite with
  `a diagnostic leaked the seed as numbers: EncryptionKey { epoch: 3, secret: [90, 90, …] }`.
- What breaks first if this is weakened: a new secret-holding struct that derives `Debug` passes
  every existing test — the tests name types, not "all secret types". The review question is
  whether a new key type has a hand-written `Debug`, and whether `seed()`-style accessors return a
  wrapping type.

## Alternatives considered

- **Derive `Debug` and rely on reviewers.** Rejected: the failure is invisible in code review
  (a derive looks identical whether or not it is safe) and only shows up in a log, which is the
  worst place to discover it.
- **No `Debug` at all on secret types.** Rejected: it makes the types unusable in errors and test
  failures, and the practical response to "does not implement `Debug`" is to write a manual impl in
  a hurry — usually a leaking one.
- **A `--show-key` flag for support.** Rejected: a redaction with a documented escape hatch is a
  redaction that ends up in the escape hatch. If a key needs to be exported there is a file for
  that, with a mode of `0600`, and it is not the terminal.
- **Return `[u8; 32]` and document "zeroise the caller".** Rejected by this repository's own
  experience: the caller did zeroise, and the array still could not stop a `{:?}`.

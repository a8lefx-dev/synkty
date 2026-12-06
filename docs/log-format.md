<!--
Normative draft. Required by docs/crypto-and-log.md ("byte layout, test vectors and the exact
acceptance rules belong in docs/log-format.md before M1 coding starts") and by
docs/v1-contract.md §4.4 and §4.7. Freezes at 0.2.0 together with its vectors; until then every
byte here is a proposal that an ADR may change, and the OPEN items at the end are the reason.
-->

# Entry and log format

Status: **draft, normative in intent, not yet frozen.** A change to anything below after the first
vector is frozen requires an ADR (`docs/decisions/`) and a suite or version bump. Until then,
changing it requires a note in the pull request and a matching change to `docs/crypto-and-log.md`.

What this file defines: the bytes of one log entry, the chain that links entries, the checkpoint
record, the rules for accepting or quarantining an entry on receipt, and the vectors that must
exist before implementation milestone M1. What it does not define: how the vault data key is
wrapped (that is `docs/protocol.md`), how entries travel between devices (that is the sync frame
spec), or how the merge layer resolves a conflict (that is the merge spec).

## 1. One entry, one signature

```
entry := header(8) || body || sig(64)

header
  magic    "SKLE"          0x53 0x4B 0x4C 0x45
  ver      u8              format version; today 1
  kind     u8              §3
  flags    u8              bit 0 delete, bit 1 has-grant; bits 2–7 reserved, must be 0
  reserved 0x00            must be 0; a non-zero byte is rejected, not ignored

sig
  Ed25519 over  "synkty/entry/v1" || header || body
```

A reader verifies the signature over the exact transmitted bytes and never re-encodes before
verifying. Decoding, normalising and verifying are three separate steps in that order, and a
decoder that accepts a non-canonical encoding is a bug even if the signature would verify.

## 2. Body

Postcard, field order fixed, no field is optional-by-absence except `grant` which is an explicit
`Option`. Maps and floats are absent.

| field | type | rule |
|---|---|---|
| `vault` | `[u8;16]` | vault id; namespaces every chain |
| `dev` | `[u8;10]` | authoring device id, raw bytes, never base32 inside the bytes |
| `epoch` | `u32` | authoring device key epoch |
| `seq` | `u64` | per `(vault, dev, epoch)`; starts at 0; no gaps |
| `prev` | `[u8;32]` | §4; all zeros at `seq = 0` |
| `seen` | `Vec<(DevId, u32, u64)>` | strictly ascending by `(dev, epoch)`, no duplicates |
| `path` | `bytes` | §5 |
| `blob` | `[u8;32]` | BLAKE3 of the resulting content; all zeros for a delete |
| `size` | `u64` | size of the resulting content; 0 for a delete |
| `ts` | `i64` | wall clock, seconds; advisory |
| `grant` | `Option<[u8;16]>` | set iff the author is an agent acting under a grant |
| `meta` | `bytes` | file mode and agent label; layout in §6 |

`seen` is what the author had observed when writing. It is the ordering mechanism; `ts` never is.
An unsorted or duplicated `seen` is **refused**, not sorted on the receiver's behalf: normalising
it would silently change what the author attested to.

The refusal rules are the clock's own, and they live in `crates/synkty-identity/src/clock.rs`
(`VectorClock::validate`), not in each reader:

| rule | refused as |
|---|---|
| at most 4,096 pairs — a peer must not choose our allocation | `TooManyEntries` |
| strictly ascending by `(dev, epoch)` | `Unsorted` |
| one pair per `(dev, epoch)`; a repeat is refused, never collapsed | `Duplicate` |
| `epoch != 0` — 0 means "no key" (ADR 0003) | `EpochZero` |
| `dev` is not all zeros — no key derives that id | `ZeroDevice` |

`seq = 0` is legal: a device that has written one entry has written sequence 0. Canonical also
means the encoding is unique, so an accepted clock re-encodes to exactly the bytes that arrived;
the corpus test asserts that, not just the accept.

## 3. Kinds

| value | kind | body differs |
|---|---|---|
| `0x01` | Mutation | full body as in §2 |
| `0x02` | Grant | `grant` carries the issued id; `path` is the scoped prefix |
| `0x03` | Revoke | `meta` carries target device, epoch and the sequence cutoff |
| `0x04` | Checkpoint | §7; no `path`, no `blob` |
| `0x05` | Membership | role and epoch of the admitted device |

`OPEN-1`: this numbering is the only place it exists today. Confirm it in one commit before the
first vector freezes, or the numbers become history by accident.

## 4. The chain

```
prev = BLAKE3( "synkty/chain/v1" || bytes of the previous entry, including its signature )
```

- At `seq = 0`, `prev` is 32 zero bytes.
- `seq` is contiguous per chain. A gap is a **permanent** error for that chain, not a retry.
- Editing any past entry breaks every link after it, and the author cannot re-sign because the
  device key does not sign a different history without producing a fork (§8).

## 5. Paths

Vault-relative UTF-8, `/` separators, NFC. The rule table is `docs/protocol.md` §1.10 and is not
restated here: a path that is not already canonical is refused, never repaired. A component is at
most 255 UTF-8 bytes; the logical path is at most 4,096. Case and on-disk Unicode spelling are
preserved and never normalised by a rename; comparison uses the documented NFC plus default
case-fold key so that a later platform cannot turn a comparison into an overwrite.

## 6. `meta`

Two fields, in this order: mode (`u32`, the executable-bit policy only) and agent label (`bytes`,
UTF-8, at most 64 bytes, empty for a human device). Anything else that would look like a fidelity
claim — mtime, ACLs, xattrs, ownership — is deliberately not present, because it is not
synchronised and must not appear to be.

## 7. Checkpoints

Every 1,024 entries of a chain, the author emits a signed `kind = 0x04` entry:

```
{ dev, epoch, from_seq, to_seq, merkle_root }   // to_seq - from_seq + 1 == 1024, except the last
leaf_i = BLAKE3( "synkty/leaf/v1" || entry bytes of seq i )
```

Checkpoints are what make truncation detectable without shipping the whole history: a rewrite that
drops entries contradicts a root someone already holds. Devices gossip their heads for the same
reason.

`OPEN-2`: two details must be decided before vectors are frozen — whether the leaf covers the entry
**including** its signature (proposed: yes, consistent with §4), and the tree shape for a
non-power-of-two count (proposed: promote the last odd node unchanged). Both change every root.

## 8. Acceptance on receipt

A receiver applies an entry only if all of these hold, in this order, cheaply:

1. `ver` is known; `suite` is the single suite of this version.
2. Magic and reserved bytes are exact.
3. The signature verifies over the transmitted bytes with the key for `(dev, epoch)`.
4. `prev` equals the stored head of that chain, and `seq` is exactly `head + 1`.
5. `path` passes §5 and `seen` is canonical.
6. If `grant` is present, it resolves, is unexpired and is not revoked in the entry's own causal
   past.
7. No revocation of `(dev, epoch)` covers this `seq`.

A failure quarantines the entry: it is stored for evidence, never applied, and reported. Missing
predecessors are buffered, not applied out of order. `OPEN-3`: the buffer limit (proposed: one
checkpoint window, 1,024 entries per chain) and the eviction rule when the limit is reached — drop
oldest buffered, or refuse the peer — must be decided before M1.

## 9. Forks

Two entries with the same `(vault, dev, epoch, seq)` and different bytes are proof of equivocation:
one key signed two histories. Keep both, mark the device suspect, block automatic application,
surface it. Never auto-repair, and never pick a winner by timestamp.

## 10. Revocation

Monotonic per target: an equal or older serial is refused, so a replayed list cannot resurrect a
device. After a local revocation of `(dev, epoch)` at cutoff `N`: no entry of that chain with
`seq > N` is accepted, even if the author's `seen` omits the revocation. Old material that arrives
later is retained as evidence and is not applied. The published promise is local immediate
enforcement and eventual convergence of deny evidence — not global instantaneous revocation, which
is impossible for an offline peer.

## 11. Verification, and what the commands must print

| level | what it checks | command |
|---|---|---|
| per entry | §8, O(1) | automatic on receipt |
| range | recompute the chain, compare to the newest checkpoint root | `synkty log verify --dev <id> --from 1 --to <n>` |
| one file | entries for a path plus a Merkle path to a signed checkpoint | `synkty log prove <path>` |

Each command prints what it verified, the head it compared against, and exits non-zero with a
named error class on the first failure. "OK" with no numbers is not output.

## 12. Vectors required before M1

Each row is a file in `crates/*/tests/vectors/log/` with the bytes and the expected verdict. No
peer implementation merges before every row exists, because a decoder tested only against itself
tests nothing.

The clock half of that corpus exists today, one level below a whole entry:
`crates/synkty-identity/tests/vectors/clock/` holds the bytes and a `MANIFEST.tsv` of
`id / file / verdict / rule`, and `crates/synkty-identity/tests/clock_vectors.rs` walks the manifest
so a row added without bytes — or bytes without a verdict — fails the build. `clock-sorted` is the
accept case; the rest must be refused by name.

| id | proves | status |
|---|---|---|
| `log-valid-001` | a minimal valid entry at `seq = 0` | not frozen |
| `log-sig-tamper` | one flipped byte in the body fails verification | not frozen |
| `log-prev-tamper` | a rewritten `prev` breaks the chain at the next entry | not frozen |
| `log-seq-gap` | a missing sequence number is a permanent error | not frozen |
| `log-seen-unsorted` | unsorted `seen` is refused, not repaired | clock corpus `clock-unsorted`; whole-entry vector still to come |
| `log-seen-duplicate` | duplicate `(dev, epoch)` in `seen` is refused | clock corpus `clock-duplicate`; whole-entry vector still to come |
| `log-path-nfc` | an NFD path is refused | protocol §1.10, rule 3 |
| `log-path-traversal` | `..` and absolute paths are refused | protocol §1.10, rules 5 and 10 |
| `log-path-oversize` | a 256-byte component and a 4,097-byte path are refused | protocol §1.10, rules 2 and 12 |
| `log-delete` | a delete has a zero `blob`, zero `size`, and flags bit 0 set | not frozen |
| `log-grant-expired` | an entry under an expired grant is refused with a named error | not frozen |
| `log-revoke-cutoff` | an entry past the cutoff is refused even with `seen` omitting the revocation | not frozen |
| `log-checkpoint-root` | a recomputed root matches the checkpoint for a 1,024-entry chain | not frozen |
| `log-fork-pair` | two entries at one `seq` are both kept and the device is marked suspect | not frozen |
| `log-cross-decode` | an independent implementation decodes and verifies the same bytes | not frozen |

## 13. Open items, blocking

| id | question | proposal | blocks |
|---|---|---|---|
| OPEN-1 | kind numbering lives only in §3 | adopt §3 as written | first vector |
| OPEN-2 | leaf covers signature? tree shape for odd counts? | yes; promote the last odd node | checkpoint vectors |
| OPEN-3 | buffer limit and eviction for missing predecessors | 1,024 per chain, refuse the peer | M1 |
| OPEN-4 | `meta` layout stability once agents exist (0.5) | keep `meta` opaque and versioned separately from the entry | 0.5.0 |

An open item is resolved by an ADR that states the answer and the vector that proves it. It is not
resolved by an implementation that happens to choose one.

# synkty wire protocol — v0 (draft)

Status: **draft**, M0 scope. Written before the code; the code is expected to match this
document, not the other way round. Anything not written here is not part of the protocol.

Conventions: BLAKE3-256 for hashes, Ed25519 (RFC 8032) for signatures, postcard for
canonical encoding, UTF-8 strings, Unix seconds for times.

---

## 1. Identity

### 1.1 Device key

One Ed25519 keypair per device. Generated on first run, stored at
`$XDG_CONFIG_HOME/synkty/identity.key` with mode `0600`, never exported by any command and
never logged. There is no certificate, no CA, no expiry: the identity **is** the key.

A second, **separately rotatable** X25519 keypair is stored beside it at
`$XDG_CONFIG_HOME/synkty/encryption.key`, mode `0600`, exactly **36 bytes**:
`key_epoch: u32 little endian ‖ secret: [u8; 32]`. It is not derived from the Ed25519 scalar —
deriving it would tie the DH key to the signing key and make one rotation force the other.
The epoch lives in the same file as the secret so a key and its generation cannot drift apart.
Epoch 0 is reserved for "no key" and refused.

A secret never reaches a diagnostic. Neither key has a derived `Debug` or a `Display`: the types
print their public half and a redaction marker, and a decode error quotes a length or a reason,
never the bytes it refused. That is a protocol rule rather than a style preference because the
first person to debug a key-handling bug will paste whatever the type printed into an issue, and a
redaction that depends on the author remembering is not a redaction. The signing seed leaves
`DeviceKey` only wrapped in a type that redacts itself and zeroises on drop, so there is no plain
`[u8; 32]` for a caller to format by accident.

### 1.2 Device id

```
payload = BLAKE3("synkty/device-id/v1" || pubkey)[0..10]          // 80 bits
check   = BLAKE3("synkty/device-id-check/v1" || payload)[0..3]     // low 20 bits used
display = base32crockford(payload) || base32crockford20(check)   // 16 + 4 symbols
printed = 5 groups of 4 separated by '-', e.g. RTND-J104-0Y6X-YFTW-TX6K   (a real id, §1.9)
```

The 20-bit check group is the **low** 20 bits of the three check bytes, in order:

```
c20 = (check[0] << 12) | (check[1] << 4) | (check[2] & 0x0F)
```

so byte 0 carries bits 19..12, byte 1 carries 11..4, the low nibble of byte 2 carries 3..0, and the
top nibble of byte 2 is unused and must be masked off. An earlier draft said "first 20 bits", which
reads as `(b0<<12) | (b1<<4) | (b2>>4)` — a different bit order that disagrees with the frozen
vector below and with every printed id. The mask is normative (ADR 0009); the sentence was wrong and
is corrected here. The check group is never transmitted: a decoder derives it from the payload
(§1.3), so a peer cannot present a check group that does not belong to the id it sent.

- 80 bits of payload: birthday bound is about 2^40 devices, which is every device that
  will ever run this software.
- The 20-bit check group catches single-symbol typos and adjacent transpositions with
  probability `1 - 2^-20`.
- Parsing: strip `-` and whitespace, uppercase, map `O -> 0`, `I -> 1`, `L -> 1`, then
  require length 20, every symbol in the alphabet, and a matching check group. Any failure
  is a rejection — ids are never "repaired".
- The alphabet is Crockford base32 (`0-9 A-Z` without `I L O U`), chosen so nothing is
  confusable with `1`, `0`, and nothing spells a rude word.
- The example is a real id, not a shape. An earlier draft printed `7F3K-2QX9-M4TB-8ZRD-1Y6C`,
  whose check group does not match its payload: every conforming decoder rejects it (`Checksum`),
  so it taught readers to produce ids that cannot exist. Any example in this document must parse.

### 1.3 Canonical encoding and the signed envelope

Every signed object travels in exactly one envelope. Payloads are postcard structs, fields in
declaration order, no maps, no floats; the envelope is postcard too.

```
Signed {
  version:   u8 = 1,        // envelope format version
  kind:      u8,            // 0x01 record, 0x02 grant, 0x03 revocation, 0x04 membership,
                            // 0x05 revocation record (§1.6), 0x06 recovery record (§1.12)
  suite:     u8 = 0x01,     // Ed25519 over the domain-prefixed bytes below
  payload:   bytes,         // canonical postcard of the object; no version/kind inside
  signer:    [u8; 10],      // the signer's device-id payload
  signature: [u8; 64],
}
```

- `version` and `kind` lead the transmission and appear **once**. A payload carries neither, so it
  cannot disagree with the envelope it arrived in.
- A signature covers `"synkty/sig/v1" || transmitted[..len-64]`. The signature is a fixed 64 bytes
  and last, so the signed region is a truncation of what was received. Peers verify the bytes they
  received; they never re-encode and then verify, because any encoder drift would silently change
  what was signed. The decision is `docs/decisions/0002-signed-envelope.md`.
- Verification requires both: `BLAKE3("synkty/device-id/v1" || signer_pubkey)[0..10]` equals the
  `signer` field, and the signature verifies. A valid signature by another key is not this device.
- Refused, not clamped: unknown `version`, unknown `kind` for the expected object, unknown `suite`,
  a payload over **65,536 bytes**, and any byte trailing a complete envelope.
- Trailing bytes **inside** the payload are refused too, with `PayloadTrailing`. Without that rule an
  object would have more than one accepted encoding, which contradicts the whole point of a
  canonical form — and `postcard::from_bytes` accepts them silently, so it has to be checked
  deliberately. The malformed corpus (§F of the checklist) is where that rule is held.
- JSON is a debugging format only, never a signing input.

### 1.4 Device record

```
DeviceRecord {          // payload; version and kind come from the envelope
  pubkey:     [u8; 32], // Ed25519 signing key
  x25519_pub: [u8; 32], // X25519 encryption key, at key_epoch below
  key_epoch:  u32,      // generation of the encryption key; 0 is not a valid epoch
  name:       String,   // human label, 1..=64 bytes, no control characters
  added_at:   i64,
}
```

An all-zero `x25519_pub` and `key_epoch = 0` are both refused at decode: a record that cannot
take part in a key exchange is not a record. Self-signed with the same key, `kind = 0x01`. A record on its own proves possession of the key, not
trustworthiness: trust comes only from pairing (§1.7) or an explicit `synkty devices add`
where a human compares fingerprints.

### 1.5 Grant (an agent's rights)

```
Grant {                 // payload; version and kind come from the envelope
  subject:        String,      // agent name, 1..=64 bytes
  subject_pubkey: [u8; 32],
  vault_id:       [u8; 16],
  path_prefix:    String,      // e.g. "inbox", at most 256 bytes, no ".." segment
  ops:            u8,          // read=0x01 write=0x02 append=0x04 move=0x08 delete=0x10
  issued_at:      i64,
  expires_at:     i64,
  nonce:          [u8; 16],
}
```

Kind `0x02`, signed by the **owner device key**; verified offline by any peer holding the owner's
record. `ops` bits outside the five defined are refused at decode, so a grant cannot smuggle
rights a future version might define. An operation is allowed only if all of the following hold:

1. `now <= expires_at` and `now >= issued_at`;
2. the requested op bit is set;
3. the target path is inside `path_prefix`, compared **per path segment** — prefix
   `inbox` must not authorise `inbox-secret/notes.md`;
4. the grant nonce is not in the local deny set (§1.6).

> Open question, recorded not resolved: an earlier draft allowed `now >= issued_at - 300` for clock
> skew. The M0 code refuses anything before `issued_at`. One of the two has to move; see
> `docs/decisions/0002-signed-envelope.md`.

### 1.6 Revocation

Two signed objects over one sequence. Kind `0x03` is the **snapshot**: every key revoked as of a
serial, cheap to hand a peer that has been away. Kind `0x05` is the **record**: one target, one
serial, one signature — the delta a running peer applies in the exchange it arrives in.

```
RevocationList {                 // snapshot, kind 0x03
  serial:  u64,                  // only ever grows
  revoked: [[u8; 32]],           // public keys, strictly sorted and deduplicated
}

RevocationRecord {               // delta, kind 0x05
  version:    u8 = 1,            // record format, inside the signed bytes
  serial:     u64,               // position in the issuer's sequence; 0 is not a record
  target:     [u8; 32],          // the revoked device's Ed25519 public key
  revoked_at: i64,               // context only: the serial orders, never the clock
  reason:     u8,                // 0x00 unspecified, 0x01 retired, 0x02 lost, 0x03 compromised
}
```

Rules, enforced at decode and again every time the payload is handed back:

- `version` must be 1, `serial` non-zero, `target` not all zero, and `reason` one of the four
  codes. An unknown reason is refused, so adding one is a versioned change rather than a silent
  reinterpretation of bytes some peer already signed.
- A serial that is not greater than the one already applied is refused, never merged: merging
  would let a replayed list resurrect a revoked device.
- Serials are **contiguous**. A record applies only when its serial is exactly one past the
  peer's high-water mark; a gap is refused rather than skipped, because skipping loses a target
  silently and the peer would go on serving that device. A peer that sees a gap asks for the
  snapshot and continues from the snapshot's serial.
- `revoked_at` orders nothing. A record whose clock is far off is still applied in serial order,
  so a skewed or rolled-back clock cannot reorder or replay a revocation.
- The two shapes must agree: seeding from a snapshot and applying the equivalent record leave a
  peer refusing the same device at the same serial. ADR 0007 records the split and its cost.

> Not yet in this record, deliberately: `docs/v1-contract.md` §4.7 has a revocation carry
> `vault_id`, `key_epoch` and an explicit `cutoff` sequence. M0 has no vault identity and no log
> yet, so a `vault_id` field here would encode a shape nobody has decided — those three fields
> arrive together with the vault and log formats, at `version = 2`, with their vectors and an ADR
> that supersedes 0007. Recorded as a difference, not resolved by guesswork.

### 1.7 Pairing

- The offering device prints a code of **6 words** from a 2048-word list: 66 bits.
- PAKE: SPAKE2 (symmetric), so a passive eavesdropper learns nothing and an active
  man-in-the-middle gets exactly one guess per handshake.
- On success each side sends its `DeviceRecord`, sealed with the PAKE-derived key, and both
  display the other's fingerprint for a human confirmation.

  **The fingerprint is specified, not left to the interface.** It is 20 symbols in five groups of
  four: 80 bits of `BLAKE3("synkty/fingerprint/v1" ‖ payload_bytes)` plus a 20-bit check group
  derived from `BLAKE3("synkty/fingerprint-check/v1" ‖ payload)`, rendered in the same Crockford
  alphabet, grouping and check-group derivation as a device id (§1.2). `payload_bytes` is the
  **canonical postcard encoding of the `DeviceRecord` payload**, not the envelope: the signature is
  deterministic over the payload, so hashing it too would add no strength and would tie a value
  people read aloud to an encoding decision made elsewhere.

  It is **not the device id.** An id names the signing key (§1.2), so it cannot notice a record whose
  name, `x25519_pub` or `key_epoch` was swapped — and those are exactly the fields a person is being
  asked to vouch for. Every field of the record moves the fingerprint.

  Both sides compute the fingerprint from the record they **actually received**, and each human reads
  the other's aloud. On any mismatch the pairing aborts and nothing is written to the trust file: a
  mismatch is a refusal, never a warning.

  **The word list is named, not implied.** It is **BIP39 English**, vendored at
  `crates/synkty-identity/assets/bip39-english.txt` and pinned by SHA-256
  (`2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`): two implementations must
  produce the same six words for the same entropy, and "some 2048-word list" does not buy that. BIP 39
  is MIT-licensed, which is why the file can be vendored. A word matches exactly — case and
  surrounding punctuation are tolerated, a near-miss is refused rather than resolved to a neighbour,
  because resolving one is how two people end up confirming different codes.

  **66 bits is half the argument, not all of it.** `2048^6 = 2^66` bounds an *offline* attack on a
  recorded handshake; SPAKE2 is what forbids one. The two are chosen together: a longer code without
  the PAKE still leaks to a passive listener, and a PAKE under a short code is one guess per
  handshake. So the code is never transmitted, never logged, and never stored after use.

  **Derivations.** The PAKE password is `BLAKE3::derive_key("synkty/pair-code/v1", words)` over the
  six canonical words joined by single spaces. The record-sealing key is
  `BLAKE3::derive_key("synkty/pair-seal/v1", pake_key)`; records are sealed with ChaCha20-Poly1305
  under that key, a random 12-byte nonce, and `synkty/pair/v1` as additional data.

  **Single use is state, not a timestamp.** Taking the code consumes the offer even if the handshake
  then fails, so an attacker who aborts an exchange does not get a fresh guess at the same code.

  **The code is a secret with a ten-minute life.** It never appears in `Debug`, in an error message
  or in a log line; a diagnostic that prints it is a pairing leaked.
- The code is single-use and expires after 10 minutes.
- M0 transport: a direct TCP connection on the LAN, or loopback for the demo. The PAKE and
  record exchange are transport-agnostic; the relay arrives at M3 and changes nothing here.

### 1.8 Frame

```
frame = u32 length (big endian) || postcard(Envelope { version: u8 = 1, kind: u8, body: bytes })
```

`length` counts the envelope only. Maximum frame in v0 is **1 MiB**; a decoder must reject
anything larger *before* allocating, and must reject a length that does not match the bytes
actually read.

### 1.9 Test vectors

Frozen before any peer code exists. They are generated with `PRINT_VECTORS=1 cargo test
print_vectors`, pasted into this section, and then asserted in `crates/synkty-identity/src/lib.rs`.
A spec without vectors is a wish.

All vectors below use seed: 32 zero bytes →
public key `3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29`,
device id `RTND-J104-0Y6X-YFTW-TX6K`. If any of these change, an id or an encoding changed and a new
version is required.

**Device record envelope** — `DeviceRecord { pubkey = the vector key, x25519_pub = the public half of
encryption seed 0x55 × 32 at key_epoch 1, name = "vector-device", added_at = 1700000000 }`.
The first bytes show the layout: `01` version, `01` kind record, `01` suite Ed25519, `54` payload
length 84, then the payload, then the 10-byte signer and the 64-byte signature:

`010101543b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da2938ab664bd86f77d7e66bdd9ae0792913a94fd8b33a1260027e4b46c1f4884c67010d766563746f722d64657669636580c49fd50cc6aad90404078ddf3f5c660fa08cc5860eb3558f78238afc110e36e16a8443361ccae11f9716921e01172a7da970beea0815dff82ab09ac82b12ae18d3eccd1deb94f48fb13d2f486305`

signature over `"synkty/sig/v1" || transmitted[..len-64]`:

`660fa08cc5860eb3558f78238afc110e36e16a8443361ccae11f9716921e01172a7da970beea0815dff82ab09ac82b12ae18d3eccd1deb94f48fb13d2f486305`

**Grant envelope** — `Grant { subject = "vector-agent", subject_pubkey = 0x11 × 32, vault_id =
0x22 × 16, path_prefix = "notes", ops = READ|APPEND, issued_at = 1700000000, expires_at =
1700086400, nonce = 0x33 × 16 }`:

`0102015e0c766563746f722d6167656e74111111111111111111111111111111111111111111111111111111111111111122222222222222222222222222222222056e6f7465730580c49fd50c808aaad50c33333333333333333333333333333333c6aad90404078ddf3f5c50a8cd9fb9b1559e85a110ae57304bf314704f0ebf0d02518dbfd6b52a6d24d32dc7d2a72248d9e6f6f0985bb556f01c0164ac753ede182f48d7762b62e9d301`

**Revocation list envelope** — `RevocationList { serial = 1, revoked = [0x44 × 32] }`:

`0103012201014444444444444444444444444444444444444444444444444444444444444444c6aad90404078ddf3f5cee4b885897ba6c2f500b237eac3635776a26fcfa5049940ae67dbd7cf284cf371029f71ac7861c7ce02c68577a762ca982435cb04cf5d705bd3b7b1a8581b30f`

**Revocation record envelope** — `RevocationRecord { version = 1, serial = 1, target = 0x44 × 32,
revoked_at = 1700000100, reason = retired }`. The first bytes show the layout: `01` version, `05`
kind record, `01` suite Ed25519, `28` payload length 40, then the payload:

`0105012801014444444444444444444444444444444444444444444444444444444444444444c8c59fd50c01c6aad90404078ddf3f5c25bf597ed1cd8579665f575d329b7d9f42a015a50537c6a0b70a5948ae710f736a2738204d287b50f3808a9bb28d08761391ba3899e53b0b6d2cb4b689709302`

**Every class in the exit criterion has a row.** Eight classes are named — ids, records, grants,
membership, revocations, wrapping, clocks, paths — and each one's bytes are frozen above or below.
**Four** of them are not signed objects — ids (derived, §1.2), wrapping (§1.13), clocks (an unframed
payload, ADR 0005) and paths (a string rule, §1.10) — and for those the row is the bytes or values a
peer must reproduce, not a signature. A class without a row is a class two implementations can
disagree about while both claiming conformance.

**Device id payload** — the 10 payload bytes and the 4 check symbols, derived from the vector key
above. Printed form `RTND-J104-0Y6X-YFTW-TX6K`; payload:

`c6aad90404078ddf3f5c`

**Membership envelope** — `Membership { vault_id = 0x22 × 16, member = 0x11 × 32, role = writer
(0x02), epoch = 1, granted_by = the vector key, issued_at = 1700000000 }`, signed by the vector key.
Kind `0x04`; payload 87 bytes, so the envelope is 4 + 87 + 10 + 64 = 165. The first bytes show the
layout: `01` version, `04` kind membership, `01` suite, `57` payload length 87:

`0104015722222222222222222222222222222222111111111111111111111111111111111111111111111111111111111111111102013b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da2980c49fd50cc6aad90404078ddf3f5c131f2b01dd85e4b2413ddd9c750e053e1a60e9f74ff4eec64617e82943fe3169cb5a95e6d2c8c11660152fbc28f7a47fdb108d480562bb7b47292fa02634f104`

**Wrapping derivation** — `shared = 0x66 × 32`, `ephemeral = 0x77 × 32` (the public half),
`vault_id = 0x22 × 16`, `recipient = 0x11 × 32`, `wrap_epoch = 1`, through the three functions §1.13
defines. A wrap is not signed (ADR 0011), so the frozen surface is the derivation a recipient must
reproduce — a different key here means a wrap that cannot be opened by anyone.

key `f4bb3bcf205d469d562e92f3dcb6b473174ec023fdb2eb9b84eaa9fef69f69f8` ·
nonce `91f8ed8643434564f1590613` ·
AAD `012222222222222222222222222222222211111111111111111111111111111111111111111111111111111111111111110100000000000000` (57 bytes: version ‖ vault_id ‖ recipient ‖ epoch)

**Vector clock** — two entries, `(0xAA × 10, epoch 1, seq 0)` then `(0xBB × 10, epoch 2, seq 7)`,
encoded canonically. `seq = 0` is a legal value and this row is where an implementation that
treats it as "empty" finds out:

`02aaaaaaaaaaaaaaaaaaaa0100bbbbbbbbbbbbbbbbbbbb0207`

A clock is a **sorted vector, one pair per `(dev, epoch)`**, and a clock that is not already
canonical is refused rather than repaired — ADR 0005 is the decision, and these are its five rules,
reached by decode as much as by encode:

1. at most 4,096 pairs;
2. strictly ascending by `(dev, epoch)`;
3. a repeated `(dev, epoch)` is refused, never collapsed to the larger `seq`;
4. `epoch != 0` — 0 is "no key" (§1.1, ADR 0003);
5. `dev` is never all zeros — no key derives that id (§1.2).

`seq` may be any `u64`, including 0. **A clock is not an envelope**, so §1.3's rules that name an
envelope do not reach it: bytes trailing a complete clock are refused by the clock's own decode
error, which is a different class from the envelope's `PayloadTrailing`. The corpus row
`clock-trailing-byte` means the former.

**Path bytes** — a path is not signed, and it is not stored as typed. Input
`notes/Café.md` with `é` as `e` + U+0301 (decomposed) is **refused** as `NotNfc`, never repaired;
the NFC form is what an implementation accepts and stores. So the frozen pair is the refused bytes
and the accepted bytes:

input `6e6f7465732f43616665cc812e6d64` → refused · accepted `6e6f7465732f436166c3a92e6d64` =
`notes/Café.md`

A printed id is 20 symbols (16 payload + 4 check) in 5 groups of 4 — 24 characters including the
separators. `DEVICE_ID_DISPLAY_LEN` is 24; an earlier stub said 23, which no printed id could satisfy.

### 1.10 Canonical paths

A path is the one value two devices must agree on byte for byte. macOS hands applications
decomposed (NFD) names, Windows accepts a backslash as a separator and a drive letter as an
absolute root, and `..` is how a scoped grant escapes its prefix. So the rule is to **refuse**,
never to repair: validation rejects a path that is not already canonical. Normalising on read
would mean the bytes that were signed and the bytes that are looked up can differ — the same
class of bug the envelope removed for signed objects.

Every path and every grant `path_prefix` passes this table. The rules are checked in the order
listed, because the order decides which error a caller sees.

| # | Rule | Accept | Reject |
|---|------|--------|--------|
| 1 | not empty (a *prefix* may be empty: the whole vault) | `README.md` | `` (empty path) |
| 2 | at most 4096 bytes of UTF-8 | 4096 bytes | 4097 bytes |
| 3 | already NFC — never composed for you | `café` | `café` (decomposed) |
| 4 | `/` is the only separator | `notes/today.md` | `notes\today.md` (backslash) |
| 5 | relative: no leading `/` | `notes/today.md` | `/etc/passwd` |
| 6 | no trailing `/` | `notes/today.md` | `notes/` |
| 7 | no control characters, NUL included | `notes/a.md` | `notes/a<NUL>.md` |
| 8 | no empty segment | `notes/today.md` | `notes//today.md` |
| 9 | no `.` segment | `notes/today.md` | `notes/./today.md` |
| 10 | no `..` segment | `notes/today.md` | `notes/../../etc/passwd` |
| 11 | not a drive letter | `notes/12:30 standup.md` | `C:/Users/a.md` |
| 12 | each segment at most 255 bytes | 255 bytes | 256 bytes |
| 13 | the first segment is not `.synkty`, the vault's own store (ADR 0014) | `.synktyish/notes.md` | `.synkty/objects/ab` |

Rule 13 keeps the store out of reach of synced content: `.synkty/` holds the objects, log,
checkpoints and trash (`docs/decisions/0014-keeping-storage-decisions.md` D1), so a path naming
it is refused rather than synced. Only the **first** segment is reserved — a nested `.synkty`
is somebody's notes folder, and refusing it would break vaults that already have one.

A backslash anywhere is refused, so a UNC prefix is refused at rule 4 before it is ever considered
a path. A colon inside a segment is legal (`12:30 standup.md`); only a whole segment of one ASCII
letter and a colon is a drive letter. Case is preserved and never folded by a write; the
case-folded comparison key belongs to the log format (`docs/log-format.md` §5), not to this table.

These vectors are frozen and asserted in `crates/synkty-identity/src/path.rs`. The same table
supplies `log-path-nfc`, `log-path-traversal` and `log-path-oversize` in `docs/log-format.md` §12,
so the log format does not restate them.

### 1.11 Membership and roles

Pairing (§1.7) establishes that two devices can talk. It grants nothing. Membership is a separate,
signed record naming what a device may do inside one vault, and it is the only thing that does.

```
Membership {            // payload; version and kind come from the envelope
  vault_id:       [u8; 16],   // the vault this record applies to
  member:         [u8; 32],   // the member's Ed25519 public key
  role:           u8,         // 0x01 owner, 0x02 writer, 0x03 reader
  epoch:          u64,        // membership epoch for this (vault_id, member) pair
  granted_by:     [u8; 32],   // the grantor's Ed25519 public key; must hold owner (rule 2)
  issued_at:      i64,        // seconds since the Unix epoch, UTC
}
```

Kind `0x04`, signed by the grantor's device key, verified before use. `vault_id` is 16 bytes,
matching the `Grant` of §1.5 — one size everywhere (ADR 0010).

**The payload length varies.** The fields above are the shape, not a layout of fixed width: `epoch`
and `issued_at` are postcard varints, so the payload is 87 bytes for the vector in §1.9
(16 + 32 + 1 + 1 + 32 + 5) and a different length for a larger epoch or a negative `issued_at`. A
decoder reads the length prefix (§1.3) and checks the fields against what that prefix promises; no
implementation may assume 87, 98, or any other constant, and no checker may compare a payload length
to a number it remembered.

**Both device fields are 32-byte public keys, not display ids.** A membership binds an access right
to a key, exactly as `Grant.subject_pubkey` ([32], §1.5) and a revocation's `target` ([32], §1.6) do,
and as a wrapped key's recipient will ([32], ADR 0011). Naming a device by its 10-byte id would make
this the one object in the protocol that grants a right to a *reference* rather than a key, and every
check would need a second lookup — id to record to key — before a role could be compared. The
printed id is still derivable, `BLAKE3("synkty/device-id/v1" || member)[0..10]` (§1.2), so logs and
error messages keep the 5×4 form; it is not what the record binds.

**Genesis.** A vault's first owner has nobody to sign for them, so the first record is
self-granted: `granted_by == member`, `role = 0x01`, `epoch = 1`. It is admitted only while the
local set holds no membership record at all for that `vault_id`, and refused once any record
exists — the empty-set rule is what makes a first record unspoofable. There is no vault-creation
object in v1 to look for; this record is the vault's beginning.

Genesis is the **one** admission that rule 2 does not have to satisfy, and it is not an exception to
it so much as the state before it can apply: at that moment the grantor holds nothing, so read
literally rule 2 would refuse every vault's first record and no vault could ever exist. Rule 2
governs every record after it — a second owner, the first writer, every later grant — so an empty set
admits exactly one self-grant, and everything thereafter needs a grantor who already owns the vault.
Pairing (§1.7) is not a precondition either: a device founds a vault before it has paired with
anyone, and pairing later adds transport, not rights.

**Epoch floor.** `epoch >= 1`, always. `0` is neither "first" nor a wildcard: a record claiming 0 is
refused exactly as an unknown role is.

A membership record is admitted only if all of these hold:

1. **The signature verifies against `granted_by` itself**, and that key is the one trusted for the
   device it derives to: `BLAKE3("synkty/device-id/v1" || granted_by)[0..10]` must match a
   `DeviceRecord` already trusted locally. The envelope's `signer` field must also equal
   `granted_by`'s id payload, which §1.3 already forces; requiring it here means a record cannot
   name a grantor who did not sign it.

   **The local device counts as trusted for itself, and only for itself.** A founder's self-grant
   names its own key as `grantor`, and no trust file can contain that key — the trust file lists
   *other* devices. Without this clause rule 1 and the genesis rule contradict each other: a device
   that has never paired would have no trusted grantor at all, and no vault could begin. The trust
   file, plus the local key, is therefore the whole set of acceptable grantors: a record from any
   other key is refused `untrusted_grantor` however well-formed it is, and being paired is still not
   a grant of anything.
2. **The grantor owns this vault.** The `granted_by` key must hold `0x01` **for the same
   `vault_id`** in the local view at admission; an owner of vault A grants nothing in vault B. A reader cannot mint a
   writer; a writer cannot mint anything. If the grantor's own record has not arrived, the record is
   refused, not queued — the caller re-delivers the same bytes once the dependency is present, and
   then they apply. Admission is a function of the set held, never of arrival order.
3. **The epoch advances.** `epoch` is **per `(vault_id, member)`**, not a vault-wide counter, and
   it must be strictly greater than the epoch already held for that pair. This is C-02's lesson
   applied to membership: one issuer's sequence must not be able to block or rewind another's. A
   stale record (lower epoch) is refused, never applied.
4. **A same-epoch record must be byte-identical.** Identity is over the **transmitted envelope
   bytes**, not the decoded payload: two encodings of the same fields would be a second accepted
   encoding, which §1.3 exists to forbid. Equal bytes are an idempotent re-delivery, accepted once.
   Different bytes at one epoch are two records claiming one slot — an equivocation. The arriving
   record is refused, the held one kept, and the caller told: the pair has forked and an owner must
   issue `epoch + 1` (ADR 0010). `issued_at` orders nothing, exactly as `revoked_at` does in §1.6 —
   a later timestamp at the same epoch is a fork, not a retry. The fork report carries both
   candidates as full signed records, so the divergence can be shown to a third party rather than
   asserted.
5. **Strict decoding.** Unknown `version`, unknown `kind`, a `role` other than `0x01`/`0x02`/`0x03`,
   trailing bytes, or a body longer than the frame allows (§1.8) are decode errors. `0x00` is "not
   stated" and is not a role.
6. **Role decides operations, and bounds grants.** The map is the five op bits of §1.5 and nothing
   else — `read` `0x01`, `write` `0x02`, `append` `0x04`, `move` `0x08`, `delete` `0x10`:

   | role | `read` | `write` | `append` | `move` | `delete` | administer |
   |---|---|---|---|---|---|---|
   | `reader` `0x03` | yes | no | no | no | no | no |
   | `writer` `0x02` | yes | yes | yes | yes | yes | no |
   | `owner` `0x01` | yes | yes | yes | yes | yes | yes |

   "Write" in §1.5's prose means the bit `0x02`; it does not stand in for the write class. A `writer`
   may `append`, `move` and `delete` because those are the same class of change as writing a file,
   and this sentence is the one that says so — without it, two conforming readers disagree about
   whether a writer may append.

   **`administer` is not a bit.** There is no `Grant.ops` value for it and a grant can never confer
   it: administration is membership, revocation, vault-key rotation, and trust-file repair, and it
   comes from `role = 0x01` alone. A grant carrying a bit no one defined is refused at decode (§1.5),
   so the omission is enforced rather than conventional.

   An operation is permitted only if **both** the role and the `Grant` (§1.5) allow it: a `reader`
   holding a grant with `write` set still cannot write. Where §1.5 says a grant is the
   allow-condition, this rule is its other half — the grant narrows, the role bounds. The matrix
   lives in one function in the implementation (checklist 0.1.0-19) so a call site cannot grow its
   own opinion.

What a membership record does **not** do:

- It does not carry the vault key. Key wrapping is a separate object, tied to the membership epoch,
  specified when it lands (ADR 0011) — a member with a record but no wrap can read nothing.
- It does not make the device trusted for transport. Pairing does that, and pairing alone still
  reads, writes and administers nothing (checklist 0.1.0-17).
- It does not exist in M0's vault semantics. In M0 `vault_id` is a label that two sides must agree
  on and nothing more (§1.5); the record above is the M1 object that gives the label meaning.

Multiple owners are allowed. Any owner may grant; two owners granting the same device the same epoch
is the equivocation of rule 4, not a vote — there is no quorum, no "highest role wins", and no
silent tie-break, because each of those hides a fork instead of reporting it.

---

### 1.12 Offline owner recovery record

Wrapping (§1.5, ADR 0011) moves a vault key between members and is one-way. If every device holding a
vault key is lost, the key is gone — so a vault needs one copy that survives the machines: a record
sealed under material written on paper.

**The promise is narrow and the narrowness is the design.** Recovery returns the **vault key**: not a
membership record, not a role, not trust in any device. A recovered machine holds the key and still
reads `not_a_member` from `access::authorise` (§1.11) until an owner signs a membership record for it.
Material that minted authority would be paper a thief could spend.

```
RecoveryRecord {        // payload; version and kind come from the envelope (§1.3)
  vault_id: [u8; 16],   // the vault this record opens
  nonce:    [u8; 12],   // fresh per record
  sealed:   [u8; 32],   // the vault key, sealed
  tag:      [u8; 16],   // ChaCha20-Poly1305 tag
}
```

Kind `0x06`, signed by the device that wrote it.

- **Material is 32 bytes, shown as twenty-four BIP39 English words** — 256 bits plus an 8-bit SHA-256
  checksum, using the wordlist already vendored for pairing (§1.7). The checksum exists so a
  transcription error is caught as `checksum` rather than surfacing later as "the record would not
  open", which is the one message this design cannot make more specific.
- **The material is never stored and never transmitted.** It is used to derive a key and dropped. A
  phrase kept anywhere on the machine is a phrase that can be stolen by copying a file.
- **A record is not a capability and must not be synced.** The sync layer refuses kind `0x06`: a
  record that travels is an encrypted vault key in a stranger's log, and the whole point of paper is
  that it is somewhere the network is not.

Derivation, with `‖` as concatenation of raw bytes:

```
key   = BLAKE3::derive_key("synkty/recover/v1", material ‖ vault_id)
nonce = 96 random bits, fresh per record
aad   = version ‖ vault_id                                        (17 bytes)
```

- The material and the `vault_id` are both in the KDF, so one phrase cannot be replayed against a
  different vault by someone holding it, and the AAD binds the same label into the tag.
- The nonce is **random, not derived**, because unlike §1.5's wrap there is no per-message ephemeral
  secret to derive it from and the material is long-lived. A 96-bit random nonce is safe for far
  fewer than 2^32 records under one material; a vault re-seals a handful of times in its life, and
  re-sealing reuses the vault key rather than minting a second one.
- `version` is in the AAD, so a later layout change fails to open instead of being reinterpreted.

**Refusals.** `words` (not twenty-four, or a word outside the list), `checksum` (twenty-four real
words that do not add up), `material` for every failure of the seal itself — wrong words, wrong vault,
tampered payload — because distinguishing them is an oracle. A decoder refusal (`not_a_recovery_record`)
covers version, kind, trailing bytes and payload shape, as everywhere else (§1.3).

**The signature is provenance, and nothing reads it to open.** It records which device wrote the
record and lets the file decode through the one envelope. Recovery deliberately never verifies it: the
words are the only way in, so the record still recovers after that device is lost or revoked, which is
the case recovery exists for.

**Recovery runs offline, and "offline" is structural.** Two halves, both required: the operator passes
an explicit offline flag, and no daemon lock exists for the vault. The implementation module contains
no networking symbols, and a source-scanning test fails the build if one appears — a recovery path that
can reach a peer is a paper credential with a network attack surface, whatever the flag says.

`BLAKE3(vault_key)[0..16]` in hex, rendered as `key_fingerprint`, is printed by both the sealing and the
recovering command so two machines can agree on "same key" without either printing the key.

---

### 1.13 Wrapped key

A membership record (§1.11) says who may be in a vault and carries no key. The vault key travels to
each member once, sealed to that member, and never inside a record — a record carrying the key would
hand it to everyone who stores the record, a relay included. ADR 0011 is the decision; this section
is the layout an implementation must reproduce.

```
WrappedKey {
  version:     u8 = 0x01,
  vault_id:    [u8; 16],
  recipient:   [u8; 32],   // the member's Ed25519 identity key, as §1.11's `member`
  ephemeral:   [u8; 32],   // public half of a fresh X25519 secret, per wrap
  wrap_epoch:  u64,
  nonce:       [u8; 12],
  sealed:      [u8; 48],   // the 32-byte vault key, then the 16-byte Poly1305 tag
}
```

**There is no envelope and no framing.** A wrap is not a `Signed<T>`: it carries no kind, no suite, no
length prefix, and its signature would prove nothing a recipient needs (only the recipient can read
it). The bytes are the seven fields above, in order, at fixed widths: 1 + 16 + 32 + 32 + 8 + 12 + 48 =
**149 bytes, at every epoch**. Version leads, so a future layout can be refused rather than misread.

**`wrap_epoch` is 8 bytes, little-endian** — in the wrap and in the AAD. §1.3 makes the fields of a
*payload inside an envelope* postcard, and postcard writes a `u64` as a varint, so a wrap length that
varied with the epoch would be the reading two sections apart. A wrap is not a payload: its widths are
fixed here, and an implementation that varints this field produces 142 bytes at epoch 1 and cannot
open a wrap the protocol defines.

**Derivation**, with `‖` as concatenation of raw bytes and `shared = X25519(ephemeral_secret,
recipient's x25519_pub)`:

```
key   = BLAKE3::derive_key("synkty/wrap/v1", shared ‖ vault_id ‖ recipient ‖ wrap_epoch)
nonce = BLAKE3(ephemeral ‖ vault_id ‖ recipient ‖ wrap_epoch)[0..12]
aad   = version ‖ vault_id ‖ recipient ‖ wrap_epoch                    (1 + 16 + 32 + 8 = 57 bytes)
```

`derive_key`, not `keyed_hash`: the context string is the domain separation, so a shared secret reused
by some future construction cannot land on this key. The nonce is derived from the ephemeral rather
than random, so a restore from a snapshot cannot replay one. The AAD binds the addressing, never the
message — the vault key is the message.

**Refusals, in this order**, because the AEAD would refuse a wrong epoch, vault or recipient anyway and
report "wrong key", which is the wrong diagnosis for access that was merely re-granted:

1. unknown `version` — `Version`;
2. `wrap_epoch` differing from the membership record's `epoch` — `EpochMismatch`, and a re-grant re-wraps;
3. `vault_id` not this vault — `VaultMismatch`;
4. `recipient` not this member — `NotTheRecipient`;
5. an all-zero shared secret — `WeakPeerKey`, since X25519 cannot report a low-order peer key itself;
6. the AEAD refusing the sealed body — `Open`.

The names are the ones the refusal surfaces as; two implementations that refuse correctly and call it
different things cannot compare logs, and an epoch mismatch read as "wrong key" sends someone to the
wrong repair.

**One wrap per member per epoch**, and an old wrap is useless rather than stale: a device that rotates
its X25519 key cannot open wraps addressed to the old one, and the epoch is the moment to re-wrap. A
member's own wrap is the only copy of the key they hold for a vault they did not found, so losing
every wrap plus every holder is what offline recovery (§1.12) exists for.

> Not yet in code: `WrappedKey` has no `encode`/`decode` today, so a wrap cannot actually travel
> between peers yet. Adding one is a separate change, and it may not alter the bytes above.

---

## 2. Sync (M1, not yet specified)

Folder manifest, block sizing, resumption, placeholders.

## 3. Relay (M3, not yet specified)

Ciphertext-only relay: what the relay is allowed to see, and what it must never see.

## 4. Attribution (M4, not yet specified)

Signed write records, hash chaining, and how a peer verifies history offline.

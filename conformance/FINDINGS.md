# SYNKTY-CONFORMANCE — independent decoder findings

Tree: `98d0f251350e657572326087c42416a329131f85`. Decoder written from `docs/protocol.md` alone and
**frozen before any file under `crates/` was read** (`conformance/FREEZE.md`, `FREEZE.sha256`).

## What ran

| step | result |
|---|---|
| `python3 vectors.py` | §1.9: 4/4 envelopes decode; **4/4 Ed25519 signatures verify**; frame OK; BLAKE3 pinned (empty, `abc`); **device id 19/20 symbols, last check symbol differs** |
| `python3 run_corpus.py` | **42 MATCH, 0 ACCEPTED, 5 UNSUPPORTED (clock)** of 47 |

A spec-first decoder reproduces every case the protocol document covers, in the same refusal class the
manifest names. The findings below are where the document, the code and the corpus disagree with each
other — not where my decoder disagrees with all three.

## Findings

| id | sev | file:line | claim | command + output | falsifier |
|---|---|---|---|---|---|
| C-01 | **S2** | `docs/protocol.md:38` vs `crates/synkty-identity/src/lib.rs:131,184` | §1.2 says the check group is the **first 20 bits** of `BLAKE3(check-domain ‖ payload)[0..3]`. The code takes bits 0–15 and then the **low** nibble of byte 2, skipping bits 16–19 (`check[2] &= 0x0F`, `c20 = b0<<12 \| b1<<4 \| (b2 & 0x0F)`). The frozen vector and code agree with each other and both disagree with the sentence. | `python3 vectors.py` → `1.9 device id FAIL RTND-J104-0Y6X-YFTW-TX6Y != ...TX6K`; digest bytes `d7 4d e3` → spec-reading 20 bits `0xd74de`, code path `0xd74d3` | Produce a decoder that follows "first 20 bits" and still derives `...TX6K` from the §1.9 key. Five bits cannot match both ways; if one can, my reading of "first 20 bits" is wrong and this closes. |
| C-02 | **S1** | `crates/synkty-identity/src/revocation.rs:135,206,219`; `docs/decisions/0007-revocation-records.md` | The revocation sequence is documented as **owned by the issuer**, but the peer state holds **one** `high_water: u64` and never records which issuer it belongs to. After issuer A's serial N, a valid record from issuer B (e.g. the replacement owner device — the exact case revocation exists for) is refused as `RevocationStale` or `RevocationGap`. | Code read, not executed (no Rust toolchain on this host): `accept()` compares `decoded.serial <= self.high_water` and `serial != self.next_serial()` with a single scalar; no per-issuer map anywhere in `revocation.rs` | Write the two-issuer test: apply A/1..A/3 then B/1. If B/1 is accepted, this closes. If it is refused, the peer is left admitting a device a second owner has revoked. |
| C-03 | **S2** | `docs/protocol.md:78` + `:191`; `crates/synkty-identity/src/lib.rs:69` | Payload cap 65,536 B vs frame cap 1 MiB (16× dead headroom), and the snapshot is unbounded in shape: `RevocationList` costs `1 + varint(n) + 32n` bytes, so **2,047 revoked keys is the ceiling** (65,507 B); 2,048 is 65,539 B and cannot be encoded at all. No chunking or paging rule exists, so a vault past that size can never hand a peer a snapshot. | `python3 -c` arithmetic: 2047→65,507 B OK, 2048→65,539 B OVER CAP; `MAX_PAYLOAD_BYTES` at lib.rs:69 enforced on encode (lib.rs:529) | Encode a 2,048-key list through the crate's own encoder and decode it. If it round-trips, the cap or my size formula is wrong. |
| C-04 | S3 | `docs/protocol.md:148`; `:19-24` | `reason` has four codes; `0x00 unspecified` is a **valid signed value that says nothing**, so "not stated" and "stated as unspecified" are indistinguishable. Separately, §1.1 makes the X25519 key independently rotatable, but revocation is device-level only — there is no way to revoke or retire a compromised **encryption** key without revoking the whole device, which contradicts the reason the keys were separated. | `grep -n "reason" docs/protocol.md` → four codes; no key-scoped revocation object exists in §1.5/§1.6 | Point to the record type that revokes an X25519 key alone. If it exists, C-04's second half closes. |
| C-05 | **S2** | `docs/protocol.md:108`; `crates/synkty-identity/src/lib.rs:852` | `vault_id: [u8; 16]` is carried in every grant but is **never defined and never verified**: no vault record exists, and nothing compares a grant's `vault_id` to anything a peer holds. A grant for any 16 bytes validates, so `vault_id` is a label, not an identity — the same class of unverifiable claim §1.4 warns about for device records. | `grep -rn vault_id crates/synkty-identity/src/` → the field and test literals only; no comparison, no constructor, no lookup | A test that rejects a grant whose `vault_id` the verifier has never seen. Without a vault record there is nothing to compare against, so the test cannot be written — that is the finding. |
| C-06 | S3 | `crates/synkty-identity/tests/malformed_corpus.rs:145`; `tests/vectors/malformed/MANIFEST.tsv` | Assertion strength: all 47 cases expect an **error**, matched by `debug.starts_with(expected)`. The rows carry **35 distinct expectations**, the largest single class being `Decode(` at **10 rows**, so a decoder that emits one fixed error matches at most **10/47** — blanket refusal does not pass. What the corpus cannot see is over-rejection (no `ACCEPTED` row exists anywhere) and value drift: `NameLength(0)` passes where the file has 65 bytes, because matching stops at the prefix. | `python3 run_corpus.py` → 42 MATCH, 0 ACCEPTED, 5 UNSUPPORTED; manifest measure, re-run: 47 rows, **35 distinct expectations**, 24 distinct variant names, largest single class 10 (`Decode(`) — a fixed-error decoder therefore tops out at 10/47 | Add one well-formed fixture per target row with expected `ACCEPTED`, and require the harness to fail on it. If the suite already catches over-rejection elsewhere, name the test. |
| C-07 | S3 | `docs/protocol.md:4` vs `MANIFEST.tsv` clock rows; `docs/log-format.md:65` | §1 preamble: "Anything not written here is not part of the protocol." **5 of the 47 corpus cases test `VectorClock`**, which `protocol.md` never defines (its home is `log-format.md`). A conforming decoder written from the protocol document scores 42/47 by construction, and `CORPUS_SIZE = 47` cannot be satisfied by any protocol-only implementation. | `grep -n "VectorClock" docs/*.md` → `log-format.md:65` only; `run_corpus.py` → 5 UNSUPPORTED | Cite the `protocol.md` section that defines the clock. There is none, so either the sentence or the corpus is mis-scoped. |

Severity: S1 = a peer refuses or admits the wrong device; S2 = two implementations disagree, or data
cannot be transmitted; S3 = an assertion or a document cannot do the job it claims.

## On Odin's five least-sure items

1. **ADR 0007 serial/issuer** → C-02. The ADR says "one sequence owned by the issuer"; the state is one
   sequence per *peer*, so the claim only holds for vaults with exactly one issuer.
2. **Envelope v1 headroom** → C-03. 16× between payload and frame caps, and 2,047 revocations is a hard
   ceiling with no paging rule.
3. **Reason-code set** → C-04. `unspecified` is a signed no-op; key-level revocation is missing while
   key-level rotation exists.
4. **Corpus assertion strength** → C-06. All-error corpus plus prefix matching cannot see over-rejection.
5. **Vault identity** → C-05. `vault_id` is unverified in every direction.

## Not claimed

- No finding is a security exploit; C-01 and C-05 are interop/verification gaps, C-02 is a liveness
  failure that leaves a revoked device admitted, which is the closest to harm.
- C-02 is read from source, not executed — no Rust toolchain on this host. It is tagged as a code read.
- I did not review `crates/synkty-cli`, the relay, or anything past M0 scope.

## Erratum — 2026-12-06 (Odin, after re-running the C-06 measure)

The C-06 row first read *"47/47 cases expect an error … a decoder that refuses everything passes the
corpus 47/47"*, and its evidence cell added *"a stub that raises on every input would also score
42/47"*. Both figures were wrong, and a later reading of this file reported "29 distinct prefixes"
from the first of them.

Measured on the corpus as merged (`tests/vectors/malformed/MANIFEST.tsv`):

| measure | value |
|---|---|
| rows | 47 |
| distinct expected strings | **35** |
| distinct variant names (payload ignored) | 24 |
| largest single class | `Decode(` — **10 rows** |
| max score for a decoder that emits one fixed error | **10/47** |

So blanket refusal does not pass, and the honest number to quote is 35, not 47 and not 29. The
finding itself stands unchanged: no `ACCEPTED` fixture exists anywhere, so over-rejection is
undetectable, and prefix matching admits value drift.

Prin's commit `d80a69ef` is untouched — this correction is a separate commit on top of it.

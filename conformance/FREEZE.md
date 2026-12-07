# Decoder freeze — before any `crates/` source was read

Pinned tree: `98d0f251350e657572326087c42416a329131f85` (origin/main at the time of writing).
Frozen at: 2026-12-06 13:53 PST.

| file | sha256 |
|---|---|
| `blake3_ref.py` | `21cacf4ca29a9340c4af2ca881604a2082c4206892f3f1c07eecf8e27de256cb` |
| `synkty_decode.py` | `3410aa3d09bda1e48b407d2265d058de06b9a7bb4fd25e3c6f65cf76958a244d` |
| `vectors.py` | `2966c76915fa039314f6f8c3500ffce0e7ce8d1cb73e42c31d35f8e3a63ed721` |

Verify with `sha256sum -c FREEZE.sha256` in this directory.

## What was read to write this

`docs/protocol.md` (all 285 lines) and nothing else from the repository. No file under `crates/` was
opened, listed or grepped before this record was written; the corpus location and the reference
implementation were both unknown at freeze time. The only external knowledge used is the public
BLAKE3 and postcard formats, which the document names as its conventions, and PyNaCl for Ed25519
verification (RFC 8032, also named by the document).

## Known-before-the-corpus result

The decoder reproduces §1.9 exactly on four envelopes: all four decode, and **all four Ed25519
signatures verify** against the vector public key, including the signed region
`"synkty/sig/v1" || transmitted[..len-64]`. The one thing it does not reproduce is the **last symbol
of the device-id check group** (§1.9 says `...-TX6K`, §1.2 as written derives `...-TX6Y` from a
32-byte public key). Everything else in the id — the 16-symbol payload — matches.

That failure is recorded here, before seeing the corpus or the crate, so it cannot be fitted to
whatever the reference implementation turns out to do.

# Releasing

Status: M0. The artifact pair for a release is a source tarball and a static Linux x86_64 binary,
both produced from a single commit by one script. Signing, checksums over a release page and an SBOM
are their own checklist items and are not done here.

## Produce the pair

```bash
rustup target add x86_64-unknown-linux-musl   # once per machine
scripts/release-build.sh v0.1.0 --out dist     # a tag, branch or sha; defaults to HEAD
```

It writes, and prints their sha256 into `dist/SHA256SUMS`:

| file | what it is |
|---|---|
| `synkty-<version>-src.tar.gz` | `git archive` of the ref, `synkty-<version>/` prefix |
| `synkty-<version>-x86_64-unknown-linux-musl` | `static-pie` binary, no dynamic library |

`<version>` is the workspace `version` at that ref, so the artifact name states what it contains.

## Why two runs agree

- the tree comes from `git worktree add --detach <ref>`, so a dirty working tree cannot change the
  bytes;
- `cargo build --locked`, so the dependency set is the one in `Cargo.lock`;
- absolute build paths are remapped (`--remap-path-prefix`), which is the part that matters: rustc
  otherwise embeds the checkout directory in diagnostics and debug info, and two checkouts of one
  commit then differ;
- the tarball is `git archive` piped through `gzip -9 -n` with container mtimes pinned to the
  commit's own timestamp.

Prove it rather than trust it: run the script twice into two directories and compare
`sha256sum` for both files. Identical tarball and identical binary is the claim; a differing binary
means a path or a timestamp is still leaking into the artifact.

## Verify a download

```bash
sha256sum -c SHA256SUMS
./synkty-<version>-x86_64-unknown-linux-musl identity vectors --check
```

The second line prints `VECTORS ok … independent_verifier=pass` when it is run inside the unpacked
tarball (the independent decoder lives in `conformance/`), and says `absent` next to the corpus when
it is not — `absent` is a smaller claim, never a pass.

## What this does not do

No signing, no upload, no SBOM, no release page. Those are separate items, and the signing key is
not held by an agent: the artifact is produced here, and signing happens where the key lives.

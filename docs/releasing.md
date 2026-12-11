# Releasing

Status: M0. The release artifact for a commit is a source tarball, a static Linux x86_64 binary, a
`SHA256SUMS` file and a CycloneDX SBOM. The artifacts are **attested keyless**: there is no signing
key in this project, so there is no private key to leak, rotate or lose.

## Produce the pair locally

```bash
rustup target add x86_64-unknown-linux-musl   # once per machine
scripts/release-build.sh v0.1.0 --out dist     # a tag, branch or sha; defaults to HEAD
python3 scripts/sbom.py --epoch "$(git log -1 --format=%ct)" --out dist/sbom.cdx.json
```

`release-build.sh` writes, and prints into `dist/SHA256SUMS`:

| file | what it is |
|---|---|
| `synkty-<version>-src.tar.gz` | `git archive` of the ref, `synkty-<version>/` prefix |
| `synkty-<version>-x86_64-unknown-linux-musl` | `static-pie` binary, no dynamic library |
| `sbom.cdx.json` | CycloneDX 1.5, one component per `Cargo.lock` package |

`<version>` is the workspace `version` at that ref, so the artifact name states what it contains.

A local build is for looking at, not for publishing. The files a release page carries come from CI,
because only CI's identity is what an attestation is able to say produced them.

## What CI does on a `v*` tag

The release workflow builds the pair, then builds it a second time in the same run from a clean
worktree and **fails if any byte differs**; it writes `SHA256SUMS` and the SBOM, and attests every
file with `actions/attest-build-provenance`. Its permissions are `id-token: write`,
`attestations: write` and `contents: read` — nothing that can modify the repository.

An attestation is a signed statement, produced from a short-lived OIDC identity, that *this workflow,
in this repository, at this commit* produced *these bytes*. It needs no key material and it does not
expire on anyone's calendar.

## Verify a download

```bash
gh attestation verify synkty-<version>-x86_64-unknown-linux-musl --repo a8lefx-dev/synkty
sha256sum -c SHA256SUMS
```

The first command proves who built the file and from which commit; the second proves the file is the
one the release page lists. Do them in that order: a checksum downloaded beside the artifact says
nothing about either.

Then, inside the unpacked tarball:

```bash
./synkty-<version>-x86_64-unknown-linux-musl identity vectors --check
```

That prints `VECTORS ok … independent_verifier=pass` when the unpacked tree carries `conformance/`
(it does), and says `absent` next to the corpus when it does not — `absent` is a smaller claim, never
a pass.

## Why two runs agree

- the tree comes from `git worktree add --detach <ref>`, so a dirty working tree cannot change the
  bytes;
- `cargo build --locked`, so the dependency set is the one in `Cargo.lock`;
- absolute build paths are remapped (`--remap-path-prefix`), which is the part that matters: rustc
  otherwise embeds the checkout directory in diagnostics and debug info, and two checkouts of one
  commit then differ;
- the tarball is `git archive` piped through `gzip -9 -n` with container mtimes pinned to the
  commit's timestamp;
- the SBOM is sorted, and takes its timestamp from the commit rather than the wall clock.

Prove it rather than trust it: run the script twice into two directories and compare `sha256sum` for
every file. Identical bytes is the claim; a differing binary means a path or a timestamp is still
leaking into the artifact.

## Who can create a release tag

Tags matching `v*` are restricted by the repository's **`release tags`** ruleset (target `tag`,
enforcement `active`, `refs/tags/v*`): creation, update, deletion and non-fast-forward are all
restricted, so only the repository administrator can make or move one. Verified by probe on
Thu 2026-12-10: as `odin-synkty[bot]`, pushing `v0.0.0-probe` at the tip of `main` was refused —
`GH013 … Cannot create ref due to creations being restricted` — while the control tag
`probe-ok-20261210` was accepted in the same second and then deleted. An agent can therefore push
tags in general and cannot push a release tag in particular, which is the distinction the rule is
for.

## Signing keys, present and future

There is no minisign key and no long-lived signing credential anywhere in the release path. If a
second, offline signature is ever wanted — for an air-gapped verifier, or because some downstream
tool insists on one — a minisign manifest can be added *beside* the attestation later: it would sign
the same `SHA256SUMS`, so nothing about the artifact format, the file names or the verification order
changes. Adding one is a decision for the operator who will hold it, and it must never become a
requirement for verifying a download.

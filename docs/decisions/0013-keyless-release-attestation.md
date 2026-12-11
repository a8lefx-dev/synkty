# 0013 — Releases are attested with build provenance, not signed with an offline key

- **Status:** accepted
- **Date:** 2026-12-10
- **Supersedes:** none
- **Touches:** `docs/v1-contract.md` (the release-mechanics clause), `docs/releasing.md`,
  `docs/packaging.md`, `docs/plan.md` §6, `docs/checklists/0.1.0.md` items `0.1.0-30` and
  `0.1.0-31`, and the release workflow

## Context

The v1 contract requires "offline-held minisign release keys with a replacement drill" and signed
release manifests. No such key exists, and the sentence was written when the assumption behind it —
that a small project would have a key holder, a spare holder and a rotation drill — was untested.
Two facts make that assumption expensive here:

1. There is one person. An offline key means custody, a backup location, a documented rotation and a
   drill that is run before it is needed, all owned by the same person who also reviews the code.
2. The property a release signature is asked for is not "someone signed this" but "these bytes came
   from this tree". A detached signature over a checksum proves the first and assumes the second.

Build provenance proves the second directly. The release workflow, running at a tag, receives a
short-lived OIDC identity from the platform, builds the artifacts, and signs a statement binding the
artifact digests to the workflow, repository and commit. There is no key to hold, lose, share or
rotate.

The honest asymmetry: a detached signature can be verified with no network and no service, forever,
by anyone who has the public key. An attestation depends on the issuer — here, the platform that
hosts the repository — for as long as the provenance claim is to be checkable. That cost is real and
is the main thing this ADR accepts.

## Decision

1. **Release artifacts are attested, not signed with a project key.** The release workflow builds the
   source tarball, the static Linux binary and the SBOM, writes `SHA256SUMS`, and attests every one of
   them with build provenance (`actions/attest-build-provenance`). Its permissions are exactly
   `id-token: write`, `attestations: write` and `contents: read`.
2. **Verification is two steps, in this order:** `gh attestation verify <file> --repo <owner>/<repo>`,
   then `sha256sum -c SHA256SUMS`. The first names the builder and the commit; the second proves the
   file is the one listed. Neither alone is the claim.
3. **No long-lived release signing key exists in this project.** None is stored, none is given to CI,
   and an agent never receives one.
4. **The tag is as load-bearing as the attestation.** `v*` tags are restricted by the `release tags`
   ruleset to the repository administrator, so a commit can only be attested as a release if the owner
   made the tag. Proven by probe on 2026-12-10: an agent pushed `v0.0.0-probe` and was refused
   (`GH013 … creations are restricted`), while a control tag of the same shape was accepted and then
   deleted.
5. **The contract clause changes to match, on acceptance of this ADR:** "offline-held minisign release
   keys with a replacement drill" becomes attestation of every released file, with the same replacement
   drill applied to the workflow identity that issues it rather than to a key.
6. **A detached signature may be added later, and only additively.** A minisign manifest over the same
   `SHA256SUMS` can sit beside the attestation for an air-gapped verifier. It never becomes a
   requirement for verifying a download, and it never changes an artifact name.

## Consequences

It buys: no key custody, no spare holder, no rotation ceremony; provenance that names the commit and
the workflow rather than "whoever held the key"; nothing to leak in a chat, a log or a backup; and a
revocation path that is a change to one file in the repository.

It costs: verification of the provenance half needs network access and the `gh` CLI, so it is not an
offline check; the claim depends on the platform continuing to serve attestations; and an air-gapped
verifier has only the checksum half unless someone exports a bundle. If attestations ever disappear,
the artifacts remain verifiable by checksum and reproducible build, but the provenance sentence on the
release page is no longer checkable and must be withdrawn rather than left standing.

It makes harder: moving off the hosting platform without re-establishing provenance, and any future
requirement from a downstream consumer that insists on detached signatures — which is why point 6
exists rather than a flat "no signatures".

It does not buy: proof that a human reviewed the bytes. That remains the protected branch, the PR
rule and the owner's review, and this ADR does not move it.

## Enforcement

- The workflow's `permissions:` block is the ceiling: read the repository, mint an identity, write
  attestations. A future edit that adds `contents: write` there is the change to notice.
- **Every action the release job runs is pinned to a full 40-character commit**, with the release it
  came from in a trailing comment: `actions/checkout` → `11d5960a…` (v4.4.0),
  `dtolnay/rust-toolchain` → `e3de266d…` (the `stable` branch, which has no semver ref),
  `actions/attest-build-provenance` → `e8998f94…` (v2.4.0), `actions/upload-artifact` → `ea165f8d…`
  (v4.6.2). A moved tag, or a rewritten release in an action's own repository, therefore cannot change
  what runs on this project's tag. Updating a pin is a visible diff in this repository.
- **The release job refuses to build unless the tagged commit is an ancestor of `origin/main`.** It
  checks out with `fetch-depth: 0`, peels the tag to its commit (`git rev-parse "${GITHUB_REF}^{commit}"`,
  because `GITHUB_SHA` is the tag object for an annotated tag), and then runs
  `git merge-base --is-ancestor "$commit" origin/main`. A tag pushed to a side branch cannot carry the
  same provenance claim as a release cut from main.
- The toolchain action is pinned, but it installs the `stable` channel, which moves with upstream. Two
  machines therefore agree on the *build script* before they agree on the compiler; byte-identical
  artifacts across machines also need a dated channel (`toolchain: <version>`), and choosing one is a
  decision rather than an oversight.
- The `release tags` ruleset is what makes the attestation mean "a release": if agent identities can
  create `v*` tags, provenance will happily attest a commit nobody approved.
- The reproducibility gate fails the run when two builds in it differ by one byte, which is what keeps
  "attested bytes" and "reproducible bytes" the same claim rather than two claims.
- `docs/releasing.md` names the verification order; `0.1.0-30` and `-31` cannot be ticked without the
  attestation command and its output in the PR that ticks them.
- What breaks first if weakened: the tag ruleset. Everything else still works and stops meaning
  anything.

## Alternatives considered

- **Minisign with an offline key (the current contract).** Rejected: custody and rotation land on one
  person, and it proves possession of a key rather than the origin of the bytes.
- **Both, now.** Deferred, not rejected: a key to manage buys nothing today, and point 6 keeps the
  path open at no cost to the artifact format.
- **Checksums only.** Rejected: a checksum shipped beside its own artifact is a statement about
  itself; it needs a trusted channel — which is exactly what the attestation provides.
- **Sigstore/cosign with a personal identity.** Rejected: it binds releases to an individual's OIDC
  identity rather than to the repository's workflow, which is the identity a reader can check.

## Verification of this decision

Once the release workflow is on `main`, the first tagged release is the test: `gh attestation verify`
passing for every released file, the two-build comparison green in the same run, and the tag created by
the owner's account rather than by an agent. Until that run exists, this ADR is proposed.

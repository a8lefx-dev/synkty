# Decisions

One file per decision that someone could reasonably have made differently, and that a future
reader would otherwise have to guess at. The code says what; this directory says why, and what it
would cost to reverse.

## Format

`NNNN-slug.md`, numbered in the order decisions are accepted, never reused.

```markdown
# NNNN — one line, in the imperative or as a statement

- **Status:** proposed | accepted | superseded by NNNN | rejected
- **Date:** YYYY-MM-DD
- **Supersedes:** none | NNNN
- **Touches:** files or contracts this decision binds

## Context
What forced a decision. Facts, not preference.

## Decision
The rule, stated so that a reviewer can tell whether a change obeys it.

## Consequences
What it buys, what it costs, what it makes harder. Both columns, honestly.

## Enforcement
How the decision is actually held — a check, a protected branch, a template — and what breaks
first if that mechanism is weakened. A decision enforced only by memory is a decision that will be
reversed by accident.

## Alternatives considered
Each with the reason it lost. This is the part that stops the same debate from returning.
```

## Rules

- An ADR is accepted by the owner, not by an agent. An agent may draft one.
- A normative change to `docs/protocol.md`, `docs/log-format.md`, `docs/v1-contract.md` or anything
  a later release would have to migrate **requires** an ADR in the same pull request.
- Superseding is explicit: the old file gains `Status: superseded by NNNN` and is never deleted, so
  a reader following an old link learns what replaced it instead of finding a 404.

## Index

| # | decision | status | date |
|---|---|---|---|
| [0001](0001-plan-before-action.md) | A plan approved before the first edit | accepted | 2026-11-29 |
| [0002](0002-signed-envelope.md) | One `Signed<T>` envelope for every signed object | accepted | 2026-12-05 |
| [0003](0003-key-epochs.md) | The record carries a separate X25519 key and an epoch | accepted | 2026-12-05 |
| [0004](0004-canonical-paths.md) | A path that is not canonical is refused, not repaired | accepted | 2026-12-06 |
| [0005](0005-sorted-vector-clocks.md) | A vector clock is refused, not sorted | accepted | 2026-12-06 |
| [0006](0006-secrets-never-formatted.md) | A secret is never formatted | accepted | 2026-12-06 |
| [0007](0007-revocation-records.md) | A revocation is a signed record per target, beside the snapshot | accepted | 2026-12-05 |
| [0009](0009-device-id-check-bits.md) | The device-id check group is the low 20 bits | proposed | 2026-12-07 |
| [0010](0010-membership-epoch.md) | Membership is per (vault, device) at an epoch; a same-epoch fork is refused | proposed | 2026-12-07 |
| [0011](0011-vault-key-wrapping.md) | The vault key is wrapped per member, at the membership epoch, under an ephemeral X25519 secret | proposed | 2026-12-08 |
| [0012](0012-offline-owner-recovery.md) | Recovery returns the vault key and nothing else, from words kept offline | proposed | 2026-12-07 |
| [0013](0013-keyless-release-attestation.md) | Releases are attested with build provenance, not signed with an offline key | accepted | 2026-12-10 |
| [0014](0014-keeping-storage-decisions.md) | 0.2 Keeping: the nine storage and log decisions that gate the build | accepted | 2026-12-12 |

# Checklists

One file per release train. `0.1.0.md` is the live one; new trains get a new file, never a
rewritten history.

## Why a file and not GitHub issues

An issue can be ticked in a browser, but nothing in this repo can read it back: no agent here
holds a GitHub token, so a ticked issue is invisible to the next session and to CI. A file in
`docs/checklists/` is diffable, reviewable, greppable by the agent doing the work, and it
travels with the tag it describes.

Issues and PRs stay what they are good at: a PR is the evidence carrier, an issue is the
human thread. The checklist is the source of truth both of them point at.

## The rule that makes a checklist worth anything

**A box flips to `[x]` only in a pull request whose description pastes the evidence** — the
command and its output, or the file and the line. No evidence, no tick. A tick merged without
evidence is a bug in this document, and the next reader will believe it.

Status is also never "done" because code exists. Code that has not been run on the exact
commit being merged is `[ ]`.

## Status legend

- `[ ]` open — not started, or started and unproven
- `[~]` in review — a PR is open and carries the evidence
- `[x]` done — evidence merged to `main`
- `[!]` blocked — waiting on a decision or a GO, named in the item
- `[–]` dropped — removed by a dated decision, with the reason in `docs/plan-log.md`

## Adding an item

Id is `<train>-<n>` (`0.1.0-14`). One sentence of what, one of *evidence* — the exact thing a
reviewer should demand. Items are never renumbered: a dropped item keeps its number so old
PRs still make sense.

## Files

- `0.1.0.md` — Welcoming: identity, pairing, membership, wrapping, recovery, vectors

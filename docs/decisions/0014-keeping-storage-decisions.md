# 0014 — 0.2 Keeping: the storage and log decisions that gate the build

- **Status:** accepted
- **Date:** 2026-12-12
- **Supersedes:** none
- **Touches:** `docs/plan.md` §0.2 (the founder-decision list), `docs/log-format.md` §13 (the blocking
  open items), `docs/checklists/0.2.0.md` (every item that waits on one of these), and the storage
  sentences of `docs/v1-contract.md`, which are quoted here and not changed

## Context

0.1 wrote no vault bytes: identity, pairing, membership and the access decision all exist, and none of
them touch user content. 0.2 is where a file is appended, fsynced, replaced and replayed, so it is the
first train whose mistakes are measured in lost work rather than a red check.

`docs/plan.md` §0.2 names six founder decisions that must be answered before agents build, and says
plainly that a late on-disk-layout change blocks everything downstream. `docs/log-format.md` is a
normative **draft** whose three remaining blocking items (OPEN-1…OPEN-3) freeze at 0.2.0 together with
their vectors. Nine decisions, then, not six — the draft's own open items are the other three, and each
already carries a proposed answer written when the draft was.

Each is stated as a question, the options, a recommendation with its reason, the checklist item it
blocks, and what changing it later costs. They were accepted together on 2026-12-12, so each
recommendation below is the decision, and a later change to one is a new ADR that supersedes it.

## D1 — Where a vault's own bytes live

**Question.** Does a vault keep its store inside the folder the user thinks of as the vault, or beside it?

**Options.** (A) `<vault>/.synkty/` holding `objects/` (content-addressed blobs), `log/` (segments),
`checkpoints/`, `trash/`, `status.json`, `daemon.lock`; the working tree **is** the vault. (B) a sibling
`<vault>.synkty/` outside the vault root.

**Recommendation: A.** The README promise this project keeps repeating is that a vault is a folder: you
can copy it, move it, back it up with one command, and nothing about it lives in a path you have to
remember. B breaks that in the one way a user notices late — a vault copied without its sibling is a
vault missing its history. A also makes the reserved name explicit: `.synkty` becomes a path the
protocol refuses to sync, which is one rule in `path.rs` and one test, and a directory that already
contains a foreign `.synkty` is refused rather than adopted.

**Blocks:** `0.2.0-01`, and through it every storage item. **Cost if changed later:** total. Every path
in the log, the backup bundle and (from 0.3) the manifest keys off it; this is the decision the plan
calls the blocker.

## D2 — Retention and vacuum defaults

**Question.** Does 0.2 remove anything by itself?

**Recommendation: nothing, and the contract already says so.** It requires that every accepted content
version is retained, that full logs and history are retained by default, that explicit vacuum may remove
only unreferenced historical blobs and trash older than 30 days **after a verified external backup**, and
that 1.0 never prunes the signed log. So 0.2 ships `vacuum --dry-run` (a report) and no automatic path;
`--apply` is a separate item in a later train, gated on the backup verifier existing. The only thing this
decision adds to the contract is that 0.2 does not even ship the apply half.

**Blocks:** `0.2.0-19`. **Cost if changed later:** low — a vacuum that does not run is easy to add; a
vacuum that ran too early is not recoverable.

## D3 — Manifest and block limits

**Question.** What numbers does the scanner get built to, and which of them are frozen now?

**Recommendation.** Freeze the **manifest entry cap at 100,000** now, because the scanner, the status
JSON and the envelope measurement all shape themselves around it and 0.3's gate already names that
figure. Leave **block size** to 0.3's spec freeze: block sizing is listed in the plan's 0.3 planning
line, no block format exists yet, and freezing a number now would create a vector obligation with
nothing to vector. If a number is wanted early, 4 MiB fixed is the proposal.

**Blocks:** `0.2.0-11`, `0.2.0-27`. **Cost if changed later:** the entry cap is cheap to raise and
expensive to lower; block size is cheap until the first vector exists.

## D4 — The save-burst boundary

**Question.** How close together must two writes be to become one log entry, and when is the burst
flushed?

**Recommendation.** Coalesce writes that arrive within **300 ms** of the last one, flush on **1 s of
idle**, and flush on daemon stop. The 300 ms figure is the exit criterion's own ("a 300 ms edit burst
emits one entry"), so this decision is really about the flush triggers; without them a burst at the
boundary either never settles or settles on the wrong side of a crash.

**Blocks:** `0.2.0-12`, `0.2.0-14`. **Cost if changed later:** low for the window, medium for the flush
triggers — they are the difference between an editor writing a file twice and a user losing the second
half of a save.

## D5 — Daemon lock and safe mode

**Question.** How does a second process know a vault is in use, and what may it do when it cannot be sure?

**Recommendation.** `daemon.lock` holds flock + pid + boot id; a lock whose pid is gone **or** whose boot
id differs is reported as stale and left on disk until an explicit `daemon unlock` names it — automatic
clearing is how two daemons end up on one vault. Recovery (`recovery open`) refuses while a live lock
exists, which is already in `docs/protocol.md`. Safe mode is a read-only open: it reads and verifies,
never repairs, never truncates, and every mutating verb refuses with a named error.

**Blocks:** `0.2.0-20`. **Cost if changed later:** the lock file format is cheap; the behaviours around
stale locks are what people reach for at 2 a.m. with a vault that will not open.

## D6 — Backup compatibility and recovery precedence

**Question.** What does a bundle promise, and which source wins when two disagree?

**Recommendation.** A bundle carries a schema version, the policy, the manifest, the required history and
the wrapped keys; a bundle whose version this binary does not know is **refused by name**, never
half-read. In 0.2 the precedence is **verified CAS first, then the external backup** — peer restore does
not exist until 0.3, and the contract's own sentence lists CAS, peer, backup in that order, so 0.2
implements the two it can and states the third as absent.

**Blocks:** `0.2.0-22`, `0.2.0-24`. **Cost if changed later:** a bundle format change breaks every
bundle a user already made; precedence is cheap until the first conflict is resolved the wrong way.

## D7 — OPEN-1: the kind numbering

**Question.** `docs/log-format.md` §3 is the only place the kind numbers exist. Adopt it as written?

**Recommendation: yes, adopt §3 as written**, before the first entry vector is frozen. The numbers in
§3 continue the envelope's existing kinds (`0x01`…`0x06`), so an entry kind colliding with a record kind
is a decoder bug that the same table prevents.

**Blocks:** `0.2.0-26`. **Cost if changed later:** every frozen entry vector.

## D8 — OPEN-2: what the checkpoint leaf covers, and odd node counts

**Question.** Does the Merkle leaf hash the entry including its signature, and how is an odd number of
nodes handled?

**Recommendation: the leaf covers the entry including its signature; an odd trailing node is promoted
unchanged to the next level.** The signature is part of the bytes a reader receives, and a tree that
excludes it attests to content the log does not actually store. Promotion is the only odd-count rule
that needs no padding node and therefore no second encoder.

**Blocks:** `0.2.0-05`, `0.2.0-26`. **Cost if changed later:** every checkpoint vector and every root a
peer has already signed.

## D9 — OPEN-3: missing predecessors

**Question.** How many out-of-order predecessors are buffered per chain, and what happens past the limit?

**Recommendation: 1,024 per chain, then refuse the peer by name** (evicting the oldest with a named
error, not silently). The buffer exists so ordinary reordering converges; a peer more than 1,024 entries
behind is not reordering, it is replaying, and the honest response is a refusal a human can read.

**Blocks:** `0.2.0-26`. **Cost if changed later:** cheap to raise, and the refusal is already the shape
this codebase uses everywhere.

## What accepting this does

- Unblocks `0.2.0-01` and the storage items behind it, `0.2.0-05`, `-11`, `-12`, `-14`, `-18`, `-19`,
  `-20`, `-22`, `-24` and `-25` — that is the whole build.
- Turns `docs/log-format.md` from draft-with-open-items into a spec that can freeze with its vectors at
  0.2.0, which is the condition the file states for itself.

## What this does not decide

- Anything in 0.3: transport trust anchors, manifest wire format, conflict naming, receive
  authorization, resource envelope. Those are named in the plan's 0.3 list and stay there.
- The 0.2.0 release act. The version bump, tag and publication remain the founder's clicks, as 0.1.0
  did.
- Any change to `docs/protocol.md`. Nothing here touches identity, pairing, wrapping or recovery.

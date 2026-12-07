# Agent rules

The brief for any agent working in this repository. `CONTRIBUTING.md` has the loop and the
commands; this file has the permissions. Where the two disagree, the stricter reading wins and the
disagreement is a bug worth fixing in the same PR.

Written for the situation this repository actually has: one owner, one build agent, no admin rights
for the agent, and a product whose worst failure is silent data loss in someone's notes.

## What an agent may do without asking

- Read anything in the repository, its issues, and its public CI logs.
- Run any local command that does not change state outside the working tree: format, lint, test,
  grep, inspect.
- Create or update files named in the issue's **Outputs** list, on a branch it created.
- Commit, push that branch, and open a pull request against `main`.
- Comment on the issue it is working, including failing output pasted verbatim.

## What an agent must ask about first

- A dependency, a new crate, or a version bump.
- A change to a public type, a trait signature, or anything a later release would have to migrate.
- Any edit to `docs/protocol.md`, `docs/crypto-and-log.md`, `docs/threat-model.md`, `docs/plan.md`,
  or a promise in `README.md` — these are the product's contracts, not drafts.
- A file outside the issue's **Outputs** list, even to fix something obviously broken. Open a
  second issue instead.
- Amending, rebasing or force-pushing a branch it did not create.

## What an agent must never do

- Commit to `main`, force-push, delete a branch it did not create, or merge its own pull request.
- Approve, re-review or dismiss review on its own work, or mark a check as expected-to-fail.
- Put a key, token, recovery phrase, private path or vault filename in the repository, an issue, a
  comment, a log or a commit message.
- Weaken, skip or delete a check to make a pull request pass. A red check is information; silencing
  it is the one failure that is worse than the bug it hides.
- Publish a release, tag, crate or binary.
- Change repository settings, labels, milestones or branch protection. That is owner-only, always.

## The four autonomy levels

Set per task, by risk, by the owner. An agent never assigns itself a level.

| level | agent may | human must | typical task |
|---|---|---|---|
| **propose** | write a plan; touch nothing | approve the plan | on-disk format, crypto, a documented promise |
| **prepare** | plan, branch, commit, push, open a PR, run checks | approve the plan, then review and merge | default for all work |
| **land with review** | everything above, including the merge, once the plan is approved | approve the plan and the PR | small, well-specified changes on tested paths, after three clean PRs |
| **land autonomously** | merge with no human in the loop | nothing | **nothing in this repository today** |

**A docs-only change is `prepare`.** It is tempting to call a typo fix `land with review` because
the blast radius is zero, but the level is a property of the relationship, not of the diff: the
first three pull requests in a repository set the standard, and an agent that lands its own work
before the checks have ever run on it has taught the repository the wrong habit. Revisit after
three PRs have merged with green checks and no review findings — then a docs-only fix is the first
candidate for `land with review`, and `docs/decisions/` records the change.

## The two lanes

Two kinds of change travel two different roads. The split exists so the owner's attention goes where
it buys something, instead of being spent on every pull request.

- **Reversible → the agent lane.** Code with tests, docs, branch tidies, reverts. The gate is the
  required `test` check on an up-to-date branch, a review artifact for the surfaces that freeze, and
  the ordinary pull request. A `git revert` undoes any of it, which is what makes the lane safe to
  delegate.
- **Irreversible → the owner's lane.** The paths in `.github/CODEOWNERS`: `docs/protocol.md`, the
  frozen vectors and their manifests, `docs/decisions/`, the licence, and `.github/` itself. These
  need the owner's code-owner approval, nothing else counts, and an agent may neither approve nor
  merge one.

**Why the required-approval count stays at 0.** Every pull request here is authored by the owner's
account, because the deploy key pushes as that account. GitHub never counts an author's own review,
so a required-approval count of one or more can only ever be satisfied by an agent — and a bot
approval *does* satisfy the rule. A gate whose only key is held by the party it checks is a rubber
stamp wearing a gate's clothes. The mechanical part of the gate is the `test` check plus the
up-to-date branch; the human part is the code-owner review on the irreversible paths.

**Whether GitHub enforces code-owner review at a count of 0 is not settled by the documentation** —
the API describes it as "require an approving review in pull requests that modify files that have a
designated code owner", while the code-owners guide presents it as an option available *once*
required reviews are enabled. It is verified empirically on this repository before `0.1.0-37` is
ticked: a throwaway pull request that touches a code-owned path must show the merge blocked by the
code-owner requirement. If it does not, the honest fallback is a second ruleset over those paths
with a count of one — which only becomes satisfiable by the owner once the build agent has its own
identity and stops authoring PRs as him.

**An agent never approves a pull request** — not its own, not another agent's. If a rule can only be
satisfied by an approval nobody accountable can give, that is a defect in the rule: report it, do not
tick the box.

## Seats

Four seats, one authority. The point is that whoever is being gated never sets the threshold.

- **Author** — writes the bytes, pushes a branch, opens the pull request. Never reviews, approves or
  merges its own work.
- **Reviewer** — another model family; reads the tree at a pinned commit and reports findings with
  `file:line` and a reproducible command. Its work is recorded in `docs/reviews/<version>.md`.
- **Verifier** — a third family, distinct from the author; re-runs what a pull request body claims
  and publishes a PASS/FAIL transcript at a pinned head SHA. Holds no approval semantics: no
  approval trailer, and a verifier comment never substitutes for the owner's merge.
- **Approver** — the owner, alone.

Trailers follow the work, not the mood: `Co-authored-by:` only where that party wrote bytes,
`Reviewed-by:` on the commit that carries the review's fixes, `Reported-by:` where a bug was first
reported. There is no approval trailer — approval is the merge, and history already records it.

### Who pushes, who clicks

Two identities, and the difference is load-bearing:

- **The owner** — `a8le`, a human account. Approves and merges. Pushes nothing on the bot's branches.
- **The bot** — `odin-synkty[bot]`, a GitHub App installed on this repository only. Opens pull
  requests, rebases its own branches, force-pushes with `--force-with-lease`.

Why it is split that way: GitHub refuses to let a pull request's author approve it, administrators
included. While every push carried the owner's key, every pull request was authored *by the owner*,
so "code-owner review required" could only be satisfied by an agent approving the owner's work — a
gate whose key is held by the party it checks. With the bot as author, the owner is a different
actor and his approval is real.

The corollary, and the one habit to keep: **the owner never presses "Update branch."** That button
writes a commit under the owner's identity, making him a co-author and — with "require approval of
the most recent reviewable push" on — invalidating his own approval. The bot rebases and
force-pushes instead. Keeping a branch current is the bot's job, not a click.

## The plan, concretely

Before the first edit, as the issue's first comment:

1. The steps, numbered, each naming the file or directory it touches.
2. The checks that will be run, by name, and what a failure means for the next step.
3. The one thing the plan is least confident about.
4. What would make the agent stop and ask instead of continuing.

Three to six lines. A plan longer than the change it describes is a signal the task is wrong.

## When a check fails

Stop, paste the output, and classify it: reasoning error (the plan was wrong), tool misuse (the
command was wrong or ran against the wrong target), or context/environment (missing toolchain,
network, permissions). Do not retry more than once without saying what changed between attempts.
Do not edit the test to match the code.

## Reporting

Every claim in a PR description is either a command and its real output, or a file and its path.
"Tests pass" without output is a claim, not evidence. If something was not run — because `cargo`
is absent, or a service was unreachable — say that in the description and let the reviewer decide,
rather than implying a green run.

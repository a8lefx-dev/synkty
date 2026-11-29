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

# 0001 — A plan approved before the first edit

- **Status:** accepted
- **Date:** 2026-11-29
- **Supersedes:** none
- **Touches:** `CONTRIBUTING.md`, `.github/ISSUE_TEMPLATE/agent-task.yml`

## Context

Work on this repository is prepared by an agent and merged by a human, and the agent is fast enough
to produce a complete, plausible pull request for the wrong problem before anyone notices. The
expensive failure is not a wrong line of code — checks catch most of those. It is a correct
implementation of a misread requirement, discovered after review, with a branch that now looks
finished and a reviewer who is anchored on it.

The cheap part of the work is typing. The scarce part is the maintainer's judgement, and it is
cheapest *before* there is anything to be attached to.

## Decision

An agent states a plan as the issue's first comment before it edits a file, and a human writes
`approved` on that plan. The plan names: the steps, the files it will touch, the checks it will run,
and what it does when a check fails. The issue that carries the plan states success criteria that a
reviewer can execute.

No plan comment, no branch. No `approved`, no push. The plan is not a design document and should
not become one: ten lines that a human can disagree with is the target.

## Consequences

What this buys:

- The misread requirement is caught while it is still a paragraph, not a branch.
- The agent's understanding is inspectable evidence. When it is wrong, the failure can be
  classified as a reasoning error rather than discovered as a mystery.
- The issue becomes the record of intent. A year later, the reason survives the code.

What it costs:

- Overhead on changes that are obviously right. A one-line docs fix still needs a plan line and an
  `approved`. This is deliberate: the rule has to hold for the trivial case or it does not hold.
- A human in the loop before work starts, which means an agent can be idle waiting. Accepted;
  idle is cheaper than a wrong branch.
- The plan can be wrong in the same way the implementation would have been. Its value is that
  disagreeing with a plan is minutes of work, and disagreeing with a branch is not.

## Enforcement

Three mechanisms, in order of strength:

1. `main` is protected: PR-only, at least one approval, `ci` required, no force-push, no bypass.
2. The issue template requires inputs, outputs, executable success criteria, autonomy level, risk
   and rollback, so an issue that cannot state them is visibly unfinished.
3. The plan comment precedes the first commit. Where it matters, this is checkable from timestamps
   on the issue and the branch.

Anything not enforced by (1) is a convention, and conventions decay. If a future change weakens
branch protection, this decision is void in practice even though the file still says accepted.

## Alternatives considered

- **Trust-by-default, review the diff.** Rejected: review is where anchoring is strongest and where
  reversing course is most expensive.
- **Gate only on checks.** Rejected: green checks prove the code does what it says, not that it was
  the right thing to build. No test suite can see a misread requirement.
- **A full design document per change.** Rejected: it moves the cost to the wrong place and turns
  every small change into a writing task, which in practice means it gets skipped.
- **Plan only for high-risk work.** Rejected: the riskiest misreads have looked low-risk from
  inside the task. The rule is cheap enough to apply to everything or it is not a rule.

# Contributing

synkty is pre-alpha. The plan, the protocol spec and CI exist; the first code lands at 0.1.0 and
crates are named `synkty-*`; the pre-rename `fald` name survives only in historical review documents. This file is how work enters the
repository — for people and for agents. Agents are first-class contributors here, which is exactly
why the rules are written down instead of assumed.

## The loop

Every change, no exceptions:

1. **Issue.** One objective per issue. The issue states intent, inputs, outputs and success
   criteria *before* any code exists. If it cannot say what "done" looks like in a command or a
   byte comparison, it is not ready to be worked on.
2. **Plan.** The agent posts a structured plan as the issue's first comment: steps, the files it
   will touch, the checks it will run, and what it will do when a check fails. No file is edited
   before this comment exists.
3. **Approval.** A human writes `approved` on the plan and names the autonomy level. Silence is
   not approval.
4. **Branch.** `d<N>/<slug>` off `main`. Never work on `main`, never force-push.
5. **Pull request.** One objective per PR. The body carries the plan link, the checks run, and
   their output pasted verbatim. Agent-authored PRs carry the `agent-authored` label; issues an agent may pick up carry `agent-ready`.
6. **Checks.** `ci` must be green: `cargo fmt --all -- --check`, `cargo clippy --workspace
   --all-targets -- -D warnings`, `cargo test --workspace`.
7. **Review.** Human review is required. `main` is protected: PR-only, at least one approval,
   required status check, no force-push, no bypass.
8. **Merge.** The human merges. An agent never merges to `main`, and never re-approves its own
   work.

A failure at step 6 or 7 is recorded on the issue with its class — reasoning error, tool misuse,
or context/environment — because the classification is what makes the next attempt better.

## Autonomy levels

Autonomy is assigned per task by risk, not by convenience.

| level | the agent may | needs | used for |
|---|---|---|---|
| **propose** | write a plan, touch nothing | plan approval | anything touching on-disk format, crypto, or a documented promise |
| **prepare** | branch, commit, open a PR, run checks | review to merge | the default for feature work |
| **land with review** | everything up to and including the merge, once approved | an approval on the plan and on the PR | small, well-specified changes on already-tested paths |
| **land autonomously** | merge without a human in the loop | — | **nothing in this repository today** |

The highest level in use is *prepare*. If you believe a task needs more, say so in the issue and
wait; do not assume it.

## The agent brief

The permissions live in [`docs/agent-rules.md`](docs/agent-rules.md): what an agent may do unasked,
what it must ask about, and what it must never do. Read it before your first issue. The three that
matter most:

- a failing check means stop and report — never "fix forward" by weakening the check;
- a file outside the issue's **Outputs** is a second issue, not a detour;
- an agent never merges its own work, and never marks it reviewed.

## Commits and PRs

Conventional commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`), imperative subject,
body that says *why* when it is not obvious. One logical change per commit; a PR that needs
"and also" is two PRs.

## Decisions

Anything that changes a promise in `README.md` or `docs/plan.md`, or chooses between two defensible
designs, gets a record in `docs/decisions/NNNN-slug.md` — context, decision, consequences,
alternatives — in the same PR that makes the change. `docs/decisions/0001-plan-before-action.md`
is the first one and sets the form.

## Local checks

```
cargo fmt --check
cargo clippy -- -D warnings
cargo test --workspace
```

CI runs the wider forms of the same three (`cargo fmt --all -- --check`,
`cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`), so passing CI
implies these. The toolchain is pinned by `rust-toolchain.toml`.

If `cargo` is missing on your host, say so in the issue and in the PR body, and treat CI as the only
run rather than implying a local one. A green CI run is not a substitute for a run you have seen —
it is what you have until the toolchain exists.

## Security

The threat model is `docs/threat-model.md`. Report a vulnerability privately to the maintainer, not
in a public issue. Nothing that identifies a person, a device or a vault belongs in this repository
or in an issue thread.

## Licence and sign-off

Code is AGPL-3.0-or-later (`LICENSE`). The prose in this repository is CC BY 4.0 (`LICENSE-docs`):
you may quote, translate and reuse the docs with attribution, which is deliberately looser than the
code licence so that the reasoning can travel. The name and logo are not licensed. Contributions are
accepted under the Developer Certificate of Origin: sign off each commit (`git commit -s`). There is
no CLA.

## Why the shape is like this

This project is also a worked example of running an agent inside the SDLC: the same rules that keep
an agent from damaging a notes app are the ones that make an agent's work reviewable at all. The
rules above are the mechanism, not the ceremony: an issue that states executable success criteria, a
plan a human approved before the first edit, checks that gate the merge, and a record of what the
agent got wrong — kept in `docs/decisions/` — so the next attempt does not repeat it. Everything else
in this file exists to make those four things true.

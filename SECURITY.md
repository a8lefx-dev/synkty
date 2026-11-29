# Security Policy

synkty is pre-alpha: no releases, no binaries, no deployed service. There is no
supported-version table because there are no versions. The only version that
matters is `main`.

## In scope

Anything that breaks a promise in README.md:

- a peer or relay that can read note content, file names or paths it was not granted;
- a write that cannot be attributed, or an attribution that can be forged or replayed;
- a device id or grant that reveals more than it should, or a grant used outside its
  scope or after its expiry;
- a conflict or crash that silently loses a write, or a backup that cannot be restored;
- a panic or memory-safety bug reachable from a malformed peer message.

`docs/threat-model.md` is the authority on scope; where this file and that one disagree,
that one wins.

## Not a vulnerability

- Knowing a device id. Device ids are public by design — printed, spoken, pasted.
- Seeing file names in a vault you were granted access to. Membership grants read.
- Losing your own device key, or a disk that fails without a backup. No recovery means
  no recovery; that is the design, not a bug.
- A relay operator learning device ids, byte counts and timings. That is what a relay sees.
- Anything that requires the attacker to already control your machine or unlocked vault.

## Reporting

Use **private vulnerability reporting** on this repository (Security → Report a
vulnerability). Please do not open a public issue.

Include: what you did, what you expected, what happened, and the shortest input that
reproduces it. A proof of concept against a throwaway vault is ideal.

## What to expect

- acknowledgement within 7 days;
- an assessment within 30 days, or an explanation of why it needs longer;
- credit in the fix or advisory unless you prefer otherwise;
- no bounty — this is an unfunded pre-alpha project, so please don't spend more than
  you can afford.

## Disclosure

Give us 90 days before public disclosure, or until a fix ships, whichever comes first.
If it is being exploited, tell us immediately and disclose whenever you must.

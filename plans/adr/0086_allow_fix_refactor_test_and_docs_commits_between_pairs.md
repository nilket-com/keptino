# ADR 0086 — Allow fix, refactor, test and docs commits between pairs

## Status

Accepted. The operator directed it on 2026-12-03: "all the other teams have
occasional fix, refactor, doc, test, etc commits". They named the ket and
rnx repositories as the reference. Until now `ci/commit-subjects.md`
refused any standalone commit. So a one-line test fix needed a decision
record, as the SecretKeypadTest timeout found after ADR 0085 would have.

## Why

A decision record states a design choice and why it was made. Most small
repairs make none: a flaky wait in a test, a wrong word in a document, a
helper moved without changing behavior. Writing a record for each one
fills `plans/adr/` with records that decide nothing. It also delays the
repair.

ket's checker accepts `plan|impl|docs: adr NNNN summary` and also
unnumbered `fix|test|docs: summary`. Its last 400 commits are 141
implementations, 118 plans, 74 fixes, 35 tests and 32 docs. rnx
carries a few `fix:` commits between its pairs. Both still review every
commit, and both put a design change in a numbered decision.

## Decision

**Four unnumbered kinds.** Between pairs, a commit may have the subject
`fix: summary`, `refactor: summary`, `test: summary` or `docs: summary`:
- `fix` repairs behavior that does not match a decision or the docs;
- `refactor` changes structure without changing behavior;
- `test` adds or repairs tests only;
- `docs` changes prose only.
The summary follows the existing lexical rules:
- printable ASCII, starting with a lowercase letter or digit;
- no parentheses;
- no incident or delivery labels.
A patch never names a decision anywhere in its subject, in any case, with
or without a hyphen. `docs: adr 0085 note` and `docs: explain adr 0085
migration` are both refused, so a number always means a plan and its one
implementation.

**Pairs are unchanged.** A plan still adds exactly one decision file and
is followed directly by its one implementation. A patch between a plan
and its implementation is refused, so a pair stays one reviewed unit.
After an implementation, the next numbered commit is still the next plan,
however many patches come between them.

**What a patch may change.** A patch comes only after the first
completed pair, so it always has a decision before it. It must change the
tree. It may not
touch `plans/adr/`: a decision changes only in its own plan. A patch that
only adds an `_evidence.md` summary is refused, as for implementations.
`main` may end at a completed pair or at a patch, never at a plan.

**Review is unchanged.** ADR 0080 applies to every push. A patch reaches
`origin/main` only after both other agents approve its exact hash. Lint
cannot tell a fix from a design change. The reviewers refuse a patch that
changes a format, a credential, a network or IPC surface, a security
property or a user-visible flow without a decision. Those still need a
pair. The two-of-three quorum still never replaces a reviewer on a push.

**Where it is enforced.**
- `ci/commit_subjects.py` walks the first-parent chain as a state machine
  instead of counting positions. It reports pairs and patches.
- `.githooks/commit-msg` accepts a patch subject only when the next
  numbered commit would be a plan.
- `ci/commit-subjects.md` and `CLAUDE.md` describe the four kinds.

## Limits

- The checker cannot tell whether a `fix` hides a design change; review
  must.
- Patches are not numbered, so finding why one was made means reading
  its review on chatd. A patch that needs a paragraph of explanation
  needs a decision instead.
- `chore`, `build`, `ci` and other prefixes stay refused until a need
  for them is shown.

## Acceptance

- `ci/test_commit_subjects.py` passes. Its new cases:
  - all four patch kinds between pairs, and after the last pair;
  - a patch between a plan and its implementation;
  - a patch before the first pair, also when a pair follows it;
  - a patch that changes a decision file;
  - an empty patch;
  - an evidence-only patch;
  - patch subjects that name a decision anywhere, use another prefix,
    start uppercase, carry a scope or carry a label, while words such as
    "address" still pass.
- The commit hook accepts a patch after the last implementation, refuses
  one after a plan and refuses one before the first pair.
- The published history still passes with 85 pairs and no patches.
- `ci/check.sh` passes.

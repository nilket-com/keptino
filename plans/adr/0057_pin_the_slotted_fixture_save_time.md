# ADR 0057 — Pin the save time of the slotted test vaults

## Status

Accepted.

## Why

The core test that a head holding one security key opens only the copy
with its slot builds two vault files in a row and expects them to carry
the same save time, so that the local copy wins the tie and is tried
first. When the clock passes a second boundary between the two saves, the
remote copy is newer, opens first, and the expected caution about the
local copy never appears. The test then fails, rarely and for no reason a
change made.

## Decision

The test helper that builds a slotted vault sets the database's
`modified_ts` to a fixed time well past any test run before it saves. A
save never stamps a time below the stored one, so every copy made by the
helper carries the same timestamp whatever the clock does. The helper
takes the time as an argument, so a test can make one copy newer on
purpose. Nothing outside the tests changes.

## Limits

Other tests that compare copies by time already build their files with
explicit revisions and timestamps, or do not depend on the order.

## Acceptance

- Stamping the two-slot copy one second later reproduces the failure seen
  in the gate, `None` in place of `Some(OtherCopyFailed(Local))`.
- With both copies pinned, the test passes in 25 runs out of 25, and the
  core suite passes.
- `ci/check.sh` passes.

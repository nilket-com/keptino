# ADR 0050 — Borrow the security key file descriptor when polling

## Status

Accepted.

## Why

The Linux HID reader calls libc::poll with a raw pointer and a separately
supplied count. Both describe a single live file descriptor. Rust can
express those relationships with a file borrow and a slice.

## Decision

Use the event API from rustix, already in the Linux dependency tree, to
poll the open hidraw file. Preserve the millisecond timeout and its upper
bound. A timeout or an interrupted wait returns control to the ceremony so
it can check for cancellation. Propagate other polling errors and keep
the existing fixed-size packet read.

## Limits

This changes how the Linux head waits for USB input. The FIDO protocol and
the one-second cancellation check stay the same.

## Acceptance

Exercise the production reader on a file descriptor with no available
data, a full packet and a short read. Check the existing cancellation
tests and run the repository gate. Add no new package to the lockfile.

# ADR 0062 — Change the master password on Android

## Status

Accepted. Android follows ADR 0061.

## Why

Android can open a vault after Linux changes its master password. A user
with only the phone also needs a way to change it.

## Decision

Offer Change master password in the unlocked vault menu. Require a clean
vault, the current password and two matching copies of a different,
nonempty new password. Each field supports the randomized keypad. Explain
that other devices need the new password and that earlier copies still
use their original password.

Use the protection-change save path. Authorize access to the pepper,
obtain a fresh assertion from an enrolled security key when the vault
has slots, and reopen the last saved bytes with the current password.
Derive from the new password and a fresh salt at the recorded cost.
Keep the pepper, roaming secret and key slots. Keep password buffers
only through submission and the operation that consumes them.

Change password saves immediately on Android. Commit the successor locally
before publishing it. Use the existing rekey marker and conditional upload
to resume an interrupted sync. A stale device must reconcile before it
can replace a changed bucket copy.

## Limits

Changing the password cannot revoke access to an earlier copy. Canceling
before the local commit keeps the original vault. After local commit an
upload failure leaves a usable local successor.

## Acceptance

Exercise validation, incorrect current password, canceled or unavailable
security key, preservation of slots and cost, and reopening the successor
and its predecessor. Rotate a Linux-written successor on the emulator,
check stale upload refusal and open the Android successor on Linux. Run
the repository gate and the Android compatibility suite.

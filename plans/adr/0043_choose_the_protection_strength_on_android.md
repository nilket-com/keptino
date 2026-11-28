# ADR 0043 — Choose the protection strength on Android

## Status

Accepted. Implements the Android part of ADR 0042.

## Why

Android reads each vault's Argon2id cost. Its Create screen offers only
one setting, and an unlocked vault has no way to change strength.

## Decision

Create and the unlocked vault expose the three shared presets and editable
memory and pass counts. Show the current cost when changing strength. The
native library validates settings with the shared release floor and ceiling.
A short background calibration estimates time on this phone. Serialize
derivations so the probe and the real operation cannot allocate two arenas.

Use Android's available memory above its low-memory threshold as the native
arena budget. The managed large-heap class is informational. Check the
current budget before deriving, including when a vault supplies the cost.
Report the requested and available memory on refusal.

Changing strength requires a clean session outside the entry editor.
Authenticate the last saved file with the master password, device pepper
and, for a protected vault, a fresh assertion from an enrolled key.
Prepare a private successor using a fresh salt and the chosen cost. Keep
the key slots and the roaming secret. Publish through the existing local
revision check, rekey marker and guarded upload. A failure before local
commit leaves the original vault open.

## Limits

A higher cost applies to future saves. Backups keep their previous cost,
and another device may have too little memory to open a new save. Available
memory and timing estimates can change while the app runs.

## Acceptance

Verify the presets and editable fields, invalid costs, an oversized unlock,
and create and change with a nondefault cost. A wrong password, failed key
assertion or canceled change must preserve the original. A successful change
must preserve entries and key slots, change the salt and cost, and reopen.

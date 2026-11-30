# ADR 0059 — Confirm before replacing an entry on Linux

## Status

Accepted. ADR 0060 does the same on Android.

## Why

Set entry stores the entry on screen under its name. When the entry on
screen is new, or was opened and renamed, and its name belongs to another
stored entry of the same kind, Set merges into that entry: a fresh login
named "bank" overwrites the stored bank login's password, with no
question. ADR 0055 refuses this across kinds; within a kind it is silent
data loss.

## Decision

Set entry asks before it replaces an entry it did not open. When the name
belongs to a stored entry and the entry on screen is not the one opened
under that name, the first press only says "Replace the stored entry
'<name>'? Press Set entry again to replace it." The second press replaces
it. Any other action in between cancels the question, as for Delete and
the BIP39 passphrase question of ADR 0055.

Setting the opened entry again never asks. Renaming the opened entry to a
free name copies it at once, as before. The cross-kind refusal of ADR 0055
comes first and is unchanged.

When a new Bitcoin entry with a BIP39 passphrase replaces a stored one,
both questions are asked in turn: replace, then the passphrase. The
passphrase question is skipped only when the opened entry itself already
stored a passphrase; before this decision a stored entry of the same name
was enough, so a replacing entry's new passphrase went unasked.

## Limits

The question is a status line and a second press, like Delete, not a
dialog. A replaced entry is gone after Save, except in the generations and
the bucket's object versions.

## Acceptance

- A new login named like a stored one: the first Set asks and changes
  nothing, another action cancels, and the second Set replaces it.
- Setting the opened entry again does not ask.
- The opened entry renamed to a free name is copied at once; renamed onto
  another entry's name it asks first.
- A new Bitcoin entry with its own BIP39 passphrase replacing a stored one
  asks replace, then the passphrase, then stores.
- `ci/check.sh` passes.

# ADR 0077 — Edit notes and checklists on Android

## Status

Accepted. Follows the shared entry kinds and checklist codec in ADRs 0074 and
0075 and the Linux behavior in ADR 0076.

## Why

Android still chooses between a login and a Bitcoin backup. It needs to open
the other kinds safely and let a user tick a stored shopping list without
setting its name and tags or uploading the vault on each tap.

## Decision

- Carry the indexed entry kind in each JNI list row. Offer Login, Bitcoin
  backup, Note and Checklist from New entry. Keep the existing explicit
  conversion between a stored login and Bitcoin backup.
- A note shows its name, tags and masked body. Reveal and copy are explicit.
  A checklist shows its items in order. The shared Rust codec reads, adds,
  toggles, removes and clears items. Confirm Clear checked.
- Apply item actions on a stored checklist directly to its in-memory entry
  under the opened name. Keep unset name and tag edits in the working entry.
  A new checklist remains a draft until Set. Only Save writes or syncs.
- Show username and URL left by an older editor as read-only. Offer clipboard
  copy for a nonempty old password or PIN without displaying it. Use Android's
  existing conditional clipboard clear for all copy actions.
- Show only name, tags and the stored kind for an unknown entry. Allow
  confirmed Delete. Refuse editing, copying and replacement at the native
  boundary. Use the shared replace rule for all kinds.
- Add a mixed-version vault fixture written using v0.4.0 and exercise it
  through the Android head.

## Limits

No new wire fields, kind conversions, inline item text editing or reordering.
List rows and Find never include note bodies or checklist labels. Unlocked
editor text on the JVM lives only as long as the editor needs it.

## Acceptance

- Reopen the fixture, save an unrelated change, and verify preservation of
  the unknown record and the older editor's login fields.
- Exercise the four choices, masked note and checklist on Android. A tick
  survives leaving and reopening the entry. Revert discards a draft rename
  and keeps the tick. Reopening the file shows only changes made durable by Save.
- The Android native tests, emulator checks and repository gate pass.

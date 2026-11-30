# ADR 0063 — Warn before closing with unsaved changes on Linux

## Status

Accepted.

## Why

Closing the Linux window drops what is not saved: unset edits of the open
entry, entries set but not saved, a rekey waiting for Save, a save still
running. Nothing asks first. The operator lost a master-password change
this way before ADR 0061 made rekeys save at once. Entry edits still wait
for Save by design, so the window should not close over them silently.

## Decision

The close button in the title bar and the desktop's close (Alt+F4, the
compositor's close action) take the same path. Iced no longer exits on a
close request by itself; the request reaches the app as a close.

While the vault is unlocked, a close with something pending only says
what would be lost, and how to keep it:
- "A save is still running." while a save is in flight;
- "The vault has unsaved changes." while sets, deletions or rekeys wait
  for Save;
- "The open entry has edits that are not set." while the editor holds a
  draft;
each followed by "Close again to discard them, or Save first." A second
close in a row closes. Any other action in between cancels the question,
as for Delete. With nothing pending, and on the locked screens, close
works at once as before.

## Limits

Lock, Ctrl+L and the idle lock still discard unsaved changes without
asking: a lock must take effect at once, and the idle lock exists for the
moment nobody is there to answer. The question is a status line and a
second close, not a dialog.

## Acceptance

- A clean unlocked vault and the locked screen close on the first close.
- An open draft, unsaved changes and a save in flight each make the first
  close only ask, with the matching line; another action cancels; a
  second close in a row closes.
- The desktop's close request is routed to the same close.
- `ci/check.sh` passes.

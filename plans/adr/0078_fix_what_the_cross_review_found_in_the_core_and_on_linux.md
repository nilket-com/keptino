# ADR 0078 — Fix what the cross-review found in the core and on Linux

## Status

Accepted. The operator asked for a two-way review of ADR 0066 to
ADR 0077 before the documentation is refreshed. Codex read the core and
the Linux head, Claude read the Android work, and the findings were
triaged on chatd (`keptino`, sequence 2967 to 2991). This record fixes
those in `libkeptino` and `linux`, and adds the two things the operator
settled in that triage. ADR 0079 does the same on Android.

ADR 0074 to ADR 0077 name ADR 0078 as the documentation pair. They stand
as written; the documentation is now ADR 0080.

## Why

Six faults, none of them reached by an outside attacker, each real:

- A revealed password, PIN or note, selected and copied with the
  keyboard, went to the system clipboard directly. Only the Copy buttons
  used the clipboard that wipes itself after its timeout and at lock.
  Both reviews found this independently, on both heads.
- Delete removed the entry the Name field named. Typing another stored
  entry's name there and pressing Delete twice removed that other entry,
  of whatever kind.
- A new entry switched from Note to Checklist and back kept the editor's
  earlier text, and any click in it wrote that text over the items.
- ADR 0074 said an entry of an unknown kind is written back byte for
  byte. It was, once parsed. But the parse sorts a record's fields and
  merges a field given twice, so a record written in another order was
  already changed on reading.
- The note box moved a pointer in its padding onto the text with a clamp
  that panics when the text area is under a pixel wide or high.
- ADR 0076 said pasted lines add an item each. Through the Add field
  they did not: the text input removes every control character from a
  paste, line breaks among them, so `Milk` and `Eggs` on two lines became
  the one item `MilkEggs`. Codex found this reviewing the first form of
  this record's implementation.

And two decisions of the operator:

- Ticks on a stored checklist are in the vault at once and in the file
  only after Save (ADR 0076). A lock discards what is not saved
  (ADR 0063), and Android locks when the screen sleeps. That stays, and
  both heads say so where items are ticked.
- A note can hold millions of lines, and a checklist is drawn whole. A
  checklist gets a limit.

## Decision

**Every copy of a secret is timed.** The login's password and PIN fields
and every note editor (a login's note, a Bitcoin backup's wallet notes,
a note's body) are given a clipboard whose writes go to the timed
clipboard. Copy and cut by keyboard then behave as the Copy buttons do:
wiped after the timeout and at lock, kept out of clipboard history, and
counted down in the status line, which says "Selection copied." Paste is
unchanged. The Primary selection is never written. The Bitcoin secrets
keep their stricter rule from ADR 0055: no copy at all.

**Delete is for the opened entry.** It removes the stored entry the
editor opened, by that entry's stored name, after the second press as
before. With unset edits it refuses and says to set or revert them
first, and its button is off. A new entry has nothing to delete,
whatever name it was given.

**The editor follows the kind.** On every change of kind the note editor
is read again from the entry: a checklist has none, a new note opens
with what the field holds, and a login's revealed note stays revealed.
An editor action writes the field only when it is an edit; a click, a
move or a selection writes nothing.

**An unknown kind is kept as written.** On reading a vault, the record
of an entry of an unknown kind is stored as the bytes it was read from,
not as its parsed fields written out again. Fields out of order and a
field given twice stay as they were. Name, tags and kind are still read
from the parse, for the list and the indexes. Records of the kinds this
build knows are kept as parsed, as before.

**A checklist holds at most 5,000 items.** The limit is in the core,
`checklist::MAX_ITEMS`, and nothing is ever cut to fit it.
- The reader stops at the limit. A note with more items reads as an
  oversized list: its first 5,000 items, for showing, built without
  reading on. The one item more that makes it oversized is looked at
  and not copied, since it may be nearly the whole note.
- An oversized list is read-only. Every edit refuses, and
  `set_checklist` does not store it, so the note it came from stays
  whole, on this entry's own set and on every save.
- A paste is added whole or not at all. When its items do not all fit,
  none is added, and `has_room_for` tells that apart from blank text.
- On Linux an oversized checklist shows a notice and its first 5,000
  items, with no tick, no remove, no Add field and no Clear checked. Its
  name and tags can still be set.
- On Linux an item typed into the Add field of a full list stays in the
  field, and the status gives the counts.

**Pasted lines are items.** The Add field hands its text input a
clipboard that holds a paste of several lines back and gives the screen
the text as it was copied. Each line is then an item, added at once and
under the same all-or-nothing rule. The field's own text is not touched
by such a paste, whether or not any of it was selected: the input's
report of the paste is dropped. Lines that do not fit are not added and
are not put into the field; they are still on the clipboard they came
from, and the status gives the counts. A paste of one line goes into
the field as before, over the selection if there is one.

**"Save before locking to keep these changes."** The status says it
after each change to a stored checklist, and a line under the items
says it for as long as the vault is unsaved.

**The note box takes any size.** A pointer over the padding goes to the
nearest point of the text area, and to its corner when the area has no
room.

## Limits

- The limit is per checklist. A plain note is not limited beyond the
  record budget of ADR 0006.
- Ticks are still discarded by a lock without Save. Saving them on lock
  would be a separate decision.
- Name, username, URL and tags are not secrets and copy as before. The
  Add field and the items of a checklist are not hidden and are not
  routed.
- The public signatures of `Checklist::parse`, `add` and
  `PasswordEntry::checklist` are unchanged, so Android builds as it is:
  there an oversized checklist is already read-only and never written,
  and ADR 0079 adds the notice and the rest.
- A record of a known kind with fields out of order is still rewritten
  in order on reading, as it always was.

## Acceptance

- A revealed field and a revealed note, selected, copied and cut, write
  nothing to the system clipboard; the text goes to the timed clipboard
  and the screen is told each time. The same widgets unwrapped do write
  the system clipboard, which is what the test is for. Nothing empty and
  no Primary selection is copied.
- With another stored entry's name typed into the Name field, Delete
  removes neither entry however often it is pressed. Reverted, it asks
  once and removes the opened entry alone. A new entry has nothing to
  delete.
- Note to Checklist to Note on a new entry keeps the items; a click, a
  move and a selection in the editor leave the field as it was; a
  login's revealed note survives becoming a Bitcoin backup and back.
- A record of an unknown kind with fields out of order and one given
  twice is in the vault byte for byte after reading, after work on the
  entries beside it, and after a second read.
- A list of exactly 5,000 items is ordinary and full. One item more
  reads as oversized, with 5,000 items built and every edit refused. A
  paste that does not fit changes nothing; one that does is added whole.
- An oversized checklist entry keeps its whole note through
  `set_checklist`, through a set of its tags, and through a write and a
  read of the vault. On Linux no item message changes it, and Set entry
  keeps every line.
- The fuzz target holds at the limit from both sides.
- Through the Add field's own paste shortcut, two lines become two
  items, one line goes into the field, and two lines at one item short
  of the limit add nothing and give the notice. In each case the text
  typed into the field is unchanged, at a caret and with all of it
  selected, and the field publishes no edit for a paste of several
  lines. The bare input runs the lines together, which is what the test
  is for.
- A note box laid out with no room takes the pointer without a panic.
- `ci/check.sh` passes.

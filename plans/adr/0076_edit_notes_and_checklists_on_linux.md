# ADR 0076 — Edit notes and checklists on Linux

## Status

Accepted. The third of the five pairs that add notes and checklists,
designed on chatd (`keptino`, sequence 2900 to 2914) and settled by the
operator. ADR 0074 named the kinds and ADR 0075 gave the checklist its
text. ADR 0077 does the same on Android.

## Why

The core knows four kinds and guards a fifth it does not know. The Linux
screen still offers two, Login and Bitcoin, shows a note or a checklist
as a login, and lets an entry of an unknown kind into the editor, where
the core then refuses the edit without the screen saying so.

## Decision

**Choosing the kind.** The pills beside the name offer what the entry can
be.
- A new entry: Login, Bitcoin, Note, Checklist.
- A stored login or Bitcoin backup: Login and Bitcoin, as before. They
  convert into each other.
- A stored note or checklist: its own kind alone. No conversion exists.
What was typed stays when a new entry changes kind; the note field is the
body of a note and the items of a checklist.

**A note** is a name, tags and a body. The body is hidden until the eye,
exactly as a login's note is: the arrow keys walk the list and show each
entry, so an open body would be on screen while merely browsing. A copy
button beside the eye copies the body through the clearing clipboard. A
new note opens its body for typing at once, having nothing to hide yet.
A note is set and saved like any entry.

**A checklist** is a name, tags and items. Nothing in it is hidden: it is
read at a glance, and what must stay hidden belongs in a note.
- Each item has a box to tick and a button to remove it. A checked item
  is dimmed and struck through, and stays where it is.
- The Add field under the items adds one on Enter and keeps the focus, so
  a list is typed item after item. Pasted lines add an item each.
- Clear checked, in the action row, removes the checked items after a
  second press, as Delete does.
- The count of checked items stands beside the list.

**Ticks are not edits to set.** On a stored checklist, ticking, adding,
removing and clearing apply to the stored entry in memory at once. The
vault is then unsaved, the entry is flagged `set` in the list, and
nothing is written to disk or sent to the bucket until Save.
- There is no draft and no Set entry step for an item, so walking to
  another entry and back keeps the ticks. An unset edit is still dropped
  on leaving, and Save still never includes one: both rules stand.
- Revert undoes unset edits only. A tick is undone by ticking again, or
  by closing without saving, which the close guard of ADR 0063 asks
  about.
- The name and tags of a checklist are edits like any other: a draft
  until Set entry, with the replace guard.
- A new checklist is a draft, items and all, until its first Set entry.

**Storing by kind.** Set entry asks the core what storing would do
(ADR 0074).
- A name held by an entry of another kind is refused: a note never
  replaces a login, nor a login a checklist. The refusal names the kind.
  Opening a login or a Bitcoin backup and converting it stays possible.
- A name held by an entry of the same kind asks for the second press of
  ADR 0059.

**Fields an earlier version left.** v0.4.0 shows a note or a checklist as
a login and lets its user fill in a username, password, PIN or URL. Such
fields are listed under the body or the items, marked as filled in by
another version. The username and the URL are shown. The password and
the PIN are named and can be copied, and are not drawn. Setting the entry
keeps them.

**An entry a later version wrote.** It opens as its name, tags and kind,
with a note saying this version keeps it as it is. Its fields take no
input, Set entry is off, and nothing reveals, copies or edits it: the
keypad, the generator, the eyes and the copy buttons answer with one
status line. No entry can be set over its name. Delete works, with its
second press.

**A note's text stays in its box.** The operator's first long note drew
a line of text above the box, between it and the Tags field. The editor
draws a line that is scrolled halfway out of view where it falls, and
the software renderer applies no clip to text whose area lies inside the
region being drawn, so the line landed outside and was not repainted.
The login's note and the Bitcoin wallet notes had the same fault. The
box is now drawn by a small widget, `note_box`, that draws the editor in
a layer a hundredth of a pixel shorter than its text area, which makes
the renderer clip. A press on the padding still reaches the text.

**The list.** A row without a username shows its kind in that column:
`note`, `checklist`, `Bitcoin` or `later version`. A login shows its
username as before.

## Limits

- An item's text is not edited in place. It is removed and added again.
- No reordering, and no kind filter among the chips; tags do that.
- No conversion to or from a note or a checklist. Login fields found in
  one are shown and kept, and are removed on the version that wrote
  them.
- A checklist item is not copied to the clipboard.
- Bitcoin fields left in an entry that is no longer a Bitcoin backup are
  kept and not shown, as before this record.

## Acceptance

- A new entry takes each of the four kinds; a stored note or checklist
  takes no other; a stored login converts only to a Bitcoin backup and
  back.
- A new note takes its body at once, is stored with its kind and body,
  and opens hidden from the list until the eye. Typing while it is
  hidden changes nothing.
- A new checklist is a draft until Set entry and is dropped on leaving
  like any draft.
- On a stored checklist, each tick, add and remove is in the stored
  entry at once, leaves no draft, marks the vault unsaved and flags the
  row. Leaving and returning keeps the ticks. Revert reports nothing to
  revert. A position with no item changes nothing.
- A name edit beside ticks stays a draft, the ticks go to the stored
  name, and a revert keeps them.
- Clear checked needs its second press, any other action in between
  cancels it, and it removes the checked items alone.
- An entry is never set over one of another kind, however often Set
  entry is pressed, and the refusal names the stored kind. The same kind
  replaces after the second press.
- Login fields in a note and in a checklist are listed with the secrets
  not drawn, and survive a set.
- An entry of an unknown kind shows its name, tags and kind. Every
  message that would reveal, copy or edit it is refused with the same
  line and changes nothing, no entry is set over it, the vault's bytes
  are unchanged throughout, and it can be deleted.
- A note scrolled to its last line, drawn to pixels, leaves nothing
  outside its box and no text in its padding. The same editor without
  the box does draw outside, which is what the test is for.
- The operator has looked at the screens.
- `ci/check.sh` passes.

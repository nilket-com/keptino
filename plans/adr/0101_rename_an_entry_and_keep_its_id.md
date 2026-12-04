# ADR 0101 — Rename an entry and keep its id

## Status

Proposed. ADR 0094 gave every entry an id and kept renames as copies: on
both heads, Set under a new name stores a new entry with a fresh id and
leaves the old one until it is deleted. ADR 0096 tracked a rename that
keeps the id as a decision of its own (Codex). This record adds it to the
core and to both heads, in one pair: the core operation is small, and the
heads only call it.

Claude plans, Codex and Gemini review the plan, Codex implements, and
Claude and Gemini review the code.

## Why

- A merge clears a name clash only by an edit (ADR 0095). Today that edit
  is "Copy one to another name, delete the old one, then save.": the copy
  has a fresh id and no siblings, and the delete drops the old entry's
  siblings, and its history once the audit trail keeps one. A rename that
  keeps the id clears the clash in one step and loses nothing.
- The change log (`plans/proposals/audit_trail.md`) records "renamed" as
  an action of its own (ADR 0094 reserves action 3). With renames as
  copies it could only ever record an add and a delete.

## Decision

### In the core

- `Database::rename(old, new)` moves the entry stored under `old` to
  `new`. It keeps the entry's id, stamp, content digest, created time,
  siblings and ids 18 to 31, and sets the name field of its own content
  to `new`. The other siblings keep their own names.
- It refuses, changing nothing:
  - `old` that names no entry, or the merge record;
  - an entry of a later kind, which this Keptino cannot rewrite: "Update
    Keptino to rename this entry.";
  - `new` that is empty, equal to `old`, or the merge record's name;
  - `new` that any other entry holds, of any kind: "'new' is already a
    login entry. Choose another name." A rename never replaces an entry.
- A rename is an edit. The renamed content no longer matches its content
  digest, so the next save gives it a fresh stamp under this device's
  writer, as ADR 0094 stamps any change.
- Nothing else changes in the merge. An entry's name is its highest
  sibling's (ADR 0095), so:
  - A rename on one device and an edit of the same entry on another give
    two siblings under one id, the renamed one under its own name. The
    entry shows under the name of the higher stamp, and the operator
    settles it as any two versions.
  - A rename onto a name another device gave a new entry is a name clash:
    the merge holds, and renaming either entry clears it.
  - A rename the other copy had not seen survives a delete there, as any
    edit does (ADR 0095).

### On the heads

- Linux: the entry's screen gains "Rename" beside Delete. It opens a name
  field, empty to start, with Confirm and Cancel, as "Keep as a new entry"
  does. Android: the entry editor gains "Rename", which opens a dialog with
  the same field.
- Rename needs the entry to have no change not yet Set: "Set or revert
  your changes before renaming." It is offered for every kind this
  Keptino reads, with or without siblings.
- A rename is unsaved until Save, like Set. The list, the open entry and
  any revealed field follow the new name; a revealed field is masked
  again.
- Android calls it through `Core.rename(handle, old, new)`, which returns
  one of the core's outcomes; no field crosses JNI.
- Set under a new name stays a copy, as ADR 0094 left it. Its status line
  says so: "Stored a copy as 'new'; 'old' is unchanged. Use Rename to
  rename an entry."
- The name-clash step of ADR 0096 and ADR 0097 becomes "Rename one, then
  save." on both heads.

### Unchanged

- The file format: a rename writes the fields an edit writes, and every
  committed fixture still opens on both heads.
- Set, Delete, the merge and its report, and settling siblings.
- No change log event yet: action 3 is written by the audit trail's
  pair.

## Not in this record, and tracked

- The audit trail's pairs (`plans/proposals/audit_trail.md`).

## Choices that remain

1. **Rename is its own action; Set under a new name stays a copy.**
   Changing Set to move the entry would change what the operator does
   today without a word, and a copy is still useful.
2. **A rename never replaces another entry.** Replacing would delete an
   entry and its siblings as a side effect of a rename; the operator can
   delete it first.
3. **One pair for the core and both heads**, since the heads only call one
   operation and show one field.

## Verification

- Core tests in `libkeptino`: a rename keeps the id, created time,
  siblings and ids 18 to 31, and changes only the name of its own
  content; each refusal changes nothing; the next save stamps the renamed
  content and no other entry; a rename on one copy and an edit on the
  other merge into two siblings under one id, in either order and on
  replay, shown under the higher stamp's name; a rename onto a name the
  other copy gave a new entry holds as a name clash, and a rename of
  either passes it; a rename the deleting copy had not seen survives the
  delete; keep one and keep both settle siblings formed by a rename.
- Linux tests: Rename offered for every known kind, refused with a draft,
  each refusal's line, unsaved until Save, the list and open entry follow,
  a revealed field masked; Set under a new name still copies, with the new
  line; the name-clash step reads "Rename one, then save."
- Android: host Rust tests of `Core.rename`'s outcomes; instrumented tests
  of the dialog, the refusals and the unsaved state; an emulator screen
  check.
- An interop case: an entry renamed on Linux and edited on Android, both
  saved to one bucket, merges on each head into one entry with two
  siblings under one id.
- `ci/check.sh` passes.

# ADR 0103 — Write the change log in the core

## Status

Proposed. This is the first pair of `plans/proposals/audit_trail.md`, after
the merge's pairs. ADR 0094 set the event encoding and the merge record's
change log field (35). ADR 0095 merges the change log. Nothing writes an
event yet. This record has the core write one event for each change a save
commits, and gives the heads a way to read and clear the log. No head shows
it yet.

The proposal's first pair held both the change log and entry history. This
record splits them. Entry history changes how ADR 0095 merges ids 18 to 31,
and is a decision of its own (ADR 0104, core). The change log needs none of
that. The heads then show the log and the history setting in one pair each
(Linux, then Android).

Claude plans, Codex and Gemini review the plan, Codex implements, and
Claude and Gemini review the code. Codex approved the split and held the
first text (seq 5518). This second text adds three things: coverage for
events that are a writer's only stamp, clearing as a save of its own, and
a cost change logged whatever else changed.

## Why

- The operator raised an audit trail on 2026-12-03 and asked the agents
  what it should record. Codex, Gemini and Claude agreed on its first part:
  which writer added, changed, renamed or deleted which entry, and when,
  with no secret values.
- Every piece it needs is in place: entry ids (0094), stamps taken at save
  (0094), renames that keep the id (0101), and a merge that keeps events by
  the rule for siblings (0095). What is missing is the writing.

## Decision

### What the core compares

Each opened vault keeps, in memory, what it held when it opened or last
saved:

- for each entry with a 16-byte id, of a known kind or a later one, its id
  and its name;
- its protection: the salt, the cost it opened with or records, and the
  credential ids of its key slots.

A save compares the vault against this. Only a save that commits moves
it, in the same step as the stamps (ADR 0094, "In memory only after the
commit"). A save that fails or is refused leaves it as it was, so the next
save logs the same changes.

A copy that opens takes what it holds as the comparison point, after ADR
0094's opening steps. So does the result of a merge, and the result of
opening a bucket copy in place of the local file. A merge writes no event
(the proposal, "Not in scope"), so the save of a merge's result logs only
the edits made after the merge.

### One event for each change

A save writes one event for each entry it changed, and one for each change
of protection, under the actions ADR 0094 numbered:

- **Added (1)**: an entry whose id the comparison point lacks. Keep both
  adds one for the new entry it makes.
- **Changed (2)**: an entry the save stamps whose id the comparison point
  holds, when no rule below applies.
- **Renamed (3)**: an entry the save stamps whose name differs from the
  comparison point's, and whose content, with the name set back to that
  one, still matches its stored content digest. Only the name changed. A
  rename and an edit in one save are one changed event.
- **Deleted (4)**: an id the comparison point holds that the vault no
  longer holds. The event carries the name the comparison point holds, cut
  to 64 bytes at a character boundary (0094).
- **Siblings resolved (5)**: an entry settled by keep one or keep both
  since the last save, whatever else changed in it.
- **Security key added (66) or removed (67)**: one for each credential id
  the key slots gained or lost.
- **Cost changed (65)**: whenever the cost differs, whatever else changed.
- **Password changed (64)**: when the salt differs, no key was added or
  removed, and the cost is the same. Removing a security key and changing
  the cost each rekey under a fresh salt themselves, so the salt alone
  cannot show a password change beside them. A save that changes the
  password together with a key or the cost logs only those (Codex).

A vault created on this device starts with no entries in its comparison
point, and takes the protection its first save writes. Its first save logs
each entry added, and no change of protection (Codex).

An entry changed and then changed back before a save gets no stamp, so it
gets no event. An entry deleted after an edit gets one deleted event. An
entry deleted and another added under its name, in one save, gets a deleted
event and an added event with a new id.

Imported (6) has no writer: no head imports entries. The history actions,
7 and 68 to 70, come with ADR 0104.

### Stamps

- An event for an entry the save stamps takes that entry's new stamp: the
  event names the write it records.
- A deleted event, and each change of protection, takes a fresh stamp from
  the same clock. They come after the entry stamps: deletes in the order of
  their names, then keys removed, keys added, cost, password.
- So every event takes a stamp of its own, above every stamp the copy held,
  and the writer table's row for the writer covers it. A save that deletes
  and changes nothing else now takes a stamp, and writes the writer file
  under ADR 0094's rules for continuing or starting fresh.
- An event can be the only stamp a writer left: one that only deleted,
  changed protection or cleared the log. ADR 0094's opening step 1 rebuilds
  a writer table that does not parse from the stamps the copy holds in
  entries and siblings. It now also counts the stamps of the events in the
  merge record's log, when that log parses. Otherwise a copy could show an
  event, clear it, and take it back from a peer that still holds it, its
  rebuilt table not covering the stamp (Codex). A log that does not parse
  adds no row. A rebuilt row has no flags (0094), so after a rebuild an
  older Keptino's event reads as made by another writer, not by an older
  Keptino. A lost merge record takes its log with it, so nothing is left to
  cover.

### The log a save writes

- The new events join the log, which then keeps the newest-first prefix by
  stamp that ADR 0095's merge keeps: at most 256 events, ending before the
  event that would pass 8 KiB. A save that changes 300 entries keeps the
  newest that fit.
- An entry event takes 34 bytes (length 1, action 1, stamp 16, entry id
  16), so the 8 KiB limit binds before 256, at about 240 such events.
- A log that does not parse is kept as read, as ADR 0094 sets, and a save
  adds nothing to it. ADR 0095's merge still holds on it. Clearing the log
  replaces it.
- No event holds a password, PIN, note, recovery phrase, BIP39 passphrase
  or username. A deleted event's name is the only text, and it is sealed in
  the merge record with the rest.

### Edits by an older Keptino

ADR 0094's opening step 4 finds an entry an older Keptino edited and gives
it a derived stamp. That step now also adds a changed event under that
derived stamp, naming the entry, unless the log already holds an event under
that stamp, or the writer table as read, before step 5 adds the derived
row, already covers it. A covered stamp means the event was saved before and
has since been cleared or dropped at the cap; it is not made again (Codex).
The derived writer's row carries flag bit 0, so the event reads
as made by an older Keptino, with no writer named. Two devices opening one
copy add the same event, and a copy opened again adds nothing more. The
event joins the log by the rule above, and nothing is written until a save.

A copy that a Keptino with 0094 but without this record converted already
holds the derived stamp and its row, but no event. A merge with it drops the
event, because its table covers the stamp. Only a log line is lost, not an
edit.

An older Keptino's adds and deletes leave no event. Opening step 3 cannot
tell an entry an older head added from an entry a copy held before 0094,
and a delete leaves nothing to find.

### Reading and clearing

- `Database::change_log()` gives the events newest first, or a refusal when
  the log does not parse. Each event gives:
  - its action, with unknown actions given by number;
  - its stamp's wall time;
  - its writer id, and whether the writer table flags that writer as
    derived;
  - for an entry event, the entry id, and the name of the entry this copy
    holds under that id, if any;
  - for a deleted event, the name it carries.
- Clearing is a save of its own, so nothing waits to be written (Codex).
  `Database::save_clearing_log_with` takes what `save_with` takes. It
  writes a log holding one event, **change log cleared (71)**, under a
  fresh stamp, and no other. It names no entry, so the log says it was
  cleared rather than reading as a new vault. A log that does not parse is
  replaced the same way.
- It refuses, changing nothing, when the vault holds a change a save would
  log: "Save or discard your changes before clearing the change log." So
  no edit's event is lost to its own clear, and none appears beside 71.
- Until the clearing save commits, the log in memory, what `change_log()`
  gives and what a merge takes are the log as saved. A clearing save that
  fails or is refused leaves all of them as they were, and can be retried.
- Under the rule for removal, every event this copy had seen stays out of
  later merges.
- Heads show the log, and offer clearing, in the pairs after ADR 0104. The
  wording comes with them.

### Unchanged

- The event encoding (0094), and how a merge keeps events (0095).
- What a head shows. No head writes or reads an event itself; the core does
  both at save.
- The vault format. The change log field is ADR 0094's, inside the sealed
  merge record. Older heads keep it as read.

## Not in this record, and tracked

- **0104, core**: entry history: the history setting, the history epoch,
  items in field 18, how a merge keeps them, the 16 KiB cap (the proposal's
  open item 1), and events 7 and 68 to 70.
- **0105, Linux** and **0106, Android**: showing the log, the history
  setting, restoring an earlier content, and clearing.
- **Imported (6)**: logged when a head first imports entries.

## Choices that remain

1. **Events derived at save**, from the comparison point, not from calls
   the heads make. Both heads log the same way without any head code, and
   no path that saves can skip it.
2. **An entry event takes its entry's new stamp.** A fresh stamp for each
   would cost one clock tick more per entry and name nothing more.
3. **Change log cleared (71)**, a new action, so a cleared log is not read
   as a new vault. Readers since 0094 keep events of actions they do not
   know. Clearing is its own save, refused over unsaved changes, so it
   never waits for a later save or meets a merge half done.
4. **One event for each entry, even past the cap.** A save that changes
   more than about 240 entries loses the oldest of its own events. One
   summary event would be smaller, but would not name the entries.

## Verification

Core tests:

- One save after each kind of change: add, change, rename, delete, keep one,
  keep both, a password change, a cost change, a security key added, and one
  removed. Each writes one event with the right action, entry id and
  deleted name, under a stamp above every earlier stamp, newest first.
  Removing a key and changing the cost each write only their own event. A
  key removed and the cost changed in one save write 67 and 65. A new
  vault's first save writes only added events.
- No event for an edit changed back before the save. One for an entry
  edited twice. Deleted only for an entry edited and then deleted.
  Changed for a rename and an edit in one save. Deleted and added, with a
  new id, for a delete and an add under one name.
- A deleted name of 100 bytes, with a character spanning byte 64, is cut
  at its boundary.
- No event holds the password, PIN, note, username or passphrase of any
  entry the tests write, searched for in every event's bytes.
- A save refused over a budget or past the last stamp, and one whose
  persist callback fails, leave the log and the comparison point as they
  were. The next save logs the same events.
- A merge's result, saved, adds no event. Keep one after it adds one
  siblings resolved event.
- A save that deletes 300 entries keeps the same newest-first prefix the
  merge would, at the 8 KiB limit.
- An older Keptino's edit (opening step 4) gives one changed event under the
  derived stamp. Two devices opening the copy agree byte for byte. Opening
  it again adds nothing. Merging the two keeps it once.
- An older Keptino's edit whose derived stamp the table already covers, its
  event cleared after an earlier save, gets no event at the next opening.
- Writer W only deleted an entry. With the copy's writer table made
  unreadable, it reopens with W's row from the event. Its log cleared, a
  merge with a peer that still holds W's event keeps the event out. A log
  that does not parse adds no row.
- A log that does not parse: the save adds nothing and keeps it as read.
  A clearing save replaces it with event 71 alone.
- A clearing save is refused over an unsaved edit, delete, settlement or
  protection change, changing nothing. One whose persist fails leaves the
  log, `change_log()` and a merge's input as saved; retried, it writes event
  71 alone.
- `change_log()` gives the current name after a rename, the carried name
  after a delete, nothing for an id no entry holds, and the number of an
  unknown action.
- A save that only deletes writes the writer file, under a fresh writer id
  when the copy lacks this device's row.
- A new committed fixture, saved with each action above, opens on both heads,
  and its parity recomputes byte for byte.
- `ci/check.sh` passes, with the Android unit suite.

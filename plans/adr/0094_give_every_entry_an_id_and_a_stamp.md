# ADR 0094 — Give every entry an id and a stamp

## Status

Proposed. On 2026-12-04 the operator learned that copies of a vault are
still not merged and asked for "whatever we need to get merge dialed in".
This record is the first pair of `plans/proposals/merge_forked_copies.md`
(rulings of 2026-12-03), with the pieces it shares with
`plans/proposals/audit_trail.md`: both heads write and keep the bookkeeping
a merge needs, and nothing merges yet. It settles the proposal's open items
1 and 3: the merge record's name, and the stamps derived for older heads'
changes.

Claude plans, Codex and Gemini review the plan, Codex implements, and
Claude reviews the code. Both approved the third text (seq 4594, 4597);
this fourth adds siblings' stamps to step 1's rebuilt table (Gemini, seq
4609).

## Why

A merge can tell an edit from a delete only from evidence every copy
carries: which entry is which, which content was written under which
stamp, and which writes a copy has seen. A vault holds none of that today
(proposal, "What the vault holds today"). If a head merged before both
heads wrote the evidence, every copy the other head saved would lack it,
and the merge would have to guess. So the evidence comes first, in one
change to what a save writes, and the merge follows in its own records.

Older heads already keep every new field: unknown field ids survive a
save (`FieldAtlas`), and an entry of an unknown kind is kept byte for
byte (ADR 0078). No format marker is written.

## Decision

### Terms

The implementation adds to `STYLE.md`, each with a "Do not say" entry:
the eight terms of the proposal's table (merge, stamp, entry id, sibling,
writer id, writer table, merge record, vault id), with "across renames"
dropped from entry id; the four of `audit_trail.md` (change log, event,
entry history, history epoch); and two more:

| Term | Meaning | Do not say |
|---|---|---|
| content digest | 8 bytes of BLAKE3 over an entry's content, stored beside its stamp | hash, checksum, fingerprint |
| writer file | `<name>.writer` on one device: its writer id for that vault and the last stamp it wrote | writer record, device id |

### Fields of an entry

| Id | Field | Bytes |
|---|---|---|
| 14 | entry id | 16 |
| 15 | stamp | 16 |
| 16 | content digest | 8 |
| 17 | siblings | any |
| 18 to 31 | reserved; 18 is the audit trail's entry history | any |

- Ids 14 to 31 are bookkeeping. No head edits them (`is_editable`
  already refuses them). An entry's content is every other field: ids 1
  to 13, and any id from 32 on that a later Keptino adds.
- Only the entry id (14) stays in the clear in memory, beside the name. Ids
  15 to 31 are sealed with the entry's secrets, as bytes, never as text,
  and `get_field` returns nothing for 14 to 31: a content digest, and a
  derived writer id computed from one, check a guess at a short PIN or
  password fast (Codex). So the writer table lives only in the sealed merge
  record, and the clock keeps only a wall time and a counter.

### Encodings

- **Stamp**: wall time in milliseconds since the Unix epoch (6 bytes
  LE), a counter (2 bytes LE) and the writer id (8 bytes). Stamps compare
  by wall time, then counter, then writer id as bytes. The proposal named
  the writer by its index in the table, to save 7 bytes. An index points
  into one table: once that table is lost or renumbered, a stamp kept as
  read, in a sibling, an entry of a later kind or a later field, would
  name another writer (Codex). A whole id never does.
- **Content digest**: the first 8 bytes of BLAKE3 in key-derivation mode,
  context `keptino 2026-12-04 content digest`, over the entry's content
  fields serialized as the vault serializes fields: ascending ids, each
  `id u8 | len u32 LE | value`. Excluded: ids 14 to 31, and the modified
  time (9), so a save that only moves the time changes no digest. The
  buffer it is computed in is wiped after use.
- **Siblings** (17): a sequence of `len u32 LE | fields`. A sibling's
  fields are its content with its own stamp (15) and content digest (16).
  Nothing in this record writes a sibling; heads keep the field as read.
- **Writer table**: rows of 17 bytes, in ascending order of writer id,
  each id once: writer id (8), the latest stamp seen from it as wall time
  (6) and counter (2), and flags (1; bit 0 set for a derived writer,
  other bits kept as read).

### The merge record

- A password record of kind `merge`, named `Keptino merge record`. Older
  heads list it as an entry of a later kind: never stored over, kept byte
  for byte, removed only by Delete.
- New heads hold it apart from the entries. It is never in names, find,
  the list, the entry count, tag search or the health report.
- Its fields: name (1), kind (10), vault id (32, 16 bytes), writer table
  (33), history setting (34) and change log (35). Any other id is kept as
  read.
- If a user's entry already holds the name, the merge record takes the
  first free of `Keptino merge record (2)`, `(3)` and so on; new heads
  find it by its kind. The store refuses a user's entry under the merge
  record's current name, as it refuses a name held by an entry of a later
  kind, with a message of its own. Older heads index entries by name and
  would keep only one of the two.
- A new vault gets a merge record with a random vault id and an empty
  table, and a copy without one gets one as it opens (step 1). A vault id
  from the salt is the first 16 bytes of BLAKE3, context `keptino
  2026-12-04 vault id`, over the 32 decoded salt bytes (`Database::salt`);
  a copy with no salt gets a random one. A rekey keeps the merge record. A
  merge record a copy gains is written after every other record; one it
  holds stays where it was.

### Shared with the audit trail

The operator ruled on 2026-12-03 that this pair carries the history
epoch and the event encoding. Nothing in this record turns history on or
writes an event. The core parses both in its tests, and heads keep both
fields as read.

- **History setting** (34): a state byte (0 off, 1 on, 2 on including
  Bitcoin wallets), the stamp of the change that set it, and, while the
  state is not 0, the history epoch: the stamp of the change that last
  turned history on. No field: off, and never set.
- **Change log** (35): a sequence of events, each `len u8 | action u8 |
  stamp | rest`, where the length counts what follows it. Action 0 is
  malformed. An action from 1 to 63 names one entry: its 16-byte id
  follows the stamp. A delete (4) then carries the entry's name: `len u8`
  and at most 64 bytes of UTF-8, cut at a character boundary. An action
  from 64 on names no entry. An event of an action a reader does not know
  is kept as read.
  - 1 added, 2 changed, 3 renamed, 4 deleted, 5 siblings resolved,
    6 imported, 7 the entry's history cleared;
  - 64 password changed, 65 cost changed, 66 security key added,
    67 security key removed, 68 history turned on, 69 history turned off,
    70 history cleared.
- No event ever holds a password, PIN, note, recovery phrase, BIP39
  passphrase or username.

### Opening a copy

Every copy is brought into this form in memory as it opens, before a head
reads an entry. Nothing is written until a save. The steps depend only on
the copy, so two devices opening one copy get the same bytes, and a copy
opened again changes no further.

1. **The merge record.** One that reads keeps its vault id if that is 16
   bytes, else it has none, and keeps every other field as read. A table
   that does not parse (a wrong length, rows out of order or an id given
   twice) is rebuilt: for each writer named by a stamp the copy holds, in
   an entry, a sibling that parses or an entry of a later kind, the highest
   such stamp, with no flags. Whatever holds a writer's stamp came from a
   copy that had seen that writer's earlier writes; a sibling left out
   could never be settled or deleted. With no merge record, or more than
   one, the copy gets a fresh one with a rebuilt table. If no entry of a
   known kind has a stamp field, the copy predates this record, and its
   vault id comes from its salt, so devices converting it apart agree.
   Otherwise a merge record was lost, as when an older head deleted it, and
   the copy gets no vault id: a recovered identity proves nothing, and the
   merge takes the id of a copy that has one (Codex).
2. **Entry ids.** An entry of a known kind without a 16-byte id gets the
   first 16 bytes of BLAKE3, context `keptino 2026-12-04 entry id`, over
   its name's length (u32 LE), its name and its created field as stored,
   empty when absent. Names are unique in a copy, so two devices converting
   one entry agree. Then, among entries that share an id, the one whose own
   derivation gives that id keeps it; if none does, the one whose name
   sorts first. Each other one gets the first 16 bytes of BLAKE3, context
   `keptino 2026-12-04 duplicate entry id`, over the shared id, its name's
   length, its name and a counter (u32 LE) from 0, raised until no other
   entry holds the result. It is then a new entry: its stamp and digest are
   dropped, and step 3 gives it new ones. Neither head copies bookkeeping
   when it stores a renamed entry (`linux/src/gui/state.rs:1088`,
   `android/droid/src/vault.rs:666`); only a hand-made or damaged file
   shares an id.
3. **Unstamped entries.** An entry of a known kind without a readable stamp
   (no field, one of the wrong length, or one its writer's row does not
   cover, which is no evidence) gets a derived stamp, as the proposal's
   section 6, step 2 sets: writer id the first 8 bytes of BLAKE3, context
   `keptino 2026-12-04 unstamped entry`, over its entry id and content
   digest; wall time its modified time in milliseconds, 0 when that is
   absent, malformed, negative or past 6 bytes; counter 1. Its content
   digest is stored beside it.
4. **Changed by an older head.** An entry whose stamp reads but whose
   content digest is missing or does not match its content was edited by
   a head without this record, which kept the stamp (section 6, step 1).
   It gets a derived stamp: writer id the first 8 bytes of BLAKE3,
   context `keptino 2026-12-04 legacy edit`, over the entry id, the old
   stamp (writer id 8, wall time 6, counter 2) and the new content
   digest; the old stamp's wall time; counter 1. Its new content digest
   is stored, and its siblings stay.
5. **Derived writers join the table**, flagged derived, each with the
   stamp derived for it, or the higher of that and a row already present.
   One derived writer names one content of one entry, so a copy that
   deleted that entry is evidence of exactly that content.
6. **Entries of an unknown kind** are kept as written (ADR 0078), their
   bookkeeping included.

Steps 3 and 4 derive stamps, so that two devices opening one copy agree,
and so that a device that deletes a converted entry holds that entry's
writer: its delete is then evidence when its copy meets one that still
holds the entry. A delete needs nothing more: the table still covers what
it removed (proposal, section 3).

### The clock

- When a copy opens, the clock's floor is the highest wall time and
  counter among the table's rows and the writer file's stamp.
- A new stamp takes the wall time max(now in milliseconds, the floor's
  wall time). At the floor's wall time its counter is the floor's plus 1;
  at a later one, 0. Past 65,535 the wall time moves on 1 ms instead,
  with counter 0. The new stamp becomes the floor. A stamp past the
  largest wall time and counter is never written: that save is refused
  like one over budget.
- No stamp a head reads is clamped to its own clock (proposal, section
  2). The warning for a stamp far ahead comes with the heads' merges.

### Storing and saving

- **The store owns the bookkeeping.** Storing an entry over a stored one
  of the same name keeps the stored entry's id, stamp, content digest,
  siblings and ids 18 to 31; the bookkeeping fields the entry handed in
  carries are ignored. An entry under a new name gets a fresh random
  16-byte id. Both heads store a renamed entry as a new one and keep the
  old until it is deleted; that stays as it is.
- **Stamps are taken at save.** A save gives a fresh stamp under this
  device's writer id to each entry with no stamp, which only an entry
  added since the last save lacks, and to each whose content no longer
  matches its stored content digest: the digest of the content its stamp
  stands for. So content changed, saved, and changed back takes a stamp
  at each save (Codex). Every other entry is written as converted. One
  save's stamps rise in name order, and the table's row for the writer
  takes the last.
- **In memory only after the commit.** The core encodes the file with the
  new stamps, digests and row, but the vault in memory takes them, and
  buckets receive the file, only once the vault file is durably replaced. A
  write that failed before the replacement leaves the memory as it was, so
  the next save finds the writer file ahead and takes a fresh id. When the
  replacement may have happened but its sync failed, the head, still under
  the lock, reads the file back: if it holds the bytes written, the head
  syncs again, and only a sync that succeeds commits. If the read or the
  second sync fails, the session writes nothing more, to the file or to a
  bucket, until the vault is opened again, and the revision and bucket
  state stay as they were, as after an unverified repair (ADR 0093).
- **The writer file.** `<name>.writer`, beside each head's
  `<name>.revision`: 16 bytes, the writer id, then the last stamp's wall
  time and counter. Not secret and never uploaded. Android already keeps
  all app data out of backups and device transfer; this file stays out
  too. Its name, and a lock file's if a head uses one, is reserved like
  the vault's other files (`creation_blocker`, `requireUnusedName`).
- **Continuing or starting fresh.** A save that stamps anything continues
  under the writer file's id only if the copy in memory has a row for
  that id holding exactly the writer file's stamp. Otherwise it takes a
  fresh random writer id first. That covers a missing or unreadable
  writer file; a copy that lacks some of this device's writes, such as a
  generation, a displaced copy, a bucket copy that never received them,
  or a restored backup; and another process that saved under the id
  after this copy was read. Continuing would let this device's next
  stamps claim writes the copy never held, and a merge would read those
  as deleted (proposal, section 2). A fresh id costs one 17-byte row.
- **Order.** Under a lock that keeps every other Keptino process on the
  device from saving this vault, and the head's other replacements of the
  vault file out (ADRs 0092, 0093): read the writer file, encode, write the
  writer file durably, then write the vault file. Every path that saves
  follows it. On Android, a save and a protection change both call
  `Core.save` outside the revision lock today (`VaultViewModel.kt:901`,
  `:950`). A vault file ahead of its writer file never occurs.
- **A refused save**, over a budget of ADR 0006 or past the last stamp,
  leaves the stamps, the table and the writer file as they were, as it
  leaves the revision.
- A save that stamps nothing leaves the writer file alone.

### Older heads

Heads without this record keep every new field and the merge record, which
they show as an entry of a later kind. Deleting it loses the evidence of
earlier deletes, except what step 1 rebuilds. An edit they make keeps the
stamp and changes the content, which step 4 finds. An entry they add has no
id or stamp, which steps 2 and 3 give it. A delete they make leaves the
table covering what it removed.

### Malformed bookkeeping never blocks opening

A field of the wrong length or form counts as missing, as steps 1 to 4
say. A siblings field, ids 18 to 31, or a history setting or change log
that does not parse is kept as read. No copy that opens today is refused
by this record. The new parsers run under `libkeptino/src/fuzz.rs`.

### Size

A converted entry gains an id (21 bytes with its field header), a stamp
(21) and a content digest (13), plus a derived writer's row (17): about
72 bytes, which do not compress. A vault of 100 entries gains about 7.2
KB. A small vault holds up to 32 KiB of compressed data in 49,632 bytes;
past that the file grows, within the 64 MiB budget. The merge record
counts toward the record budget.

### Unchanged

- The envelope, the meta entries, the revision and the rollback floor,
  the ranking of ADR 0092, and the repair of ADR 0093.
- What a head shows and how it edits, but for the merge record's name.
- A fork is still settled by opening one whole copy: nothing merges.

## Not in this record, and tracked

Each a pair of its own, in the proposal's order:

- **0095, core**: the merge, meeting the proposal's acceptance list. It
  also settles sibling matching by content digest for a copy without a
  merge record, how entries of an unknown kind merge, and two copies
  under one salt with different vault ids.
- **0096, Linux**: merging at unlock and once at save, choosing between
  siblings (the proposal's open item 2), the one-line report, and the
  warning for a stamp more than 24 hours ahead.
- **0097, Android**: the same.
- **Later**: merging across a password change (section 4.9), then the
  audit trail's pairs, whose 16 KiB history cap is still open.

## Choices that remain

1. **The merge record's name.** A label older heads show, over the empty
   name, which they would list as a blank row that reads as damage.
2. **Stamps at save, not at each store**: only a save knows which
   writer id it may continue under.
3. **Whole writer ids in stamps**, 7 bytes more each than the
   proposal's index: about 700 bytes in a 100-entry vault.
4. **A derived writer for each converted entry**, 17 bytes, not one for the
   whole vault, whose latest stamp would cover an entry an older head added
   later with an earlier modified time: a merge would read that entry as
   deleted.

## Verification

Core tests:

- Encodings round-trip. Events of known and unknown actions round-trip;
  a 70-byte name is cut to at most 64 bytes at a character boundary.
- Test vectors fixed in the tests, from stated inputs: an entry id, a
  content digest, both derived writer ids and a vault id.
- Every pre-0094 fixture opens with each known-kind entry holding the
  expected id, derived stamp and content digest, and one derived row each.
  Saving and opening again changes nothing more. Two stores converting
  one copy apart give the same plaintext records; whole files differ by
  their fresh nonces, so they are not compared.
- Step cases: the merge record deleted (the table rebuilt from the stamps
  of entries, siblings and later kinds; no vault id), a pre-0094 copy (a
  vault id from the salt), a malformed table beside a readable vault id
  (the id kept), two merge records, a writer id given twice, a stamp above
  its writer's row, an entry edited with its bookkeeping kept as an older
  head does, and an entry of an unknown kind kept byte for byte.
- Shared ids: two entries holding one entry's derived id, where the
  entry whose derivation gives it keeps it; neither deriving it; a
  duplicate id that is itself taken. Each reassigned entry gets a
  distinct id and derived stamp, the same on every open.
- The merge record deleted while a sibling and an entry of a later kind
  carry stamps: after a save and a reopen, each stamp still names the
  same writer.
- Saving: only added and changed entries take stamps; storing unchanged
  content takes none; stamps rise strictly; a clock behind the floor; a
  counter at 65,535; the last stamp refuses the save; a refused save
  leaves the stamps, the table and the writer file as they were.
- In one unlock: change A to B and save, save unchanged, change back to
  A and save. Each change takes a stamp and the unchanged save none.
- Neither the content digest nor a derived stamp is ever in the clear
  field cache or `get_field`, and no writer table outlives the sealed
  merge record in the clear.
- Store ownership: an entry carrying another entry's id, stamp and
  siblings, stored under a new name, gets a fresh id and none of them;
  stored over its own name, it keeps the stored ones.
- The merge record never appears in names, find, list rows, counts, tag
  search or the health report. A user's entry under its name is refused.
  A copy whose user entry already holds `Keptino merge record` opens, and
  its merge record takes `Keptino merge record (2)`.

Heads:

- The writer file: a save continues when the stamps match, and takes a
  fresh id when the file is missing or short, holds a lower or higher
  stamp, or names an id the table lacks. With the vault write failed before
  the replacement, the memory stays as it was and the next save takes a
  fresh id. A failed sync after it is synced again; if that fails, or the
  read-back does, the session writes and uploads nothing until the vault is
  opened again. On Linux, two processes saving one vault never both
  continue under one id.
- A new committed fixture written by the core holds: a merge record with
  130 writers, a derived row, history on with an epoch, two events (a
  delete with its name, and an unknown action), an unknown merge-record
  field, and entries stamped by two writers, one with a sibling, one
  changed as an older head leaves it, and one unstamped. Both heads open
  it. A save keeps the siblings, the history setting, the log and the
  unknown field byte for byte, and the parity recomputes. The manifest
  records the expected ids and stamps.
- Once, before the push: an e23538d head, the last without this record,
  opens the fixture, edits one entry, deletes one, adds one, stores one
  under a new name and saves. This record's core reads the result as
  steps 2 to 4 say, with no two entries sharing an id, and finds the
  merge record byte for byte as it was.
- `ci/check.sh` passes, with the Android unit and emulator suites. Codex
  reports the size of a 100-entry vault after conversion.

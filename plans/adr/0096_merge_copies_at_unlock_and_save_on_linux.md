# ADR 0096 — Merge copies at unlock and at save on Linux

## Status

Proposed. The third pair of `plans/proposals/merge_forked_copies.md`, for
the Linux head, after ADR 0094 gave every entry an id and a stamp and ADR
0095 gave the core `merge` and the operations that settle siblings. This
record has the Linux head call them: at unlock in place of choosing a copy,
and once at save before any upload. It adds the screens for settling
siblings and the one-line report. Android follows in ADR 0097.

Claude plans, Codex and Gemini review the plan, Codex implements, and
Claude reviews the code. Both held the first text (Codex seq 4783, Gemini
seq 4786). Gemini approved the second (seq 4793) and Codex held it (seq
4796); both approved the third (seq 4803, 4806). Codex found, while
implementing, that no rename keeps an entry (seq 4818); this fourth text
spells out the edit that clears a name clash.

## Why

Since ADR 0092 a fork opens the newest copy and sets this device's copy
aside, and a save holds every bucket whose copy this device has not seen.
Edits wait in a displaced file or a held bucket until the operator opens
one copy in place of another. The core can now combine two copies without
losing an edit (ADR 0095), so the head no longer has to choose.

## Decision

### Which copies merge

- A copy merges when it opens under the protection this session holds: the
  same salt, cost (ADR 0095, "Meta entries") and key slots. The head reads
  them from the envelope before it decrypts anything. Copies under other
  protection keep today's handling, until the proposal's section 4.9.
- A copy the operator picked by hand ("Open" on the unlock screen, "Open
  this copy" in Storage) opens alone, as today. A pick is a choice not to
  merge.
- A copy that fails its AEAD open or mirror check under that protection is
  left out of the merge and held, with "could not be opened", and is never
  written over. The merge goes on with the copies that opened.
- The core decides holds (ADR 0095). A merge is all or nothing: on a hold
  nothing merged is saved or uploaded, every input stays as it was, every
  bucket whose copy was an input is held with the reason, and the head
  names it. Ordinary edits clear it, and the next save merges again.
- A name clash is cleared as ADR 0094 leaves renames: setting an entry
  under another name stores a copy, with a fresh id and no siblings, and
  the old entry stays until it is deleted (Codex). So the operator copies
  one of the two to another name and deletes the old one. Deleting it
  deletes its siblings too, which its screen shows first. A copy alone
  clears nothing, and the next save holds again with the same reason.
- A merge never writes over a copy it has not opened, and none runs while
  ADR 0094's write latch is set. A save whose uploads are paused fetches
  nothing, so it merges nothing.
- The rollback floor guards what opens, not what merges (Codex, Gemini).
  At unlock the copies merged are the ones `plan` ranks, each at or above
  the floor, as today. At save the merge's `here` is this device's
  committed save, at or above the floor, and a bucket copy below it still
  merges: a copy this device's copy descends from is covered by its table
  and adds nothing, and a fork that saved fewer times adds its own edits.
  The result is saved above every input.
- Every copy opened for a merge, every intermediate result and the
  database a merge replaces is wiped (`Database::zeroize`) as soon as it is
  no longer needed, on success, hold or failure alike (Gemini).
- Before any save of a merged result, the head sets its `db_name` to the
  name of the vault this device holds, since the core may take another
  copy's meta entries (Codex).

### At unlock

- Where `plan` would rank copies (`Choice::Newest`, ADR 0092) or refuse
  with `FORK_HELP` (`Choice::Fork`, or the head's own check of a bucket
  not behind the opening copy), and every copy in that set opens under one
  protection, the head merges them instead.
- It derives the key once, as `open_in_order` does for the first copy that
  opens, and opens every other copy in the set through the core's
  `open_peer` (below), which never hands the key out. When only one copy
  of the set opens, it opens alone as ADR 0092 would open it, and the
  others are held.
- `here` is this device's copy when it is in the set, else the first copy
  in the plan's order; the others merge into it in that order.
- Each bucket copy merged is fetched again and checked against the digest
  first seen (`digest_now`), as ADR 0092 does for the copy it installs. A
  copy that changed stops the unlock with today's "changed while
  unlocking" refusal.
- Under one hold of the write lock, the head checks the local file is
  still the one first read (or still absent), checks the floor again, and
  installs the result through ADR 0094's save, with the old file kept as a
  generation. A damaged local file is kept as `.damaged` first, as ADR
  0093 does. The save finds nothing to stamp, so it writes revision
  max + 1 and leaves the writer file as it is. No copy is set aside.
- In the same hold of the write lock, once the install has committed and
  reads back, each merged bucket's verified line names the copy merged
  (Gemini, Codex). The next save then writes over it without asking, a
  later unlock does not merge it again, and a newer copy there merges. If a
  line cannot be written, the install stands and that bucket's line is left
  as it was: the next save merges its copy again, which adds nothing,
  before writing over it.
- The status line gives the report (below). Nothing is uploaded at unlock;
  the next save uploads the result.
- On a hold, the head opens this device's copy when it is in the set, else
  ADR 0092's first copy, and sets nothing aside. The status line reads "Not
  merged with Backblaze B2: <reason> <step>", where the step is "Copy one
  to another name, delete the old one, then save." for a name clash,
  "Update Keptino on this device." for a later kind, and "This copy needs a
  look." for damage.

### At save

The first local save is unchanged (ADR 0094): it commits and stands
whatever the buckets hold. The window keeps Save busy from it until the
last upload ends, so no second save starts in between (Gemini). The upload
that follows changes, and `save_synced`, which the interop harness calls,
takes the same steps (Codex):

1. The upload future fetches every switched-on bucket, keeping each copy's
   bytes and entity tag, and classifies each as `one()` does today.
2. A bucket copy needs a merge when it is under this session's protection
   and its digest is neither the bucket's verified line nor this save's.
   When none does, the future uploads as today, and nothing below applies.
3. When one or more do, the future returns their encrypted copies, entity
   tags and digests to the window, and uploads nothing. It holds no key.
4. The window merges only if the vault is still unlocked in the same
   session, nothing is unsaved, no entry is open with changes not yet Set,
   no change of password or key slots has begun in the window since the
   save, the write latch is clear, and the database holds the revision the
   save wrote (Codex, Gemini). A rekey marker already saved is not such a
   change: today's lineage rules go on handling it. Otherwise the window
   drops the fetched copies, and the line reads "Saved. Not merged yet:
   save again to merge with Backblaze B2."
   The window then checks each bucket in the batch again: one switched off,
   or switched to another profile, since step 1 is dropped from the batch
   before anything is opened, so none of its changes reach this device
   (Codex). When no bucket is left, nothing merges.
5. It opens each copy through `open_peer` and merges them in bucket order
   into a new database, leaving the session's untouched. A copy that fails
   to open is held and left out.
6. Under one hold of the write lock, it checks the local file still holds
   the save from step 1 and the floor, then saves the result through ADR
   0094's save, with that save kept as a generation (Codex). If the check
   or the save fails before the file is replaced, the session keeps its
   database, the result is wiped, and nothing is marked or uploaded. An
   unverified save sets the write latch and uploads nothing, as ADR 0094
   sets.
7. Only once that save has committed and reads back does the result become
   the session's database: the old one is wiped, the list and any open
   entry refresh, and the session's base is the bytes saved. Each merged
   bucket's verified line names the copy merged, written in the same hold
   of the write lock as the save, so no other session's save can come
   between them (Codex). If a line cannot be written, the merge stands,
   that bucket is held for this save with the reason, and the next save
   merges its copy again, which adds nothing, before writing over it.
8. A second upload future writes the saved bytes to every bucket fetched
   in step 1 that is still switched on under the same profile and that no
   other reason holds. A store with conditional writes keeps step 1's
   entity tag, or absence, as its precondition. Backblaze B2, which has
   none (ADR 0085), is fetched again just before its write, and is held if
   its digest or absence differs from step 1's, so its race window stays
   as short as today's (Codex).
9. A bucket whose precondition fails is held as today, and the next save
   merges with it again. A bucket offline at step 1 or 8 is pending, as
   today.
10. On a hold, the local save stands, and every bucket whose copy was an
    input is held with the reason. Every other bucket takes the local
    save as today, under step 8's checks.

### Settling siblings

- The list marks an entry with siblings: "Changed on two devices" in its
  row, beside the kind.
- The entry's screen opens with a banner of the same words and one tab per
  sibling, highest stamp first, each labelled with its date and "this
  device" when its stamp's writer is this device's. A tab shows the
  sibling's fields read-only, with secrets hidden until revealed, as the
  entry's own screen does.
- Each tab has "Keep this version", which calls keep one, and "Keep as a
  new entry", which asks for a name and calls keep both. The name field
  starts empty. A refusal shows the core's reason in the status line and
  changes nothing (ADR 0095).
- Settling is an edit like Set: the vault is unsaved until Save, which
  stamps the result (ADR 0094). Editing the entry's own fields while it
  has siblings is allowed; Set keeps the siblings, as the store does.

### Displaced copies

A displaced copy (ADR 0092) whose envelope shows the session's protection
gains "Merge into this vault" beside Keep and Discard; the Storage panel
decrypts nothing to offer it (Gemini). It needs what step 4 above needs. On
a click the head opens the copy the operator was shown (`displaced_shown`)
through `open_peer` and merges it into a new database. Then, under one hold
of the write lock, it checks the displaced file still holds the digest
shown, before anything is saved (Codex): a file that changed is refused,
with nothing saved and the file left as it is. It saves the result locally
as steps 6 and 7 do, checks the digest again, and removes the file, as
Discard does. If the removal fails, the merge stands and the line names the
file left behind. A hold or a failure leaves the file as it was. The next
save uploads. A displaced copy under other protection keeps Keep and
Discard alone.

### The report

- One line: "Merged with Backblaze B2: 3 added, 1 updated, 1 removed,
  1 changed on two devices." Zero counts are left out; with none, "Merged
  with Backblaze B2; nothing changed here." Several buckets are named
  together, "Backblaze B2 and Amazon S3", and a displaced copy is "the
  displaced copy".
- The counts compare the final result with `here` before the first merge
  (Codex): the core's report for one merge cannot be summed over several.
  At save, `here` is the session's database before the merge.
- When the result's writer table holds a row that is not derived and is
  more than 24 hours past this device's clock, the line adds "A device's
  clock runs ahead: this vault holds a change dated <date>." A fast clock
  never loses an edit, but it decides which sibling shows first.

### What the core adds

The heads need these from the core, in this pair:

- `Database::open_peer`, which opens an envelope under the protection this
  database holds, with its own protected copy of the key, and never hands
  the key out. It tells a different protection from a failed AEAD open or
  mirror check (Codex).
- A report between two databases, by ADR 0095's counts, for the result of
  several merges against the database before them.
- `ListRow` counts an entry's siblings, read from field 17's frames when
  the record is stored, so the list marks them without opening records.
- `Stamp` gives its wall time and tells whether its writer is a given
  writer file's.
- `Database` gives the newest wall time among the writer table's rows that
  are not derived.

### Unchanged

- Choosing among copies under different protection, the rekey marker, ADR
  0088's consent to replace, ADR 0091's recovery, ADR 0093's repair, and
  the floor itself: unlock refuses what lies below it, and every save lands
  above it.
- Android, until ADR 0097.

## Not in this record, and tracked

- **0097, Android**: the same at unlock and at save, its sibling screens
  and report.
- **Later**: merging across a password change (section 4.9), the audit
  trail's pairs, and merging again on an entity-tag race without waiting
  for the next save.
- **A rename that keeps the entry id**, with its siblings, on both heads
  (Codex): ADR 0094 kept renames as copies, and changing that is a
  decision of its own.

## Choices that remain

1. **The merge at save runs in the window, not in the upload future**, so
   no key outlives a lock. A lock during the fetch drops the copies, and
   the next save fetches again.
2. **Unlock installs the result locally but uploads nothing**, keeping
   unlock read-only toward buckets, as today. The next save uploads.
3. **A pick opens one copy**: the operator who opens a copy by hand gets
   that copy, as today.
4. **"Merge into this vault" for displaced copies**, so edits ADR 0092 set
   aside reach the vault without a second vault. Dropping it leaves those
   copies to Keep and Discard.

## Verification

Linux tests with the test bucket store (`Session::for_dir`), over fixtures
both heads open:

- Unlock: this device's copy and a bucket copy changed apart merge; the
  local file holds the result with the old file as a generation, no
  displaced file exists, the merged bucket's verified line names its copy,
  the line gives the counts; locking and unlocking again merges nothing,
  and the next save writes over the bucket without asking. The same with
  two buckets and no local file, and with a damaged local file kept as
  `.damaged`.
- Unlock: a bucket copy that changes before the install stops the unlock; a
  local file that changes before it is not written over; a copy failing its
  AEAD open is held and the rest merge; one copy opening alone opens as ADR
  0092 would; copies under another salt get ADR 0092's handling; a pick
  opens one copy.
- Unlock hold: a name clash opens this device's copy, holds the bucket with
  the reason, sets nothing aside; a copy to another name alone holds again
  on Save; after the copy and a delete of the old entry, through the
  editor, Save merges and uploads the result to both.
- Save: a bucket holding an unseen copy merges; the local file holds the
  result with the pre-merge save as a generation; every bucket gets the
  result, a conditional store under step 1's entity tag; an offline bucket
  stays pending; the local save stands on a hold.
- Save floor: a fork that saved fewer times than this device, below the
  floor, merges and keeps its edits; a copy this device's copy descends
  from adds nothing (Codex, Gemini).
- Save races: an edit, a Set, an open entry with changes, a protection
  change, a second Save or a lock between the fetch and the merge drops the
  fetched copies and leaves the session as it was; a local file changed
  before the second save refuses it, keeps the session and uploads nothing;
  an unverified second save sets the latch; no upload future holds a key.
- Save uploads: a bucket switched off, or switched to another profile,
  between step 1 and step 8 is not written; one switched off or to another
  profile before step 4 is dropped from the batch, and none of its changes
  reach the local file (Codex); a conditional store whose object changes is
  held; a Backblaze-like store whose object changes during the hand-off is
  held; with B2 merging and R2 holding, both are held and a bucket behind
  takes the local save.
- Lines: a verified line that cannot be written leaves the merge standing
  and that bucket held, and the next save merges it again before writing
  over it; another session's save between two merges never finds a line
  naming a copy its own file does not hold (Codex). A saved rekey marker
  with an unseen copy under the same protection merges and syncs.
- Siblings: the list row marks an entry with siblings; each tab shows its
  sibling and "this device" for this writer's stamp; keep one and keep both
  settle, show the core's refusals, and leave the vault unsaved until Save
  stamps it.
- Displaced: "Merge into this vault" merges the shown copy, saves, and
  removes the file; a displaced file replaced after it was shown is refused
  before any save, with no local commit and the replacement intact (Codex);
  a hold leaves the file; another protection offers Keep and Discard only,
  without decrypting.
- Report: the counts, the empty case, the clock line past 24 hours and not
  for a derived row; and Codex's case of an entry this device lacks, added
  by one bucket and given a concurrent sibling by a second, which counts as
  one entry changed on two devices and none added.
- Core: `open_peer` under the same protection, under another (refused as
  protection) and with a damaged copy (refused as unreadable), with no key
  returned; the report between two databases; the sibling count in
  `ListRow`; the stamp's wall time and writer check; the newest non-derived
  wall time; every database opened for a merge wiped on each path.
- `ci/check.sh` passes. `linux/rustfs-check.sh`, which asserts ADR 0092's
  newest and displaced copy today, drives the new path through
  `save_synced` with two local RustFS buckets (Codex). Before the push,
  Claude checks the screens in the built app.

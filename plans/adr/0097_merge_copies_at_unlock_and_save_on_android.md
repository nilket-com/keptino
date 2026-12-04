# ADR 0097 — Merge copies at unlock and at save on Android

## Status

Proposed. The fourth pair of `plans/proposals/merge_forked_copies.md`,
after ADR 0096 made the Linux head merge copies at unlock and once at save
(pushed 82a27b1). This record does the same on Android, with the same
rules, and names only what differs there. It adds no core operation: it
carries across JNI the ones ADR 0096 added (`Database::open_peer`,
`report_between`, `ListRow::siblings`, `Stamp::wall_time_ms` and
`is_writer`, `Database::newest_writer_wall_time_ms`) and ADR 0095's
`siblings`, `keep_one` and `keep_both`.

Claude plans, Codex and Gemini review the plan, Codex implements, and
Claude reviews the code. Both held the first text (Codex seq 4894, Gemini
seq 4897). Gemini approved the second (seq 4904) and Codex held it (seq
4907); this third text answers Codex.

## Why

Today a phone and a laptop that edited one vault apart still leave the
phone choosing a copy: ADR 0092 opens the newest one and sets the phone's
aside, and a save holds every bucket whose copy the phone has not seen.
With merging on Linux only, every fork that reaches the phone first still
meets the old choice. The operator uses both heads on one vault.

## Decision

ADR 0096's rules hold on Android unless this record names a difference:
which copies merge, all or nothing, the floor guarding what opens rather
than what merges, wiping every database a merge opens or replaces, binding
the vault's name before a save, name clashes cleared by a copy and a
delete, the report, and the clock line. So do the fixes its code review
added, each named below where Android meets it. Its words map to Android as
follows:

- **The write lock** is `revisionLock`, the monitor every save, adopt,
  floor change and bucket record already takes (`VaultStorage`).
- **The write latch** is `UnverifiedVaultSave`: an unverified save locks
  the vault, as ADR 0094 has it on Android. A merged save that is not
  verified does the same, and nothing is uploaded.
- **Verified lines** are each bucket's `verified` digest in the vault's
  `.buckets` record (`BucketRecord`).
- **Unsaved** is `dirty`; **an entry open with changes not yet Set** is
  `editing`; **the session** is the ViewModel's `generation` and
  `handle`.
- **The status line** is `vm.status`.

### Where merging applies

Only on the bucket profile path. The legacy path keeps today's handling and
never merges: settings still in the single-bucket form from before ADR
0089's switches, "Adopt bucket copy", and a password change still finishing
under its `.keptino.rekey` marker. Merging across protection is section
4.9's.

### The core across JNI

Native code keeps the key. Kotlin holds only the vault's handle, as today.
No new core operation is added; these JNI calls are:

- `Core.protection(file)`: a fingerprint of an envelope's salt, cost and
  key slots, read with `Envelope::parse` and nothing decrypted (Gemini).
  Unlock, the save's probe and the Storage panel compare copies with it,
  never by salt alone. `open_peer` still checks the database's own
  protection when it opens a copy.
- `Core.mergeAndSave(handle, copies, here, writer, commit)`. Its inputs are
  the database behind the handle, as input 0, and each of `copies`. `here`
  names the input the report counts from and a hold opens: the phone's copy
  at unlock when it is an input and opens, else input 0 (Codex, Gemini).
  The call opens each copy under the handle's protection (`open_peer`),
  merges every input that opened into `here` in order, binds the result's
  `db_name` to the name the handle was opened under, and encodes it with
  ADR 0094's save.
- It skips `commit` and leaves the handle unchanged when fewer than two
  inputs opened, and on a merge hold. On a hold whose `here` is not input
  0, the handle's database becomes `here`'s and the other is wiped, so the
  phone's copy is the one that stays open (Gemini).
- Otherwise it calls `commit` with the bytes, the writer stamp, the
  revision, and for each input that opened its index, revision and digest
  (Codex). Only when `commit` returns does the result replace the database
  behind the handle, and the old one is wiped. When `commit` throws, the
  result is wiped and the handle is unchanged.
- It returns, for each input, merged, held with the core's reason, or not
  opened (another protection, or a failed AEAD open or mirror check), the
  report from `report_between` against `here`, and the problems `commit`
  returned (below).
- `Core.siblings(handle, name, writer)` returns each sibling's opaque
  selector, its date, whether `writer` (the `.writer` bytes `VaultStorage`
  read and checked) wrote it, its kind, its fields that are not secret, and
  which secret fields it holds. No secret crosses JNI there (Gemini). The
  selector is issued and checked natively: one for a sibling set that has
  since changed is refused with ADR 0095's "That entry version is no longer
  available." (Codex).
- `Core.siblingField(handle, name, selector, field)` returns one secret,
  only when Reveal is pressed, as `Core.getField` does today.
  `Core.keepOne(handle, name, selector)` and `Core.keepBoth(handle, name,
  selector, newName)` settle, over ADR 0095's operations.
- `listRows` adds each entry's sibling count (`ListRow::siblings`).

### The commit

Every merge that saves goes through one storage entry point,
`VaultStorage.mergeAndCommit`. It takes `revisionLock`, then calls
`mergeAndSave`, which takes the handle's lock: the order an ordinary save
already uses, so the two never wait on each other (Codex). `commit` runs
inside that hold of `revisionLock`, and does, in order:

1. Admits the commit: `generation` is the one the merge began in, the
   unlock's `key.beginCommit` gate still holds at unlock, and the bucket
   settings are those the copies were fetched under. Otherwise it throws,
   and nothing is written (Codex, Gemini). This check is the lock boundary
   (below).
2. Checks the local file still holds the bytes the merge started from:
   those first read at unlock, or still absent; the save's own bytes at
   save; and, for a displaced copy, the displaced file still holds the
   digest shown. Checks the floor against every input's revision at unlock,
   and against the save's revision at save.
3. Installs the result by one of three branches (Gemini): over a damaged
   local file, `VaultRepair.keepDamaged`, which keeps `.damaged` and has no
   `.1` to keep; over a healthy file, the old bytes to `.1` and then
   `writeDurably`; with no local file, `writeDurably` creating it. The
   writer stamp is written first when the save gives one.
4. Reads the local file back and compares it with the bytes encoded, as ADR
   0096 does before it takes a result; `writeDurably` reads back only when
   the directory sync fails, so this read is its own step (Codex). A
   mismatch throws `UnverifiedVaultSave`.
5. Accepts the revision. A failure here throws `UnverifiedVaultSave`, as an
   ordinary save does, and the vault locks.
6. Writes the verified digest of each merged input's bucket and of every
   bucket holding the same bytes, and, for a displaced copy, checks the
   digest shown again and removes the file. A failure in this step is
   caught and returned as a problem, never thrown: the merge is durable,
   and the handle takes it (Codex). The bucket whose record failed is held
   for this save, as in ADR 0096.

**The lock boundary** is step 1 (Codex). `lock()` does not take
`revisionLock`. A lock before step 1 makes it throw, and the merge writes
nothing. A lock after step 1 clears the screen and moves `generation` at
once, while the admitted commit finishes and stays durable, as a save
pinned by `savingHandle` does today; the handle takes the result and then
closes, and its status line and every upload it would start are dropped.
The next unlock opens the merged file.

### At unlock

- Where `syncDecide` answers newest or fork, or Android's own checks find a
  fork (`BucketSync.inspect`), and every copy in that set shows one
  protection (`Core.protection`), the phone merges them instead.
  `openCandidates` opens the first that authenticates in ADR 0092's ranked
  order, as today, and `mergeAndCommit` takes it as input 0 and the others
  as `copies`, with `here` the phone's copy when it is among them.
- Each bucket copy is fetched again and checked against the stamp first
  seen, through `BucketSync.candidate`, as today. A copy that changed stops
  the unlock with "The vault changed while opening".
- When fewer than two inputs open, unlock goes on as ADR 0092 does with the
  copy `openCandidates` opened and its original index, so its displacement,
  records and upload pause are unchanged (Codex, Gemini).
- On success no copy is set aside. Buckets holding the same bytes as an
  input share its verified digest. A bucket holding bytes that did not open
  is held without "Open bucket copy" or "Replace bucket copy", which are
  offered only for a copy that opened.
- On a hold the phone's copy stays open when it opened, else input 0, and
  nothing is set aside. Before its handle is shown, the phone checks under
  `revisionLock` that the copy that stays open is at or above the floor,
  which another session may have raised meanwhile, and accepts its
  revision, with ADR 0092's guard and ADR 0093's repair for that copy and
  no displacement; a copy now below the floor is refused as a rollback, as
  unlock refuses one today (Codex). Rows are settled for that copy, as
  `BucketSync.opened` settles them. Every bucket whose copy was an input is
  held with the reason, except one holding the copy that stays open, which
  keeps the state it has (Gemini).
- After a merged or held unlock, the catch-up upload to pending buckets
  that unlock runs today (`publishAll` with `pendingOnly`) is skipped:
  unlock writes to no bucket, and the next save uploads (Codex, Gemini).

### At save

The local save (`VaultStorage.save`) is unchanged and stands. `busy` stays
set from it until the last upload ends, as it does today. The upload that
follows changes:

1. `publishAll` fetches every switched-on bucket, keeping each copy's bytes
   and entity tag, and classifies each as `publish` does today.
2. A copy needs a merge when it shows the session's protection and its
   stamp is neither the bucket's verified digest nor this save's. When none
   does, buckets upload as today.
3. When one or more do, nothing is uploaded; the copies, entity tags and
   stamps return to the ViewModel. No key or handle reaches the upload
   work, as today.
4. The ViewModel merges only if `generation` and `handle` are those of the
   save, neither `dirty` nor `editing` is set, no change of password, key
   slots or protection strength has begun since the save, and the handle
   holds the revision the save wrote. Otherwise it drops the copies, and
   the line names the buckets: "Saved. Not merged yet: save again to merge
   with Backblaze B2." It then drops any bucket switched off, or moved to
   another profile, since step 1, so none of its changes reach the phone.
5. On `Dispatchers.IO`, with the handle kept from a lock as `savingHandle`
   keeps it today, it calls `mergeAndCommit` with the session's database as
   input 0 and `here`, and the batch's copies.
6. A second `publishAll` writes the saved bytes to every bucket fetched in
   step 1 that is still switched on under the same profile and that no
   other reason holds, with step 1's entity tag or absence as the
   precondition.
7. Backblaze B2 (`conditional = false`) is fetched again just before every
   write, an ordinary save's included, and held if its stamp or absence
   differs from the fetch that classified it. Waiting for every bucket's
   fetch never widens its window (ADR 0096's review).
8. Holds, failed preconditions, offline buckets and a hold from the merge
   are handled as ADR 0096's steps 9 and 10 handle them.

Save keeps `busy` set from the first save to the last upload, and the task
wrappers refuse edits, Set, switches and protection changes while it is
set, so step 4 meets those only when they were there before Save. A lock
during steps 1 to 4 moves `generation`, and the copies are dropped. A lock
during step 5 acts at the commit's lock boundary: before it, nothing is
written; after it, the merge stays durable on the phone, and no status
update or upload follows (Codex).

### Settling siblings

- A row with siblings shows a "changed" badge beside "set" and "weak", and
  its subtitle reads "Changed on two devices".
- The entry editor opens with a banner of the same words and one card per
  sibling, highest stamp first, each with its date and "this device" for
  this device's writer. A card shows the sibling's fields read-only, and
  its secrets masked; Reveal fetches one with `Core.siblingField`. The
  revealed arrays are wiped when the card changes, the editor closes, the
  vault locks, and the app stops (`maskRevealedFields`, Gemini).
- Each card has "Keep this version" and "Keep as a new entry", which asks
  for a name (empty to start). A refusal shows the core's reason in the
  status line and changes nothing. Settling sets `dirty`; Save stamps it.
- Deleting an entry with siblings warns first: "This deletes its other
  versions too." A name clash names the step "Copy one to another name,
  delete the old one, then save.", as on Linux: Android also stores a
  renamed entry as a new one (ADR 0094).

### Displaced copies

The Storage panel's displaced section gains "Merge into this vault" when
`Core.protection` of the copy matches the session's; nothing is decrypted
to offer it. It needs what step 4 needs. On a click the phone reads the
copy whose digest was shown (`pinned`), keeps the handle as `savingHandle`
does, and calls `mergeAndCommit` with the session's database as input 0 and
`here`. `commit` checks the displaced file before writing and removes it
after, as above (Gemini). A changed file is refused with nothing saved. A
failed removal leaves the merge standing and names the file. The next save
uploads.

### Strings

Every line is ADR 0096's, written in the Kotlin as Android's strings are
today, with bucket names joined by `ListFormatter`.

### Unchanged

The legacy path, choosing among copies under different protection, ADR
0091's upload of this device's copy, ADR 0093's repair, ADR 0090's drafts,
and the floor itself. "Replace bucket copy" writes at once, as today
(`BucketSync.replace`), so its consent never reaches a save; it is now
offered on a held row whose copy opened.

## Not in this record, and tracked

- Merging across a password change (section 4.9) on both heads, then the
  audit trail's pairs.
- A rename that keeps the entry id, on both heads (ADR 0096).
- Two Linux notes from ADR 0096's code review, as a `fix:` commit: its
  merge at unlock does not reconcile the rekey marker as ADR 0092's path
  does, and on a hold a bucket holding this device's own copy shows as
  held.

## Choices that remain

1. **A merged save keeps the `.1` generation on Android**, as `adopt`
   does, so a merge never leaves the phone without the save before it,
   though an ordinary save keeps none.
2. **No JVM key or database**: merging happens behind the handle, and the
   new database takes the handle's place only after the commit.
3. **The legacy path does not merge**: it serves settings not yet moved
   to switches, an adopted copy, and a password change still finishing.

## Verification

- Host Rust tests in `android/droid`, on the native operations (JNI
  invocation is off there): `mergeAndSave`'s inputs and `here`, its
  outcomes, the `commit` it skips with one input or on a hold, the hold
  that leaves `here`'s database behind the handle, the result kept on a
  returning `commit` and wiped on a throwing one, the bound `db_name`, the
  report against `here`; `Core.protection` against salt, cost and slots;
  sibling selectors, a stale one refused, no secret in `siblings`.
- Instrumented tests for the Kotlin side, updating `BucketForkTest` and
  `BucketSyncTest` where they assert ADR 0092's newest and displaced copy:
  the commit's lock order, checks, three install branches, `.1`, the read
  back, records and returned problems, and `UnverifiedVaultSave`; unlock
  merges a fork, sets nothing aside, writes no bucket, and a second unlock
  merges nothing; a changed copy stops unlock; one copy opening alone
  displaces and pauses as ADR 0092 does; a bucket ranked first with the
  phone's copy valid, on a hold, leaves the phone's copy open and its
  bucket unheld; a floor raised between the probe and a hold refuses the
  stale copy (Codex); a copy that did not open offers no Open or Replace.
- Save: an unseen copy merges, uploads with step 1's entity tags and keeps
  `.1`; a Backblaze-like copy changed after its fetch is held, on an
  ordinary save with a slow second bucket too; a bucket switched off before
  step 4 is dropped and its changes stay out; an editor already dirty drops
  the batch, and the line names the buckets; a lock during the probe writes
  nothing; a lock just before the commit's admission writes nothing, and
  one just after it leaves the merge durable with no status and no upload
  (Codex); the local save stands on a hold.
- Editor and Storage: the sibling cards settle, fetch a secret only on
  Reveal and wipe it on a card change and on `onStop`, and set `dirty`;
  Delete warns of other versions; a name clash clears through a copy and a
  delete in the editor; "Merge into this vault" merges, removes the file,
  refuses a replaced file with nothing saved, and keeps the lock boundary.
- `android/interop`: the Linux and Android vault binaries each edit a vault
  apart through RustFS, each merges the other's copy, and both results open
  with the same entries on both heads.
- `ci/check.sh` passes, and `android/test-emulator.py` runs the new tests.
  Before the push, Claude checks the screens on the emulator, driving it
  with `adb` and reading `screencap`.

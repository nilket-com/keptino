# ADR 0100 — Merge across a password change on Android

## Status

Proposed. The Android head of section 4.9 of
`plans/proposals/merge_forked_copies.md`, after ADR 0098 gave the core
`merge_across` and ADR 0099 gave the Linux head "Merge with this copy" and
the input digests in the core's sync history. This record does the same on
Android, with ADR 0099's rules, and names what differs there.

Claude plans, Codex and Gemini review the plan, Codex implements, and
Claude and Gemini review the code. Both held the first text. Gemini (seq
5114): the evidence was removed while a switched-off bucket still named
an older copy, only a password change carried it, and the handle pinning
and `onStop` were not spelled out. Codex (seq 5123): a later password
change could promote an unmerged fork to a predecessor, a damaged or
half-written evidence file must fail closed and survive a process death,
and a switched-off input bucket must keep the evidence. This second text
takes them all.

## Why

A copy under other protection is never merged on the phone. A bucket under
another salt shows "Conflict · different vault" and offers "Open bucket
copy", which replaces the phone's copy; a fork that only changed its key
slots shows as a conflict and offers Replace; a displaced copy under other
protection offers only Keep and Discard. The operator uses both heads on
one vault, so a password changed on the laptop meets the phone's edits
here.

## Decision

ADR 0099's rules hold on Android unless this record names a difference:
where the action is offered, the vault id check, choosing the protection
with no default, confirming each loss, the input digests behind wherever
found, exact evidence first under the named salts, carrying the evidence
through later merges and password changes, restoring it when the save
fails, and the report. ADR 0097's words map as before: the write lock is
`revisionLock`, the latch is `UnverifiedVaultSave`, unsaved is `dirty`, an
entry open is `editing`, and the session is `generation` and `handle`.

### Where it is offered

- Only on the bucket profile path, as ADR 0097's merges. The legacy path,
  and a password change still finishing under its `.keptino.rekey`
  marker, offer nothing new.
- A Storage row whose bucket's copy shows other protection than the
  session's (`Core.protection`, salt, cost and key slots) gains "Merge
  with this copy", whatever its status: "different vault" for another
  salt, or a conflict for a copy that kept the salt and changed only its
  key slots.
- Each observation keeps its protection fingerprint after a save's probe
  and after a publish, as it does at unlock, so a row can be offered the
  action without a fetch (today the field is cleared by both).
- The displaced copy gains "Merge with this copy" when its protection
  differs, beside Keep and Discard. Under the same protection it keeps ADR
  0097's "Merge into this vault".
- The unlock choice, when it offers a copy under another salt, adds the
  line: "A bucket holds this vault under another password. To keep the
  edits of both, open this device's copy, then choose Merge with this copy
  in Storage."

### Before anything is opened

- The action starts when the vault is unlocked, not `busy`, neither
  `dirty` nor `editing`, no protection change is running, and the vault
  shows its vault id (`Core.hasVaultId(handle)`).
- A bucket copy is fetched again and compared with the stamp the row
  showed, as `BucketSync.candidate` compares; a displaced copy is read
  pinned to the digest shown (`displacedForMerge`). A copy that changed
  is refused with "That copy changed since it was shown. Look again."
- A cost the phone cannot derive refuses, as unlock does (`check_fit`).

### Opening the other copy

- A dialog asks for that copy's password, with the randomized keypad as
  every secret field offers it.
- The phone authenticates for the pepper as unlock does, and calls
  `Core.openCopy(name, bytes, password, pepper, key)`. It derives that
  copy's key from its own salt, cost and key slots; when it has key slots,
  the security key ceremony runs over them with "Merge with this copy" as
  its purpose, the touch line and Cancel shown in the dialog, and a PIN
  asked only when the key wants one. The pepper and password arrays are
  wiped once the key is derived.
- `Core.openCopy` opens the copy with `Database::open` into a copy handle.
  A copy handle is accepted only by the calls below and by `close`; it is
  never the session's handle and never saved.
- A wrong password reads "That password does not open this copy." A
  different or missing vault id (`Core.sameVault(handle, copy)`) reads
  "Not merged: These copies do not show that they are one vault." Both
  close the copy handle.
- The copy handle is closed, and its database wiped, however the action
  ends: merged, held, refused, canceled, or the vault locked.
- `onStop` follows a key operation's rule (`cancelKeyOperation(background =
  true)`): while the system's credential prompt or USB permission dialog
  is up, it does nothing, since that prompt is what stopped the activity;
  during a security key ceremony it cancels with "Merge canceled"; and
  while the operator is on the password, protection or confirmation
  dialog, it closes the copy handle and the dialog (Gemini). A stop that
  cancels ends the attempt: a copy handle that `Core.openCopy` returns
  afterwards is closed at once (Codex).
- A call that reads two handles (`sameVault`, `drops`) locks the session's
  handle, then the copy handle, after `revisionLock` when it takes it:
  one order everywhere (Gemini).

### Choosing the protection

- `Core.protectionOf(handle)` returns the cost and each key slot's number,
  mode and the first four bytes of its credential id. `Core.drops(handle,
  copy, keep)` returns the losses ADR 0098's `drops` lists. No key or
  secret crosses JNI.
- A dialog shows "This device's copy" and the bucket's name, or "The
  displaced copy", one section each, in Android's labels: "Current: 256
  MiB · 3 passes · 1 lanes" and "Slot 1 · verified · 3fa2c1d0", or "No
  security keys", with which password opens it.
- Buttons "Keep this device's", "Keep this copy's" and "Cancel"; no
  default. When `drops` lists anything, a second dialog names each loss,
  one line each, as the Keys screen's removal does, with "Merge, dropping
  these" and "Cancel".

### The merge

- `Core.mergeAcrossAndSave(handle, copy, keep, writer, commit)` takes the
  copy handle out of the table, so only the session's handle is locked,
  in the order every save takes (`revisionLock`, then the handle). It
  calls `merge_across`, binds `db_name`, encodes the result with ADR
  0094's save, and calls `commit` as ADR 0097's `mergeAndSave` does.
- The ViewModel keeps the session's handle as a save does (`pinnedSave`,
  `savingHandle`), so a lock cannot close it during the call, and
  `VaultStorage.mergeAcrossAndCommit` runs ADR 0097's six commit steps
  under `revisionLock`. Its first step admits the commit only in the
  `generation` the action began in, with the same bucket settings, and is
  the lock boundary as in ADR 0097: a lock before it writes nothing, and
  one after it leaves the merge durable with no status or upload to
  follow (Gemini). Its base check is a save's: the local file holds the
  session's base, at or above the floor. For a displaced copy it also
  checks that the displaced file holds the digest shown (Codex). Before
  the install it stages the merge evidence (below), so a throw or a
  process death before the install leaves the evidence that stood.
- Only when `commit` returns does the result replace the session's
  database. When the copy's protection is kept, the session's native
  vault then also takes its cost and its held roaming secret, never
  before, so later password, strength and key changes run against the new
  protection; the old ones are wiped. A throwing `commit` wipes the
  result and leaves the session as it was. The copy's database is wiped
  either way.
- The ViewModel refreshes what the old protection cached: `heldFile`,
  `heldRevision`, `localBucketStamp`, `slots`, `recordedStrength`, the
  displaced copy's offer, the rows' states and the merge profiles.
- Nothing uploads; the next save does, as after ADR 0097's displaced
  merge. The line is ADR 0099's report.

### The merge evidence

Android's `.keptino.rekey` belongs to the legacy path and switches merges
off, and the bucket records lose a predecessor once a bucket is synced, so
the evidence is a file of its own.

- `<name>.keptino.merge` holds the result's salt and revision, the input
  digests, and the salts of both inputs, which need exact evidence. Its
  suffix is reserved as the other suffixes are (`requireUnusedName`), and
  is no longer than `.keptino.rekey`, so the name length bound holds
  (Gemini). It does not switch off ADR 0097's merges.
- **It survives a process death.** A write stages the new entry beside
  the one that stood, each with the salt and revision of the local file it
  describes, as `stageRekey` writes two lines. Under `revisionLock`, the
  phone takes the entry that covers the local file actually installed,
  the one with the higher revision when both do, and drops the other once
  the install has read back. A death before the install leaves the old
  entry in force, one after it the new. An install whose read-back fails
  keeps the new entry with the installed copy, and `UnverifiedVaultSave`
  latches (Codex).
- A second merge across before the uploads settle adds its inputs and
  salts. Every protection change that rekeys (a password, a strength, and
  a security key change that draws a new salt) stages it with the new salt
  and revision in the save's `beforeCommit`, keeping both lists (Gemini).
  One that keeps the salt leaves it as it is.
- It is removed under `revisionLock`, only while the local file is the
  one uploaded, as `clearMarker` removes a rekey marker, when a publish
  settles every bucket: every switched-on bucket synced, and no bucket
  record, switched off or not, naming an input or any digest other than
  the one uploaded (Gemini, Codex). A switched-off bucket whose record
  names an input keeps the evidence until it is switched on and written.
  A bucket with no record holds no known input: one switched on while the
  evidence stands and holding an input is behind; one switched on after
  it is removed is classified as any unrecorded copy.
- It is also removed when no entry covers the local file (another salt, or
  a lower revision).
- A file that does not read fails closed: the action is refused, and every
  copy whose protection differs from the local copy's, under any salt and
  with another set of key slots under the same one, is held, never ranked
  at unlock and never written over, with "This vault's merge record is
  damaged." (Codex).
- When the copy's protection is kept, a bucket record's pending rekey
  (`rekeySalt`, `predecessor`, `predecessorSalt`) is rewritten to the
  result's salt, keeping its predecessor, so a password change still
  finishing keeps its exact evidence.
- **A password change after the merge mints no new exception.**
  `prepareRekey` today makes each bucket's verified digest its
  predecessor. While the evidence stands it does so only for this
  device's base, an input, or the predecessor the record already holds;
  a verified digest that is none of these is not promoted, so an
  unmerged fork recorded earlier, in a switched-off or unreachable bucket
  too, stays held after the change (Codex).

### Writing over the inputs

- The input digests reach the core through `Core.syncDecide` and
  `Core.syncWriteDecision`, which gain them (ADR 0099's `History`).
- Kotlin's own salt rules apply ADR 0099's exact-evidence rule first, and
  treat an input digest as a copy from before the change: `inspect`'s
  states and its fork rule, `publish`'s hold of a copy under another salt,
  `observeRecovery`, and `predecessor`. A copy under a named salt whose
  protection differs from the local copy's, not an input and not a
  bucket's pending predecessor, is held and offered the action; at unlock
  it is never ranked or opened.
- A bucket switched on after the merge, with no record, that holds an
  input is behind, and its write keeps the fetched entity tag; Backblaze
  B2 is fetched again just before the write, as ADR 0097 has it.
- At unlock and at publish an exact input passes a bucket's stale
  `paused` state or merge hold, though it is still fetched fresh and
  written behind its precondition (Codex).
- `recordMerged` sets each bucket holding an input, aliases included, to
  that digest, as at an ADR 0097 merge.

### Unchanged

- The merges at unlock and at save (ADR 0097) never cross a protection.
- "Open bucket copy", "Replace bucket copy", "Adopt bucket copy", the
  floor, `UnverifiedVaultSave`, the `.1` generation.
- The file format and every committed fixture.
- No new IPC, network or plugin surface: the action fetches the one
  bucket the operator chose, which is switched on, and uploads nothing.

## Not in this record, and tracked

- Importing chosen entries from a copy with another vault id (proposal
  4.9).
- The audit trail's pairs, and a rename that keeps the entry id.

## Choices that remain

1. **A copy handle**, rather than passing the other copy's password into
   one call: the password and the security key ceremony end before the
   operator sees the two protections, and no key leaves native code.
2. **A file of its own for the evidence**, rather than per-bucket fields:
   a bucket switched on later has no record to hold them.
3. **Fetch again when the action starts**, since Android keeps no bucket
   bytes between operations.

## Verification

- Host Rust tests in `android/droid`: `openCopy` under its own salt, cost
  and key slots; a copy handle refused by every call but the merge's and
  `close`; `sameVault` with equal, different and missing ids;
  `protectionOf` and `drops` with no secret; `mergeAcrossAndSave` under
  both choices, with the result opening under the kept protection only; the
  native vault's cost and roaming secret after keeping the copy's; the
  result kept on a returning `commit` and wiped on a throwing one, the copy
  wiped either way.
- Instrumented tests (`MergeTransactionTest`, `BucketSyncTest`,
  `BucketForkTest`), under both choices where they apply: the action on a
  different-salt row, a slot-only conflict and a displaced copy, not on a
  same-protection copy; refused when busy, dirty, editing or without a
  vault id; a changed copy refused; wrong password and other vault id
  change nothing; the confirmation exactly when `drops` lists a loss; the
  copy handle closed on lock, and on stop except under the system's
  credential or permission prompt; a lock before and after the commit's
  admission; the evidence staged, and the entry for the file installed in
  force after a throw; after keeping the copy's protection, a password,
  strength and key change each succeed, and the Keys and strength screens
  show the new protection.
- Uploads: every bucket holding an input written over at the next save,
  aliases and a bucket switched on later included, also after a lock and
  unlock; a third fork under a named salt held, with and without a pending
  rekey whose old salt it shares; a slot-only fork never ranked at unlock;
  a password, a strength and a key-removal change after the merge each
  keep the evidence; the evidence kept while a switched-off bucket's
  record names an older copy, and removed once every bucket settles; a
  pending rekey's predecessor still written over after keeping the copy's
  protection.
- Codex's cases: a slot-only merge, then an ordinary rekey, with a third
  slot fork recorded in a switched-off and in an unreachable bucket; after
  reopening and switching it on, it stays held, while a genuine earlier
  predecessor is still written over. A process death on each side of the
  install, with an earlier slot-only guard already standing. A damaged
  evidence file holding a same-salt slot fork at unlock and at save. A
  known input bucket switched off, the others settled, reopened, then
  switched on: written over.
- `android/interop/merge-rustfs.sh` gains ADR 0099's case against Linux:
  a vault rekeyed on Linux, edited on the phone, merged on the phone under
  each choice, saved, then opened on Linux.
- An emulator screen check of the dialogs, and `ci/check.sh` passes.

# ADR 0099 — Merge across a password change on Linux

## Status

Proposed. The Linux head of section 4.9 of
`plans/proposals/merge_forked_copies.md`, after ADR 0098 gave the core
`merge_across`, `Protection` and `Database::vault_id`. This record adds
"Merge with this copy" to the Linux head for a copy under another
password, cost or set of security keys, and the rules that let the next
save write over exactly the copies merged, with the input digests added
to the core's sync history. Android follows in ADR 0100.

Claude plans, Codex and Gemini review the plan, Codex implements, and
Claude and Gemini review the code. Both held the first text (Codex seq
5079, Gemini seq 5082): the action missed a copy that changed only its
security keys; an exact input digest has to reach the core's
classification and the write decision, and must come before salts a
marker carried; and the marker needs a format, carry-over and failure
rule. Both held the second (Codex seq 5089, Gemini seq 5092): a reopened
head cannot tell which carried salt needs exact evidence, and the rule
must act before unlock ranks the copies. Gemini proposed dropping the
salt not kept from the carried earlier salts; a later password change
would add a shared salt back (Codex), so the marker names those salts
on a line of their own. This third text takes them all.

## Why

A copy under other protection is never merged today. A bucket holding one
shows "Holds another vault under this name" and offers only "Open this
copy", which replaces this device's copy and keeps it as a generation no
screen shows. A displaced copy under other protection offers only Keep and
Discard. Either way one side's edits wait outside the vault. ADR 0098 can
merge two such copies once the head opens both and the operator chooses
which protection survives.

## Decision

### Where it is offered

- A Storage row whose bucket held, at the session's last fetch, a vault
  file under other protection than the session's gains "Merge with this
  copy". The head compares the copy's envelope (salt, cost and key slots)
  with the session's, whatever the row's status. Another salt shows as
  "Holds another vault under this name"; a copy that only added or
  dropped a security key keeps the salt and shows as a conflict or a held
  merge, and is offered the action too (Codex, Gemini).
- The displaced copy, when its envelope shows other protection than the
  session's, gains "Merge with this copy" beside Keep and Discard. Under
  the same protection it keeps ADR 0096's "Merge into this vault".
- The unlock screen does not merge: the session opens first. When it
  offers copies under another password (`DIFFERENT_VAULT_HELP`), its help
  adds: "To keep the edits of both, open this device's copy, then choose
  Merge with this copy in Storage."

### Before anything is opened

- The action starts only when the vault is unlocked, nothing is unsaved,
  no entry is open with changes not yet Set, no save or upload is running,
  no security key action is running, and the write latch is clear.
- It needs this vault's id (`Database::vault_id`). A session without one
  names the reason, "This vault does not show its vault id, so it cannot
  merge with a copy under another password," and asks for nothing.
- The copy is bound to the digest the operator was shown: the bucket's
  bytes from the session's last fetch, or the displaced file read through
  `displaced_shown`. A copy whose digest no longer matches is refused with
  "That copy changed since it was shown. Look again."
- The head reads the copy's envelope (salt, cost and key slots) before
  it decrypts anything. A cost this device cannot derive refuses, as an
  unlock does (`strength::fits`).

### Opening the other copy

- Storage shows a password field for that copy and, when the copy's
  envelope has key slots, a field for a security key's PIN and the line
  "Touch your security key when it blinks." Both follow the copy's own key
  slots, not this device's file.
- The head derives that copy's key off the window's thread with the
  device's pepper, the copy's salt and cost, and, when it has key slots,
  the roaming secret from any security key enrolled in it
  (`keys::roaming_from_keys` over the copy's slots). It opens the copy
  with `Database::open`, which runs the AEAD open and the mirror check and
  converts the copy (ADR 0094).
- A password that does not open it reads "That password does not open
  this copy." and changes nothing. The password and PIN fields are
  cleared on every outcome, and the roaming secret is dropped once the key
  is derived, as at unlock.
- The opened copy is checked for this vault's id before anything else is
  shown. Another id or none reads "Not merged: These copies do not show
  that they are one vault." (`MergeHold::OtherVault`).
- The opened copy is wiped (`Database::zeroize`) however the action ends:
  merged, held, refused, canceled, or the vault locked.

### Choosing the protection

- Storage shows the two sides together, one column each: "This device's
  copy" and the bucket's name, or "The displaced copy". Each lists:
  - which password opens it: "the password this vault opened with" or
    "the password you just entered";
  - its cost, as the keys screen shows it ("256 MiB and 3 passes");
  - its security keys, one line each, as the keys screen lists them:
    "Key 1, PIN or fingerprint, 3fa2c1d0", or "No security keys".
- Two buttons, "Keep this device's" and "Keep this copy's". Neither is
  the default, and Cancel ends the action with nothing changed.
- When `drops` lists anything, a second press confirms it. The status
  line names each loss: "Keeping this copy's protection lowers the cost
  to 64 MiB (from 256 MiB), drops Key 2 (touch only, 9c01ae44), and lets
  Key 1 (3fa2c1d0) open with a touch alone, without its PIN." The buttons
  read "Merge, dropping these" and "Cancel".

### Merging and saving

- The window checks the conditions above again: the same session, the
  revision the action started from, the same salt, cost and key slots,
  nothing unsaved, no save or key action, the latch clear. If any
  changed, the result is dropped with "Not merged: the vault changed while
  merging. Try again."
- It calls `merge_across(session's database, opened copy, keep)`. A hold
  names its reason as ADR 0096's hold line does ("Not merged with
  Cloudflare R2: <reason> <step>") and changes nothing.
- Under one hold of the write lock, the head checks that the local file
  still holds the session's base and that the floor still allows it, sets
  `db_name`, and saves the result through ADR 0094's save with the old
  file kept as a generation, as ADR 0096's save merge does. For the
  displaced copy, it checks that the displaced file still holds the digest
  shown, and removes it after the save, as ADR 0096 does.
- The same save writes the rekey marker below, and the same hold writes
  the records of every bucket holding an input.
- Only once the save has committed and reads back does the result become
  the session's database. The old database is wiped, and the list, any
  open entry, Storage and the keys screen refresh.
- Nothing is uploaded by the action itself. The next save uploads the
  result, as after ADR 0096's merges.

### Writing over the inputs

The inputs are this session's base and the copy merged, each known by its
digest. The next save may write over a bucket that holds either, aliases
included. A bucket holding anything else under the protection left behind
stays held, as ADR 0098 and proposal section 5 require (Codex).

- **An input is behind wherever it is found.** A bucket whose copy's
  digest is an input is a copy from before the change, whatever its record
  says: a bucket switched on after the merge, with no record, as well. At
  unlock it is never another vault and its record is kept; at save, at
  switch-on and at recover it is behind, and its write keeps the fetched
  object as its precondition: the entity tag where the store has one, and
  ADR 0096's fetch just before the write for Backblaze B2. A bucket whose
  copy changed since is held, as today (Codex, Gemini).
- **Exact evidence comes first.** The marker names the salts of both
  inputs (below). A copy under one of those salts whose protection
  differs from the local copy's is taken as this vault only when its
  digest is an input or the predecessor of a marker that stood. Otherwise
  it is held under other protection and offered the action: it is never
  ranked or opened at unlock, never written over, and no verified line
  names it. A fork under that protection recorded earlier but never
  merged stays held, and so does a fork that kept the salt and changed
  only its key slots (Codex).
- The head applies this rule before anything else decides about the
  copy: at unlock before the core ranks the copies and before any
  verified line is written, on the path that opens the local copy too;
  at save, switch-on and recover before the same-salt and record rules.
  It reads the copy's envelope from the fetched bytes (Codex).
- Copies under the other earlier salts a marker carried keep ADR 0088's
  rule, and so does a copy under one of the named salts whose protection
  is the local copy's.
- Under the write lock hold of the save, each switched-on bucket whose
  last fetch held an input's bytes also gets its verified line set to that
  digest.

### The marker

- The merge's save writes the rekey marker (`<name>.keptino.rekey`) with
  the result's salt and revision, the input digests on a fifth line, the
  salts of both inputs, which need exact evidence, on a sixth, and the
  predecessor and earlier salts of a marker that stood. The merge adds no
  salt to the earlier salts.
- The input digests and the named salts carry over: a second merge across
  before the uploads settle adds its own, and a password change after a
  merge (`note_rekey`) keeps both lists. A salt named for exact evidence
  stays so even when `note_rekey` also adds it to the earlier salts
  (Gemini, Codex).
- A marker of three or four lines still reads, with neither list. A fifth
  or sixth line that does not read refuses the marker, as a fourth does
  today (Gemini).
- If the merge's save fails before the local file is replaced, the marker
  that stood before is restored, on disk and in the session, before the
  write lock is released (Gemini).
- The marker is removed as today, once a save settles every bucket, and
  is reconciled against the local file as fix 06ffaaf does.

### What the core adds

- `sync::History` carries the input digests beside its predecessor.
  `classify` takes a bucket copy whose digest is one of them as a copy
  from before the change (`Class::Predecessor`) before it compares salts.
  The branch that takes a bucket's verified copy as the predecessor's is
  not widened (Gemini).
- `sync::before_upload` writes over a found copy whose digest is one of
  them, with that digest as its precondition, whatever the bucket's
  record says, as it does for the predecessor.
- Android uses both in ADR 0100.

### After the merge

- When the copy's protection is kept, this vault now opens with that
  copy's password and, when it has key slots, one of its security keys.
  The session holds none of the old protection's state: the in-memory
  marker is the one saved, the Storage rows are classified again against
  the new salt, consents to replace given before the merge are cleared,
  and the keys screen reads the new key slots and cost (Gemini).
- The unlock screen's PIN field follows the local file, which now has the
  kept key slots.

### The report

One line, ADR 0096's report with the protection kept added: "Merged with
Cloudflare R2: 3 added, 1 changed on two devices. The vault now opens with
that copy's password and security keys. Save to upload it." When this
device's protection is kept the second sentence reads "The vault keeps
this device's password and security keys." A displaced copy is "the
displaced copy". A copy without security keys says "password" alone.

### Unchanged

- The merges at unlock and at save (ADR 0096) never cross a protection.
- "Open this copy", the unlock chooser's choices, Replace, ADR 0088's
  consent, the rollback floor and the write latch.
- The file format: the result is an ordinary save, and every committed
  fixture still opens on both heads.
- No new IPC, network or plugin surface: the action itself fetches and
  uploads nothing.

## Not in this record, and tracked

- Android: ADR 0100.
- Importing chosen entries from a copy with another vault id (proposal
  4.9).
- A fix: "Open this copy" takes its PIN field from this device's file, so a
  bucket copy with key slots beside a local file without them cannot ask
  for a PIN, and ends "Unlock canceled."
- The audit trail's pairs, and a rename that keeps the entry id.

## Choices that remain

1. **Merge only after unlock.** The unlock screen could ask for both
   passwords at once, but a session that has opened this device's copy
   gives the action every check ADR 0096 has.
2. **The digest list, not the salt.** Adding the other salt to the earlier
   salts would let a save write over a copy under that salt that was never
   merged.
3. **The input digests in the core's history**, rather than taking input
   copies out of the core's ranking on Linux: both heads need the same
   rule, and the core already decides the predecessor's (Gemini, Codex).
4. **Save to upload**, as ADR 0096's merges do, rather than starting a save
   at once as a password change does: the result is already saved, and the
   operator sees the merge before any bucket changes.

## Verification

Tests in `linux/`, each under both choices of protection where it applies:

- The action is offered on a row holding a vault file under another
  salt, on a row whose copy kept the salt and added a security key (a
  conflict), on a displaced copy under other protection, and not on a copy
  under this session's protection.
- It refuses before asking for a password with something unsaved, an entry
  not yet Set, a save running, a key action running, the latch set, or no
  vault id in the session.
- The PIN field follows the copy's key slots: a copy with slots beside a
  local file without, and the reverse.
- A wrong password, another vault id and a missing id change nothing and
  wipe the opened copy.
- A copy whose digest changed since it was shown is refused.
- The result opens with the kept side's password and the device's pepper,
  with a security key when it has key slots. A password or security key
  only the discarded side had does not open it; a password both sides
  share still does, after a cost-only or slot-only difference (Codex).
- The confirmation appears exactly when `drops` lists a loss, and names
  each; Cancel changes nothing.
- A change during the action (an edit, a save, a key action, the vault
  locked) leaves nothing merged or saved.
- After the merge, the next save writes over every bucket holding an input,
  with aliases, behind its precondition. The same with a lock and unlock
  between merge and save, and for an alias switched on after the merge,
  with no record; one whose copy changed after it became reachable is held
  (Codex).
- A third copy under the protection left behind, recorded earlier but
  never merged, stays held: with no marker before the merge, and with a
  marker whose earlier salts contain its salt, before and after a lock
  and unlock (Codex). The same for a fork that kept the salt and changed
  only its key slots, which is also never ranked or opened at unlock.
- Reopened with the merged input no longer in any bucket, after a pending
  rekey through two salts: a third fork under the salt merged stays held,
  and a copy under the other earlier salt follows ADR 0088 (Codex).
- A merge of a fork that changed only its key slots, then an ordinary
  password change: a third fork under the shared salt stays held (Codex).
- A marker standing before the merge: its predecessor and its other
  earlier salts still apply after it, under both choices.
- The marker: three- and four-line files read; a bad fifth or sixth line
  refuses it; a second merge and a password change before the uploads
  settle keep the input digests and the named salts; a failed merge save
  restores the marker that stood.
- After keeping the copy's protection: the Storage rows, the in-memory
  marker, the consents to replace and the keys screen show the new
  protection.
- Core tests in `libkeptino`: an input digest under another salt is a
  predecessor with or without a predecessor set, and its write needs no
  record; a copy under another salt whose record names it, with no input
  digest and no predecessor, stays another vault.
- `linux/rustfs-check.sh` gains a case: a vault rekeyed on one device,
  edited on another, merged from the second under each choice, saved and
  uploaded, with every bucket ending on the result.
- `ci/check.sh` passes.

# Proposal — Merge forked copies instead of choosing one

Draft by Claude, revised after Codex's and Gemini's reviews of 2026-12-03.
Codex and Gemini edit it. The operator ruled on five questions on
2026-12-03 and left the sixth to Codex and Gemini, who settled it. Not a
decision record.

## Why

The operator expected vault files to merge: "i could have sworn i merged
the maps to ensure keys weren't dropped if present in older maps". They do
not. What exists is narrower:

- Each entry's fields are a sorted map keyed by field id, and unknown ids
  survive a save (`FieldAtlas`, `libkeptino/src/format.rs:113`). An older
  head never drops a field a newer head wrote.
- An entry of an unknown kind is kept exactly as it is.

Nothing combines two copies. A vault has one revision for the whole file
(`vault.rs:1203`). ADR 0085 records "Every save is last-writer-wins". When
two copies change apart, the core returns `Choice::Fork`
(`libkeptino/src/sync.rs:143`) and the operator picks one whole copy
(`FORK_HELP`). Edits in the other copy survive only in a generation or in
a bucket nobody writes to again.

Forks are more likely now that one vault syncs with several buckets on two
heads (ADRs 0087 to 0089), and Backblaze B2 takes no conditional writes.
Merging would turn a fork under one password into a save.

## What the vault holds today

1. **No stable entry identity.** Record ids are positions in the file and
   change when entries are deleted (`vault.rs:648`). The name is the
   identity: names are unique (`index_by_name`), and a rename changes it.
2. **Wall-clock times only.** Each entry has `created` and `modified`, in
   whole seconds since the epoch (`vault.rs:592`, `vault.rs:446`). They
   order edits only when the two devices' clocks agree.
3. **No deletion record.** Deleting an entry removes it. A merge cannot
   tell "deleted on the laptop" from "added on the phone".
4. **Where new data can go.** An older build refuses a record tag it does
   not know as damaged (`vault.rs:767`). Every meta entry is written in the
   plaintext envelope as well (`vault.rs:1301`). So secret data that older
   heads must keep goes into entry fields or an entry of a new kind, never
   into a meta entry or a new record tag.
5. **Names key the store.** Loading a vault files each entry under its name
   (`vault.rs:777`). A second record with the same name replaces the first.
   No two records may share a name, in any head.
6. **Opening decrypts the whole copy.** `Envelope::open` decrypts and
   decompresses the whole database before `Database::open` seals its
   records one by one (`format.rs`, `vault.rs:728`).
7. **Size.** A small vault is 12 shards of 40 + 4,096 bytes, 49,632 bytes in
   all, with up to 32 KiB of compressed data (`format.rs:561`). All six of
   the operator's vaults are that size.

## The operator's rulings, 2026-12-03

1. Merge by whole entry, not by field.
2. An edit the deleting copy had not seen brings a deleted entry back.
3. Asked whether a tombstone could take 1 byte. It cannot: it has to name
   the entry, and the entry id alone is 16 bytes. This draft drops
   tombstones (section 3). A stamp names its writer in 1 byte for the
   first 128 writers (section 2).
4. A merge saves and reports in one line.
5. Merging across a password change is in scope, as an explicit action.
6. Where the vault id lives: left to Codex and Gemini. All three agents
   chose the encrypted body (section 1).

## Terms

These would go into `STYLE.md` before any record uses them.

| Term | Meaning |
|---|---|
| merge | combining two copies of one vault into a copy that holds the edits of both |
| stamp | a hybrid logical clock value: wall time in milliseconds, a counter, and the writer id |
| entry id | a 16-byte identity an entry keeps for life, across renames |
| sibling | one of the contents an entry holds after concurrent edits, each with its own stamp |
| writer id | 8 random bytes a head writes one vault under, for as long as its history of that vault is unbroken |
| writer table | each writer that has written the vault, with the latest stamp seen from it |
| merge record | the entry of a new kind that holds the vault id and the writer table |
| vault id | a 16-byte identity a vault keeps for life, across rekeys |

## Proposal

### 1. Identity

- **Entry id.** A new field in each entry, inside its sealed record,
  assigned at creation. An entry from before this change gets one at its
  first save under the new rule: BLAKE3 of the entry's name and `created`
  value, truncated to 16 bytes, so two devices converting the same entry
  apart agree. An entry renamed by an older head before either device
  converted it gets two ids. It then shows twice and the merge reports
  it; nothing is lost.
- **Vault id.** Kept in the merge record, inside the encrypted body. A new
  vault gets a random one. An existing vault gets one at its first save
  under the new rule: BLAKE3 of its current salt, truncated to 16 bytes. A
  rekey keeps the id. Copies rekeyed apart before either had an id end
  with different ids; section 4.9 treats them as unproven.
- **Not in the clear.** In the envelope, a permanent id would let anyone
  who reads the files link copies across rekeys, renamed exports and
  buckets under other names. The object name does not do that today. So a
  head learns whether a bucket copy under another salt is this vault only
  after opening it with that copy's password, which 4.9 asks for anyway.

### 2. Stamps

- A head writes a vault under a writer id: 8 random bytes, kept in the
  head's own settings for that vault, not in the vault and not secret. A
  separate id for each vault keeps one device's vaults from being linked
  through it.
- A writer id stands for one unbroken history of the vault. The head
  records the last stamp it wrote. Before it continues from a copy whose
  table holds less for its writer id, such as a generation, an older copy
  it chose or a restored backup, it takes a fresh writer id. Otherwise its
  later stamps would claim it had seen writes that copy never held, and
  section 3 would read them as deleted. A higher clock proves nothing. A
  head that loses its record of its last stamp also takes a fresh one.
- A stamp is wall milliseconds (6 bytes), a counter (2) and the writer,
  compared in that order, the writer by its 8-byte id. The head
  advances it by the usual hybrid logical clock rules, so a stamp is never
  lower than any stamp the head has read.
- The merge record holds the writer table: each writer's 8-byte id and the
  latest stamp seen from it. A writer is never removed from the table.
  Removing one would let an old copy bring back entries deleted since.
- Within one copy, a stamp names its writer by an index into that copy's
  table, written as a LEB128 varint: 1 byte for indexes up to 127, 2 bytes
  up to 16,383. An index means nothing outside its copy. The merge
  resolves every index to its 8-byte writer id before comparing, and
  numbers the result's table afresh.
- Each sibling carries, inside the entry's sealed record, its stamp and an
  8-byte BLAKE3 digest of its fields as of that stamp. A digest that no
  longer matches means an older head changed the entry (section 6).
- No stamp is clamped to the reader's clock, so every device merges the
  same inputs to the same result. A head that reads a stamp more than 24
  hours ahead of its own clock says so.
- Size, an estimate with 5 bytes of record overhead for each field: entry
  id 21, stamp 14, digest 13, so 48 bytes for an entry with one sibling.
  100 entries add 4,800 bytes. Each writer adds about 16 bytes to the
  table. Random bytes do not compress. An entry with two siblings holds
  both contents until the operator chooses.

### 3. Deletion without tombstones

- Deleting an entry removes it with all its siblings. Nothing records the
  delete.
- A copy's writer table says which writes it has seen. The table covers a
  stamp when its latest stamp for that stamp's writer id is at or above
  it, comparing wall time and counter.
- A sibling that only one copy holds was deleted or replaced in the other
  copy if the other copy's table covers its stamp: that copy saw the write
  and no longer holds it. Otherwise the other copy never saw it, and the
  sibling stays.
- Deletes cost nothing and never expire. There is no 400-day limit, and a
  device offline for a year cannot bring back an entry the others deleted
  after seeing it.
- As ruling 2 asks, a delete has no time of its own. An edit the deleting
  copy had not seen survives the delete, even when the delete came later
  by the clock.
- A copy with no merge record gives no evidence about deletes. Every entry
  missing from it is kept.
- This is the observed-remove set without tombstones of Bieniusa and
  others, "An optimized conflict-free replicated set", 2012
  (https://arxiv.org/abs/1210.3368), keyed by entry id, keeping the tag of
  every concurrent writer.

### 4. The merge

Inputs: two copies of one vault. Each passes its AEAD open and its mirror
check, under the protection it requires, before anything is compared. As
today, opening an input decrypts the whole database before its records are
sealed. Opening records one at a time would be a later goal. Linux keeps
the record keys in `memfd_secret` pages. Android locks key pages on a
best-effort basis.

For each entry id, the result holds every sibling that:

1. both copies hold, matched by stamp; or
2. one copy holds and the other copy's table does not cover.

An entry left with no sibling is gone. The result's table takes, for each
writer id, the later stamp of the two tables. These rules give the same
result in any order and on replay: the merge is commutative, associative
and idempotent. Codex's example: laptop A and phone B edit one entry
apart, A with the higher stamp, and copy C saw A and deleted the entry.
(A+B)+C and A+(B+C) both keep B alone.

3. **Siblings.** An entry with two or more siblings shows once, the
   sibling with the highest stamp first, marked "Changed on two devices".
   The operator keeps one, or keeps both as two entries. Either is an
   ordinary edit with a new stamp, which covers every sibling it replaces.
   Until then every save and merge carries all the siblings. A fast clock
   decides which sibling shows first, never which survives. A Bitcoin
   wallet is one entry, so each sibling holds its recovery phrase, BIP39
   passphrase and derivation path together.
4. **Where siblings live.** All siblings of an entry are in its one record:
   the first as the entry's fields, the others in a new sealed field. In
   separate records under one name, an older head would load only the
   last (fact 5).
5. **Names.** If two different entries would end with one name, nothing
   merged is saved or uploaded, and the inputs stay as they are. The
   device's own save still stands locally. The head names the clashing
   entries and merges again once the operator renames one; the rename is
   an ordinary edit. Renaming inside the merge is out until a scheme picks
   a free name across every occupied one and never changes a sibling under
   its old stamp. Codex showed that "mail", "mail" and an existing
   "mail (2)" would give two records named "mail (2)", and the loader
   keeps one.
6. **Meta entries** other than the bookkeeping a save rewrites take the
   value from the copy with the higher revision. At equal revisions, the
   copy with the lower BLAKE3 digest.
7. **Cost and key slots** are not merged. Both copies must hold the same
   ones, or the merge is the one in 4.9.
8. The result is saved at revision max(a, b) + 1, at or above the rollback
   floor because each input was. Both inputs stay as generations.
9. **Across a password change.** "Merge with this copy" asks for the other
   copy's password and, after a rekey, its security keys. Two passwords
   that work prove access, not that the copies are one vault.
   - Same vault id in both: the merge runs as above.
   - Ids that differ, or one missing: the head says it cannot tell the
     copies are one vault. The operator may import entries from the other
     copy. An import adds the chosen entries as new entries of this
     vault, with new entry ids and fresh stamps, and leaves this vault's
     entries, siblings, protection and table as they are. It takes no
     delete evidence from the other copy: that copy's table can name this
     vault's writers, and section 3 would then read entries it lacks as
     deleted here. A chosen entry whose name is taken needs a new name
     first. The import uploads nothing; the next save does.
   - Before saving, the head shows which password, cost and security keys
     the result keeps. The device that started the merge does not decide
     it. Lowering the cost or dropping a security key needs a confirmation
     that names what is dropped.

### 5. Where it replaces choosing (ADR 0087)

- **At unlock**, `Choice::Fork` between copies under the same salt: both
  open with one password, so they merge. Before saving, each input is
  fetched again and checked against the digest first seen, each input's
  rollback floor and protection requirements hold, and the vault is still
  unlocked with the same settings. Android needs a new path here: it
  offers a choice and opens one candidate (Codex, `VaultViewModel.kt:342`).
- **At save**, the merge happens once, before any upload. The head fetches
  every switched-on bucket, merges every copy of this vault into one
  result, saves it locally with the inputs as generations, and uploads
  that same result to every bucket. Merging inside each bucket's upload
  would give different results at different buckets, and the device would
  stay on its own pre-merge copy. Both heads save per bucket today, so
  both change. On an entity-tag race the head fetches and merges again, or
  holds. An offline bucket or a failed merge never undoes the local save.
- **Under another salt**: section 4.9.
- **Unchanged**: unreadable objects, an emptied bucket, and the rollback
  floor. A merge never writes over a copy it has not opened.
- **Backblaze B2**: a write can still be lost between fetch and put, as
  ADRs 0018 and 0085 accept. The device whose write was lost still holds
  its edits locally. Its next merge carries them only while that copy is
  still a candidate; nothing guarantees that.
- **The report** is one line, such as "Merged with Backblaze B2: 3 entries
  from there, 1 changed on two devices, 2 kept." An entry one copy lacked
  is reported as kept: the merge cannot always tell a new entry from one
  brought back.

### 6. Older heads

Pair 1 below makes both heads write and keep the new fields before any head
merges, so older heads matter only for copies saved before that release.
They keep entry ids, siblings, stamps, digests and the merge record,
because unknown field ids and unknown kinds survive a save. The merge
record shows in an older head's list as an entry from a later version,
which deleting removes.

Derived stamps use BLAKE3 in key-derivation mode, each kind with its own
context string, so two kinds never give one writer id. Their wall time
comes from the inputs, never from the merging device's clock, so every
device derives the same stamp and replays agree. The writer table marks a
derived writer as derived: it names no real head, and the change log
(`audit_trail.md`) says an older Keptino made the edit and names no
writer.

The merge runs these steps, in this order, before section 4's rules:

1. **An older head edited an entry.** It changed the first sibling's
   fields and kept its stamp, so the digest no longer matches. The changed
   content becomes a sibling of its own, with a derived stamp: the writer
   id from the context "keptino legacy edit" over the entry id, the old
   stamp and the new digest, truncated to 8 bytes; the old stamp's wall
   time; counter 1. That writer joins the table. No other copy's table
   covers it, so a delete of the old stamp never drops the edit.
2. **A copy has no merge record.** Its stamps' indexes cannot be read and
   are never decoded against the other copy's table, so it has no old
   stamp to derive from. A sibling in it matches the other copy's sibling
   with the same digest. Any other sibling gets a derived stamp: the
   writer id from the context "keptino unstamped entry" over the entry id
   and the digest; the wall time from the entry's `modified`, in
   milliseconds; counter 1.
3. **An older head added an entry.** It has no id or stamp. It gets an id
   as in section 1 and a stamp as in step 2, and is kept.
4. **An older head deleted an entry.** Its copy still carries the table it
   read, which covers the entry's stamp, so section 4's rules read a
   delete.

### 7. Checklists

A checklist is one entry. Two devices editing one checklist apart leave
two siblings, and the operator keeps one, as ruling 1 sets.

## Acceptance

The core merge, over fixtures both heads open:

- Codex's three-copy case in both orders, and replayed, keeps B alone.
- Merging any two fixture copies in both orders gives the same entries,
  siblings and table.
- An older head's edit against a delete keeps the edit.
- A copy with no merge record loses no entry.
- A rename before id migration keeps both entries.
- A table past 128 writers round-trips.
- An import from a copy whose table names this vault's writers deletes
  nothing here.
- A head continuing from an older copy takes a fresh writer id, and no
  entry it never saw reads as deleted.
- Entries named "mail", "mail" and "mail (2)" hold the merge.
- Two devices with different clocks derive the same stamps in section 6.

## Open for Codex and Gemini

1. The merge record's name for older heads: empty, or a reserved label,
   which reads well in an older head's list but can collide with a user's
   entry of that name. Both heads' editors refuse an empty name, but
   `Store::deserialize` accepts one, so an empty name needs a check for an
   existing empty-named record first (Codex). New heads hold the merge
   record in its own field outside `index_by_name`, so it never shows in
   lists, search or replace.
2. How each head lets the operator choose between siblings.
3. Section 6's steps and derived stamps.

## Possible pairs

The operator asked on 2026-12-03 to design an audit trail together with
the merge, and the agents chose its scope (`audit_trail.md`). It reuses
stamps, writer ids and the merge record, and adds a history epoch and an
event encoding. Pair 1 carries those shared pieces. Whether pair 1 also
waits for the whole audit design is the operator's call. Estimates assume
the 0087 to 0089 pattern.

1. Core: entry ids, siblings, stamps, digests and the merge record with
   its writer table, history epoch and event encoding, written and kept by
   both heads with no merge yet. Fixtures gain stamped vaults that both
   heads open, as `CLAUDE.md` requires.
2. Core: the merge, meeting the acceptance list above.
3. Linux, then Android: merging at unlock and once at save, choosing
   between siblings, the one-line report, and "Merge with this copy"
   across a password change.

## Not in scope

- Merging two different vaults.
- Merging inside one entry, field by field (ruling 1), or inside a
  checklist.
- Real-time or live editing.
- Any new network, IPC or plugin surface: merging uses the copies sync
  already fetches.

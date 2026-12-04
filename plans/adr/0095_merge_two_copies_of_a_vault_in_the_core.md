# ADR 0095 — Merge two copies of a vault in the core

## Status

Proposed. The second pair of `plans/proposals/merge_forked_copies.md`,
after ADR 0094 gave every entry an id and a stamp and every copy a merge
record. This record adds the merge itself to the core, with the
operation that settles siblings, and meets the proposal's acceptance
list. No head merges yet: Linux (ADR 0096) and Android (ADR 0097) call it
at unlock and at save.

Claude plans, Codex and Gemini review the plan, Codex implements, and
Claude reviews the code. Gemini's early look at a draft (seq 4609) is
folded in. Both held the first text (Codex seq 4689, Gemini seq 4686).
Gemini approved the second (seq 4699), and both the third (Codex seq 4706,
Gemini seq 4709). This fourth adds two holds the implementation found the
third needed (Codex seq 4715, 4716): an unreadable later-kind stamp the
other copy covers, and two events under one stamp in one copy.

## Why

Since ADR 0092 a fork opens the newest copy and sets this device's copy
aside: the edits in the other copy wait in a displaced file or a bucket.
With entry ids, stamps and writer tables in every copy (ADR 0094), the
core can combine two copies so that every edit survives, a delete wins
only over what its copy had seen, and concurrent edits to one entry
stay side by side until the operator chooses.

## Decision

### What a merge takes and gives

- `merge(here, there)` takes two opened copies of one vault. Each passed
  its AEAD open and its mirror check, and was converted as it opened
  (ADR 0094, "Opening a copy"). A session's unsaved changes are never an
  input: the heads save first.
- It gives a database under `here`'s master key, and a report; or a
  hold, which names its reason and leaves both inputs as they were.
- It reads no clock and takes no stamp. Its result depends only on the two
  inputs: the same in either order, and the same on replay. Among merges
  that succeed, every grouping of three or more copies gives the same
  entries, siblings, table and meta entries. The log's caps are the one
  exception (`audit_trail.md`, "Caps and merge order").
- A hold can depend on which copies meet first (Codex). Laptop A adds
  `mail`; phone B adds another `mail` apart; copy C saw A and deleted A's
  `mail`. A with B holds on the name, while A with C, then B, keeps B's.
  The operator settles a hold with an ordinary edit, and the next merge
  passes.
- It writes nothing. A head saves the result as an ordinary save, at
  revision max(here, there) + 1.
- Every record of both inputs is opened to compare. Secret bytes stay in
  wiped buffers and leave them only sealed, as in ADR 0094.
- The result holds its own copy of `here`'s master key, so locking or
  rekeying either database never touches the other.

### Siblings

- An entry's siblings are its own content, under its stamp (15) and content
  digest (16), and each sibling in its siblings field (17). Each sibling
  carries its own ids 18 to 31, which go with it wherever a merge or a
  settlement puts it; the entry's own ids 18 to 31 belong to its highest
  sibling (Codex).
- For each entry id, the result holds every sibling that both copies
  hold, matched by stamp, and every sibling that one copy holds and the
  other copy's table does not cover. A table covers a stamp when its row
  for that stamp's writer is at or above it.
- A stamp both copies hold names one write, so the two have one content
  digest and the same ids 18 to 31. The one with the later modified time is
  kept, then the one whose bytes sort lower. Different content digests
  under one stamp come only from a damaged or hand-made copy, and hold the
  merge. Different ids 18 to 31 under one stamp, including a field one copy
  holds and the other lacks, come from a later Keptino, and hold the merge
  with "changed by a later Keptino on both devices; update Keptino to
  merge".
- The result orders an entry's siblings by stamp, highest first. The
  highest becomes the entry's own fields, and the rest fill field 17 in
  that order. An entry left with no sibling is gone.
- A siblings field parses when it is a sequence of `len u32 LE | fields` in
  which every sibling's fields parse as a field set; hold a 16-byte stamp
  its copy's table covers and an 8-byte content digest that matches the
  sibling's content; hold no siblings field of their own; and hold UTF-8
  text in ids 1 to 13. No two siblings of the entry, its own content
  included, may share a stamp. ADR 0094's opening steps make every copy's
  table cover its siblings' stamps, so an uncovered one marks damage. A
  siblings field that does not parse holds the merge: its contents cannot
  be compared, and dropping them would lose them. So do siblings of two
  different kinds under one entry id: a stored entry keeps its kind (ADR
  0083).

### Deletes

A delete leaves no record. The copy that deleted an entry no longer
holds its siblings, and its table still covers their stamps, so the
merge drops them. An edit the deleting copy had not seen has a stamp its
table does not cover, and survives, as the operator ruled on 2026-12-03.
Codex's case from the proposal: laptop A and phone B edit one entry
apart, A with the higher stamp, and copy C saw A and deleted the entry.
(A+B)+C and A+(B+C) both keep B alone.

### The writer table

The result's table takes, for each writer id, the higher row of the two
inputs, with the flags of both combined. Its rows stay in ascending
order of writer id.

### Names

- An entry's name is its highest sibling's name. The check below covers
  entries of a later kind too.
- If two records the result keeps would have one name, the merge holds and
  names them, as the proposal's section 4.5 sets. This covers entries of
  known kinds and of later kinds, with an id or without one (Codex).
  Renaming one is an ordinary edit, and the next merge passes. The proposal
  shows why the merge does not rename: a free name for one clash can be the
  name another clash takes.
- The merge record takes `Keptino merge record`, or the first free name
  after it, as ADR 0094 sets, in the result.

### Entries of a later kind

An entry of a kind this build does not know is kept byte for byte (ADR
0078), so its own siblings cannot be rewritten. The merge treats each such
record as one sibling of its entry id:

- With an entry id and a readable stamp, which is 16 bytes and covered by
  its copy's table: it joins the siblings of that id from both copies,
  known ones included, and each is kept or dropped by the rule above on its
  own (Codex). Equal bytes under one stamp are kept once. When the
  survivors include a record of a later kind beside any other sibling, the
  later kind was changed apart from another change, and the merge holds
  with "changed by a later Keptino on both devices; update Keptino to
  merge".
- Without an id or a readable stamp: kept from both, records with equal
  bytes once. When another record the result keeps holds the same id, the
  merge holds with the same message. So does a record with an id and a
  16-byte stamp its own copy's table does not cover but the other copy's
  does: the result's table would cover it, and merging the result again
  with that copy would drop it (Codex).

### Meta entries

- The salt, the cost and the key slots (`fido_slot_N`) must be the same in
  both copies; otherwise the merge holds. Merging across a change of
  password, cost or security keys is the proposal's section 4.9, a later
  record.
- The cost compared is the one each copy opened with: its `kdf_m`, `kdf_t`
  and `kdf_p`, or, for a copy that records none, the cost its head opened
  it with. A copy that records none therefore merges with its own saved
  descendant, and the result records the cost (Codex).
- The bookkeeping a save rewrites (`nonce`, `modified_ts`, `revision`,
  `format`) is not merged: the result takes the higher revision and the
  later modified time, and the save advances both as today.
- Every other meta entry, such as `db_name` and `created_ts`, comes from
  the copy with the higher revision. At equal revisions it comes from the
  copy whose other meta entries, serialized in name order, have the lower
  BLAKE3 value. The tie is decided by what the result keeps, so a third
  copy meets the same comparison in either grouping.

### The merge record

- **Vault id**: the same in both, kept. One copy without one (ADR 0094,
  step 1) takes the other's. Two different ids, which only a copy that
  lost its merge record while empty can give, keep the lower.
- **History setting**: the setting whose stamp is higher, which is the
  stamp of the change that set it, not the epoch; a setting present wins
  over none. Different bytes under one setting stamp hold the merge.
  Neither copy writes one yet.
- **Change log**: events are kept by the rule for siblings: both hold the
  event's stamp, or one holds it and the other's table does not cover it.
  Two different events under one stamp in one copy, or different bytes
  under one stamp in the two, hold the merge. The result then keeps a
  strict newest-first prefix, by stamp: it stops at 256 events, or before
  the event that would pass 8 KiB, and never skips a large event to keep
  smaller older ones (`audit_trail.md`). An event of an unknown action is
  treated the same. A history setting or change log that does not parse
  holds the merge. Neither copy writes events yet.
- Any other field comes from the copy whose meta entries the result keeps.
  When that choice ties, at equal revisions and equal other meta entries, a
  field present wins over one absent, then the lower bytes (Gemini).

### Settling siblings

The core gives the heads two operations on an entry with siblings. The
heads' screens come in ADRs 0096 and 0097.

- **Keep one.** The chosen sibling, with its ids 18 to 31, becomes the
  entry's content, and field 17 is emptied.
- **Keep both.** The chosen sibling leaves the entry and becomes a new
  entry, with a fresh id and its own ids 18 to 31, under a name the
  operator gives. The entry keeps the rest. When the chosen one was its
  content, the highest of the rest becomes its content; the others stay in
  field 17 under their own stamps.
- Each checks every name it would leave before it changes anything. Keep
  both checks two: the name given for the new entry, and the entry's own
  name afterwards, which is the promoted sibling's when the chosen one was
  the content. Keep one checks the chosen sibling's name. A name is refused
  when it is empty, when another entry holds it, when it is the merge
  record's current name, or, for keep both, when the two names are the same
  (Codex, Gemini). No older head then finds two records under one name.

The entry's content after either operation, and a new entry, are left
without a stamp, so the next save stamps them (ADR 0094); siblings left in
field 17 keep theirs. A fresh stamp is what makes the choice a write. If
two devices settled one entry apart and kept their old stamps, each copy's
table would cover the other's choice, and the merge would drop both. With
fresh stamps, each choice survives the other's table, and the entry shows
its siblings again. The siblings set aside need no record: this copy's
table covers them.

Siblings with equal content stay apart, under their own stamps. Dropping
one for the other would let a delete that had seen only one of them remove
the entry in one grouping and keep it in another. ADRs 0096 and 0097 can
show that they match.

### The report

The merge counts each entry once, against `here`, in the first of these
that applies:

- changed on two devices: it holds more than one sibling, and more than it
  did in `here`;
- updated: its content in `here` gave way to the other copy's;
- added: `here` lacked it, new or brought back, which the merge cannot
  tell apart;
- removed: `here` held it and the result does not.

ADRs 0096 and 0097 word the one line, such as "Merged with Backblaze B2:
3 added, 1 changed on two devices."

### Unchanged

- What a save writes, the writer file, and ADR 0094's opening steps.
- How a head opens, ranks and saves copies: until ADRs 0096 and 0097,
  a fork still opens the newest copy (ADR 0092).

## Not in this record, and tracked

- **0096, Linux** and **0097, Android**: merging at unlock and once at
  save, with every input fetched again and checked against the digest
  first seen, the screens for settling siblings, the one-line report,
  and the warning for a stamp more than 24 hours ahead.
- **Later**: merging across a password change (section 4.9), and the
  audit trail's pairs.
- An edit made by a build without ADR 0094 to a copy that never passed
  through it carries no stamp from before the edit. Its converted
  content cannot be told from a new sibling, so it can show as changed
  on two devices against the content another copy converted. This ends
  once every device runs ADR 0094.

## Choices that remain

1. **A hold for different content under one stamp**, rather than keeping
   one: it marks a damaged or hand-made copy, which should be looked at.
2. **The report counts against `here`**, so its line reads from this
   device's side; the result itself does not depend on the order.
3. **A hold for different ids 18 to 31 under one stamp**, rather than a
   tie-break: only a later Keptino writes them, and the hold asks for that
   build instead of dropping one copy's history (Gemini).

## Verification

Core tests, over the fixtures both heads open and copies built from them:

- Codex's three-copy case in both groupings and replayed keeps B alone.
  With field 18 "a" on A's sibling and "b" on B's, B's "b" survives in both
  groupings.
- Any two fixture copies merged in both orders give the same entries,
  siblings, table and meta entries; a copy merged with itself, and a result
  merged again with an input, give the result.
- Generated runs: copies that edit, delete, add and settle siblings apart,
  merged in every order and grouping. Every grouping that succeeds agrees
  in everything but items a log cap dropped. The case of A's and B's `mail`
  above holds in one grouping and passes in the other.
- An older head's edit (ADR 0094, step 4) against a delete keeps the edit.
  A copy whose merge record was lost loses no entry. A pre-0094 copy merged
  with its converted descendant gives no siblings.
- A table past 128 writers, and derived rows, round-trip through a merge.
- A device continuing from an older copy takes a fresh writer id (ADR
  0094), and no entry it never saw reads as deleted after the merge.
- Entries named "mail", "mail" and "mail (2)" hold the merge, and name the
  clash. So do two records of a later kind under one name, without an id or
  with one id and an unreadable stamp, and different bytes.
- Different salt, cost or key slots hold the merge. A copy recording no
  cost merges with one recording the cost it opened with, and holds against
  one recording another. Two vault ids keep the lower; one missing takes
  the other.
- Keep one, and keep both with the chosen sibling first the entry's content
  and then one in field 17, on an entry of three siblings: the fields and
  stamps each leaves. Settled apart on two devices, keep one against keep
  one and keep both against keep one show the siblings again after a merge;
  settled on one device only, they leave what that device chose.
- An entry of a later kind changed in both copies apart holds the merge;
  changed in one, it takes that copy's record; kept in one and covered by
  the other, it is dropped. Codex's mixed case: A holds a later-kind record
  `a` for one id and saw the known sibling `x`; B holds `x` and a lower `y`
  and never saw `a`; C, from A, deleted `a`. A with B holds, while A with
  C, then B, keeps `y` alone.
- Each way a siblings field can fail to parse holds the merge, two siblings
  of one entry sharing a stamp included, as do different content or
  different ids 18 to 31 under one stamp, siblings of two kinds under one
  id, a history setting differing under one stamp, and a malformed history
  setting or change log.
- Ties: equal revisions and equal other meta entries with a differing
  unknown merge-record field give the same result in either order.
- Two full change logs merge to 256 events, the same in either order; an
  event that would pass 8 KiB ends the prefix. The ADR 0094 fixture, whose
  log holds two events under one stamp, holds the merge; with the stamps
  made distinct, it merges and replays to the same result.
- A later-kind record with an id whose stamp its own table does not cover
  holds against a copy whose table does, and merges against one whose table
  does not.
- Keep both and keep one refuse each name the section above lists, and
  change nothing when they do: keep both with the content chosen while a
  sibling in field 17 bears another entry's name, an empty name or the
  merge record's; and keep both given the promoted sibling's own name.
- The report counts each entry once, for each case above; a new entry
  counts as added.
- Locking or rekeying `here` leaves the result usable, and the reverse.
- `ci/check.sh` passes, with the Android unit suite.

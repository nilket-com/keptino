# ADR 0098 — Merge across a password change in the core

## Status

Proposed. Section 4.9 of `plans/proposals/merge_forked_copies.md`, which
the operator put in scope on 2026-12-03 as an explicit action (ruling 5).
ADR 0095 merges two copies under one protection and holds on any other.
This record adds the core operation for two copies of one vault under
different passwords, cost or security keys. No head offers it yet: Linux
(ADR 0099) and Android (ADR 0100) do.

Claude plans, Codex and Gemini review the plan, Codex implements, and
Claude and Gemini review the code. Codex held the first text (seq 5022):
the id check before equal protections, the kept key even when settings
match, uploads bound to the merged inputs, and a lost PIN requirement
counted as a loss. Gemini held it too (seq 5025): no shortcut for equal
protections, and a fallible `Protection::of` with the kept side checked
before anything is copied. Both approved the second text (Gemini seq
5032, Codex seq 5035). This third changes only two phrases Codex noted: a
copy may lack a vault id, and a security key opens the result together
with the password, never in its place.

## Why

A password change on one device while another edits the vault apart
leaves two copies under different salts. Today both heads treat the
other copy as another vault: the operator can open it instead of this
device's copy, never with it, so one side's edits wait in a generation
or a bucket. Since ADR 0094 a copy carries a vault id that survives a
rekey, save the cases "One vault" names, and records are sealed under
their own keys, not the master key, so the core can put one copy under
the other's protection and merge them as ADR 0095 does.

## Decision

### What it takes and gives

- `merge_across(here, there, keep)` takes two opened copies, each under
  its own master key. Each passed its AEAD open and its mirror check and
  was converted as it opened (ADR 0094). The heads open `there` with its
  own password and, when it has key slots, a security key.
- `keep` is `Keep::Here` or `Keep::There`. It has no default: the head
  asks the operator, since the device that started the merge does not
  decide which protection survives (proposal 4.9).
- It gives a database under the kept side's protection and a report
  against `here`; or a hold, which names its reason and leaves both
  inputs as they were.
- Entries, siblings, deletes, the writer table, names, entries of a later
  kind, the other meta entries and the merge record follow ADR 0095. The
  result reads no clock and takes no stamp.
- The result takes the kept side's master key with its salt, cost and key
  slots even when the two sides' salt, cost and slots are equal: equal
  settings do not prove equal keys, and `merge` would take `here`'s
  (Codex).

### One vault

- Two passwords that work prove access, not that the copies are one vault.
  The merge runs only when both copies carry a vault id and the two are
  equal. This check comes first, also when the protections are equal
  (Codex).
- `MergeHold::OtherVault` refuses copies whose ids differ, or where either
  has none: "These copies do not show that they are one vault." Nothing is
  merged and both inputs stay as they are.
- `Database::vault_id()` returns the 16-byte id, or none, so a head can say
  this before it asks the operator to choose a protection. A copy can lack
  one: ADR 0094 leaves the id out when it rebuilds a lost merge record
  around stamped entries. ADR 0095's `merge` still accepts missing and
  unequal ids; only `merge_across` requires them.
- Copies rekeyed apart before either carried an id derived their ids from
  their own salts, so they differ and are refused. Importing entries for
  that case is tracked below.

### The kept protection

- A protection is four things that only work together: the master key,
  the salt, the cost and the key slots (`fido_slot_1` to `fido_slot_4`).
  The result takes all four from the kept side. A key beside another
  side's salt or slots would give a file nothing opens.
- The kept side's key is copied inside the core, as `merge` and
  `open_peer` copy theirs. No Argon2 derivation runs, no head holds a
  master key, and the roaming secret is not needed again.
- `merge_across` checks the kept side the same way before it copies
  anything, so a malformed slot or a missing cost never reaches the result
  (Gemini).
- The result records the kept side's cost in its `kdf_m`, `kdf_t` and
  `kdf_p` entries, as `set_kdf` does, even when that side's file carried
  its cost only in the envelope: a save writes that cost whatever default
  the head passes to `encode`.
- The other side's salt, cost and key slots never reach the result, which
  opens with what opens the kept side: its password with the device's
  pepper, at its salt and cost, and, when it has key slots, one of its
  security keys as well. A password both sides share, as after a change of
  cost alone, still opens it; a password or security key that opened only
  the other side does not (Codex).
- The remaining meta entries take ADR 0095's rule: the copy with the
  higher revision, then the lower digest. Both ids are equal, so the merge
  record keeps it.

### What the choice drops

- `Protection::of(&database)` reads a copy's cost and key slots: for each
  slot its number, credential id and verification mode (touch only or
  PIN). It holds no key and no secret. It returns
  `Result<Protection, MergeHold>`: a missing salt, a missing or partial
  cost, or malformed key slots (a gap, more than four, a slot that does
  not read) give `MergeHold::Protection` (Gemini).
- `kept.drops(&other)` lists what keeping one side loses against the
  other: a lower cost, when the kept memory or passes are below the
  other's; every key slot of the other side whose credential id the kept
  side lacks; and a security key enrolled on both sides that asks for its
  PIN on the other side but only a touch on the kept one. The mode selects
  a separate secret, so one credential id does not mean one protection
  (Codex). A changed slot number alone is no loss.
- The heads show each slot's mode beside its security key.
- The heads show both sides before saving and ask for a confirmation that
  names each dropped item (ADRs 0099 and 0100).

### Unchanged

- `merge(here, there)` keeps its `Protection` hold. The merges at unlock
  and at save (ADRs 0096, 0097) never cross a protection: only this
  explicit action does.
- The file format: the result is an ordinary save. No format marker or
  AAD is written, and every committed fixture still opens on both heads.
- The rollback floor, the write lock and the latch belong to the heads,
  as in ADR 0096.

## What the heads do

ADRs 0099 and 0100 decide these; they are listed here so the core API can
be judged against them.

- The action shows where a copy under another password appears: a bucket
  row holding one, and a displaced copy under another password.
- It asks for that copy's password and, when the copy has key slots, a
  security key enrolled in it. It opens the copy with the device's
  pepper, refuses another vault id, and wipes the opened database however
  the action ends.
- It shows both protections (which password, the cost, the security keys)
  and asks which to keep, then confirms what `drops` lists.
- It commits as ADRs 0096 and 0097 commit a merge. The uploads that
  follow may write over exactly the copies that were inputs to this
  merge, by digest, with every bucket holding the same bytes. A verified
  record says what a bucket last held, not that its bytes were merged
  (Codex): during a password change `sync::classify` treats a recorded
  digest as the copy from before it. A bucket holding a copy that was not
  an input, unopened or replaced since, stays held, as proposal section 5
  requires. How each head records that authorization (Linux's marker and
  its earlier-salt check, Android's bucket records) is decided in its
  record, tested with `Keep::Here` and the other copy in a bucket, and
  with a third fork recorded earlier but not merged.
- The report is one line, as for any merge.

## Not in this record, and tracked

- Importing chosen entries from a copy with another vault id, as new
  entries with new ids (proposal 4.9).
- The heads: ADR 0099 on Linux, then ADR 0100 on Android. Then the audit
  trail's pairs, and a rename that keeps the entry id.

## Choices that remain

1. **Keep one side's protection rather than a fresh one.** A fresh rekey
   would need a new password and a touch of every enrolled security key
   during the merge. The operator can change the password afterwards.
2. **The id check and the kept key apply to equal protections too**, so
   the action means one thing whatever the two sides' settings are.
3. **A lower cost compares memory and passes**, not lanes.

## Verification

Core tests in `libkeptino`:

- Equal ids merge; different ids, and a missing id on either side, hold
  with `OtherVault` and leave both inputs unchanged, also when the
  protections are equal (Codex).
- Equal salt, cost and slots under different keys: the result takes the
  kept side's key for both values of `keep`.
- `Keep::Here`: the result encodes, then opens under `here`'s key, salt,
  cost and slots, and fails its AEAD open under `there`'s key.
  `Keep::There` mirrors it.
- The content equals `merge(here, there2)`, where `there2` is `there` put
  under `here`'s protection in memory (`rekey`, `set_kdf`, the slot
  entries): crossing a protection changes only the protection.
- `merge_across(a, b, Keep::Here)` and `merge_across(b, a, Keep::There)`
  give the same entries, siblings, table and protection. Merging the result
  again with either input, put under the result's protection, changes
  nothing.
- Siblings formed across protections settle with `keep_one` and
  `keep_both`, and the report counts against `here`.
- `drops`: a lower memory, a lower passes count, equal and higher costs;
  a slot the kept side lacks; the same credential under another slot
  number, not dropped; the same credential going from PIN to touch only,
  dropped.
- With equal protections and keys, the content equals `merge`'s.
- `Protection::of` and `merge_across` refuse a kept side with a missing
  salt, a partial cost or a malformed slot with `MergeHold::Protection`
  (Gemini).
- `ci/check.sh` passes.

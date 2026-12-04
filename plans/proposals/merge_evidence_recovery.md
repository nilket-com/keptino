# Proposal — Recover from damaged merge evidence, and retire evidence on fresh reads

Draft by Claude after the ADR 0100 review, where Codex ruled it a decision
rather than a fix (seq 5229), with Gemini's edits (seq 5252, 5339) and
Codex's (seq 5318, 5344, 5353). Codex and Gemini edit it. Not a decision
record.

## Why

A merge across a password change leaves evidence beside the vault: the
exact digests that may be written over and the salts whose forks must
stay held (ADRs 0099 and 0100). On Linux it is lines 5 and 6 of the rekey
marker. On Android it is `<name>.keptino.merge`. Both are local metadata,
written atomically and read back, so damage is rare. When it happens,
the two heads disagree, and neither recovers:

- **Android fails closed for good.** A file that does not parse is
  reported as "This vault's merge record is damaged.". Every copy under
  other protection is held. Every rekeying change (password, strength, a
  security key change that draws a new salt) is refused, because
  `stageMergeRekey` cannot carry what it cannot read. A later merge across
  is refused too. Nothing removes the file: settling and reconciling both
  stop at a damaged read.
- **Linux fails open.** `RekeyMarker::read_in` returns `None` for a marker
  that does not parse, the same as for no marker. The predecessor
  exception goes, which is safe. The holds of line 6 go as well, which is
  not: an unmerged fork under a carried salt, or a fork under the same salt
  with other key slots, is again treated by the ordinary rules, which ADR
  0099 found unsafe for exactly these copies.

Review found a second gap, in intact evidence (Codex). Both heads retire
evidence by the settle rule of ADR 0100 from bucket records alone, and
with every bucket switched off the rule passes with nothing compared. A
bucket recorded at the local digest A can since hold B, a higher revision
under the same salt with other key slots. Once the evidence is gone, the
ordinary unlock ranking in `libkeptino/src/sync.rs` puts B over A. One
way to stage it: stop after the bucket is recorded at A and before
settling, switch the bucket off, replace its object with B, reopen, and
settle.

## Proposal

**One rule on both heads: damaged evidence becomes a guard with no
exceptions.**

1. **Reading.** Evidence that does not exist means no evidence. Evidence
   that exists but cannot be read, or does not parse, is damaged. Linux
   tells the three apart: a missing marker, a read failure and a parse
   failure (Codex). It treats any existing marker that does not parse as
   damaged, not only a damaged fifth or sixth line: with lines 1 to 4
   garbled, it cannot tell whether 5 and 6 were there (Gemini).
2. **The guard.** Under its write lock (`revisionLock` on Android,
   `local_writes` on Linux) the head replaces damaged evidence with one
   guard bound to the digest of the local file installed, read and
   verified:
   - no inputs and no predecessors: nothing may be written over by
     exception;
   - every copy whose protection differs from the installed file's is
     held, under any salt. Other protection covers another password,
     other key slots and another cost (Gemini).
   The guard is written atomically and read back. If it cannot be
   written, the head enforces the same guard in memory for the session,
   refuses rekeying changes and merges across as Android does today,
   reports it, and tries again at the next unlock (Codex). Linux then
   never fails open.
3. **No readable local file.** With no installed file to bind a guard to,
   the ranked open of ADR 0092 stays blocked. The unlock screen offers
   every bucket copy as it does for a fork under different salts, and
   opens only the copy the operator picks, authenticated with its own
   password. That copy is installed as an adoption (step 4). A local file
   that ADR 0093 repairs counts as readable once repaired.
4. **Adoption.** A bucket copy adopted over damaged evidence, or over a
   guard, gets a guard bound to the incoming file's digest, written
   before the install as ADR 0100 stages evidence. The displaced file's
   inputs and predecessors are dropped, never carried into the adopted
   copy (Codex).
5. **Every write keeps the binding.** Any write that changes the
   installed bytes, an ordinary Save included, first stages the guard
   bound to both the current and the successor digest, then installs,
   then drops the old binding once the file reads back (Codex). A guard
   bound to neither the installed digest nor its staged successor is read
   as damaged, so step 2 binds it again to the file installed. A process
   death before, during or after any install therefore leaves a guard,
   and a healthy guard is never mistaken for a damaged one, which would
   drop the authenticated inputs it gained since.
6. **Carrying.** A guard is ordinary evidence with one flag, guard every
   other protection, which every later entry keeps. Every rekeying change
   carries it. A later merge across adds its authenticated inputs and
   salts. An exception comes only from the exact current base or from
   inputs the operator authenticated in a merge: never from the lost
   evidence and never from an older copy merely verified in a bucket
   (Codex). Android's parser accepts an entry with the flag and no inputs
   (Gemini).
7. **Retiring** follows the rule for all merge evidence below.
8. **The status line** says what happened, once: "This vault's merge
   evidence was damaged. Copies under other protection stay held until
   every bucket holds this copy."

### Retiring merge evidence, intact or a guard

This replaces the settle rule of ADR 0100 on both heads, for intact
evidence and guards alike (Codex, Gemini). Plain rekey markers with no
merge evidence keep their own rules.

- Evidence is removed only when, in one settlement attempt, under the
  write lock:
  - at least one bucket is switched on;
  - every recorded bucket is switched on;
  - every switched-on bucket, with a record or without, was read fresh
    in this attempt at the installed digest: a fetch, or the read-back
    of a verified upload. A read from an earlier attempt can be stale by
    the time the last bucket catches up. A switched-on bucket with no
    record still counts, since it can hold a guarded fork or be
    unreachable; a matching fresh read satisfies it (Codex);
  - the installed digest and the storage selection are checked again
    just before removal.
- A bucket that is switched on but cannot be reached, or holds another
  digest, keeps the evidence. A recorded bucket that is switched off
  keeps it until the operator switches it on and it is read fresh. No
  request goes to a switched-off bucket. A vault with no bucket switched
  on never retires evidence.
- A bucket the operator deletes takes its record with it, so it no
  longer counts. Added again, it is a first enable, which never makes its
  copy win (ADR 0092, rule 4) (Gemini).
- Keeping evidence costs only its holds. The section below releases
  them.

### Releasing a held copy

- A copy the operator can open: Merge with this copy, as ADRs 0099 and
  0100 allow across any protection.
- A copy the operator cannot open. Replace bucket copy does not help:
  it is limited to the same salt, and Android checks the protection hold
  before its confirmed write (Codex). The existing path does, with no
  new one:
  1. The operator checks that the vault on this device opens, and keeps
     the remote copy elsewhere if its edits may be needed (Codex).
  2. The operator removes the object from the bucket in the provider's
     console.
  3. The head sees the bucket empty at the next unlock or Save. On
     Android, Retry pending buckets skips a `Conflict` row, so a reopen or
     Save is the way (Gemini).
  4. A bucket with a verified object before reads `Missing`, and "Upload
     this device's copy" (ADR 0091) writes this copy there. A bucket with
     no verified object before follows the existing empty-bucket rules
     (Codex).
  The help text and `doc/` describe these steps. A replace confirmed by
  exact digest would be a decision of its own.

Why this is safe: guarding every other protection holds at least every
copy the lost evidence guarded. Granting no exception permits nothing
the lost evidence did not, and later exceptions come only from what the
operator authenticates. The guard stays until each bucket is seen holding
this copy. Every outcome is one the operator reaches by an explicit step:
a merge, a chosen copy at unlock, or removing an object and uploading.
Retiring by fresh reads closes the gap in intact evidence as well.

## Also

- `STYLE.md` gains **merge evidence**: "what a head keeps beside a vault
  after a merge across a password change: the digests it may write over
  and the salts whose forks stay held"; do not say merge record or
  sidecar (Gemini). The Android line "This vault's merge record is
  damaged." uses **merge record**, which names the hidden entry holding
  the vault id and writer table. It becomes "This vault's merge evidence
  is damaged."

## Not in scope

- Damage to the vault file itself (ADR 0093 repairs it) or to the bucket
  records (`.buckets`), which have their own handling.
- Keeping the damaged bytes for inspection: they hold only digests and
  salts, and the guard records what matters.
- A replace confirmed by exact digest (a decision of its own, if wanted).

## Settled by the three agents

- One pair for both heads, so both keep the same guard and wording. No
  core change is needed.
- Retiring needs, in one attempt, at least one bucket switched on, every
  recorded bucket switched on, and a fresh read at the installed digest
  of every switched-on bucket, recorded or not. It applies to intact
  evidence as well as guards.
- A copy the operator cannot open is released by the existing path.

The operator schedules the pair.

## Acceptance

- Android: a damaged `.keptino.merge` is replaced by a guard. A password
  change then succeeds and carries the guard. A same-salt slot fork and an
  other-salt fork stay held through unlock, save and that password change.
  The guard goes only when the retiring conditions hold.
- Linux: the same with an existing rekey marker that fails to read or to
  parse, including a damaged fifth or sixth line. A missing marker still
  means no evidence.
- Both heads:
  - every bucket off, save, switch on, unlock, with a same-salt slot fork
    in the bucket: the fork stays held (Codex);
  - a guard that cannot be written is enforced in memory and reported;
  - adoption over damaged evidence or a guard, with the process stopped
    before the guard is written, between the guard and the install, and
    after the install: each leaves a guard, and none carries the
    displaced file's inputs;
  - with no readable local file and damaged evidence, unlock opens no copy
    by itself and opens the one the operator picks;
  - a plain Save after a merge added an authenticated input, stopped
    before and after the install: the next unlock keeps the guard and
    its input (Codex);
  - intact evidence: Codex's staged case (recorded at A, switched off,
    object replaced with B, reopened, settled) keeps the evidence and
    holds B;
  - retiring: every bucket off, a recorded bucket off or unreachable, a
    switched-on bucket with no record that is unreachable or holds
    another digest, and reads from an earlier attempt each keep the
    evidence; one attempt with a fresh matching read of every switched-on
    bucket, with every recorded bucket switched on, removes it;
  - removing a held copy's object: a bucket with a verified object before
    reads `Missing`, and "Upload this device's copy" leaves it `Synced`;
    a bucket with none before follows the empty-bucket rules.
- `ci/check.sh` passes, and committed fixtures still open on both heads.

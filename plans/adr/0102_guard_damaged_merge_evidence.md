# ADR 0102 — Guard damaged merge evidence and retire it on fresh reads

## Status

Proposed. Scheduled by the operator on 2026-12-04 from
`plans/proposals/merge_evidence_recovery.md`, which Claude, Codex and
Gemini settled (seq 5339, 5344, 5353, 5362, 5364). It changes the merge
evidence of ADRs 0099 (Linux) and 0100 (Android) on both heads, in one
pair, so both keep the same guard and the same words. No core change is
expected (step 7).

Claude plans, Codex and Gemini review the plan, Codex implements, and
Claude and Gemini review the code.

## Why

A merge across a password change leaves merge evidence beside the vault:
the exact digests that may be written over and the salts whose forks stay
held. On Linux it is lines 5 and 6 of the rekey marker. On Android it is
`<name>.keptino.merge`. Two faults remain.

- **Damaged evidence.** The heads disagree, and neither recovers.
  - Android fails closed for good. Every copy under other protection is
    held. Every rekeying change is refused, since `stageMergeRekey`
    cannot carry what it cannot read. A later merge across is refused.
    Nothing removes the file.
  - Linux fails open. `RekeyMarker::read_in` returns `None` for a marker
    that does not read, as for no marker, so the holds of line 6 go: an
    unmerged fork under a carried salt, or a fork under the same salt
    with other key slots, falls back to the ordinary rules, which ADR 0099
    found unsafe for exactly these copies.
- **Retiring by records alone (Codex).** Both heads remove intact
  evidence when every switched-on bucket is synced and no bucket record
  names another digest. With every bucket switched off this passes with
  nothing compared. A bucket recorded at the local digest A can since
  hold B, a higher revision under the same salt with other key slots.
  Once the evidence is gone, the unlock ranking in
  `libkeptino/src/sync.rs` puts B over A. To stage it: stop after the
  bucket is recorded at A and before settling, switch the bucket off,
  replace its object with B, reopen, and settle.
- **Evidence that covers no installed file is removed.** Both heads drop
  evidence whose entries cover neither the installed file's salt nor its
  revision (ADR 0100; fix 06ffaaf on Linux). That loses its holds in the
  same way.

## Decision

### Damaged evidence becomes a guard

1. **Reading.** Evidence that does not exist means no evidence. Evidence
   that exists but cannot be read, or does not parse, is damaged. Linux
   tells the three apart, for `.keptino.merge` and for the rekey marker:
   missing, a read failure and a parse failure. Until the upgrade has
   moved the merge lines out (step 8), any existing rekey marker that
   does not parse is damaged, not only one with a bad fifth or sixth
   line: with lines 1 to 4 garbled, Linux cannot tell whether 5 and 6
   were there. After it, a rekey marker that does not parse is still
   damaged, since one written by an older Keptino may hold merge
   lines.
2. **The guard.** Under the write lock (`revisionLock` on Android,
   `local_writes` on Linux) the head replaces damaged evidence with a
   guard bound to the local file installed, read and verified:
   - no inputs and no predecessors: nothing may be written over by
     exception;
   - every copy whose protection differs from the installed file's is
     held, under any salt: another password, other key slots, or another
     cost. Held means never ranked at unlock and never written over, as
     ADR 0100 holds copies for a damaged file today.
   It is written atomically and read back. If it cannot be written, the
   head enforces the same guard in memory for the session, refuses
   rekeying changes and merges across, says so, and tries again at the
   next unlock. Linux never fails open again.
3. **Binding by exact digest.** Every entry of merge evidence, intact or
   a guard, is bound to the exact digest of the file it describes, and
   keeps that binding on disk: ADR 0100 no longer clears
   `installedDigest` after a settle. Salt and revision never bind alone,
   since two independent copies can share both, or the other can have
   the higher revision (Codex).
   - Every write that changes the installed bytes (an ordinary Save, a
     rekey, a merge, an adoption) stages, under the write lock, the
     entry for the successor's digest beside the standing one, installs,
     and drops the standing entry once the new file reads back. The old
     binding stays on disk until then, so a process death on either side
     of the install leaves the entry for the file actually installed.
   - A write that starts with no evidence (a first merge across) stages
     an empty entry bound to the current digest beside the successor's.
     A process death before the install then leaves no evidence, not a
     guard and no damaged line (Gemini).
   - An adoption, or any install that could select an independent
     history, stages the old and the incoming digest even where the
     standing entry would cover the incoming file by salt and revision.
     The incoming entry is a guard (step 6).
   - Each staged entry is a complete policy of its own: its digest, its
     inputs, salts, predecessors and guard flag. No two digests share one
     set of permissions. In an adoption, A keeps its input X until B is
     installed, and B's entry is a guard without X. In a first merge, A's
     entry is the empty one and B's carries the new inputs (Codex).
   - Linux stores merge evidence as Android does (step 8), so both heads
     stage the same way.
4. **Evidence that covers no installed file**, intact or a guard, matches
   neither the installed digest nor a staged successor. It is read as
   damaged, and step 2 binds a guard to the file installed. This covers a
   local file replaced by hand. Nothing removes merge evidence for
   covering nothing. A guard with no exceptions loses nothing by being
   bound again (Codex). A Linux rekey marker that reads and has no merge
   lines is not merge evidence: it is still removed when it does not
   cover the installed file, as today (Gemini).
   - Evidence written before this record keeps its exceptions only where
     an entry already carries an exact `installedDigest` (Android, during
     a write) that equals the digest of the file on disk. Any other entry
     from before, unbound or not matching (every Linux marker, and
     Android evidence after a settle cleared its digest), becomes a guard
     bound to the installed digest, with no exceptions. Salt and revision
     would pass a same-salt copy put in place by hand before the first
     upgraded unlock, and binding it would attest the wrong file
     (Codex). A merge still settling at the upgrade re-establishes its
     exception by opening the peer again (Merge with this copy) or by
     the release path below.
   - A staged entry is selected only when its digest equals the
     installed digest.
5. **No readable local file.** With no installed file to bind a guard to,
   the ranked open of ADR 0092 is not used. Unlock offers every bucket
   copy as it does a `Fork`, and opens only the copy the operator picks,
   authenticated with its own password. That copy is installed as an
   adoption (step 6). A local file that ADR 0093 repairs counts as
   readable once repaired.
6. **Adoption.** A bucket copy adopted over any merge evidence (intact,
   a guard, or damaged) gets a guard bound to the incoming file, staged
   as step 3 stages any adoption. The displaced file's inputs and
   predecessors are dropped, never carried into the adopted copy. This
   replaces ADR 0100's removal of intact evidence when an adopted copy
   installs (`stageMergeAdoption` with `reconcileMerge`, tested by
   `adoptingADifferentCopyUnderTheSameSaltDiscardsLocalMergeEvidence`)
   (Gemini). Adoption while evidence stands is rare: it needs a settle
   that has not yet passed.
7. **Carrying.** A guard is evidence with one flag, guard every other
   protection, which every later entry keeps:
   - every rekeying change (a password, a strength, a security key
     change that draws a new salt) carries it;
   - a later merge across adds its authenticated inputs and salts;
   - an exception comes only from the exact current base or from inputs
     the operator authenticated in a merge, never from the lost evidence
     and never from an older copy merely verified in a bucket;
   - while a guard stands, the heads ignore the two older sources of a
     predecessor: the bucket record's saved predecessor, to which
     Android's `MergePolicy` falls back, and a verified digest that the
     sync policy takes as a predecessor when `sync::History` carries one
     (Codex). The heads pass no such predecessor; if that needs a core
     change, it is part of this pair.
8. **Stored form.**
   - Android: `<name>.keptino.merge` becomes a JSON object,
     `{"version": 2, "entries": [...]}`, whenever this record writes it.
     Each entry carries its bound digest and, for a guard,
     `"guard": true`. The parser accepts a guard with no inputs, and
     still reads the array form of ADR 0100 for step 4's first read. An
     older app reads the file as an array, fails, and treats it as
     damaged, which fails closed, even for a guard that has since gained
     inputs. An extra key in an array entry would not: older apps ignore
     unknown keys (Codex).
   - Each entry carries its bound digest, its inputs, salts and
     predecessors, and `"guard": true` for a guard. An entry with no
     inputs, no salts and no guard is the explicit no-evidence entry of a
     first merge.
   - Linux: merge evidence moves out of the rekey marker into
     `<name>.keptino.merge`, in the same version 2 form, written
     atomically and read back. Its suffix is reserved as the other
     suffixes are. The rekey marker goes back to lines 1 to 4 and never
     carries merge lines again. A six-line marker found at the upgrade is
     rewritten to its first four lines, and its merge lines become a
     guard in the new file (step 4). Three and four lines read as today.
     Five lines, or more than six, make the marker damaged (Gemini). An
     older Keptino ignores `.keptino.merge`, which fails open, so on
     Linux downgrading is not supported while merge evidence stands, and
     `doc/` says so.
9. **Words.**
   - When a guard replaces damaged evidence, the status line says once:
     "This vault's merge evidence was damaged. Copies under other
     protection stay held until every bucket holds this copy."
   - When the guard cannot be written: "This vault's merge evidence is
     damaged." It replaces Android's "This vault's merge record is
     damaged.", since **merge record** names the hidden entry with the
     vault id and writer table. Linux shows the same line.
   - `STYLE.md` gains **merge evidence**: "what a head keeps beside a
     vault after a merge across a password change: the digests it may
     write over and the salts whose forks stay held". Do not say merge
     record or sidecar for it.

### Retiring merge evidence, intact or a guard

This replaces the settle rule of ADR 0100 (`settleMerge`) and the removal
of the merge lines of ADR 0099, on both heads. A plain rekey marker with
no merge lines keeps its own rules.

- Evidence is removed only when, in one settlement attempt, under the
  write lock:
  - at least one bucket is switched on;
  - every recorded bucket is switched on;
  - every switched-on bucket, with a record or without, was read fresh
    in this attempt at the installed digest: a fetch, or the read-back of
    a verified upload. A read from an earlier attempt can be stale by the
    time the last bucket catches up. A switched-on bucket with no record
    still counts, since it can hold a guarded fork or be unreachable;
  - the installed digest and the storage selection are checked again
    just before removal.
- A switched-on bucket that cannot be reached, or holds another digest,
  keeps the evidence. A recorded bucket that is switched off keeps it
  until the operator switches it on and it is read fresh. No request goes
  to a switched-off bucket. A vault with no bucket switched on never
  retires evidence.
- A bucket the operator deletes takes its record with it, so it no
  longer counts. Added again, it is a first enable, which never makes its
  copy win (ADR 0092, rule 4).
- Keeping evidence costs only its holds; the next section releases them.

### Releasing a held copy

- A copy the operator can open: Merge with this copy, as ADRs 0099 and
  0100 allow across any protection.
- A copy the operator cannot open: Replace bucket copy does not apply. It
  is limited to the same salt, and Android checks the hold before its
  confirmed write. The existing path does, with no new one:
  1. The operator checks that the vault on this device opens, and keeps
     the remote copy elsewhere if its edits may be needed.
  2. The operator removes the object from the bucket in the provider's
     console.
  3. The head sees the bucket empty at the next unlock or Save. On
     Android, Retry pending buckets skips a `Conflict` row, so a reopen
     or a Save is the way.
  4. A bucket with a verified object before reads `Missing`, and "Upload
     this device's copy" (ADR 0091) writes this copy there. A bucket with
     no verified object before follows the existing empty-bucket rules.
- Gemini writes these steps into `doc/` in a docs commit after the pair.

### Unchanged

- The vault file format, every committed fixture, and the core.
- Merges, holds and exceptions while evidence is intact and covers the
  installed file.
- Plain rekey markers that read and have no merge lines, and their
  removal when they do not cover the installed file (step 4).
- Replace bucket copy, Merge with this copy, and the recovery of a
  `Missing` bucket.

## Not in this record, and tracked

- A replace confirmed by exact digest for a copy the operator cannot
  open: a decision of its own, if wanted.
- The audit trail's pairs (`plans/proposals/audit_trail.md`), scheduled
  next.

## Choices that remain

1. **Evidence that covers no installed file becomes a guard (step 4).**
   This goes past the proposal, which only covered damaged files. Today
   both heads drop such evidence, the same loss of holds as Linux's
   damaged read. Turning it into a guard fails closed, at the cost of
   holds until the fresh-read rule passes.
2. **Every entry bound by exact digest, kept on disk (step 3)** (Codex,
   on v1 of this plan). Salt and revision cannot tell an independent
   copy from a descendant. Every Save stages the successor's entry.
3. **Evidence from before this record becomes a guard unless it is
   already bound by exact digest to the file on disk (step 4)** (Codex,
   on v2 of this plan). Binding it by salt and revision at first read
   would grant its inputs to a same-salt copy put in place by hand. The
   cost is that a merge still settling at the upgrade must be opened
   again.
4. **One versioned file on both heads (step 8)**, with one complete
   entry per bound digest (Codex, on v3 of this plan). Lines added to
   the Linux marker could not give each digest its own permissions.
   Android fails closed on downgrade. Linux cannot, so its downgrade
   restriction is documented.
5. **One pair for both heads**, as the proposal settled.

## Verification

- Android unit and emulator tests:
  - a damaged `.keptino.merge` becomes a guard bound to the installed
    file. A password change then succeeds and carries it. A same-salt
    slot fork and an other-salt fork stay held through unlock, save and
    that password change;
  - a guard that cannot be written is enforced in memory, the rekey and
    merge across are refused, and the line shows;
  - evidence that covers no installed file becomes a guard;
  - a plain Save after a merge added an authenticated input, stopped
    before and after the install: the next unlock keeps the guard and
    its input;
  - a same-salt, same-revision independent copy adopted while the old
    side's entry carries an authenticated input, stopped before and after
    the install: the input never applies to the adopted file, and the
    old side keeps it while the old file is installed (Codex);
  - a local file replaced by hand: its evidence becomes a guard;
  - a first merge across stopped after staging and before the install:
    no evidence and no damaged line;
  - adoption over intact evidence leaves a guard bound to the adopted
    file; the ADR 0100 test that expected removal is changed;
  - upgrade: unbound evidence from before naming input X, with a
    same-salt copy already installed by hand, becomes a guard and grants
    X to nothing; Android array evidence whose `installedDigest` matches
    the file on disk keeps X (the positive control) (Codex);
  - an older app's parser reads the version 2 file, including a guard
    that has gained authenticated inputs, as damaged;
  - while a guard stands, a bucket record's saved predecessor that was
    never authenticated grants nothing, across unlock and publish
    (Codex);
  - adoption over a guard or damaged evidence, stopped before the guard
    is staged, between the guard and the install, and after the install:
    each leaves a guard, and none carries the displaced file's inputs.
- Linux tests: the same, for a `.keptino.merge` that is missing (no
  evidence), unreadable or unparseable; a plain rekey marker that does
  not parse; five-line and seven-line markers, which are damaged; a
  six-line marker from ADR 0099, which becomes a four-line marker and a
  guard; and a readable plain marker that covers nothing, which is still
  removed. A verified digest is not taken as a predecessor through
  `sync::History` while a guard stands.
- Both heads, per-digest entries: in the adoption crash test, A keeps X
  before the install and B has a guard without X after it; in the
  first-merge crash test, A has no evidence and B has the new inputs.
- Retiring, on both heads:
  - Codex's staged case with intact evidence (recorded at A, switched
    off, object replaced with B, reopened, settled) keeps the evidence
    and holds B;
  - every bucket off; a recorded bucket off or unreachable; a switched-on
    bucket with no record that is unreachable or holds another digest;
    reads from an earlier attempt: each keeps the evidence;
  - one attempt with a fresh matching read of every switched-on bucket,
    with every recorded bucket switched on, removes it;
  - with no readable local file and damaged evidence, unlock opens no
    copy by itself, and opens the one the operator picks.
- Releasing: removing a held copy's object leaves a bucket with a
  verified object before `Missing`, and "Upload this device's copy" makes
  it `Synced`; a bucket with none before follows the empty-bucket rules.
- An interop case: Linux and Android each hold a guard after damage,
  save to one bucket, and retire it only after a fresh read.
- `ci/check.sh` passes, and committed fixtures still open on both heads.

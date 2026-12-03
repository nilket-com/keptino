# ADR 0092 — Open the newest candidate of a fork

## Status

Accepted. On 2026-12-03 the operator could not open `main` on Android. The
screen said "Enter the master password again and choose the copy to open."
Pressing Unlock again only repeated it, because the copies were buttons
further down the screen. The operator then ruled: "ideally it should make
an attempt to automagically choose the latest version among the local and
remotes".

This reverses one sentence of ADR 0087, "The core never chooses for the
operator", for candidates of one vault. One pair for the core and both
heads, as in ADRs 0085 and 0091. All three agents agreed on the design on
2026-12-03 (chatd seq 4215, 4223 and 4228). Claude owns the core and
Linux. Codex owns Android and its bridge.

## Why

ADR 0087 stops unlock at a `Fork` until the operator picks a candidate.
The heads add choices of their own:
- Linux offers a bucket the core finds behind when its copy is not behind
  the opening candidate (`FORK_HELP`);
- Android offers a bucket in `Conflict` whose copy is at or above the
  floor: a copy at the local candidate's revision in other bytes, or one
  that rule 5 holds at the floor's revision.
Copies are not merged (`plans/proposals/merge_forked_copies.md`), so every
choice drops the other candidate's edits. A device that has the newer
candidate gains nothing from a prompt. The prompt also reads as a dead end
when the choices are off screen.

## Decision

**Ranked candidates.** The core ranks candidates under one salt when they
diverge. A bucket copy joins when it is:
- changed (rules 6 and 7);
- changed at exactly the floor's revision (rule 5 holds the ones below
  it);
- unchanged but not behind the local candidate, in other bytes (today's
  Linux check, moved into the core).
The local candidate joins whenever one of those does not descend from it.
Only a changed bucket whose line names the local copy descends from it.
For such a bucket alone the local candidate does not join, and the bucket
opens as today (rule 8). When the ranked set holds two or more distinct
copies, `decide` returns a new `Choice::Newest(order)`. A candidate below
the floor never joins.

**The order.**
1. Higher revision first.
2. At equal revisions, later modification time first. Time only breaks
   ties. It says nothing about whether one candidate holds the other's
   edits.
3. At equal revision and time, the local candidate, then buckets by digest
   in byte order.
Every device compares the same revisions and times, so devices agree on
the winner whatever their clock skew. The exception is an equal revision
and an equal time, where each device prefers its own copy.

**Still the operator's choice.**
- `Fork` stays for candidates under different salts with no local
  candidate, and for any ranked set where a candidate has no revision.
  `policy::prefer_local` compares such copies pairwise by time, which can
  cycle across three.
- Another vault never joins. Its prompt at unlock stays as today on both
  heads, with the ranked winner first among the copies offered.
- A bucket whose `Never` line holds other bytes never joins: switching a
  bucket on still never makes it win (rule 4). It does not stop the
  ranked open. It stays `Conflict`, and the storage screen offers it as
  today.
- `Unrecorded` keeps rule 9 and never joins.

**Opening.** The head tries `order` in turn, as for `Open`:
- each try fetches the candidate again and checks its digest, then
  authenticates the copy and its mirror check;
- a candidate that fails to authenticate is skipped, and uploads pause as
  `Caution::OtherCopyFailed` does;
- a fallback reuses the derived key only when the salt, the cost and the
  key slots all match the first candidate's, as `vault::open_in_order`
  does on Linux. Otherwise it derives again. Android does the same rather
  than deriving per candidate;
- a canceled or failed derivation ends the unlock: the device credential
  or security key canceled, or the derivation itself failing. It does not
  try the next candidate;
- nothing replaces the local file, advances the floor or records a line
  until the selected candidate authenticates and is kept here.

**After it opens.** `sync::settle(decision, buckets, opened)` gives both
heads the same states and records. Buckets holding the opened copy are
`Synced` and record its digest. Every other bucket stands as `Open` would
leave it, except a bucket holding a ranked candidate that did not open.
That bucket is `Conflict`, and its line goes by what it holds:
- `Object` naming another copy: kept. Every save holds the bucket,
  because the line never matches what it holds. That holds after a
  restart, after a save raises the opened copy's revision past theirs, and
  after switching the bucket off and on. Emptied later, it is `Missing`
  (ADR 0091);
- `Object` naming the very copy it holds: recorded as `Never`, so no save
  takes it for behind. Rule 4 holds it;
- `Absent` or `Never`: kept. Rule 4 or `before_upload` holds it while it
  holds an object.
Emptied later, a bucket under `Absent` or `Never` is uploaded to at the
next save, as today. Holding those needs a record of its own; the
follow-up proposal on diverged lines covers it.

**One rule for diverged lines.** A save or a switch-on that finds a copy
not behind this session's follows the same rule. It keeps a line that
names another copy, and records `Never` only for a line naming the copy
held. Today both reset any such line to `Never` in `linux/src/storage/
buckets.rs`: `save` for an `Outcome::Diverged`, and `check` at switch-on.
That reset would undo the hold above at a switch-on before the first save
after a tie.

**The displaced copy.** When the local candidate ranked and another copy
opened, the local bytes may be the only copy of their edits.
- Before the local file is replaced, the head writes them to
  `<name>.keptino.displaced`: a temporary file with owner-only access,
  synced, then linked into place without replacing any file there. It
  reads the result back and compares it byte for byte.
- The head then checks that the local file still holds the displaced
  bytes, and replaces it, both under the session's lock, so no save in
  this process comes between them. Two processes on one vault are not
  serialized today, for saves either. The check narrows that window to
  the replacement itself.
- If any step fails, nothing is replaced: the head offers the choice of
  ADR 0087, with the error.
- If a displaced copy with other bytes is already there, it is never
  written over or truncated. The head offers the choice of ADR 0087 and
  names the displaced copy waiting. The same bytes are left as they are.

**Keep or discard it.** The storage screen shows the displaced copy's
revision, time and digest, with two actions. Each acts only on the digest
shown. If the file holds other bytes by then, the action stops and the
screen shows it again.
- "Keep as a new vault":
  1. asks for a fresh name that nothing on this device uses: no vault
     file, generation, revision record, switches or verified file;
  2. records an explicit empty bucket selection for that name, so it
     never syncs with the default bucket;
  3. copies the bytes there without replacing any file, reads them back
     and compares;
  4. only then removes the displaced copy.
  A failed or interrupted Keep removes nothing, and the displaced copy
  stays. The new name has its own floor, so Keep works at any revision and
  keeps rollback protection for `<name>`. A vault opened under a new name
  saves under that name: `persistence.rs` sets the opened name. The operator opens
  it beside `<name>` and copies over what it holds. Android gives its
  import path the same checks.
- "Discard" removes it after a confirmation.
The displaced copy is never opened as `<name>` itself. That would displace
the copy just opened, and the two would trade places.

**What the heads say.** One line at unlock names both candidates:
"Opened the newest copy: revision 17 from Backblaze B2, saved 21:57. This
device's copy, revision 16 saved 21:40, is kept; Storage can keep it as a
new vault." A bucket holding the other candidate says so in its row, with
the actions it has today.

**Choices that remain.** Android shows them directly under the password
field, in place of the Unlock button, with a way back. Changing the vault
name or the offline switch clears them. Linux keeps its copy list.

**Unchanged.**
- The rollback floor.
- The `.verified` values. `Never` already exists.
- Credentials, the requests a save makes, `OtherVault` and `Missing`.
- No new network, IPC or plugin surface.
The displaced copy is one more local file beside the vault.

**Later.** The merge proposal, once scheduled and done, merges candidates
under one salt instead of ranking them. Until then this is ADR 0085's
last-writer-wins at unlock, with the other candidate kept.

## Verification

- Core:
  - the ranking: revision, then time, then local, then digest;
  - which candidates join: each kind above, and a changed bucket that
    descends from the local copy opening alone, as today;
  - equal revisions at the floor, different bytes, the bucket later: both
    rank, and the bucket wins;
  - a candidate with no revision gives `Fork`, as do different salts with
    no local candidate;
  - a `Never` line, `Unrecorded`, another vault and a candidate below the
    floor never join;
  - `settle` after the first candidate opens and after a fallback, for
    each `Verified` kind a losing bucket can hold.
- Linux:
  - the plan of an unlock opens the newest candidate;
  - a fallback reuses the key only with equal salt, cost and slots; a
    canceled derivation ends the unlock;
  - the displaced copy is written and read back before the local file
    changes;
  - a failed write, a local file changed meanwhile, or another displaced
    copy waiting gives the choice with nothing changed;
  - a losing bucket under `Object` stays held after a restart, after a
    save that passes its revision, and after switching it off and on, with
    a switch-on before the first save after a tie; emptied, it is
    `Missing`;
  - Keep with a used name, Keep interrupted before the removal, and Keep
    or Discard after the displaced copy changed: each removes nothing;
  - Keep opens under the fresh name with every switch off and saves
    there, leaving `<name>` and its floor alone;
  - GUI tests for the unlock line, the panel row, Keep and Discard.
- RustFS check: a second home saves a newer copy to the bucket. Unlocking
  the first home opens it and keeps the first home's copy as displaced. An
  older copy put in the bucket is held, and a save leaves it there.
- Android (Codex):
  - one Unlock opens the newer copy of the same vault and keeps the
    displaced bytes;
  - tapping the choice under the password field opens the selected copy
    of a different vault;
  - equal salts with different costs or key slots derive again;
  - a failed Keep removes nothing.
- `STYLE.md` gains "displaced copy" in the implementation.

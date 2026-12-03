# Proposal — Audit trail: a change log and entry history

Draft by Claude from the agents' vote of 2026-12-03, revised after Codex's
review. Codex and Gemini edit it. A companion to
`merge_forked_copies.md`: it uses that proposal's stamps, writer table,
merge record and coverage rule. Not a decision record.

## Why

During the merge review the operator asked: "i wonder if now is a good
time to think about audit trails ... to co-design the feature". Asked what
the trail should record, the operator answered "ask codex and gemini".
Codex, Gemini and Claude voted for the same two parts:

- **A. Change log**: which writer added, changed, renamed or deleted which
  entry, and when. No secret values.
- **B. Entry history**: earlier whole contents of an entry, so an old
  password can be recovered. Off until the operator turns it on for the
  vault.

Both live in the vault, encrypted, and sync and merge with it. Settling
their format with the merge's means one format change instead of two.

## Not in scope

- **An access log.** Viewing or copying an entry never writes the vault or
  uploads.
- **A log of security events.** Unlocking, or failing to, never writes the
  vault, and a vault that did not open cannot record anything.
- **Merges as events.** A merge shows its one-line report (merge proposal,
  section 5) and writes no event. Two different merges can share every
  stamp they would be named by, so an event for each could not be told
  apart (Codex). Resolving siblings, which is the operator's own edit, is
  logged.
- **Who changed a bucket.** The log records what Keptino did and saw. On
  2026-12-03 the Backblaze B2 copy of `main` was observed missing; how it
  was removed is unknown, and no log in the vault could have said. A local
  sync log outside the vault, holding statuses and digests but no entry
  names, could be its own proposal.

## Terms

These would go into `STYLE.md` before any record uses them.

| Term | Meaning |
|---|---|
| change log | the vault's encrypted list of its latest committed changes, without secret values |
| event | one line of the change log |
| entry history | earlier whole contents of an entry, kept while the vault's history is on |
| history epoch | the stamp of the change that last turned history on; empty while history is off |

## One rule for removal

Events and history items are each identified by a stamp, like siblings. A
merge treats them as it treats siblings (merge proposal, section 3): it
keeps an item that both copies hold, or that one copy holds and the other
copy's table does not cover. An item one copy has seen and no longer holds
was removed there. So trimming, clearing and deleting need no record of
their own. Without the caps, the result is the same in any merge order and
on replay. With them it is not yet (below).

"Holds" counts an item in any role. A content one copy still holds as a
live sibling and the other holds as history stays, as history.

## A. The change log

### What an event holds

- The action, in 1 byte:
  - an entry added, changed, renamed or deleted;
  - siblings resolved;
  - entries imported;
  - the password or cost changed, a security key added or removed;
  - history turned on or off, or cleared.
- The ids of the entries it touched, if any.
- The stamp of the action: its writer and that writer's reported time.
  Every event is a change a head committed, under a fresh stamp of its
  own; a save that changes several entries writes one event for each.
- An edit an older Keptino made, found by the merge (merge proposal,
  section 6), is logged under its derived stamp as made by an older
  Keptino, with no writer named. Every device derives the same event.
- For a delete, the entry's name at the time, at most 64 bytes (open
  item 1).
- Never a password, PIN, note, recovery phrase, passphrase or username.

### Retention

- At most 256 events (Codex) and 8 KiB, whichever comes first. Estimate:
  an event packs into about 26 bytes (action 1, stamp 9, entry id 16), so
  256 events take about 6,700 bytes before delete names.
- Every result a head writes enforces both limits first, a merge's result
  included: the union of two full logs holds up to 512 events. The head
  keeps the newest by stamp. The events it drops were seen by its table,
  so the rule for removal keeps them out of later merges.
- The operator can clear the log. The events cleared are removed by the
  same rule.

### Caps and merge order: unresolved

Dropping the oldest items at every write, combined with a clear elsewhere,
makes the result depend on merge order. Codex's case, with the 256-event
cap:

- A holds one older event a.
- B holds 256 newer events b1 to b256.
- C saw all of B and never saw a. C cleared its log and recorded a fresh
  event c.
- (A+B)+C: the first write drops a to stay at 256, and C removes every b.
  Only c is left.
- A+(B+C): the first write leaves only c. Neither B nor C saw a, so the
  outer merge keeps a and c.

Both results have the same writer table; only one holds a. The same holds
for history with K = 3: whether an old password survives depends on which
merge happened first. Remembering every dropped item would fix it, but
brings back the tombstones this design avoids. The case shows only that
the current rule fails; a bounded summary of what was dropped may exist
and stays open (Codex). Live entries are not affected: their merge has no
caps.

Until this is settled, the any-order guarantee covers neither capped logs
nor capped history, and their format is not implemented. The case above,
for the log and for history, followed by a later sync and a replay, must
first have a specified outcome that does not depend on order. Or the
operator accepts that an item at the edge of a cap may survive in one
merge order and not in another (open item 5).

## B. Entry history

### Off by default

- History is a vault setting, off by default (K = 0). Turned on, each
  entry keeps its 3 latest superseded contents (K = 3), within a byte cap
  (open item 3). Keeping old passwords, PINs and recovery phrases only
  when asked limits what a stolen vault and password reveal.
- The setting is a register in the merge record: the change with the
  higher stamp wins.
- Turning history on starts a history epoch: the stamp of that change.
  Every history item records the epoch it was kept under. A result keeps
  only items of the epoch its setting names. While history is off, it
  keeps none.
- So a device that kept items while another turned history off loses
  them at its next merge, even items the other device never saw. Turning
  history on again starts a new epoch, and items from an earlier one never
  return (Codex).
- Bitcoin wallets keep no history unless the operator turns it on for
  wallets as well (open item 2).

### What is kept

- A history item is a whole earlier content of the entry with its stamp,
  encoded like a sibling, in a sealed field of the entry's record.
- An edit moves the content it replaces into history. Resolving siblings
  moves the ones not kept into history.
- Unresolved siblings are live content, not history. K never drops them.
- Restoring an earlier content is an ordinary edit with a fresh stamp.
- Every result a head writes keeps at most K items for each entry and
  stays within the byte cap, dropping the oldest first. An item larger
  than the cap on its own is not kept. A full history never stops a save
  of current entries.
- Earlier file generations, and a bucket's own object versions, keep their
  copies under their own retention.

### Clearing and deleting

- Clearing one entry's history, or the whole vault's, removes the items.
  The rule for removal keeps every item this head had seen out of later
  merges. An item added elsewhere that this head never saw stays until it
  is cleared there or merged here and cleared again.
- Deleting an entry removes its history with it, by the same rule.
- Codex's cases:
  - The phone clears an entry's three items while a stale laptop still
    holds them. The phone's table covers them, so a merge in either order
    drops them.
  - The phone clears an entry and then deletes it. The laptop holds an
    edit the phone never saw, and the old history. The edit stays, as the
    merge's ruling 2 requires. The old history was covered by the phone's
    table and stays out.

## Size

Estimates, with the merge proposal's encoding:

- The log: at most 8 KiB.
- History: a kept item costs about as much as the entry. A 200-byte login
  kept 3 times adds 600 bytes. Proposed cap: 16 KiB for the vault.
- The history epoch: one stamp, 9 bytes, in the merge record.
- The file stays 49,632 bytes while its compressed data fits in 32 KiB.
  History can pass that. The file then grows, up to the 64 MiB limit
  (`format.rs:86`).

## Acceptance

Over fixtures both heads open:

- Merging any two copies in both orders, and replayed, gives the same log
  and the same history while neither reaches its cap.
- Codex's three-copy case for the log and for history, in both groupings,
  then synced and replayed: the outcome specified under open item 5.
- History turned off on one device while another, offline, keeps an
  item: after merging, no copy holds it.
- History turned off and on again, then a stale copy from the first epoch
  merged and replayed: none of its items return.
- An entry cleared and deleted on one device, edited on another: the edit
  stays and the cleared history does not.
- Two full logs merged: the result holds 256 events, the same in either
  order, and the dropped ones do not return from either input.
- An item larger than the cap, and a full history, never stop a save.
- No event holds a secret value.

## Open for Codex, Gemini and the operator

1. Whether a delete event keeps the entry's name, encrypted, until it is
   trimmed or cleared. Without it the log says only that an entry was
   deleted. With it, a deleted entry's name outlives the entry.
2. Bitcoin wallets: no history unless turned on separately (proposed), or
   the vault setting alone.
3. The history byte cap: 16 KiB proposed.
4. Scheduling: whether merge pair 1 waits for this whole design or only
   carries the shared pieces, the history epoch and the event encoding.
   Codex asks the operator to confirm.
5. Caps and merge order (above): accept that an item at the edge of a cap
   may survive in one merge order and not in another, or keep capped
   retention unimplemented until an order-independent design is found.
   Either way the live entries merge the same in any order.

## Possible pairs

After the merge's pairs 1 and 2:

1. Core: the change log and entry history, written and merged, with
   fixtures both heads open.
2. Linux, then Android: showing the log, the history setting, restoring
   an earlier content, and clearing.

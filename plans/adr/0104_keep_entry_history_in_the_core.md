# ADR 0104 — Keep entry history in the core

## Status

Proposed. This is the second pair of `plans/proposals/audit_trail.md`, after
ADR 0103 wrote the change log. ADR 0094 reserved field 18 for entry history
and set the history setting's encoding (34). ADR 0095 merges the setting.
Nothing keeps history yet.

This record has the core keep earlier contents while the operator has
history on, merge them, cap them, and give the heads a way to read,
restore and clear them, and to turn history on and off. No head shows them
yet. Linux (0105) and Android (0106) show the change log and history
together.

Claude plans, Codex and Gemini review the plan, Codex implements, and
Claude and Gemini review the code. Codex (seq 5557) and Gemini (seq 5560)
held the first text, Codex the second (seq 5570) and the fourth (seq
5584), and both the third. This fifth text clears history at every change
of the setting, so merges keep history the same in any order, with no
voucher and no exception. It keeps from the earlier texts: a net-change
check at save with the committed name, field 18's form read before its
coverage, history never refusing a save, captures sealed until the save,
an item's kind checked, and a setting that does not parse never read as
off.

## Why

- The second part the agents agreed on (2026-12-03): earlier whole
  contents of an entry, so an old password can be recovered. Off until the
  operator turns it on for the vault, because a stolen vault and its
  password would reveal every password kept.
- The operator ruled that Bitcoin wallets keep no history unless history is
  also turned on for wallets.

## Decision

### The setting

- The history setting (34) keeps ADR 0094's encoding: a state byte (0 off,
  1 on, 2 on including Bitcoin wallets), the stamp of the change that set
  it, and, while the state is not 0, the history epoch. No field means off.
- A change of state is a save of its own:
  `Database::save_history_setting_with(state, ...)`, which takes what
  `save_with` takes. It takes a fresh stamp for the change.
- **Every change starts afresh**: to 1 or 2, the epoch is the change's own
  stamp, the same as the stamp that set it; to 0, there is none. The save
  that makes the change removes every field 18 the copy holds. So any
  change of the setting clears entry history: turning it off, and moving
  between 1 and 2, which turns wallet history on or off. The heads say so
  before the operator confirms (0105, 0106).
- An epoch carried over from one change to the next would let a stale
  change bring back what a later one removed. Laptop A, at state 1 under
  epoch E, keeps an item H. Phone B turns history off. Tablet C, which saw
  neither, moves 1 to 2 later, keeping E. A with B drops H, and with C
  after that it stays out. B with C first, then A, would keep H (Codex).
  With a new epoch at C's change, H drops in both orders.
- Carrying the items a copy holds into the new epoch was tried and dropped:
  with a voucher rule to keep them, one change of the setting and a stale
  live version were enough to make history depend on merge order (Codex,
  seq 5584). Without carrying, it does not (below).
- STYLE.md's history epoch becomes "the stamp of the last change of the
  history setting", in place of "the stamp of the change that turned entry
  history on".
- As with clearing the log (0103), it refuses, changing nothing, while the
  vault holds a change a save would log: "Save or discard your changes
  before changing entry history." Asking for the state the vault already
  has saves nothing.
- It logs **history turned on (68)** for 0 to 1, 0 to 2 and 1 to 2, and
  **history turned off (69)** for 1 to 0, 2 to 0 and 2 to 1. Each event
  carries one byte after its stamp: the state set. Readers since ADR 0094
  accept bytes after the stamp of an action from 64 on. `ChangeEvent` gives
  that byte for 68 and 69, and nothing for a frame that lacks it.
- `Database::history_setting()` gives the state, or a refusal when field 34
  does not parse.
- **A setting that does not parse** (field 34, as from a later Keptino) is
  never read as off (Gemini). While it stands, an ordinary save captures
  nothing, leaves every field 18 as read, and applies no cap; ADR 0095's
  merge already holds on it. `save_history_setting_with` replaces it.

### Which entries keep history

- History applies to an entry of a known kind when the state is 1 or 2,
  except to a Bitcoin wallet, which needs state 2. An entry keeps its kind
  (ADR 0083), so a wallet never becomes another kind.
- Entries of a later kind keep none. The core keeps them byte for byte
  (ADR 0078).

### Where history lives

- History belongs to the entry, not to one of its siblings: field 18 of the
  entry's record. A sibling in field 17 holds no field 18. One that does
  came from a later Keptino, and holds a merge with "changed by a later
  Keptino on both devices; update Keptino to merge".
- Field 18 holds an epoch (16 bytes), then items, newest stamp first, each
  `len u32 LE | fields`. An item is an earlier content of the entry: its
  content fields (ids 1 to 13, the modified time included, and any from 32
  on), its stamp (15) and its content digest (16). It holds none of ids 14,
  17 or 18 to 31.
- The epoch is the history epoch the items were kept under.
- Field 18 is read in two steps (Codex):
  1. **Its form**: an epoch of 16 bytes, then items that each parse as a
     field set holding only the fields above, with a 16-byte stamp, a
     content digest that matches its content, UTF-8 text in ids 1 to 13,
     and the entry's own kind, as siblings must (0095), so no item can
     restore another kind (Gemini). No two items, and no item and a live
     sibling of the entry, share a stamp. A field that fails anywhere fails
     whole, and none of its stamps count.
  2. **Coverage**: every item's stamp is covered by the copy's table.
  A field that passes both parses. ADR 0094's opening step 1 rebuilds a
  table that does not parse from the stamps the copy holds. It now also
  takes the stamps of every field 18 that passes step 1, as it takes the
  stamps of events since 0103, and then checks step 2 against the table it
  built.

### What is kept

- **The committed content** of an entry is the content its stamp stands
  for. That is the content it holds, with its name set back to the one the
  comparison point holds for its id (0103), when that matches the stored
  content digest. So an entry renamed since the last save still holds its
  committed content.
- **Captured, then kept at save** (Gemini). An edit captures the content it
  replaces; the save that commits the edit keeps it. Until then the capture
  waits beside the comparison point, sealed as the store seals records, so
  an old password is not left readable between the edit and the save, and
  is wiped with the store (Codex). Field 18 changes only in the save. So `entry_history()`, a merge, and a
  setting or clearing save all see the history as saved. A save that fails
  or is refused keeps the captures for the next one.
- **An edit.** Storing over an entry that still holds its committed content
  captures that content, under its stamp and with its committed name, when
  history applies. Later edits before the save capture nothing more. A
  restore, below, is an edit.
- **A rename** alone captures nothing. Restoring the item would change only
  the name, and a restore keeps the name.
- **Keep one** captures every sibling not chosen, the entry's own content
  included when it is not the one chosen. **Keep both** captures nothing:
  every sibling stays, in one entry or the other. The entry keeps its
  history through either; the new entry keep both makes starts with none.
- **Unresolved siblings** are live content, not history. No cap drops them.
- **At save**, before it stamps anything, the save asks of each entry
  whether its content, with its committed name set back, still matches its
  stored content digest. If so, nothing but the name changed since the last
  save, and the capture under that stamp is dropped. That covers an entry
  changed and changed back, and an entry renamed, edited and changed back,
  which is a rename alone. An ordinary edit fails the check, and its capture
  joins field 18 while the entry takes its new stamp (Codex). A capture for
  an entry deleted before the save is dropped with it.
- Nothing over 16 KiB is captured: the caps below would drop it.
- A field 18 that does not parse is kept as read, and nothing is added to
  it, as a change log that does not parse is (0103). Clearing the entry's
  history replaces it.
- An entry with no items has no field 18; a bare epoch is never written
  (Gemini).

### Caps

Every result a head writes, a save or a merge, first drops every field 18
whose epoch is not the result's history epoch, and every field 18 of an
entry history does not apply to. Then:

1. Any item over 16 KiB on its own is dropped.
2. Each entry keeps its 3 newest items by stamp.
3. Across the vault, the items keep the newest-first prefix by stamp that
   fits 16 KiB, counting each item's encoded bytes. The first item that
   would pass the limit, and every older one, is dropped.

The 16 KiB limit settles the proposal's open item 1. At a cap's edge,
merge order may decide what survives, which the operator accepted on
2026-12-03.

**History never refuses a save** (Codex). A save checks the budgets of ADR
0006 today before it stamps. It now applies the caps first. If the vault is
still over a budget, but would fit without its items, the save drops items,
oldest first across the vault, until it fits. A vault over a budget without
any history is refused as today. A merge's result is held to the same
rule.

### Merging

ADR 0095 merges an entry's siblings by stamp. This record widens what a
copy holds under a stamp, as the proposal's rule for removal sets: a stamp
is held in any role, live (the content or field 17) or in history.

- A copy's field 18 counts only when its epoch is the result's. One under
  another epoch counts for nothing: that copy holds no history, while its
  table still covers what it held.
- For each entry id, the result keeps a stamp that both copies hold, or
  that one copy holds and the other copy's table does not cover.
- A kept stamp is live when every copy holding it holds it live. When
  either holds it in history, it is history: that copy moved it there, and
  saw it go.
- One stamp names one write. Different content digests under one stamp,
  whatever the roles, hold the merge, as for siblings (0095).
- The live stamps then form the entry's siblings by ADR 0095. An entry with
  no live stamp is gone, its history with it. The history stamps form field
  18, under the result's epoch, when history applies to the entry. Then the
  caps apply.
- A field 18 that does not parse holds the merge, as a siblings field does.
- Id 18 is no longer one of the ids that 0095 compares under a stamp. Ids 19
  to 31 still are.

**In any order.** As every change starts an epoch and clears history, a
copy holds items only under its own setting's epoch, and the epochs of two
copies match only when their settings do. Only copies that hold the
setting the result keeps can give it history. Every other copy acts as one
that cleared its history: its live entries count, and its table covers what
it held. The rule for removal settles a clear in any order, as it settles
a delete, and the setting is a register. So history is the same in any
order and grouping below the caps, under one setting or several. An
intermediate result under a setting that later loses holds only items that
count for nothing at the end, as its inputs' did.

Builds from 0095 to 0103 still compare id 18 under a stamp. A history that
changed without a new stamp, as after clearing or a cap, makes them hold
with "update Keptino to merge". Nothing is lost.

### Clearing

- `Database::save_clearing_history_with(entry, ...)` clears one entry's
  history, logging **the entry's history cleared (7)**, or every entry's,
  logging **history cleared (70)**. Each is a save of its own, refused
  over unsaved changes with "Save or discard your changes before clearing
  entry history.", and changes no stamp of an entry.
- Clearing one entry refuses, saving nothing, an entry that is missing or of
  a later kind. It removes a field 18 that does not parse, and logs 7.
  Clearing every entry removes each field 18 of a known kind, those that do
  not parse included, and leaves entries of a later kind as read (Gemini).
- The copy's table covers every item it held, so the rule for removal keeps
  them out of later merges. An item another copy kept that this copy never
  saw stays, until it is cleared there, or merged here and cleared again.
- Deleting an entry removes its history with it.

### Reading and restoring

- `Database::entry_history(name)` gives the entry's items, newest first,
  each with its stamp's wall time, its writer id, whether the table flags
  that writer as derived, and its content as an entry the head can show. A
  field 18 that does not parse gives a refusal.
- `Database::restore_history(name, stamp)` makes the item's content the
  entry's, keeping the entry's current name. It is an ordinary edit: the
  committed content moves into history, the next save stamps the entry,
  and the log records it as changed.
- History is never in names, find, tags, the list or the health report.

### Unchanged

- What a save writes for an entry's content, the change log's rules (0103),
  and how a merge keeps siblings, events and the setting (0095).
- The vault format: field 18 and the setting are ADR 0094's, sealed with
  their records. Older heads keep them as read.

## Not in this record, and tracked

- **0105, Linux** and **0106, Android**: the history setting, the change
  log, an entry's history with restore, and clearing.
- Earlier file generations, and a bucket's own object versions, keep their
  copies under their own retention. Clearing history does not reach them.

## Choices that remain

1. **History per entry, not per sibling.** Two devices' histories of one
   entry join, instead of travelling with whichever sibling won.
2. **Captured at the edit, kept at save.** The store has the content it is
   about to replace, and at save it is gone; field 18 still changes only
   in the save, as the log does (Gemini). The committed name makes a rename
   followed by an edit keep the right content.
3. **A clean slate at every change of the setting.** Keeping history
   across a move between 1 and 2, by carrying the epoch or the items, made
   history depend on merge order (Codex, seq 5557 and 5584). Clearing it
   costs the history kept so far whenever wallet history is turned on or
   off. Two separate settings, one for wallets, would avoid that, but need
   a field ADR 0094 did not define (Gemini); a later record can add one.
4. **Setting changes and clearing as saves of their own**, as clearing the
   log is (0103).
5. **16 KiB for the vault**, the proposal's figure: about 70 items of a
   200-byte login, or 3 items each of 23 such entries.

## Verification

Core tests:

- History off: an edit keeps nothing. Turned on: an edit keeps the
  committed content, under its stamp, and two edits before a save keep it
  once, while the entry takes its new stamp. An entry changed and changed
  back keeps nothing. A rename keeps nothing; a rename and an edit keep the
  content with the old name; a rename, an edit and the edit changed back
  keep nothing.
- Any change of the setting, 1 to 2 and 2 to 1 included, clears every
  field 18 at its save, and an item a stale copy kept under the old epoch
  drops in every merge order.
- Keep one keeps the siblings not chosen; keep both keeps nothing.
- A Bitcoin wallet keeps nothing at state 1 and keeps items at state 2.
  2 to 1 drops its items. 2 to 1 to 2, merged with a stale copy that kept a
  wallet item at state 2 meanwhile: the item does not return.
- The proposal's cases, in both orders and replayed:
  - History turned off on one device while another, offline, keeps an item:
    after merging, no copy holds it.
  - Turned off and on again, then a stale copy from the first epoch merged:
    none of its items return.
  - The phone clears an entry's three items while a stale laptop holds them:
    a merge in either order drops them.
  - An entry cleared and deleted on the phone, edited on the laptop: the
    edit stays and the cleared history does not.
  - A content one copy holds live and the other in history stays, as
    history.
- Codex's case: A keeps H at state 1; B turns history off; C, which saw
  neither, moves 1 to 2 later. (A+B)+C and A+(B+C) both leave H out.
- Codex's carry-over case: B and C hold H under E; C moves 1 to 2 and
  clears H. B with C, C with B, and the result merged again with B leave H
  out.
- Codex's one-change case (seq 5584): Z edits t to s; X, from Z, edits s to
  u; Y, from t, moves 1 to 2. (X+Y)+Z and X+(Y+Z) both keep u live and no
  history.
- Generated runs: copies that edit, settle, clear, delete and change the
  setting apart, merged in every order and grouping. Below the caps every
  grouping gives the same history; at them, the groupings differ only in
  items a cap dropped, and after a sync and a replay every copy holds the
  same items.
- Caps: a fourth item drops the oldest; an item over 16 KiB is never kept
  and never stops the save; the vault cap keeps the newest-first prefix.
- Different content under one stamp, live in one copy and history in the
  other, holds the merge. So does a field 18 that does not parse, and a
  sibling holding field 18.
- Setting and clearing saves are refused over unsaved changes, and log 68,
  69 with the state set, 7 and 70. One whose persist fails leaves the
  setting, history and log as saved.
- Restore keeps the current name, moves the committed content into
  history, and logs a changed event at save.
- Before the save, `entry_history()` and a merge see only saved history;
  a save whose persist fails keeps the captures, and the retry keeps them.
- A field 18 holding an item of another kind does not parse, and adds no
  stamp to a rebuilt table.
- A field 34 that does not parse: an edit and a save leave every field 18
  as read; `history_setting()` refuses; `save_history_setting_with`
  replaces it.
- Clearing one entry refuses a missing or later-kind entry, and replaces a
  field 18 that does not parse; clearing all leaves later kinds alone.
- A table rebuilt from an unreadable one covers the stamps of a writer
  known only from history items, so a cleared item does not come back from
  a peer. A field 18 whose first items are well formed and whose last is
  not adds no stamp.
- A vault that fits the budgets of ADR 0006 without its history, and would
  exceed one with it, saves, dropping the oldest items. One over a budget
  without history is refused as before. An edit to an entry over 16 KiB
  moves nothing.
- A new committed fixture with history on, items in a login and a wallet at
  state 2, opens on both heads, and its parity recomputes.
- `ci/check.sh` passes, with droid's unit suite.

# ADR 0105 — Show the change log and entry history on Linux

## Status

Proposed. The Linux pair of `plans/proposals/audit_trail.md`'s second
step. ADR 0103 has the core write the change log, and ADR 0104 has it keep
entry history under a setting. No head shows either yet. This record shows
both on Linux: a History panel for the setting and the log, and each
entry's history beside the entry, with restoring and clearing. Android
follows in ADR 0106.

Claude plans, Codex and Gemini review the plan, Codex implements, and
Claude and Gemini review the code. Codex approved ADR 0104 on one
condition (seq 5601): every change of the setting clears all entry
history, wallets on or off included, so each head warns before it
confirms one. Codex (seq 5649) and Gemini (seq 5652) held the first
text. This third text drops a question whenever what it describes
changes, keeps the status of the local commit apart from the result after
sync, refuses Restore over unsettled versions, returns to the entry after
Restore, and quotes every button as it is labeled.

## Why

- The core logs every committed change and can keep earlier contents, but
  the operator cannot see the log, turn history on, or get an old password
  back.
- A change of the setting clears every entry's history (ADR 0104). The
  operator learns that before confirming, not after.

## Decision

### The History panel

- The title bar gains a History icon, a clock, labeled "Change log and
  entry history", between Storage and Lock. It opens the History panel in
  place of the editor, as Storage and Password and keys do, with Back.
  Opening it leaves an unset edit in the editor as it is, as those panels
  do.
- The panel has two sections, "Entry history" and "Change log". Both are
  read when the panel opens and again after every save, merge and clear
  while it is open.

### The setting

- Three choices, the current one marked: "Off", "On", and "On, including
  Bitcoin wallets". Under them: "Keeps the last 3 earlier contents of each
  entry, up to 16 KiB for the vault. Anyone who opens this vault can read
  them."
- "Change" applies the choice and is enabled only when it differs from the
  vault's setting. Its first press asks, in an amber line in the panel and
  in the status line, and names each consequence that applies:
  - from On, On, including Bitcoin wallets, or a setting that does not
    parse: "This clears the history of every entry, logins and notes
    included.";
  - to On: "Earlier passwords, PINs and notes will be kept in the vault.";
  - to On, including Bitcoin wallets: "Earlier passwords, PINs, notes,
    recovery phrases and BIP39 passphrases will be kept in the vault.";
  - then "Press Change again to confirm."
  A different choice, Back, or leaving the panel drops the question, and
  so does any change to what it describes (below).
- The second press checks first, and changes nothing while the vault holds
  a change not saved, the open entry holds an edit not set, a save runs,
  or a key ceremony runs. It shows the core's line, "Save or discard your
  changes before changing entry history.", or for an unset edit "Set or
  revert the edits to 'name' before changing entry history.", or "Set or
  revert the open entry before changing entry history." when the entry is
  new and not yet named (Gemini). The clears use the same lines, with
  "clearing entry history" or "clearing the change log".
- Otherwise it saves at once, as a change of password does (operator,
  2026-11-30): the core's setting save, then the uploads, the merge at save
  and the status lines of Save. The status reads "Entry history is now on;
  saving the vault." (or "off", or "on, including Bitcoin wallets").
- A setting that does not parse reads "This vault's entry history setting
  is from a later Keptino or damaged." The choices stay, none marked, and a
  change replaces the setting, with the same question (ADR 0104).
- "Clear all history" sits under the choices while the setting is on or
  does not parse. Its first press asks "Clear the history of every entry?
  Press Clear all history again to confirm."; the second saves at once
  through the core's clearing save for every entry, with the same checks.

### Questions stay true

- A question is bound to what it was asked about: Change to the setting
  read and the choice made, Clear all history and Clear change log to the
  vault's revision, an entry's Clear history to the entry and its history
  as shown.
- A save ending, a merge, a clear, a restore or a reload of the vault
  drops every open question, and the next press asks again from the data
  as it now is (Codex). A save that merges a peer's setting and its
  history while Change is asked is the case: the new question names the
  clearing the old one could not.
- The second press compares again before it saves: when the setting, the
  revision or the entry's history differs from the question's, it asks
  again instead of saving.

### The change log

- Newest first, all events the log holds (at most 256), in a scrollable
  list. A note above it: "Entries are named as they are now."
- Each line gives the local date and time of the event's stamp, who, and
  what. The time is the writing device's clock.
- Who:
  - "this device", when the event's writer id is this device's (from its
    writer file);
  - "an older Keptino", when the writer table flags the writer as derived;
  - otherwise "another device" and the first 8 hex digits of its writer id,
    so lines from one device can be told apart. Writers have no names.
- What, by action:
  - 1 "Added 'name'", 2 "Changed 'name'", 3 "Renamed 'name'",
    4 "Deleted 'name'" with the name the event carries, 5 "Settled the
    versions of 'name'", 6 "Imported 'name'", 7 "Cleared the history of
    'name'";
  - 64 "Changed the master password", 65 "Changed the protection
    strength", 66 "Added a security key", 67 "Removed a security key";
  - 68 "Turned entry history on" or "Turned entry history on, including
    Bitcoin wallets", by the state the event carries; 69 "Turned entry
    history off", or "Stopped keeping Bitcoin wallet history" for state 1;
    without a state byte, "Turned entry history on" or "off";
  - 70 "Cleared all entry history", 71 "Cleared the change log";
  - any other: "A change this Keptino does not know (action N)".
  An entry event whose id no entry here holds names "an entry since
  deleted".
- A log that does not parse reads "This vault's change log is from a later
  Keptino or damaged." and lists nothing.
- "Clear change log" asks once, "Clear the change log? Press Clear change
  log again to confirm.", and then saves at once through the core's clearing
  save, with the same checks as Change. The log then holds one line,
  "Cleared the change log". A log that does not parse is cleared the same
  way.

### An entry's history

- The editor's ordinary action row gains "History" after Rename. It is
  enabled for a stored entry of a known kind whose history holds an
  earlier content, or which the core refuses to read, read when the entry
  opens. The row shown while one of an entry's versions is selected
  (ADR 0096) does not offer it.
- It shows the entry's history in place of the editor's fields, as Inspect
  does: "History of 'name'", a tab for each earlier content, newest first,
  labeled with its date and who as the change log names them, and the
  selected content's fields, read only. Secret fields read "Hidden" until
  "Reveal secrets", as a sibling's do; leaving the tab, the view or the
  vault masks them again and wipes the revealed text. Nothing in the view
  copies: Restore, then copy from the entry.
- "Restore" stages the selected content as the entry's, under the entry's
  current name, through the core's restore: like Set, the entry is flagged
  set, the vault unsaved, and Save writes it. At that save the content it
  replaces becomes history. Restore needs no unset edit on the entry: "Set
  or revert the edits to 'name' before restoring." Nor does it stage over
  versions not yet settled: "Settle the versions of 'name' before
  restoring." (Gemini). Once restored, the view closes to the entry's
  fields showing the restored content, masks and wipes any revealed text,
  and the list and tags are rebuilt as after Set. The status reads
  "Restored the content of <date> to 'name'. Save to keep it."
- "Clear history" asks once, "Clear the history of 'name'? Press Clear
  history again to confirm.", and then saves at once through the core's
  clearing save for that entry, with the same checks as Change.
- "Back" returns to the entry's fields.
- The view reloads after every save, merge, clear and restore. A tab whose
  earlier content is still there stays selected; any revealed text is
  masked and wiped either way. When no earlier content is left, the view
  closes to the entry's fields.
- A history that does not parse reads "This entry's history is from a
  later Keptino or damaged." and offers only Clear history and Back. When
  the refusal is the setting's (the core's damaged setting), it reads
  "This vault's entry history setting is from a later Keptino or damaged.
  Change it in History." and offers only Back (Codex).
- Delete's question, for an entry with earlier contents or a history the
  core refuses to read, adds " This deletes its history too."

### Saves of their own

- Linux's save takes what it saves: an ordinary save, a setting change,
  clearing one entry's history or all of it, or clearing the change log.
  The local commit calls the matching core save. Everything after it is
  today's: the revision floor, the merge evidence, the uploads, a merge at
  save, and the status lines.
- A setting save the core finds unchanged writes and uploads nothing:
  "Entry history is already off." (or the state).
- The first status line names the local commit only: "Entry history is
  now on; saving the vault.", "Cleared the change log; saving the vault."
  The save's own line follows as today: saved and uploaded, saved locally
  only with its reason, a merge's report, or a hold.
- A local commit that is refused or fails in memory leaves the setting,
  the history and the log as they were (ADRs 0103, 0104), and an
  unverified write keeps today's reopen handling. Once the local commit
  stands, it stays: an upload or a merge that fails after it leaves the
  change committed on this device, "Saved locally", and the buckets catch
  up at the next save (Codex).
- What the panel and view show after the save is the vault as it then is,
  after any merge at save. A clear removes what this device had seen: an
  event or an earlier content kept by a device whose copy this one never
  saw comes back at the merge, beside event 71 or 70, by the rule for
  removal. A merge may also bring a newer setting from another device.
- `save_synced`, used by the interop harness, keeps ordinary saves.

### Unchanged

- The core and the file format.
- Set and Save for entry edits, Rename, and the merge screens.

## Not in this record, and tracked

- **0106, Android**: the same panel, setting, log and entry history.
- **The old name of a rename.** A renamed event names the entry as it is
  now; the event carries no old name (ADR 0103).

## Choices that remain

1. **One History panel** for the setting and the log, and an entry's
   history on the entry's own screen, where the restore goes.
2. **Setting and clearing save at once**, as a change of password does
   (operator, 2026-11-30). The core makes each a save of its own, so there
   is nothing to set first.
3. **Two-press questions**, as Delete asks, rather than a dialog.
4. **Earlier contents do not copy.** Restoring first keeps copying on the
   editor's timed clipboard, and keeps the history view read only.

## Verification

Linux tests, through the state's update as the existing screens are
tested:

- The History panel opens and closes from its icon, keeps an unset edit,
  and reads the setting and the log.
- Change is disabled on the current choice. For each of the six changes of
  state, the first press shows the right consequences: every change from
  an on state names clearing, and each change to an on state names what
  is kept. A different choice drops the question. The second press saves
  through the setting save and shows its status line. It is refused,
  changing nothing, over an unsaved change, an unset edit, a running save
  and a key ceremony.
- A setting that does not parse shows its line and can be replaced.
- Clear all history and Clear change log each ask, then save, and are
  refused the same way. Each question quotes its button's label. The
  unset-edit refusal of a new, unnamed entry names no entry.
- Codex's case: history Off, a save running; History opened, On chosen,
  Change pressed once. The save merges a peer's On, including Bitcoin
  wallets setting with its history. The question is dropped, and the next
  press of Change asks again and names the clearing. Likewise a clear's
  question is dropped by a save that ends between its presses, and an
  entry's Clear history by a merge that changes the entry's history.
- The change log shows each action, 1 to 7 and 64 to 71, both forms of 68
  and 69 and an unknown action, with this device, an older Keptino and
  another device with its digits, a deleted name, and an entry since
  deleted. A log that does not parse shows its line.
- History is disabled without earlier contents and enabled with them. Its
  tabs run newest first. Secrets read Hidden until revealed and are masked
  again on a tab change, Back and lock.
- Restore stages the content under the current name, flags the vault
  unsaved, closes to the entry's fields with the restored content, and
  rebuilds the list. It is refused over an unset edit and over unsettled
  versions. After Save the restored content is current and the content it
  replaced is in the history. History is not offered while a version is
  selected.
- Clear history asks, then saves. A history that does not parse shows its
  line and can be cleared. Delete's question names the history.
- A persistence test: a setting change, a clear of one entry's history and
  a clear of the log, each committed locally and uploaded to a bucket, and
  read back on a second device's copy after its merge.
- A clear of the log, saved while a bucket holds a copy with an event this
  device never saw: after the merge at save the log holds 71 and that
  event. An upload that fails after a local clear: the clear stands
  locally, the status says saved locally, and the next save uploads it.
- The History view reloads after a save, keeps a tab whose content stays,
  masks revealed text, and closes when no earlier content is left. An
  entry's history refused for the setting shows the setting's line.
- A rendering check, through the headless renderer at the window's size,
  of the History panel, an entry's history, and the editor's action row
  on a Bitcoin and a Checklist entry with the amber marker showing, where
  History makes five buttons on the left: nothing clips (Gemini).
- `ci/check.sh` passes, after which the operator checks both screens.

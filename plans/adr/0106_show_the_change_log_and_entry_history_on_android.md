# ADR 0106 — Show the change log and entry history on Android

## Status

Proposed. The Android pair of `plans/proposals/audit_trail.md`'s second
step, after ADR 0105 did the same on Linux. ADR 0103 has the core write the
change log, and ADR 0104 has it keep entry history under a setting. This
record shows both on Android: a History screen for the setting and the
log, and each entry's history beside the entry, with restoring and
clearing. It follows ADR 0105's rules and wording, in Android's own
controls: dialogs where Linux asks twice, cards where Linux has tabs.

Claude plans, Codex and Gemini review the plan, Codex implements, and
Claude and Gemini review the code. Codex's condition on ADR 0104 (seq
5601) holds here too: every change of the setting clears all entry
history, wallets on or off included, and the screen says so before the
operator confirms. Codex held the first text (seq 5733); the second
checks every dialog's data in the native call that commits it, keeps a
card's selector across a reload, keeps Android's unverified-save lock, and
compares the interop log by event rather than by rendered line. Gemini
held the second (seq 5743); this third text formats dates in the app,
refuses an entry's Clear history over unset edits, names every refusal
and status line, and refuses before the app's task guard drops a tap.

## Why

- Android shows no change log and keeps no history yet, although the core
  writes both. The operator's phone is where most edits are made.
- A vault opened on both heads must read the same on each: the same
  setting, the same lines in the log, the same earlier contents.

## Decision

### The History screen

- The vault list's overflow menu gains "History", after Storage. It opens
  the History screen in place of the list, as Storage does, with a back
  arrow and the vault's name. Back, the system back gesture and locking
  close it.
- Two sections, "Entry history" and "Change log", read when the screen
  opens and again after every save, merge and clear while it is open.

### The setting

- Three radio choices, the current one marked "(current)": "Off", "On",
  and "On, including Bitcoin wallets". Under them, ADR 0105's line: "Keeps
  the last 3 earlier contents of each entry, up to 16 KiB for the vault.
  Anyone who opens this vault can read them."
- "Change" applies the choice, enabled only when it differs from the
  vault's setting. It opens a dialog, "Change entry history?", whose text
  is ADR 0105's consequences without its last sentence:
  - from On, On, including Bitcoin wallets, or a setting that does not
    parse: "This clears the history of every entry, logins and notes
    included.";
  - to On: "Earlier passwords, PINs and notes will be kept in the vault.";
  - to On, including Bitcoin wallets: "Earlier passwords, PINs, notes,
    recovery phrases and BIP39 passphrases will be kept in the vault."
  Its buttons are "Change" and "Cancel".
- Confirming checks first and changes nothing while the vault holds a
  change not saved, a save or any other task runs, or a password,
  strength or key change runs, with the core's line: "Save or discard your
  changes before changing entry history." The History screen is reached
  from the list, where an entry's unset edits are already discarded (ADR
  0020), so no unset edit can be pending.
- The check runs before the app starts its task. The app's task guard
  drops a tap while it is busy without a word, so a confirmation that
  reached it would vanish (Gemini); the refusal line shows instead.
- Otherwise it saves at once, as a change of password does on Android
  (ADR 0062): the core's setting save, then the uploads, the merge at save
  and the status lines of Save. The status reads "Entry history is now
  on; saving the vault." (or "off", or "on, including Bitcoin wallets"),
  then the save's own line.
- A setting that does not parse reads "This vault's entry history setting
  is from a later Keptino or damaged." No choice is marked, and a change
  replaces the setting, with the clearing named.
- "Clear all history" sits under the choices while the setting is on or
  does not parse. Its dialog, "Clear all history?", reads "Clear the
  history of every entry?", with "Clear all history" and "Cancel"; it
  saves at once through the core's clearing save, with the same checks
  and the core's line "Save or discard your changes before clearing entry
  history." The status reads "Cleared all entry history; saving the
  vault.", then the save's own line.

### Dialogs stay true

- Each dialog is bound to what it was opened on, as ADR 0105's questions
  are: Change to the setting read and the choice, Clear all history and
  Clear change log to the vault's revision, an entry's Clear history to
  the entry and its earlier contents as listed.
- A save ending, a merge, a clear, a restore, a reload or locking closes
  any open dialog, as the activity's stop already closes Rename's.
- Confirming compares again before it saves, in the same native call,
  under the same handle lock, that commits the save (Codex): Change passes
  the setting it showed, Clear all history and Clear change log the
  revision, and an entry's Clear history its history token (below), which
  also carries the handle and the revision (Codex: two damaged histories
  give the same refusal, so the refusal alone cannot show the token is
  current). When
  anything differs, the call saves nothing, the dialog closes, and the
  status reads "The vault changed. Review it again."

### The change log

- Newest first, every event the log holds, in a scrolling list, under the
  note "Entries are named as they are now."
- Each line reads as ADR 0105's: the local date and time of the event's
  stamp, then who ("this device", "an older Keptino", or "another device"
  and 8 hex digits of its writer id), then what, in the same words for
  each action, the two forms of 68 and 69, an unknown action and an entry
  since deleted. This device is the writer named in the vault's writer
  file.
- The droid crate gives the app each event as its stamp's wall time in
  milliseconds, who and what, and builds the who and what texts. The app
  formats the time with the versions' date format in the phone's time
  zone, as the versions' dates are formatted (Gemini): the crate has no
  time zone, and Android keeps it in the Java runtime. Entry names already
  cross JNI in the list; no secret value is in an event.
- A log that does not parse reads "This vault's change log is from a later
  Keptino or damaged." and lists nothing.
- "Clear change log" opens "Clear the change log?", with "Clear change
  log" and "Cancel"; it saves at once through the core's clearing save,
  with the same checks and the core's line "Save or discard your changes
  before clearing the change log." The status reads "Cleared the change
  log; saving the vault.", then the save's own line. After the local
  commit the log holds one line,
  "Cleared the change log"; after a merge at save it shows what the vault
  then holds, an event a peer kept that this device never saw included.

### An entry's history

- The entry's top bar gains "History" beside Rename, for a stored entry of
  a known kind whose history holds an earlier content, or which the core
  refuses to read.
- It shows the entry's history in place of the entry's fields: "History of
  'name'", and a card for each earlier content, newest first, labeled with
  its date and who as the change log names them, the date formatted in the
  app from the wall time the crate gives. Opening it hides any revealed
  version field, as Linux's does. Selecting a card shows
  its non-secret fields, and each secret field behind "Reveal <label>", in
  the same non-selectable view the versions use (ADR 0097), wiped when it
  is hidden, another card is selected, the view closes or the activity
  stops. Nothing in it copies: Restore, then copy from the entry.
- The droid crate lists earlier contents under selectors, as it lists
  versions, and the app never holds a stamp. Unlike versions, a selector
  is kept for a stamp that survives a reload: the crate remembers which
  selector it gave each stamp of the entry shown, gives a surviving stamp
  the same one, and a new stamp a new one. So a card stays selected across
  a reload even when two earlier contents share their minute, writer and
  visible fields (Codex). A reveal or restore whose selector names no
  stamp the vault still holds is refused with "That entry history is no
  longer available." and the view reloads.
- Each listing also returns a history token, bound to the entry and to the
  stamps it listed, or to the refusal it got when the history does not
  parse. Clear history passes the token, so it works with no card selected
  and on a history that does not parse, and refuses when the history
  changed since the dialog opened (Codex).
- "Restore" stages the selected content as the entry's, under its current
  name, through the core's restore. The view closes to the entry, showing
  the restored content with secrets masked; the entry is set, the list
  counts it among those not saved, and Save writes it. At that save the
  content it replaces becomes history. Restore refuses over unset edits,
  "Set or revert your changes before restoring.", and over unsettled
  versions, "Settle the versions of 'name' before restoring.". Whether
  versions are unsettled comes from the stored entry's count of versions,
  as the list reads it, not from the cards shown: the versions' listing is
  empty for an entry whose primary is unsaved (Codex). The status
  reads "Restored the content of <date> to 'name'. Save to keep it."
- "Clear history" opens "Clear the history of 'name'?", with "Clear
  history" and "Cancel". Unlike the History screen, an entry's view is
  reached from the entry, where an unset edit can be pending (Gemini).
  Confirming refuses first over unset edits, "Set or revert your changes
  before clearing entry history.", then over a change not saved or a
  running task, "Save or discard your changes before clearing entry
  history.", both before the app starts its task. Otherwise it saves at
  once through the core's clearing save for that entry. The status reads
  "Cleared the history of 'name'; saving the vault.", then the save's own
  line.
- Back, and the system back gesture, return to the entry's fields.
- The view reloads after every save, merge, clear and restore. A card
  whose content is still there stays selected, with any revealed field
  hidden; when nothing is left, the view closes to the entry's fields.
- A history that does not parse reads "This entry's history is from a
  later Keptino or damaged." and offers only Clear history and Back; a
  refusal for the setting reads "This vault's entry history setting is
  from a later Keptino or damaged. Change it in History." and offers only
  Back.
- Delete's dialog, for an entry with earlier contents or a history the
  core refuses to read, adds "This deletes its history too."

### Saves of their own

- The app's save takes what it saves: an ordinary save, a setting change,
  clearing one entry's history or all of it, or clearing the change log.
  `Core` gains one call per action, each taking the writer and the commit
  callback as `saveWithWriter` does, and the storage layer's save calls
  the matching one. Everything after the local commit is today's: the
  revision floor, the merge evidence, the uploads, the merge at save, and
  the status lines.
- A setting save the core finds unchanged returns nothing before the
  revision floor is accepted and before any upload: no write, and "Entry
  history is already off." (or the state).
- A commit refused or failing before the file is installed leaves the
  setting, history and log as they were.
- A write that installs but cannot be verified, or whose revision floor
  cannot be recorded, keeps today's path: the save raises the unverified
  save, the session locks to reopen, and nothing is uploaded (Codex). The
  file may hold the change.
- Once the commit is verified, an upload or merge that fails after it
  leaves the change committed on the phone, with today's "Saved locally"
  line, and the buckets catch up at the next save.

### Unchanged

- The core and the file format.
- Set and Save for entry edits, Rename, versions and the merge screens.

## Not in this record, and tracked

- `doc/design.md` gains both heads' History screens in a docs commit
  after this pair (Gemini).
- **The old name of a rename**, which no event carries (ADR 0103).

## Choices that remain

1. **Dialogs, not two presses.** Android confirms with dialogs everywhere
   else (Delete, Replace, Discard); a dialog that closes when its data
   changes keeps ADR 0105's rule.
2. **The droid crate words the log**, so the wording is tested on the
   host beside Linux's; the app formats only the date, in the phone's time
   zone, and lays the line out.
3. **Selectors for earlier contents**, as versions have, so the app never
   holds a stamp and a stale screen cannot restore the wrong content.

## Verification

- Host Rust tests in the droid crate: each `Core` call's outcomes, an
  unchanged setting returning nothing without calling the commit, each
  refusal's line, every change log event's who and what as ADR 0105 words
  them, with its wall time in milliseconds, a field
  revealed only for a secret id, and restore staging the content under
  the current name. Selectors: a surviving stamp keeps its selector across
  a reload, two contents alike in minute, writer and fields stay apart,
  and a selector whose stamp is gone is refused. Tokens: Clear history on
  a history that does not parse succeeds with its token; an old token is
  refused after the history changes, after another damaged history
  replaces it, and on another handle; Change refuses a setting that
  changed since it was shown, and the clears a revision that changed.
- A storage test: a history save whose floor cannot be recorded raises the
  unverified save, locks the session and uploads nothing; an unchanged
  setting reaches neither the floor nor a bucket.
- Instrumented tests on the emulator:
  - the History screen opens from the menu and closes with Back;
  - for each of the six changes of state, the dialog names the right
    consequences; confirming saves and shows the status lines; refused,
    with the refusal line shown, over unsaved changes, a running save and
    a running password change;
  - a dialog closes when a save ends or a merge lands while it is open,
    and confirming after the vault changed saves nothing (Codex's case
    from ADR 0105: Off, a save running, On chosen; the save merges a
    peer's On, including Bitcoin wallets setting);
  - Clear all history, Clear change log and Clear history each confirm,
    then save, with their status lines; an entry's Clear history is
    refused over an unset edit with its line;
  - History appears on an entry with earlier contents; cards run newest
    first; opening it hides a revealed version field; a reveal shows one
    field and hides on another card, Back and stop; Restore returns to
    the entry with the content and counts it as not saved, and is refused
    over unset edits and unsettled versions;
  - damaged setting, log and history lines; Delete's dialog names the
    history.
- An emulator screen check of the History screen, its dialogs and an
  entry's history, captured as ADR 0097's were.
- An interop case: history turned on and an entry edited on Linux, saved
  to a bucket, opened on Android, shows the same setting, the same events
  and the same earlier content; restored and saved on Android, it reads
  back on Linux with the restore's event in the log. Events compare by
  stamp and action text. Who is checked on each head: Linux's events read
  "this device" on Linux and "another device" with its digits on Android,
  and the restore's the other way. Dates compare under one test time zone
  (Codex).
- `ci/check.sh` passes, with the Android unit suite and a Gradle build;
  then the operator checks the screens on the phone.

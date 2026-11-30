# ADR 0056 — Edit Bitcoin wallet backups on Android

## Status

Accepted as part of the local 0052–0056 sequence.

## Why

Android can read the records from ADR 0054, but its login editor labels a
recovery phrase as a password, offers to copy it, and omits descriptor
metadata when saving under a new name.

## Decision

Add a Bitcoin backup action to the vault menu and select its editor by the
stored kind. Keep the existing Set, Save, Revert and delete behavior. Copy
all backup fields when setting a new name and refuse to overwrite an entry
of a different kind. Allow a confirmed conversion of the opened entry under
its own name. Treat it as a draft until Set and keep Revert available. Preserve both timestamps according to existing Set
rules. Show name, fingerprint, derivation path and tags directly. Order the
backup fields as on Linux, with wallet notes last. Keep the
recovery phrase, BIP39 passphrase, descriptor and wallet notes masked until
the user explicitly reveals or replaces a field. Remask on leaving or stop.

Show at most 24 numbered words on reveal. Count any extra words and shorten
unusually long words in the preview. Preserve the complete stored field.

Offer an in-app BIP39 English word picker using the list and prefix rule
in core and the Android keypad grid from ADR 0052. Accept a complete three-letter word or an identifying four-letter
prefix, confirm each word and allow correction before applying the phrase.
Keep the identified word as its BIP39 index while it is being selected.
Provide ordinary input as well. Ask before storing a passphrase with its
recovery phrase and preserve the user's spaces, case and Unicode. The
backup editor has no clipboard export or password generator.

Validate the working entry with the checks from ADR 0054. Show a secret’s
check only in its reveal dialog. Use Linux’s labels and messages, with
amber for problems and muted text for successful checks. An empty
descriptor needs no advisory. Include Bitcoin problems from Set entries
in the health report. Keep diagnostic text free
of recovery material.

## Limits

Compose needs a String to draw the identified word. Keptino cannot wipe
the renderer’s text. The picker stores the index and wipes its prefix and
phrase buffers.

These checks help find transcription errors. Wallet ownership, derivation
and signing are outside this decision. A v0.3.0 editor exposes login copy
actions and drops the descriptor, fingerprint, path and kind from a
new-name copy. Advise updating every device before entering a real backup.

## Acceptance

Test the Android bridge against the v0.3.0 record fixtures and through
current save, reopen and new-name Set. Exercise a synthetic backup on the
emulator, including word selection, checksum feedback, co-storage consent,
masked display, health issues and the absence of clipboard actions. Run
the Android suite and repository gate before the local handoff.

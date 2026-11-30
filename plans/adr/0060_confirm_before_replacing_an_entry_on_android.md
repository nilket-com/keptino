# ADR 0060 — Confirm before replacing an entry on Android

## Status

Accepted. Android follows the replacement rule from ADR 0059.

## Why

A new or renamed entry can take the name of another stored entry. Set can
then overwrite a password or a wallet backup before the user realizes
which entry the name selects.

## Decision

Set asks before replacing another entry of the same kind. The dialog names
the destination. Cancel or dismiss keeps the draft and the destination.
Replace sets the entry in memory. Save writes it as usual. The native
operation checks the confirmed name, the stored destination and its kind
again. Closing the editor, locking or stopping the activity dismisses the
question.

A Bitcoin replacement explicitly covers co-storage of a recovery phrase
and BIP39 passphrase. The destination's existing passphrase grants no
consent. Android also keeps its confirmation when entering a passphrase.

## Limits

Editing the opened entry under its own name still takes one Set, including
an explicit kind conversion. A free name creates a copy immediately. A
collision with an entry of the other kind still refuses Set.

## Acceptance

Exercise new and renamed drafts, a free name, normal edits, cross-kind
refusal, and stale confirmation in the native vault. On an emulator cancel
and confirm a named replacement and check the result after Save and reopen.
Run the workspace gate and the Android interoperability suite.

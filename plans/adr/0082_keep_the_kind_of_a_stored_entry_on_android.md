# ADR 0082 — Keep the kind of a stored entry on Android

## Status

Accepted. This applies the operator's decision in ADR 0081 to Android.

## Why

The Android editor offered to turn an opened login into a Bitcoin backup
and back. Switching a stored backup to a login exposed its recovery phrase
through the login's Copy password action. Notes and checklists already keep
their kind.

## Decision

- Choose Login, Bitcoin backup, Note, or Checklist under **New entry**.
  The first **Set entry** fixes the kind. Remove the stored entry's conversion
  menu and confirmation dialog.
- In the Android native crate, allow a kind write only on a new working
  entry. Editing the name of an opened entry still edits that working entry.
- **Set entry** refuses every cross-kind replacement, including an attempt
  under the opened name or with a confirmed destination. A new or renamed
  entry can still replace one of its own kind after confirmation.

## Limits

The rule applies to Android's editor and native write paths. The vault bytes
and shared library stay compatible. A Bitcoin backup keeps its recovery
phrase and BIP39 passphrase off the editor's clipboard. A login copy written
by v0.3.0 still opens as a login with a copyable password.

## Acceptance

- On an emulator, open a stored Bitcoin backup and a stored login. Each
  offers its own editor and neither offers conversion. Confirm the backup
  still has its original fields after saving and reopening.
- Exercise the native kind write and Set separately. Verify that a refused
  write or cross-kind replacement preserves the stored kind and fields, and
  that selecting a kind for a new entry and same-kind confirmation still work.
- Open the committed mixed-version fixtures. After edits, copies, saving and
  reopening, each entry retains the kind that the older build wrote.
- Run the repository gate and Android emulator checks before pushing.

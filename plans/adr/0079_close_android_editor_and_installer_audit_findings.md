# ADR 0079 — Close the Android editor and installer audit findings

## Status

Accepted for implementation after ADR 0078. The Android cross-review and
the operator's checklist decisions set the scope.

## Why

Selection copy and cut from a revealed login bypassed the clipboard timer.
Backgrounding the editor left revealed text in the view model. During
Bitcoin Inspect, Edit and Reveal still accepted taps while the native
handle was busy. The prebuilt APK installer could read its certificate
pin from inside the checkout. Android also needs to distinguish a full
checklist from the read-only prefix returned by the core.

## Decision

- Route Login selection through the same sensitive, token-marked clipboard
  and 30-second expiry used for Note and Checklist. Keep Bitcoin recovery
  fields under their existing clipboard restrictions.
- On activity stop, mask each revealed login or note field and drop its
  text from the display model. Keep the working entry and its edits.
  Disable Bitcoin Edit and Reveal while Inspect uses the handle.
- Read the capped items and the oversized flag together from the core.
  Display the first 5,000 items of an oversized checklist with a read-only
  notice. Allow name and tag changes and preserve the whole stored body.
  At exactly 5,000 items, existing items can still be toggled or removed.
- Keep Android's multiline Add field. Paste edits the field using normal
  Android selection behavior. Add submits all its nonblank lines to the
  core together. If they exceed the limit, keep the field and the list
  intact and report the counts. Remind the user to save while a stored
  checklist has pending changes. Saving stays explicit.
- For a prebuilt APK, check the signing directory and the resolved pin
  and lineage paths before reading them. Report whether the verified
  signer matched the configured certificate pin or the built-in publisher
  pin. A fresh install can still use the publisher pin without a local
  signing directory.

## Limits

The vault encoding, clipboard timeout, screen-off lock policy, and APK
signer and lineage checks stay as established in their earlier records.
The Android runtime controls when discarded strings are collected.

## Acceptance

- Exercise selection copy and cut on a revealed login on the emulator.
  Check the sensitive marker and ownership token, and check that returning
  from the background requires revealing the field again without losing
  the working text. Exercise the busy Bitcoin row actions.
- Through the Add field, paste multiple lines at a caret and over selected
  text. Verify an exact fit, a whole rejected submission, and a stored
  oversized checklist across an unrelated save and reopen.
- Check the installer with both pin sources and with signing paths that
  resolve into the checkout. Run the repository gate and Android emulator
  checks on the implementation.

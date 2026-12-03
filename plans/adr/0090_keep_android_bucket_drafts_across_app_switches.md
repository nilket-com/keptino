# ADR 0090 — Keep Android bucket drafts across app switches

## Status

The operator reported losing the bucket dialog on every trip to email
to copy another API credential.

## Decision

Keep the active Add bucket or Change keys dialog and its fields in
memory while the operator visits another app. Give the first-time
setup form the same behavior for its bucket and API credentials.
Allow the activity to be recreated in the same process. Count edits
in the bucket dialog as activity for the two-minute idle lock.

A vault lock discards the drafts, including an idle lock or the
configured screen-off lock while Keptino is in the background. Leaving
the editor or ending the task discards its input. A fresh process starts
with empty drafts. Save is still the only action that writes the inputs
to Keystore-protected settings. The pepper and master password follow
the clearing rules in ADR 0052.

## Verification

Enter synthetic credentials across repeated app switches, recreate the
activity, and finish adding the bucket. Repeat for replacement keys and
the initial bucket setup. Check cancellation and locking discard the
unsaved input.

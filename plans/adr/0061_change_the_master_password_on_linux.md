# ADR 0061 — Change the master password on Linux

## Status

Accepted. ADR 0062 does the same on Android, with cross-device checks.

## Why

A master password is set once, at Create. Nothing changes it afterwards:
a user who suspects it has been seen, or who chose a weak one, has to
create a new vault and copy every entry by hand. Everything a change
needs is already there. The strength change (ADR 0042) derives a new
master key under a fresh salt after checking the current password
(ADR 0041), and the key slots carry over because the roaming secret they
wrap does not change.

## Decision

**Where.** The keys screen becomes **Password and keys**, in the title
and in the title bar's tooltip. A screen named Security keys read as if
only a security key could change anything on it. It is ordered by what
every change needs:
1. Master password: the current password, which every change on the
   screen checks; the security key PIN when keys are enrolled, since every
   change then asks a key; the new password and its repetition; and
   Change password. Each field has the randomized keypad icon of ADR 0053.
2. Protection strength, as in ADR 0042.
3. Security keys: the enrolled keys and their Remove buttons; the PIN
   here when no key is enrolled yet, since then only enrolling uses it;
   touch-only; and Protect with a security key, or Add a key. That button
   moves from the bottom bar into its section.

**Before anything changes.** The button refuses, with a status line and
nothing derived:
- while the open entry has unset edits, the vault has unsaved changes or
  a save is still running, as for a strength change, because the rekey
  saves the whole vault;
- without the current password;
- without a new password, or when its repetition differs;
- when the new password is the current one.

**The change.** On a vault with security keys, any enrolled key must
answer first: its assertion releases the roaming secret, which the check
needs. The current password is then checked against the vault as for
every rekey, and a wrong one stops here with nothing changed. A new master
key is derived from the new password under a fresh salt, at the vault's
recorded cost, with the pepper and the roaming secret unchanged. The vault
is rekeyed and saved at once: the upload replaces the bucket copy that was
loaded. The cost and the key slots stay as they were. The password fields
are wiped.

**Saved at once.** A password change, and from now on a strength change
too, saves immediately instead of waiting for Save, as Android does
(ADR 0062). Both require a clean vault, so the save holds the rekey and
nothing else. A separate Save after a rekey was easy to miss, and closing
the window before it dropped the change. Keeping Set and Save separate
still applies to entry edits. Protect and Remove are unchanged and wait
for Save.

The strength change and the password change share these steps in
`keys::rederive_keeping_slots`; they differ only in which password and
cost the new key is derived from.

## Limits

- Copies saved before the change keep the old password and still open
  with it: the local generations (`.keptino.1` to `.3`), the bucket's
  object versions, and any backup. A changed password does not protect
  what an attacker already copied.
- Every other device needs the new password at its next unlock. A device
  still holding the old vault open cannot upload over the new copy: a
  save uploads only over the bucket copy that device loaded, and refuses
  otherwise.
- The keys screen checks the current password before changing it, but
  the new one is checked only against its repetition.

## Acceptance

- The change derives from the new password under a fresh salt at the
  vault's cost. A wrong current password stops it before any derivation.
  With slots, a key must answer, and its secret goes into the check and
  the new key; with no key in hand nothing changes.
- The screen refuses each case listed above, including a save in flight,
  and runs only when all pass.
- The result applies a new salt and key, leaves the cost alone, wipes the
  three password fields and starts the save. A strength change's result
  starts the save too.
- The keypad fills both new password fields.
- `ci/check.sh` passes.

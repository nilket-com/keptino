# ADR 0052 — Offer a randomized keypad for Android secrets

## Status

Accepted.

## Why

Android sends ordinary text entry to the selected input method. A user who
trusts Keptino with a master password may prefer to keep those keystrokes
inside Keptino. Unicode passwords and screen readers still need ordinary
input.

## Decision

Offer a device-local, opt-in keypad for unlocking and creating vaults,
changing protection, entering a security key PIN and supplying the pepper
during setup. Offer keypad replacement for an entry password or PIN.
Keep system credential prompts under Android's control.

Use separate tap targets and a masked count. Give printable ASCII and digits
fixed-size keys. Shuffle each layout with SecureRandom on open, on a layer
change and on explicit reshuffle. Keep positions stable during typing.
Suppress individual key feedback. Let the user switch to the system keyboard.
Remember only the input preference.

Keep tapped characters in mutable bytes through submission to the native
operation. Wipe deleted bytes, replaced buffers and abandoned input.
Clear drafts on stop, disposal, lock and mode changes. A keypad field
exposes no editable text, autofill value, clipboard action or saved text.

## Limits

Someone able to see the keypad and the taps together can read the input.
Ordinary input retains its platform behavior. Setup's cloud credentials
continue to use the existing provider and storage APIs.

## Acceptance

Check layout coverage, deletion and ownership of submitted bytes. Use a
recording test input method on an emulator during a real vault unlock.
Check the keypad's semantics and autofill surface, cancellation, switching
and Unicode input. Exercise the existing create, protection and vault
flows, and run the repository gate before publishing the pair.

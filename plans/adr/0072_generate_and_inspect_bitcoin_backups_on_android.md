# ADR 0072 — Generate and inspect Bitcoin backups on Android

## Status

Accepted. Android uses the generation and derivation in ADRs 0067 and
0069 and follows the Linux editor behavior in ADR 0070. After the move
in ADR 0071, Inspect calls `libkeptino::bitcoin::derive::public_view`.

## Why

Someone storing a Bitcoin backup on Android needs a receive address to
compare with the hardware wallet. A user creating a new wallet on the
phone also needs an explicit choice about where its recovery phrase
originates.

## Decision

Generate opens from the recovery phrase row. It explains where the
phrase originates and offers 12 or 24 words. The native editor generates
into its sealed working entry. If the entry already holds a recovery
phrase, descriptor or fingerprint, Generate starts a fresh Bitcoin entry
and leaves the original intact. Unset edits on such an entry must be set
or reverted first. Generation failures preserve the working entry.
Success opens the numbered, nonselectable reveal dialog. The existing
background and lock behavior clears the reveal.

Inspect reads the working entry, including unset edits, through its native
handle. Rust derives with the exact BIP39 passphrase and compares the
stored fingerprint and descriptor. Only public derived values and
comparison results cross JNI for Inspect. Invalid inputs leave the user
in the editor with a diagnostic that never includes recovery words.

Show the source, account, path, first three receive addresses and the
hardware-wallet comparison note. Explain the assumed BIP84 mainnet path
when the entry has none. Show the fingerprint comparison. Details expands
the account key, prefix hint, descriptor comparison and master public key.
Values wrap on a phone. Each address displays in groups of four and copies
in its original form through the existing timed clipboard. Fill writes
only an empty path, fingerprint or descriptor as an unset edit. Set entry
and Save stay separate. Back returns to the same editor. Backgrounding
or locking dismisses Inspect and its account details.

## Limits

Inspect covers the single-key accounts supported by ADR 0069. Matching the
entry's own fields checks internal consistency. Comparing a receive address
with the hardware wallet checks which wallet the recovery phrase and BIP39
passphrase identify. A revealed account public key exposes address history.

## Acceptance

- Exercise both generation lengths. Generation into an occupied entry
  preserves the stored backup and refuses a switch with unset edits.
- Derive the BIP84 test vector through JNI, show its three addresses,
  copy an ungrouped address and fill the three empty fields. Verify that
  reverting drops fills and Set followed by Save persists them.
- Cover a BIP39 passphrase, a Taproot testnet account, malformed input,
  and stored fields that disagree or cannot be compared.
- Exercise the editor, Inspect, Back and lock or background dismissal on
  the Android emulator. The Android native builds and ci/check.sh pass.

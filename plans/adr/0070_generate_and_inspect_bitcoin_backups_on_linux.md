# ADR 0070 — Generate and inspect Bitcoin backups on Linux

## Status

Accepted. Puts ADR 0067 (generate a recovery phrase) and ADR 0069 (the
public view of a backup) on the Linux screen. ADR 0071 does the same on
Android.

## Why

The core can make a recovery phrase and derive what a backup stands for,
but no screen offers either. A user storing a backup still cannot tell a
right BIP39 passphrase from a wrong one, and has nowhere to make a phrase
for a small or test wallet.

## Decision

**Generate.** The recovery phrase row of a Bitcoin entry gains the
generator icon, first in the row's icons: generator, keypad, visibility.
It opens a strip under the row with one line of caveat and two buttons,
12 words and 24 words:

> This device makes the recovery phrase. Generate it on your hardware
> wallet if you want it to originate there.

- On an entry that holds no backup, the phrase goes into the entry and is
  revealed in the numbered grid, for writing down. It is an unset edit:
  Set entry keeps it, as for anything typed.
- An entry holds a backup once it has a recovery phrase, a descriptor or a
  fingerprint. A new phrase is another wallet, so there it goes into a new
  Bitcoin entry and the strip says so. The stored entry is not touched,
  and its descriptor and fingerprint are never carried over.
- If that entry has unset edits, nothing is generated: the user sets or
  reverts them first, so no edit is lost to the new entry.
- If the system's random source fails, no phrase is made and the status
  line says so.
- The status line names the length, never a word.

**Inspect.** A Bitcoin entry's button row gains Inspect. It derives the
public view of the entry as it is on screen, unset edits included, and
shows it in place of the editor, as the health report is shown. From the
top:

1. Source: the recovery phrase, with or without its BIP39 passphrase.
2. Account: the script, the network and the account index, in words.
3. Path. An entry that stores none is inspected at `m/84'/0'/0'`, and the
   screen says the path is assumed.
4. The first three receive addresses, in a monospace face, in blocks of
   four characters, each with a copy button. Under them:
   > Compare these with the addresses your hardware wallet shows on its
   > own screen. That check proves the backup. A match with the entry's
   > own fields below only shows the entry agrees with itself.
5. The fingerprint, and how the entry's stored one stands: it matches, or
   the entry stores another, shown in amber.
6. Under Details: the account key with a hint that a `zpub` is the same
   key under another prefix, the descriptor with how the entry's stored
   one compares (ADR 0069's four answers), and the master public key.

**Fill.** Where the entry's fingerprint, path or descriptor is empty, the
derived value has a Fill button. It writes the value into the entry on
screen as an unset edit. It never replaces a value the entry has.

**Leaving.** Back and Escape return to the editor. Opening another entry,
New and locking drop the screen. The screen holds public values only; the
phrase and the passphrase are read once, when Inspect is pressed.

**When Inspect cannot derive.** The status line says why and the editor
stays: no recovery phrase, a phrase that fails its check (with the
problem, never a word), or a path that is not a single-key account path.

**Copying.** A receive address can be copied, with the clipboard's usual
timed wipe. It is public, and a wallet whose phrase was made here has no
other way to receive. The recovery phrase, the BIP39 passphrase and the
descriptor still have no copy action (ADR 0055). The account key and the
descriptor are shown, not copied: Fill is how they are kept.

## Limits

- Inspect reads BIP84 and BIP86 single-key accounts only (ADR 0069). A
  multisig or BIP44 backup has no Inspect yet.
- The derived values are on screen until the user leaves. An account key
  shows every address of the account to whoever sees it, which is why it
  sits under Details.
- A copied address passes through the clipboard, where other programs of
  the session can read or replace it. The user compares what they paste.

## Acceptance

- Generate fills an empty Bitcoin entry with a valid phrase of 12 or 24
  words, reveals it and marks the entry edited. A login has no Generate,
  and other lengths are refused.
- On an entry holding a backup, Generate refuses while edits are unset,
  then opens a new Bitcoin entry with the phrase and leaves the stored
  entry's phrase, descriptor and fingerprint as they were.
- Inspect on the BIP84 test phrase shows fingerprint `73c5da0a` and the
  published first address in blocks of four, and no word of the phrase
  anywhere on the screen or in the status line.
- With a passphrase and a Taproot testnet path, the screen names both and
  flags the stored fingerprint as another.
- Fill is offered only for empty fields, writes unset edits, and stores
  nothing until Set entry. After filling, the stored values match.
- Inspect on a login, without a phrase, with a bad phrase or an
  unsupported path opens nothing and says why.
- The screen's tests read the same list of items the screen draws.
- The operator checked Generate and Inspect in a release build.
- `ci/check.sh` passes.

# ADR 0055 — Edit Bitcoin wallet backups on Linux

## Status

Accepted. The Linux screen for the entries of ADR 0054; ADR 0056 is the
Android screen.

## Why

ADR 0054 gave the core a Bitcoin entry kind, its fields and its checks. The
Linux editor shows only login fields: a Bitcoin entry made on another
device appears as a login with a Copy button next to its recovery phrase,
and nothing on Linux can make one.

## Decision

**Kind.** A Login | Bitcoin choice sits beside the Name field. Changing it
is an edit like any other and takes effect on Set entry. A kind this build
does not know shows as a login and is stored back unchanged.

**No merging across kinds.** Set entry refuses a new or renamed entry whose
name belongs to a stored entry of the other kind, and says so: a login must
never overwrite a recovery phrase, nor a backup a login. Converting the
opened entry with the Login | Bitcoin choice stays possible, so a login left
by a v0.3.0 rename (ADR 0054) can be made a backup again. ADR 0056 keeps
the same rule on Android.

**Fields of a Bitcoin entry**, in order:
- Name;
- Recovery phrase (the password field), hidden until revealed;
- BIP39 passphrase (the PIN field), hidden until revealed;
- Descriptor, hidden until revealed;
- Fingerprint and Derivation path, in the clear;
- Tags;
- Wallet notes (the note field), hidden until revealed.

Username and URL are not shown for a Bitcoin entry and keep whatever they
held. The fields scroll when they outgrow the window. The scrollbar has a
lane of its own beside the icons. The window grows from 1000 × 800 to
1000 × 900, so the usual entry, with its word picker open, fits without
scrolling.

**Icons.** The recovery phrase and the BIP39 passphrase carry the
randomized keypad icon of ADR 0053 and the visibility icon, in the order
the login rows use. The descriptor and the wallet notes carry the
visibility icon. Each row's last icon sits at the right edge.

**Nothing copies.** The recovery phrase, the BIP39 passphrase and the
descriptor have no Copy button. A copy that reaches the update anyway is
refused with a status line. A revealed field's own shortcuts cannot copy
either: each of the three inputs is wrapped so the clipboard it sees reads
but never writes. Copy and cut write nothing, by any shortcut, and paste
still works. The revealed recovery phrase is shown below its field as a
numbered grid for writing down or typing into a hardware wallet. The grid
shows at most 24 words and counts the rest, since Set entry keeps whatever
was typed.

**Word picker.** While the recovery phrase is revealed, a field under it
takes the first letters of the next word and lists the BIP39 words
beginning with them. A click on a word, or Enter once the letters identify
exactly one word (four letters, or the whole of a three-letter word), adds
it to the phrase. A backspace icon, Remove last word, takes one off. A keypad icon beside the
picker opens the randomized keypad of ADR 0053 with the letters `a-z`
alone, shuffled, and no other layer; Done hands the letters to the picker,
which adds the word when they identify one. Typing into the recovery phrase
field directly, or entering it on the keypad, still works. The picker's
letters are kept in a wiping buffer: an edit replaces the whole buffer, and
accepting a word, hiding the phrase or opening another entry wipes it.

**Checks as you go.** Under each Bitcoin field, the core's check from
ADR 0054:
- recovery phrase: word count and checksum, or the position of the first
  unknown word;
- descriptor: its checksum, reported as just that, and a warning when it
  carries a key the core recognizes as private;
- fingerprint and derivation path: their shape.
A check is shown for a hidden secret only once it is revealed, and never
blocks Set entry: a backup is stored as the user typed it, and the health
report lists what is wrong.

**BIP39 passphrase with its recovery phrase.** Set entry on a Bitcoin entry
with a BIP39 passphrase, when the stored entry had none, asks once: the
status line says that anyone who opens this vault will have both, and a
second Set entry stores them. Any other action cancels the question, as
for Delete.

**Health report.** The screen lists the Bitcoin problems by entry, in the
report's order, after the existing lists.

## Limits

- The recovery phrase field and the word picker are ordinary text inputs:
  iced keeps its own copy of what is typed, as it does for any field.
- English wordlist only, as in ADR 0054.
- Username and URL of a Bitcoin entry cannot be edited on Linux; switching
  the entry to Login shows them again.

## Acceptance

- A new entry switched to Bitcoin and set stores kind, recovery phrase,
  BIP39 passphrase, descriptor, fingerprint and path; reopening shows them.
- A login set without touching the kind writes no Bitcoin field.
- Copy password and Copy PIN on a Bitcoin entry copy nothing.
- A wrapped field with its text selected writes nothing on Ctrl+C or Ctrl+X
  and still takes Ctrl+V. The same field unwrapped does write, so the test
  reaches the path it guards.
- A field of 1000 words shows 24 in the grid and counts 976 more.
- The word picker adds `act` from `act`, `action` from `acti`, nothing
  from `ac`, and a clicked suggestion; Remove last word takes one off.
  Hiding the phrase empties the picker's letters.
- A new login named like a stored backup, and a new backup named like a
  stored login, are refused and leave the stored entry as it was. The opened
  entry converts.
- The picker's keypad has the 26 letters alone. Its letters add `action`
  for `acti` and `zoo` for `zoo`, and `ac` stays in the picker.
- The keypad fills a Bitcoin entry's recovery phrase and BIP39 passphrase,
  hidden or revealed, and the screen renders with the keypad open.
- The first Set with a new BIP39 passphrase asks, the second stores, and
  an intervening action cancels.
- The health screen names a broken Bitcoin entry and its problem without
  any secret.
- `ci/check.sh` passes.

# ADR 0053 — Offer a randomized keypad on Linux

## Status

Accepted. The Linux counterpart of ADR 0052.

## Why

On Linux a secret typed into Keptino passes through the keyboard, and
through iced's text input. A tampered or logging USB keyboard sees every
key. The text input keeps its own copy of the value, and every keystroke
travels as a new `String` that is never wiped.

A pointer-driven keypad avoids both. Its value is protected by where the
keys are, not by hiding the screen: someone who can see the screen and the
pointer together can read what is entered, as on Android.

## Decision

**On request, beside the field.** Every secret field stays an ordinary
text input, and typing into it works as before. A keypad icon, drawn like
the app's other icons, sits beside each one:
- the master password at unlock, at create (twice) and on the keys screen
  (with its confirmation);
- the security key PIN at unlock and on the keys screen;
- an entry's password and PIN.
Pressing the icon opens the keypad on that field. Done replaces the field's
value. Nothing is remembered between uses, and nothing is written to disk.

**The keypad.** A panel drawn on an iced canvas, with the layers of
ADR 0052:
- `abc`: `a-z` and the digits; `ABC`: `A-Z` and the digits; `#+=`: the 32
  ASCII symbols and space, drawn as `␣`; `123`: the digits;
- a PIN opens on `123`, anything else on `abc`;
- nine keys a row, five for `123`, so the digits end in a full row. Every
  layer sits in the area of the largest, so the panel does not move;
- a control row that is never shuffled: the four layers, with the shown one
  lit, then Shuffle, Delete, Clear, Cancel and Done, named as on Android;
- the layer's keys shuffled with the OS random source (Fisher-Yates,
  rejection sampled) on open, on a layer change and on Shuffle. Positions
  stay put while typing;
- every key drawn alike, with no hover or press feedback; the only response
  to a press is the masked count growing.

A click reaches the update as the position of the key, never its
character. The update looks the position up in the layout it holds.

**The buffer.** While the keypad is open, bytes go into a
`Zeroizing<Vec<u8>>` reserved up front, so typing does not reallocate. Growth past the reservation copies into a new
wiping buffer. Backspace zeroes the byte it removes. Done moves the bytes
into the target's existing `Zeroizing<String>` without a copy, through the
same update message the text input sends. Cancel, Escape, Lock and opening
another entry drop the buffer, which wipes it.

## Limits

- Someone who can see the screen and the pointer together can read the
  input.
- Printable ASCII only. A Unicode password is typed into the field.
- Done hands the value to the field, and from there it is held like typed
  text: the text input keeps its own copy. The keypad keeps the keyboard
  and the per-keystroke messages out of the path, not the field.
- A revealed entry secret is drawn as text, and the renderer keeps its own
  copies of drawn text.

## Acceptance

- The four layers together cover printable ASCII, space included, and no
  layer repeats a key. A shuffle is a permutation, and over many shuffles
  each key reaches each position.
- A PIN opens on the digits and a password on the letters.
- A press lands on the key under it, never in a gap or past the last key,
  for nine columns and for five.
- Press, Delete, Clear and Done produce the expected bytes. Delete leaves a zero
  where the removed byte was. Cancel delivers nothing.
- Done for each target sets that target: the unlock password and PIN, the
  create password and confirmation, the keys password and PIN, and the
  entry password and PIN.
- The unlock, create, keys and editor screens render with the keypad
  closed and open.
- Opening another entry, Escape and Lock drop an open keypad unfilled.
- `ci/check.sh` passes.

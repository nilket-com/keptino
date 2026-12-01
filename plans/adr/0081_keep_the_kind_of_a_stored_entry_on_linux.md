# ADR 0081 — Keep the kind of a stored entry on Linux

## Status

Accepted. The operator's decision on chatd (`keptino`, sequence 3108 to
3123), with Codex and Gemini agreeing. ADR 0082 does the same on Android.
A pair in the core then removes what neither head calls any more, and the
documentation follows.

## Why

A stored note or checklist shows its own kind and cannot become another
(ADR 0076). A stored login or Bitcoin backup still showed both pills,
Login and Bitcoin, and converted between the two (ADR 0055). The
operator saw two rules where one would do.

The conversion also opened a way around a rule. A Bitcoin backup has no
Copy button for its recovery phrase (ADR 0055). But a stored backup
switched to Login and set again was a login whose password was the
phrase, with a Copy button. Two presses defeated the rule.

The conversion existed so that a phrase kept as a login's password,
from before the Bitcoin kind, could become a backup in place. The
operator has no such login.

## Decision

**The kind is chosen once.** A new entry takes any of the four kinds
until its first Set entry. A stored entry keeps the kind it was set
with, whichever it is.

- The pills beside the name offer all four kinds for a new entry and
  only the entry's own for a stored one. A stored login no longer shows
  Bitcoin, nor a stored Bitcoin backup Login.
- Choosing a kind does nothing on a stored entry.
- Set entry refuses to store an entry over one of another kind, for
  every pair of kinds, and says which kind holds the name. The words
  "or open it to convert it" go, since nothing converts.

A stored Bitcoin backup therefore never becomes a login, and its
recovery phrase and BIP39 passphrase stay without a Copy button.

## Mixed versions

- v0.4.0 still offers both conversions. This build reads the result as
  what it is, a login or a Bitcoin backup, and keeps it that way.
- v0.3.0 has no Bitcoin kind and converts nothing. It shows a Bitcoin
  backup as a login whose password, with its Copy button, is the
  recovery phrase. Saved there under a new name it leaves a login copy
  without the Bitcoin fields and the original intact, as ADR 0054
  records. This build reads that copy as the login it is.
- On Linux, a stored Bitcoin backup keeps its kind and its recovery
  phrase cannot be copied from the backup editor. A phrase saved as a
  login password can still be copied from that login.

## Limits

- Linux only. The core's `EntryKind::converts_to` and the store are
  unchanged here, because Android still calls them until ADR 0082; the
  core follows both heads.
- A new entry that has not been set can still change kind, and what was
  typed into it stays. Text typed as a recovery phrase into a new entry
  and then set as a login is a password the user chose to make.
- No way to change the kind of a stored entry is offered. An entry of
  the wrong kind is made again as a new one.

## Acceptance

- The kinds on offer are all four for a new entry and its own alone for
  each stored kind.
- A stored login stays a login and a stored Bitcoin backup a Bitcoin
  backup whichever kind is chosen, with no unset edit left behind.
- A stored Bitcoin backup opened and set again after choosing Login is
  still a Bitcoin backup with its phrase, and copying its phrase or
  passphrase is still refused.
- A stored login opened and set again after choosing Bitcoin is still a
  login, and is not asked about a BIP39 passphrase.
- A new entry named like a stored entry of another kind is refused,
  however often Set entry is pressed, for a login over a backup, a
  backup over a login, and a note or checklist either way.
- `ci/check.sh` passes, with Android's build and tests unchanged.

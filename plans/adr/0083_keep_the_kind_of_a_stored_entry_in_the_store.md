# ADR 0083 — Keep the kind of a stored entry in the store

## Status

Accepted. The third pair of the operator's decision that a stored entry
keeps its kind. ADR 0081 removed the conversion on Linux and ADR 0082 on
Android. This record makes the store hold the rule, as Codex proposed in
reviewing ADR 0081. The documentation follows in ADR 0084.

## Why

Both heads now refuse to set an entry over one of another kind. The rule
is still written twice, once in each head, and the store itself takes
whatever it is handed: it refuses only an unknown kind (ADR 0074). A
head that forgot the check, or a later screen, could again turn a
Bitcoin backup into a login, and its recovery phrase into a password
with a Copy button.

`EntryKind::converts_to` said which stored kinds could become another: a
login and a Bitcoin backup, each into the other. Nothing calls it any
more.

## Decision

**The store refuses a cross-kind replacement.** `set_password_entry`
stores an entry of a kind this build knows under a free name, or over a
stored entry of the same kind, and nothing else. Offered over an entry
of another kind it stores nothing and returns `false`, as it already
does whenever an unknown kind is offered or stored there (ADR 0074). The
stored record is untouched. This holds for a new entry given a taken
name and for the stored entry itself with its kind changed, which is
what a conversion was.

`replaces` answers as before. Of its four answers the store takes `New`
and `SameKind` and refuses `CrossKind` and `Unknown`; `Replace::is_stored`
says so. Whether a same-kind replacement goes ahead is still the head's
question to its user (ADR 0059, ADR 0060).

**`EntryKind::converts_to` is removed.** No kind converts into another.

An entry in the editor can still be given any known kind before it is
first stored: `PasswordEntry::set_kind` is unchanged. A name is free for
an entry of another known kind once its entry is deleted.

## Mixed versions

Unchanged by this record. An entry converted by v0.4.0, or copied as a
login by v0.3.0, is read as the kind it was written with and keeps it.

## Limits

- The store's rule is about kinds. It does not know which secrets an
  entry holds: a recovery phrase typed or saved as a login's password
  is a login's password here.
- Both heads check for a name conflict before asking the store to
  write. Linux also names the existing kind. The store's refusal is the
  guard behind them.
- No code outside `libkeptino` changes. Both heads already refuse before
  they reach the store.

## Acceptance

- With one stored entry of each known kind, an entry of every other kind
  offered under its name is refused, as a fresh entry and as the stored
  entry with its kind changed. The vault's bytes are identical after
  every attempt, and each entry keeps its kind and its secret. A login
  over a Bitcoin backup and a Bitcoin backup over a login are among the
  pairs.
- The same kind is still stored over an entry, a free name takes any
  known kind, and a name is free again once its entry is deleted.
- `converts_to` is gone from the workspace.
- Both heads build and pass their tests unchanged.
- `ci/check.sh` passes.

# ADR 0074 — Name the kind of every entry

## Status

Accepted. The first of five pairs that add notes and checklists, designed
on chatd (`keptino`, sequence 2900 to 2914) and settled by the operator.
ADR 0075 adds the checklist text form to the core, ADR 0076 the Linux
screens, ADR 0077 the Android screens and ADR 0078 the documentation.

## Why

An entry is a login unless its kind field says `bitcoin` (ADR 0054). The
core answers one question about it, `is_bitcoin`, and both heads branch on
that answer. Two more kinds are wanted: a note, which is a name and a body,
and a checklist, such as a shopping list. A second and a third yes-or-no
question would not scale, and two things are wrong today besides.

- A kind this build does not know reads as a login. A later Keptino that
  adds a kind would have its entries opened, edited and stored by this
  build as logins. Fields this build has never heard of would sit in an
  opened entry unsealed, because only the four secret fields it knows are
  sealed.
- The rule that an entry never silently replaces a stored entry of another
  kind is written twice, once in each head.

## Decision

**One kind per entry.** `libkeptino::vault::EntryKind` names what the kind
field says. It is a small copyable value, so the list row and the Android
bridge carry it as it is.

| Kind | Kind field | What the entry holds |
|---|---|---|
| `Login` | absent or empty | as before |
| `Bitcoin` | `bitcoin` | a wallet backup (ADR 0054) |
| `Note` | `note` | a name, tags and a body in the note field |
| `Checklist` | `checklist` | a name, tags and items in the note field |
| `Unknown` | anything else | something a later Keptino wrote |

The texts are exact: `Bitcoin` or `note ` is an unknown kind, not a login.
`PasswordEntry::kind` reads the kind, `kind_text` gives the stored text for
showing the name of an unknown kind, and `set_kind` sets it. The kind field
set by id takes only the text of a kind this build knows.

A note and a checklist add no field. Their body is the note field, which is
already sealed, so a v0.4.0 build shows either as a login with a readable
note and keeps its kind when it sets the entry again. The form of a
checklist's items is ADR 0075.

`is_bitcoin` and `set_bitcoin` stay as they are, as shorthands over the
kind, so both heads build unchanged until their own pairs.

**An unknown kind is read-only.**
- Only its name, tags, timestamps and kind are held in the clear. Every
  other field is sealed, known or not, since this build cannot tell which
  of them are secrets.
- No setter changes it, the kind included.
- The store refuses to store it, under its own name or another, and
  refuses to store any entry over it. `set_password_entry` now returns
  whether it stored. Its record is therefore written back byte for byte as
  it was read.
- Deleting it stays possible. A head asks first, as for any entry.

**One answer to "what would storing this do".** `replaces(name, kind)` on
the store and the database answers `New`, `SameKind`, `CrossKind` or
`Unknown`. The first three are advice: whether to confirm a same-kind
replacement (ADR 0059, ADR 0060) or refuse a cross-kind one is the head's
exchange with its user. `Unknown` is not advice, the store refuses.
`EntryKind::converts_to` says which stored kinds may be set again as
another: a login and a Bitcoin backup into each other, as today, and
nothing else. No conversion to or from a note or a checklist exists.

**The kind is in the index.** The store keeps each entry's kind beside its
name, and `entry_kind(name)` reads it without opening the record. A head
can tell what a name holds, and show an unknown kind, without decrypting
anything. `ListRow` carries the kind too.

**Health by kind.** Only a login's password is a password.
- A note, a checklist and an unknown kind are counted in `entries` and
  never opened by the report: not weak, reused, stale or empty.
- A list row is weak only for a login. The row of an unknown kind carries
  no username.
- Bitcoin entries are checked as before.

## Mixed versions

- v0.4.0 and earlier read a note or a checklist as a login whose note is
  the body. Their health report lists it under entries with no password.
  If the user there switches it to Bitcoin and back, it is stored as a
  login with the same note: the kind is lost, the text is not.
- Such a build can type a username, password, PIN or URL into the entry.
  The core keeps them. ADR 0076 and ADR 0077 show them, so no kind hides
  data.
- An entry written with a kind text this build does not know was a login
  to earlier builds and is read-only from this one on. No released build
  writes any kind but `bitcoin`.

## Limits

- No screen changes here. Until ADR 0076 and ADR 0077 the heads still show
  a note or a checklist as a login, and still offer an unknown kind in the
  editor. An edit to an unknown kind is refused by the core. The heads do
  not yet check `set_password_entry`'s answer and so do not yet say so.
- No new field id, no format marker and no fixture change. A fixture with
  a note, a checklist and an unknown kind comes with ADR 0077.
- Nothing is derived from, searched in or indexed from a body.

## Acceptance

- The kind is read from the exact text: absent and empty are a login, the
  three known texts their kinds, anything else unknown.
- A note and a checklist keep their kind and body through a write and a
  read, with the body sealed in an opened entry.
- An unknown kind with a field id this build has never seen, one of them
  not text, opens with only name, tags, timestamps and kind in the clear,
  and serializes to exactly the record it was read from.
- No setter and no store call changes an unknown kind; the store's bytes
  are identical after every refused attempt, and after another entry is
  stored beside it. It can be deleted.
- `replaces` answers `New`, `SameKind`, `CrossKind` and `Unknown` as
  described, and `converts_to` allows only a login and a Bitcoin backup
  into each other.
- The health report counts notes, checklists and unknown kinds and lists
  none of them, even when they carry an old, short, repeated password.
- Both heads build and pass their tests unchanged.
- `ci/check.sh` passes.

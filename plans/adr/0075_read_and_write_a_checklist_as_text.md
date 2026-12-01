# ADR 0075 — Read and write a checklist as text

## Status

Accepted. The second of the five pairs that add notes and checklists,
designed on chatd (`keptino`, sequence 2900 to 2914). ADR 0074 named the
kinds; ADR 0076 and ADR 0077 put the screens on Linux and Android.

## Why

A checklist entry keeps its items in the note field (ADR 0074), so it adds
no field and a v0.4.0 build shows the list as readable text. That choice
has a cost: the note is free text, and an older build lets its user edit
it freely. Whatever is in the note has to open as a checklist. A reader
that could refuse would leave the user with a list that no longer opens
on the build that understands it.

Both heads need the same reading of the same text, and neither should
parse it. The reading and writing belong in the core, once.

## Decision

**The text.** One item per line.

    [ ] Milk
    [x] Eggs

`[ ]` marks an open item and `[x]` a checked one, then one space, then
the item's text.

**Reading never fails.** `libkeptino::checklist::Checklist::parse` takes
any text.
- A line ends at a line feed or a carriage return, so text edited on any
  system splits the same way.
- Whitespace around a line is dropped. An empty line is no item.
- A line that begins with `[ ]`, `[x]` or `[X]`, alone or followed by
  whitespace, is an item with that mark and the rest as its text. A mark
  with nothing after it is no item.
- Any other line is an open item whose text is the whole line. `[x]ray`
  and `- [ ] soap` are such items, text and all.

**Writing has one form.** `render` writes every item as a mark, a space
and its text, with a line feed between items and none after the last.
What it writes reads back as the same items. An item whose own text
begins with a mark is written with its mark before it and comes back
unchanged.

**An item** is a mark and a text. The text is never empty, has no
whitespace at either end and no line break. It is wiped when dropped,
and an item prints as its mark and its length, never its text: the items
come from a sealed field.

**The edits**, which both heads call so they behave alike:

| Call | Does |
|---|---|
| `toggle(index)` | checks an open item, opens a checked one |
| `add(text)` | appends an open item for each line of `text` that is not blank |
| `set_text(index, text)` | replaces an item's text, keeps its mark; line breaks become spaces; blank text is refused |
| `remove(index)` | removes one item |
| `clear_checked()` | removes every checked item |

`add` takes its text as it is: a leading `[x]` typed into an Add field is
part of the item, not a mark. An index with no item changes nothing and
the call says so. `len`, `checked` and `items` read the list.

**On an entry.** `PasswordEntry::checklist` reads the items from the note
and `set_checklist` stores them as the note. They add no state: the note
stays the one place the items live, sealed like any note.

**A fuzz target.** `checklist` joins the targets of ADR 0026: over
arbitrary bytes that are text, reading never panics, every item keeps the
shape above, what is written reads back as the same items, and the
written text is longer than what was read by at most four bytes an item.
The smoke test runs it in every `cargo test`.

**One test made steady.** A Linux test of ADR 0070 checked that the
status line after generating a recovery phrase names none of its words,
by searching the status for each word. The sentence itself holds four
words of the BIP39 list (`phrase`, `entry`, `then`, `keep`), so the test
failed whenever the random phrase drew one of them, about one run of the
gate in fifteen. It now compares the status with the fixed sentence,
which proves the same thing every time. No behavior changes; it is here
because this pair's gate has to pass reliably.

## Mixed versions

- A list written here opens on v0.4.0 as a login whose note is the marked
  lines.
- A note edited there opens here whatever was done to it. The first set
  writes it in the one form: plain lines gain `[ ] `, blank lines and
  stray spaces go. No item text is lost.
- Writing can make a note longer, four bytes for each line that had no
  mark. A note already at the record budget of ADR 0006 is then refused
  on save, as any note over the budget is.

## Limits

- No order beyond the order written: no sorting, no moving items, no
  nesting, no due dates. Checked items stay where they are.
- No text besides the items. A checklist has no separate note.
- No markdown: `- [ ]` is not a mark.
- No screen and no bridge here; those are ADR 0076 and ADR 0077.
- `doc/audit-guide.md` lists the fuzz targets and gains this one with
  ADR 0078.

## Acceptance

- Marked lines read as open and checked items and are written in the one
  form.
- Text an older build could leave in the note, with plain lines, blank
  lines, stray whitespace, both line endings, lone marks and lines that
  only resemble a mark, reads as the items described and is written in
  the one form, which reads as itself.
- An item whose text looks like a mark survives a write and a read.
- Each edit does what the table says, refuses an index with no item, and
  never leaves an item empty or on two lines.
- Over thousands of generated texts and edits, built from marks,
  brackets, several kinds of whitespace, line breaks and letters beyond
  ASCII, what is written reads back as the same items.
- An item prints without its text.
- A checklist entry keeps its items in the sealed note through a write
  and a read of the vault, and an entry of an unknown kind is not changed
  by `set_checklist`.
- The Linux test of the generated phrase's status passes whichever words
  are drawn.
- The fuzz target passes its seeds and their mutations in `cargo test`,
  and a libFuzzer run finds no crash.
- `ci/check.sh` passes.

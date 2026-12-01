# ADR 0071 — Gather the Bitcoin modules under bitcoin

## Status

Accepted. A rename ahead of the Android Generate and Inspect screens,
which use these modules next.

## Why

The Bitcoin support in the core is spread over three top-level files:
`bitcoin.rs` (checks and generation), `bitcoin_view.rs` (ADR 0069's
derivation) and `bip39_english.rs` (the word list). Two top-level names,
`bitcoin` and `bitcoin_view`, read as unrelated things, and the word list
sits beside modules it has nothing to do with. Only the Linux screen uses
the derivation so far, so the paths are cheapest to change now.

## Decision

One directory, in the layout `fido/` already has: a `mod.rs` and its
parts, with no `name.rs` beside a `name/` directory.

| Was | Is |
|---|---|
| `libkeptino/src/bitcoin.rs` | `libkeptino/src/bitcoin/mod.rs` |
| `libkeptino/src/bitcoin_view.rs` | `libkeptino/src/bitcoin/derive/mod.rs` |
| `libkeptino/src/bitcoin_view/tests.rs` | `libkeptino/src/bitcoin/derive/tests.rs` |
| `libkeptino/src/bip39_english.rs` | `libkeptino/src/bitcoin/wordlist.rs` |

- `libkeptino::bitcoin` keeps every item it had.
- `libkeptino::bitcoin_view` becomes `libkeptino::bitcoin::derive`. Its
  function `derive` becomes `public_view`, so the call reads
  `bitcoin::derive::public_view(phrase, passphrase, path)` and not
  `derive::derive`. Every other item keeps its name: `PublicView`,
  `ViewError`, `Account`, `Script`, `Network`, `parse_account_path`,
  `compare_descriptor`, `DescriptorMatch`, `fingerprint_matches`.
- The word list becomes the private module `bitcoin::wordlist`. The
  generator's own word list, `libkeptino/src/wordlist.rs`, is another
  list and stays where it is.

The split by what touches keys stays. `bitcoin/mod.rs` checks backups and
makes recovery phrases, and derives no key. `bitcoin/derive` is the only
place that handles a seed or a private key. The module comment of
`bitcoin/mod.rs` says so.

ADR 0054, ADR 0067, ADR 0069 and ADR 0070 name these files and modules by
their old paths. They stand as written; this record is where the paths
change.

## Limits

No behavior changes, and no lockfile changes.

## Acceptance

- The tests of `bitcoin` and `bitcoin::derive` pass unchanged under the
  new paths, with the published vectors and the word list's pinned hash.
- The Linux screen builds against `libkeptino::bitcoin::derive` and its
  tests pass.
- Neither `bitcoin_view` nor `bip39_english` remains as a module or a
  file name.
- No directory in the core has a `name.rs` beside a `name/`.
- `ci/check.sh` passes.

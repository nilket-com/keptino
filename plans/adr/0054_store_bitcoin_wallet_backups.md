# ADR 0054 — Store Bitcoin wallet backups

## Status

Accepted. Promotes the Tier 1 part of `plans/proposals/bitcoin_vault_support.md`
for the core; ADR 0055 adds the Linux screen, ADR 0056 the Android screen.

## Why

Users keep Bitcoin wallet backups in Keptino as ordinary entries: the
recovery phrase in the password field, everything else in the note. Nothing
checks a mistyped word, a bad BIP39 checksum or a descriptor copied with one
character wrong, and the health report calls a recovery phrase a weak or
stale password. A wrong backup is found when it is needed, which is too late.

Keptino stays a vault. It does not generate recovery phrases, derive keys,
sign transactions or query the network.

## Decision

**An entry kind, not a new record.** A Bitcoin backup is a password entry
with `kind` set to `bitcoin`. Builds since v0.3.0 refuse an unknown record
tag as damage, so a new record type would make an older device call the
user's vault damaged. Field ids 8 and 9 are the timestamps, so the new ids
start at 10.

**Where each part lives.**

| Field | Id | Sealed | Holds |
|---|---|---|---|
| password | 3 | yes | recovery phrase |
| PIN | 4 | yes | BIP39 passphrase |
| note | 5 | yes | wallet notes: device, quorum, cosigners |
| kind | 10 | no | `bitcoin`; absent means a login |
| descriptor | 11 | yes | output descriptor |
| fingerprint | 12 | no | master key fingerprint |
| derivation path | 13 | no | account path |

The three secrets sit in the slots every head has sealed and synced since
v0.3.0. A v0.3.0 head that saves the entry under a new name copies only the
fields it knows (fixtures below). The copy keeps the recovery phrase, the
BIP39 passphrase and the note, and becomes a login. It loses the kind,
descriptor, fingerprint and path; the original stays until the user deletes
it. A recovery phrase is never lost to an older head.

The descriptor is sealed under the entry key like the other secrets: a
descriptor may carry an extended private key. An older head holds field 11
in the clear in memory until it is updated; the vault file is encrypted
either way.

A `kind` value the core does not know reads as a login, so a later kind
does not break this build.

**Checks in the core.** A new module `libkeptino::bitcoin`, no new crate:
- the BIP39 English wordlist, pinned to its published SHA-256;
- a recovery phrase check for 12, 15, 18, 21 and 24 words: every word in
  the list, then the SHA-256 checksum bits. Words are separated by any
  whitespace and compared in lowercase ASCII. The error names the position
  of an unknown word, never the word;
- word lookup for the pickers: a word is identified by its first four
  letters, or by the whole word when it has three letters (`act` against
  `action`);
- the BIP380 descriptor checksum: a descriptor must end in `#` and eight
  checksum characters, and they must match;
- a private key test: a descriptor carrying `xprv`, `tprv` or a WIF key;
- a fingerprint is eight hex digits; a derivation path is `m` followed by
  `/` and indexes below 2^31, each optionally hardened by `'` or `h`.

Every intermediate value of the recovery phrase check (entropy, word
indexes, digest) is wiped after use. The `sha2` hasher keeps its input in a
block buffer it never wipes and returns an unwiped digest. So the check
pads its at most 32 bytes of entropy into a single block it owns, runs
`sha2`'s compression function on a state it owns, and writes the digest
into a wiping buffer. `sha2` becomes a regular dependency of the core, with
its `compress` feature. Both heads already link it through `fido` and
`s3`, so the lockfile does not change.

**Health report.** A `bitcoin` entry is not weak and not stale: neither
idea applies to a recovery phrase. It is empty when it has neither a
recovery phrase nor a descriptor. Reuse is reported as for any entry. A new
list names each Bitcoin entry with a problem:
- recovery phrase of the wrong length, with an unknown word at a position,
  or with a bad checksum;
- descriptor without a checksum, with a bad one, or carrying a private key;
- malformed fingerprint or derivation path.
The report holds names, positions and problem kinds only.

**Copying is a head decision.** The heads show no copy action for the
recovery phrase, the BIP39 passphrase or the descriptor (ADRs 0055, 0056).
The core gives them `PasswordEntry::is_bitcoin`.

## Limits

- A v0.3.0 head shows a Bitcoin entry as a login, with the recovery phrase
  as its password and that head's Copy button. Release notes ask users to
  update every device before storing a recovery phrase.
- Only the English wordlist. Phrases in other languages fail the word check.
- The checks prove a backup is well formed, not that it belongs to the
  user's wallet. Deriving the fingerprint or an address is Tier 2, a later
  decision.
- No generation of recovery phrases.
- The compression function's message schedule and working variables live
  on the stack, which nothing here scrubs.

## Acceptance

- The single-block hash equals SHA-256 for every input of 0 to 55 bytes.
- The wordlist has 2048 sorted unique words and its SHA-256 is
  `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`.
  Every word is identified by four letters, or three for a three-letter word.
- The published BIP39 vectors pass at every length; a changed last word
  fails the checksum, a word outside the list fails at its position, and
  13 words fail the length.
- BIP380's vectors: `raw(deadbeef)#89f8spxm` passes; a missing, short,
  long or wrong checksum and a character outside the descriptor set fail.
- Fixtures captured from v0.3.0's code paths (`vault.rs` and `format.rs` are
  unchanged since the tag): the written entry, an unchanged save, a
  same-name edit, a new-name save and a rename. Each opens in this build.
  The same-name edit keeps every Bitcoin field. The renamed copy keeps the
  three secrets and reads as a login.
- A Bitcoin entry built with the new setters keeps 3, 4, 5 and 11 out of the
  plaintext field set and round-trips through `Store`.
- The health report on a vault with a good and a broken Bitcoin entry
  lists the right problems, puts neither in weak or stale, and contains no
  secret.
- `ci/check.sh` passes.

# Writing and naming policy

Adopted from rnx. This applies to everything people read: docs, decision
records, reviews, code comments, diagnostics, status messages, commit
subjects and chat summaries. Code identifiers follow the API they belong to.

## 1. One English: American

Use American spelling in prose. If a word is not in this table, use
Merriam-Webster's first spelling.

| Use | Not |
|---|---|
| color | colour |
| behavior | behaviour |
| canceled, canceling | cancelled, cancelling |
| license (noun and verb) | licence |
| analyze, initialize, normalize, serialize | analyse, initialise, normalise, serialise |
| gray | grey |
| modeling, labeled | modelling, labelled |
| center | centre |
| authorize | authorise |

**Public identifiers follow their API.** Public names in code, file names,
CLI flags and data keys follow the API they belong to (Rust std, a crate,
Android). Do not rename a public identifier only to change its spelling.

**If you touch it, you refactor it.** When a change modifies a file, it
brings that whole file up to this policy: prose, comments, diagnostics and
private identifiers, not only the changed lines. Untouched files are left
alone: no spelling-only sweeps.

**Never rewritten:** committed vault fixtures, credential names and salts
bound into user data (`digipepper`, `backblaze`, `aws`, `gcs`, `r2`, the
Android Keystore aliases), git history.

## 2. One name per concept

Pick the established term and keep it; a new word reads as a new concept.

| Term | Meaning | Do not say |
|---|---|---|
| vault | one encrypted database and the file that holds it | database file, safe, store |
| entry | one named record with username, password, PIN, note, URL, tags | item, credential, account |
| envelope | the plaintext layer of a vault file: meta entries beside the ciphertext | header, wrapper |
| mirror check | the comparison of the envelope against the authenticated copy inside | AAD, format 2 (that was a marker, now legacy) |
| revision | the counter a save advances, carried in the envelope | version, generation |
| generation | a previous save kept beside the vault as `.keptino.N` | backup, snapshot |
| displaced copy | this device's copy, set aside as `.keptino.displaced` when a newer candidate opens in its place at unlock | backup, conflict copy, set-aside copy |
| damaged copy | a vault file this device could not repair, kept beside the vault when a bucket copy opens in its place | backup, displaced copy |
| merge | combining edits from two copies of one vault | reconcile, overwrite |
| stamp | a wall time, counter and writer id that identify a write | timestamp, version |
| entry id | a 16-byte identity assigned to an entry | name, key |
| sibling | one of the contents an entry holds after concurrent edits | duplicate, branch |
| writer id | an 8-byte identity for one unbroken history of writing a vault | device id, account id |
| writer table | each writer id and the latest stamp seen from it | vector clock, version table |
| merge record | the hidden entry holding the vault id and writer table | manifest, header |
| merge evidence | what a head keeps beside a vault after a merge across a password change: the digests it may write over and the salts whose forks stay held | merge record, sidecar |
| vault id | a 16-byte identity a vault keeps across rekeys | salt, vault name |
| content digest | eight bytes of BLAKE3 over an entry's content, stored beside its stamp | hash, checksum, fingerprint |
| writer file | the local file holding this writer id and its last stamp | writer record, device id |
| change log | a vault's dated events | activity feed, audit log |
| event | one action in the change log | transaction, log line |
| entry history | earlier contents of an entry | version history, backups |
| history epoch | the stamp of the change that turned entry history on | session, generation |
| pepper | the TPM- or Keystore-held secret mixed into key derivation | key file, second factor |
| cost | the Argon2 memory, passes and lanes a vault was derived with | parameters, settings |
| candidate | the local or remote copy considered at unlock | version, side |
| head | a platform application: Linux, Android | client, frontend, app |
| core | the shared library the heads consume | engine, backend |
| accepted advisory | a `cargo audit` finding kept with a reason in `.cargo/audit.toml` | ignored, suppressed |
| record | one numbered decision: its plan and its implementations | ticket, task, PR |
| security key | a FIDO2 hardware authenticator enrolled with `hmac-secret` | token, dongle, YubiKey (except when naming a specific device) |
| key slot | one enrolled security key's wrapped copy of a vault's roaming secret | credential blob, wrapper |
| passphrase | hyphen-joined random words drawn from the EFF large wordlist | word password, mnemonic |
| recovery phrase | the 12 to 24 BIP39 English words that back up a Bitcoin wallet | seed, seed phrase, mnemonic |
| BIP39 passphrase | the optional extra word or phrase a Bitcoin wallet derives its keys with, beside the recovery phrase | 25th word, seed password |
| character class | one of the four switchable character sets: uppercase, lowercase, digits, symbols | charset, pool |
| randomized keypad | Keptino’s on-screen keys for tapping a secret in shuffled positions | secure keyboard, virtual keyboard |
| system keyboard | the Android input method selected by the user | ordinary keyboard, default keypad |
| health report | the offline summary of reused, weak, stale and empty passwords in a vault | audit, security score |
| roaming secret | the 32-byte random secret wrapped into each key slot and folded into key derivation | slot secret, key material |
| rekey | re-encrypting a vault under a fresh salt and roaming secret, as removing a security key requires | rotate, reseal |

Add a term here before introducing it.

## 3. Plain technical prose

- Say what happened, with the number: "25 tests pass", not "all tests pass".
- No filler or sales words: robust, seamless, leverage, comprehensive,
  cutting-edge, crucial, powerful, elegant, "it is worth noting", "in order
  to".
- No hedging stacks. State confidence once, with its basis.
- Verbs over nominalizations: "we measured", not "a measurement was
  performed".
- Short sentences. One idea per sentence.
- Estimates are labeled as estimates, with their inputs.

## 4. Commit subjects and decisions

Follow `ci/commit-subjects.md`. Publish one numbered plan immediately
followed by its single implementation. Put tests and supporting documentation
in the implementation. Write an imperative summary in American English,
beginning with a lowercase letter or digit. Omit trailing periods and bodies.

# ADR 0067 — Generate a BIP39 recovery phrase

## Status

Accepted. The first pair of v0.5.0. The design converged on chatd
(`keptino`, sequence 2515 to 2527) before v0.4.0. ADR 0068 derives the
public view of a backup, and ADRs 0069 and 0070 put Generate and Inspect
on the Linux and Android screens.

## Why

ADR 0054 left generation out: Keptino checked recovery phrases but never
made one. Users who want a small or test wallet, or a BIP39 passphrase
wallet they control end to end, have nowhere to make a valid phrase. A
valid phrase is not a list of random words: it needs entropy from the
operating system's generator and the SHA-256 checksum bits in its last
word, so a hand-picked phrase almost always fails every wallet's check.

## Decision

**One function in the core.** `libkeptino::bitcoin::generate_phrase`
takes a word count, 12 or 24, and returns the phrase in a wiping string,
words separated by single spaces. 12 words carry 128 bits of entropy and
24 words carry 256. The other BIP39 lengths stay valid for checks and are
not offered: wallets make 12 or 24.

**How it is made.**
- The entropy comes from `getrandom`, the same source as every key the
  vault makes. If the generator fails, the function returns an error and
  no phrase. It never falls back to a weaker source.
- The checksum is the first entropy-length-over-32 bits of SHA-256 of the
  entropy, computed with the wiped single-block hash of ADR 0054.
- Each group of 11 bits picks a word from the pinned English list.

**No new crate.** `getrandom`, `sha2` and the wordlist are already in the
core.

**What is wiped.** The entropy, the digest and the word indexes live in
wiping buffers. The output string is allocated once at its largest size,
so pushing words never reallocates and leaves no unwiped copy behind.

**Where it is not used yet.** No head calls the function in this pair.
ADR 0069 and ADR 0070 add the action. On both heads, Generate fills a
new backup by default, shows a one-line caveat that this device made the
phrase, and opens the phrase for the user to write down. Replacing the
phrase of an existing backup makes a different wallet. Such a replacement
never keeps the old descriptor or fingerprint as if they matched.

## Limits

- A phrase made on this device is only as trustworthy as this device. A
  hardware wallet that makes its own phrase never exposes it to a
  computer. The caveat on both heads says so.
- English only, as for the checks.
- The SHA-256 message schedule and working variables stay on the stack
  and are not scrubbed, as in ADR 0054.

## Acceptance

- Trezor's published BIP39 vectors map entropy to phrase at 12, 15, 18,
  21 and 24 words. Phrases built from patterned entropy pass at every
  length. The expected phrases come from the vectors, not from the
  encoder under test.
- Every generated phrase at 12 and 24 words has that many words, all from
  the list, and passes `check_phrase`. Two draws differ.
- A word count other than 12 or 24 is refused.
- `ci/check.sh` passes.

# ADR 0069 — Derive the public view of a Bitcoin backup

## Status

Accepted. The core of Inspect, designed on chatd (`keptino`, sequence 2515
to 2527). ADR 0070 puts Generate and Inspect on the Linux screen and
ADR 0071 on Android. ADR 0068 moved the core to the crates this needs.

## Why

ADR 0054 checks that a backup is well formed. It cannot say whether the
recovery phrase and the BIP39 passphrase are the ones the user's wallet
holds: a phrase with one wrong passphrase character passes every check
and opens an empty wallet. The user finds out when restoring, which is
too late. A phrase made by ADR 0067 is also unusable until something
shows an address to receive on.

The proof that a backup is right is an address the hardware wallet shows
on its own screen at the same path. Keptino has to derive that address.

## Decision

**One function.** `libkeptino::bitcoin_view::derive` takes the recovery
phrase, the BIP39 passphrase and the account path, and returns the public
view:

| Value | Form |
|---|---|
| account | script, network and index, read from the path |
| path | `m/84h/0h/0h` |
| fingerprint | eight lowercase hex digits of the master key |
| master key | the compressed master public key, hex |
| account key | `xpub` on mainnet, `tpub` on testnet |
| descriptor | `wpkh([fp/84h/0h/0h]xpub…/<0;1>/*)#checksum`, or `tr(…)` |
| receive | the first three receive addresses, index 0 to 2 |

**What is derived.** Single-signature accounts only:
- `m/84'/coin'/account'`, BIP84: `wpkh`, `bc1q` addresses;
- `m/86'/coin'/account'`, BIP86: `tr`, `bc1p` addresses, the output key
  tweaked by the hash of the internal key alone;
- coin 0 is mainnet and coin 1 testnet (`tpub`, `tb1`).
Any other path is refused as unsupported. That covers BIP44 and BIP49
accounts, multisig paths, paths shorter or longer than an account, and
paths the ADR 0054 check calls malformed.
The hardened steps may be written `'` or `h`.

**The seed.** The phrase must pass the ADR 0054 check. Its words are read
in lowercase with single spaces, as wallets do. The passphrase is used
as stored, spaces included, after Unicode NFKD normalization, which BIP39
requires: without it a passphrase with an accented letter derives another
wallet than the hardware wallet does. The stored bytes are not changed.

**Comparing with what is stored.**
- `fingerprint_matches` compares the stored fingerprint in either case.
- `compare_descriptor` compares by meaning, not by text. It reads a
  single-key `wpkh` or `tr` descriptor with a key origin, and compares the
  script, the origin path, the fingerprint and the account key. Hardened
  steps as `'` or `h`, the chain suffix `/0/*`, `/1/*`, `/<0;1>/*` or none,
  letter case of the fingerprint and a missing checksum make no
  difference. The answers are:
  - match;
  - mismatch: the same script and path, another fingerprint or key;
  - other account: a single-key descriptor for another script or path;
  - unsupported: multisig, no key origin, a SLIP-132 key such as `zpub`,
    a bad checksum, anything else. It is never reported as a mismatch.
  Before anything is compared, the origin must be a well-formed path and
  the key a valid extended public key: its own Base58Check checksum
  holds, it carries the `xpub` or `tpub` version, and its key is a point
  on the curve. A typo in a stored descriptor is therefore unsupported,
  never another wallet.

**Nothing private leaves the module.** The seed, the master key, every
hardened child and their chain codes are held in wiping buffers and
dropped as soon as the next level exists. The result holds public values
only, so the Android bridge of ADR 0071 carries no secret.

**Crates.** `k256` 0.14 with its `arithmetic` feature alone (no ECDSA, no
Schnorr signing), `pbkdf2` 0.13, `ripemd` 0.2, `bech32` 0.12 and
`unicode-normalization` 0.1.26, all pure Rust and published more than
seven days ago. `hmac` becomes a regular dependency. `sha2`, `hmac` and
`ripemd` are built with their `zeroize` feature, new in the digest 0.11
line: hash states, block buffers and MAC outputs wipe themselves on drop.
That covers the PBKDF2 and BIP32 HMACs, which are keyed with the phrase,
the seed and the chain codes. Base58check, in both directions, and the
BIP32 serialization are written here, about seventy lines, tested against
BIP32's published keys; they handle public keys only.

## Limits

- No watch-only view from an `xpub` or a descriptor alone, no multisig,
  no BIP44 or BIP49, no other coins. Each is a later decision.
- An address derived here and compared with the stored descriptor proves
  only that the entry agrees with itself. The check that counts is
  against the hardware wallet's screen. The heads say so.
- The view shows `xpub` and `tpub`. A wallet screen that shows `zpub` has
  the same key under another prefix; the heads say so in a hint.
- An account key lets its holder see every address of the account. It is
  shown on request, not stored unless the user fills it in.
- Wiping is best effort. Scalars and field bytes pass through the stack
  in `k256`'s arithmetic, and the NFKD iterator buffers a few characters
  of the passphrase while it reorders accents. None of that is scrubbed.
  The module's own buffers are all wiped and none is reallocated.
- The derivation takes 2048 rounds of HMAC-SHA512, a few milliseconds.

## Acceptance

- BIP32 test vector 1: the master key, `m/0H` and, from the public key
  alone, `m/0H/1` serialize to the published `xpub` strings.
- BIP39: the published seed for the twelve-word test phrase with the
  passphrase `TREZOR`. Case and spacing of the phrase do not change it.
- A passphrase in composed and decomposed Unicode gives one seed; a
  ligature equals its letters; spaces change the seed.
- BIP84's vectors: fingerprint `73c5da0a`, the account key equal to the
  published `zpub` under the `xpub` prefix, and the first two receive
  addresses.
- BIP86's vectors: the published account `xpub` and the first two receive
  addresses.
- Testnet paths give `tpub`, `tb1q` and `tb1p`.
- Unsupported paths and a phrase with a bad checksum are refused.
- Descriptor comparison: every spelling above matches; another wallet
  mismatches; another script or account is named as such; multisig,
  `zpub`, a missing origin and a bad checksum are unsupported.
- A descriptor whose key is truncated, has one character changed, holds
  no curve point or carries another version, or whose origin is not a
  well-formed path, is unsupported, with or without a valid outer
  checksum. A well-formed key of another wallet still mismatches.
- The derived descriptor passes the BIP380 checksum check.
- The fuzz targets build with the updated lockfile.
- Codex's Android native build passes.
- `ci/check.sh` passes.

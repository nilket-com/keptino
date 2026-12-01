# ADR 0068 — Move the core to the digest 0.11 crates

## Status

Accepted. Prepares ADR 0069, which derives the public view of a Bitcoin
backup with crates on the digest 0.11 line.

## Why

The core uses `sha2` 0.10, `hmac` 0.12 and `hkdf` 0.12, all on the digest
0.10 line. Since `p256` 0.14 (ADR 0050), its `elliptic-curve` brings
`hmac` 0.13 and `hkdf` 0.13 as well, so the workspace builds two copies of
each. ADR 0069 needs `k256` 0.14, `pbkdf2` 0.13 and `ripemd` 0.2, which
are on digest 0.11 too, and it would add a second `sha2`. Moving the core
first keeps ADR 0069's review on the derivation, not on dependency
churn.

## Decision

- `sha2` 0.10.9 becomes 0.11. Version 0.11 has no `compress` feature, but
  still exports the compression function as `sha2::block_api::compress256`,
  which takes plain 64-byte arrays. The wiped single-block hash of ADR 0054
  calls it there, and no longer needs `generic_array`.
- `hmac` 0.12 becomes 0.13 and `hkdf` 0.12 becomes 0.13, the versions
  already in the lockfile. `new_from_slice` now comes from the `KeyInit`
  trait, so the three places that key an HMAC import it.
- The lockfile drops `hmac` 0.12 and `hkdf` 0.12 and changes `sha2` from
  0.10.9 to 0.11.1. It adds no package. The fuzz crate's lockfile changes
  the same way.
- Nothing the heads see changes. Every hash, MAC and key derivation gives
  the same bytes.

Every version was published more than seven days ago.

## Limits

`digest` 0.10 stays in the workspace, through `argon2`'s `blake2` and
through `sha3`. Their next major versions are separate decisions.

## Acceptance

- The single-block hash still equals SHA-256 for every input of 0 to 55
  bytes, and the BIP39 vectors pass.
- The security key tests (PIN protocol, HMAC secret, the simulated
  authenticator) and the S3 signing vectors pass unchanged.
- Every committed fixture still opens on both platforms.
- The fuzz targets build with the updated lockfile.
- Codex's Android native build passes.
- `ci/check.sh` passes.

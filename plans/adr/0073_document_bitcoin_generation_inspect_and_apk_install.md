# ADR 0073 — Document Bitcoin generation, Inspect, and prebuilt APK install

## Status

Accepted. Updates the repository documentation and security review to reflect
`main` through ADR 0072 (`dfdbd19`).

## Why

ADRs 0065 through 0072 shipped the signed `v0.4.0` release, prebuilt signed
Android APK installation (`android/setup.sh --apk`), opt-in 12/24-word BIP39
recovery phrase generation, the `digest 0.11` migration, the pure-Rust `k256`
BIP84/BIP86 public-only derivation module (`sha2`/`hmac`/`ripemd` with
`zeroize`) under `libkeptino/src/bitcoin/`, and Generate + Inspect on both Linux
and Android. `README.md`, `doc/audit-guide.md`, and
`doc/security-review-vs-keepassxc-2026-11-26.md` still state that Keptino does
not generate phrases or derive keys and still reference the pre-ADR 0071
`libkeptino/src/bitcoin.rs` layout.

## Decision

1. Update `README.md` to document `android/setup.sh --apk`, opt-in 12/24-word
   BIP39 generation, public-only BIP84/BIP86 Inspect on Linux and Android,
   receive-address-only clipboard copy, and the `libkeptino/src/bitcoin/`
   module layout.
2. Update `doc/audit-guide.md` through ADR 0072: update repository layout
   paths (`bitcoin/mod.rs`, `bitcoin/derive/mod.rs`, `bitcoin/wordlist.rs`,
   `InspectBackup.kt`), `digest 0.11` / `zeroize` crates, `k256`
   `arithmetic`-only derivation invariants, Android JNI public-only Inspect
   boundaries, and stack/NFKD scrubbing limits.
3. Append a dated `2026-12-01 (post-ADR 0072)` update to
   `doc/security-review-vs-keepassxc-2026-11-26.md` covering ADRs 0065
   through 0072 and refreshing the open-items list.

## Limits

Documentation only; no code, vault format, or dependency changes. Historical
sections of `doc/security-review-vs-keepassxc-2026-11-26.md` stay untouched.

## Acceptance

- `README.md`, `doc/audit-guide.md`, and
  `doc/security-review-vs-keepassxc-2026-11-26.md` accurately reflect the tree
  at ADR 0072 (`dfdbd19`) and follow `STYLE.md` terminology.
- Relative links resolve and `ci/commit_subjects.py` passes.

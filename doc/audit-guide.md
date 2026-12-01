# Keptino Audit Guide

A map for an independent security reviewer inspecting Keptino (as of ADR 0072,
post-`v0.4.0`). For the project's own comparison against KeePassXC and its
self-assessment caveat, see
[security-review-vs-keepassxc-2026-11-26.md](security-review-vs-keepassxc-2026-11-26.md),
and for release signing and verification procedures see
[releasing.md](releasing.md).

## 1. Threat model and trust boundaries

Keptino separates two distinct threat classes:

- **Hostile-input parsing**: untrusted bytes arriving from a cloud bucket, a
  local disk, or a FIDO2 security key before authentication succeeds. The
  shared vault and authenticator parsers in `libkeptino` are pure Rust
  (`#![forbid(unsafe_code)]`) and wired into the nine ADR 0026 fuzz targets;
  platform network/transport stacks and Android's cloud-response JSON parsing
  sit outside `libkeptino` and outside that fuzz suite.
- **Trusted-code / supply-chain exposure**: third-party code running inside
  the vault process with access to decrypted plaintext or network sockets.
  Because the vault process syncs with the user's bucket, Landlock and the
  Linux seccomp deny filter allow outbound sockets. To minimize trusted code
  on the plaintext path, `libkeptino` compiles zero C and zero assembly
  (`lz4-sys` was replaced in ADR 0038/0045; `blake3` builds with `pure` in
  ADR 0039; Reed-Solomon, CTAP2/CBOR, and S3 SigV4 are in-tree). On Android,
  shipped `droid` compiles zero C/asm. On Linux, `aws-lc-sys` (under `rustls`)
  remains the one large C/assembly dependency, reached only on the TLS path.

Out of scope for any user-space vault: a hostile root user or kernel on the
host (e.g., `bpftrace` uprobes or `/proc/<pid>/mem` with `CAP_SYS_PTRACE`),
clipboard history / `wayland-data-control` observers, and plaintext retained
in GUI widget buffers (`iced` / Compose) while a field is revealed or edited.

## 2. Repository layout

| Path | Role | Unsafe / FFI surface |
| --- | --- | --- |
| `libkeptino/` | Shared vault format, crypto, framing, erasure, FIDO2 CTAP2, S3 SigV4, Bitcoin backup checks/generation/derivation (`bitcoin/mod.rs`, `bitcoin/derive/mod.rs`, `bitcoin/wordlist.rs`), health, generator, fuzz targets | `#![forbid(unsafe_code)]`; zero C/asm |
| `linux/` | Wayland desktop head (`iced`), `memfd_secret`, `mlockall`, Landlock, cBPF seccomp, `rustix` USB HID polling, `randomized keypad` (`keypad.rs`), `no_copy.rs`, `systemd-creds`, cloud sync | Thin `libc` syscall wrappers (`security.rs`, `seccomp.rs`, `storage/secret.rs`, `fido.rs` test-only terminal probe) |
| `android/droid/` | Android native JNI core (`LockedPage` keystore, `DERIVATION` mutex, JNI bridge) | JNI bridge + `mlock`/`madvise` in `security.rs` and `bridge.rs` |
| `android/app/` | Android Compose UI, Keystore-wrapped settings, `randomized keypad` (`SecretKeypad.kt`), Bitcoin backups & Inspect (`BitcoinBackup.kt`, `InspectBackup.kt`), USB/NFC FIDO2, R2/B2 sync, lock-on-screen-off | Kotlin/JVM; `android:debuggable="false"` in everyday release builds |

## 3. Shared pre-auth untrusted-input boundaries

The shared vault and authenticator parsers in `libkeptino` are covered by the
nine ADR 0026 fuzz targets (`libkeptino/src/fuzz.rs`). Platform HTTP/TLS
stacks, OS USB/NFC drivers, and Android's cloud-response JSON parsing sit
outside `libkeptino` and are not covered by these targets:

| Boundary | Code | Fuzz target | Key invariants to audit |
| --- | --- | --- | --- |
| Vault file & Reed-Solomon 8+4 repair | `libkeptino/src/erasure.rs`, `libkeptino/src/format.rs` (`decode_shards`) | `shards` | 64 MiB file budget; per-shard BLAKE3 verification before repair; repair never exceeds input length |
| Plaintext envelope & metadata | `libkeptino/src/format.rs` (`Envelope::read`) | `envelope` | Duplicate meta-key rejection; `kdf_m` (`4 MiB..=64 GiB`), `kdf_t` (`1..=64`), `kdf_p` (`1..=16`) bounds; mirror check enforced post-decryption |
| FIDO2 key slot metadata | `libkeptino/src/roaming.rs` (`KeySlot::decode`) | `slot` | Strict version, length, and Base64 validation |
| S3 error-body scan & endpoint validation | `libkeptino/src/s3.rs` | `s3` | Plain string scan for `<Code>NoSuchKey</Code>` (no XML parser); HTTPS enforcement in release builds; no host-prefix bypass |
| FIDO2 CBOR & CTAP2 replies | `libkeptino/src/fido/{cbor,ctap}.rs` | `cbor`, `ctap` | Canonical CBOR round-trip; bounded nesting/lengths; `Ceremony::abort()` wipes `pin_token`/shared secret |
| USB HID & NFC framing | `libkeptino/src/fido/{hid,nfc}.rs` | `hid`, `nfc` | `MAX_PAYLOAD` enforcement; bounded `ResponseAssembler`; channel/sequence checks |

Post-auth parser (reached only after XChaCha20-Poly1305 authentication
succeeds):

| Boundary | Code | Fuzz target | Key invariants to audit |
| --- | --- | --- | --- |
| LZ4 frame & TLV payload | `libkeptino/src/lz4frame.rs`, `libkeptino/src/format.rs` | `payload` | 30 MiB output budget; 100,000 record and 16 MiB field caps; independent vs linked block window enforcement; copy-to-new-`Zeroizing` growth (no `Vec` realloc plaintext residue) |

## 4. Cryptography, key composition, and rekey invariants

- **Pepper derivation** (`libkeptino/src/crypto.rs`): Argon2id `4 GiB, t=4, p=1`
  with fixed salt `digipepper` -> 32-byte pepper, sealed at rest by
  `systemd-creds` (Linux TPM) or Android Keystore/StrongBox (per-use device
  credential or strong biometric).
- **Master key derivation** (`libkeptino/src/crypto.rs`, `derive_master_key_in`):
  - Pre-hash: `pre = SHA3-256(salt ‖ pepper ‖ password)` (the roaming secret
    is not in the pre-hash).
  - KDF: `argon_out = Argon2id(password = pre, salt = salt ‖ pepper, secret K = roaming_secret when present)`
    at the vault's recorded `(kdf_m, kdf_t, kdf_p)`. Defaults: `256 MiB, t=3, p=1`
    for new vaults; `4 GiB, t=1, p=1` is the release fallback when cost fields
    are absent; configurable `64 MiB..=64 GiB`, `t=1..=10`, with `t >= 2` below
    `2 GiB`.
  - Post-hash: `key = SHA3-256(["keptino-roaming-v1" when roaming] ‖ argon_out ‖ pepper ‖ [roaming_secret when roaming] ‖ salt)`
    -> 32-byte master key.
- **Vault envelope & mirror check** (`libkeptino/src/format.rs`,
  `libkeptino/src/vault.rs`): plaintext envelope metadata is duplicated inside
  the XChaCha20-Poly1305 ciphertext; opening fails unless both copies match
  exactly. Saves advance a monotonic `revision` checked against the device's
  trusted last-seen revision floor. S3-compatible sync uses `If-Match` /
  `If-None-Match` preconditions; Backblaze B2 uses a pre-upload check.
- **Password verification before rekey** (ADR 0041–0043, ADR 0061–0062):
  - Linux (`Database::is_master_key`, `persistence::verify_password`,
    `storage/keys.rs`): constant-time check against the open master key before
    Protect, Remove, strength change, or master-password change; double-entry
    fallback for the *current* password only when removing the last lost key
    with no answering key (master-password change also confirms the *new*
    password twice).
  - Android (`KeyContext::rederive`, `KeyContext::prepare`): `rederive` handles
    both protection-strength and master-password changes (`Rekey::Strength`,
    `Rekey::Password`), asks for a fresh FIDO2 assertion on a protected vault,
    reopens the last saved file, and rekeys under a fresh salt while preserving
    key slots and the roaming secret. `KeyContext::prepare` reopens using the
    in-session roaming secret, then runs the requested key-slot ceremony.

- **Bitcoin wallet backups, generation, and Inspect
  (`libkeptino/src/bitcoin/mod.rs`, `libkeptino/src/bitcoin/derive/mod.rs`,
  ADR 0054–0056, ADR 0067–0072)**:
  - `recovery phrase` (`3`), `BIP39 passphrase` (`4`), `Wallet notes` (`5`),
    and `Descriptor` (`11`) are sealed in `SECRET_FIELDS`.
  - `check_phrase` and `generate_phrase` (12 or 24 words: fills 16 or 32 bytes
    of a `Zeroizing<[u8; 32]>` from fail-closed `getrandom::fill`, then
    `phrase_from_entropy` maps them into a separate pre-allocated
    `Zeroizing<String>` so no reallocation occurs) hash entropy with
    `sha256_one_block` (`sha2::block_api::compress256` on `Zeroizing` 64-byte
    block and 8-word state buffers, digest `0.11`, ADR 0068).
  - `bitcoin::derive::public_view` derives BIP84 and BIP86 single-key public
    views with pure-Rust `k256` (`arithmetic` only, no signing), `pbkdf2`,
    `bech32`, `unicode-normalization`, and `sha2`/`hmac`/`ripemd` built with
    `features = ["zeroize"]`. Canonical phrase and NFKD passphrase salt live in
    pre-allocated `Zeroizing<String>` buffers; the BIP39 seed lives in a
    `Zeroizing<[u8; 64]>` until `public_view` returns, while private parent
    scalars and chain codes are dropped level by level and never leave
    `bitcoin/derive`. `compare_descriptor` enforces `check_derivation_path`, 111-char
    Base58Check, `xpub`/`tpub` version bytes, and `k256`
    `AffinePoint::decompress` before comparing, so malformed keys or origins
    return `Unsupported` rather than `Mismatch`. Stack residue in `k256`
    arithmetic and `unicode-normalization`'s small internal reorder buffer are
    not scrubbed.
  - Linux wraps `recovery phrase`, `BIP39 passphrase`, and `Descriptor` inputs
    in `NoCopy` (`ReadOnly` clipboard; `Wallet notes` remains an unwrapped text
    editor). Android reveals bounded phrases from a `CharArray` (wiped on
    disposal) in a non-selectable, accessibility-excluded `TextView`, crosses
    JNI with public-only `BitcoinInspection` data, enforces `fill_bitcoin_field`
    (ID and empty-only) in Rust while keeping `Descriptor` (`11`) out of Kotlin
    `fields`, and dismisses `InspectBackup` and `Details` on `onStop`/lock.
    Both heads allow timed clipboard copy of public receive addresses only
    (copied addresses still pass through the session clipboard, where another
    process can read or replace them).

## 5. Process and memory isolation

- **Linux (`linux/src/security.rs`, `linux/src/seccomp.rs`,
  `linux/src/storage/secret.rs`)**:
  - `mlockall(MCL_CURRENT | MCL_FUTURE)` (refuses to start on failure);
    `CAP_IPC_LOCK` on `/usr/bin/keptino` triggers glibc secure-execution mode.
  - `PR_SET_DUMPABLE = 0`; `memfd_secret` pages unmapped between uses; per-record
    and per-field AEAD sealing; opt-in non-secret list projection
    (`INDEX_LIST_ROWS`) so list/find views open no sealed records.
  - Landlock filesystem sandbox + hand-built cBPF seccomp deny filter
    (`PR_SET_NO_NEW_PRIVS` + `TSYNC`, foreign-arch/x32 `SIGSYS`, ~55 denied
    syscalls `EPERM`, `clone3` `ENOSYS`, namespace `clone` `EPERM`).
- **Android (`android/droid/src/security.rs`, `android/app/`)**:
  - `PR_SET_DUMPABLE = 0`, tracer/injection preflight checks, best-effort
    `LockedPage` + `MADV_DONTDUMP`, `DERIVATION` mutex serializing all Argon2
    arenas, JNI `availMem - threshold` fit check before allocation.
  - `FLAG_SECURE`, backup/transfer disabled, cleartext off, 2-minute idle lock,
    default-on `ACTION_SCREEN_OFF` + `onResume()` keyguard lock, and
    release-signed non-debuggable single-profile installs (`android/install-release.py`).

## 6. Reproducing verification locally

```sh
# Full repository gate (fmt, clippy, workspace tests incl. fuzz smoke & key drill,
# cross-target seccomp compile checks, cargo audit, commit history)
./ci/check.sh

# Coverage-guided libFuzzer on stable Rust (targets: shards envelope payload slot s3 cbor ctap hid nfc)
libkeptino/fuzz/run.sh envelope 60

# Live RustFS + pepper-seed recovery drill (5 disaster cases)
./linux/recovery-drill.sh

# Reproducible Linux .deb check (two clean worktrees, different paths, zero path leaks)
./linux/repro-check.sh HEAD

# Android emulator suite (4 MiB routine fixtures; add --argon2-4gib for 4 GiB UI checks)
python3 android/test-emulator.py --avd keptino-api37 --memory 2048
```

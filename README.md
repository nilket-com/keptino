# Keptino

A password vault by nilket for Linux and Android. Both heads share one Rust
core (`libkeptino/`), one encrypted vault format, and the
[Nautilus design language](doc/design.md).

- **Offline-resistant vaults**: every vault combines the master password, a
  32-byte device-protected pepper, and optional FIDO2 `hmac-secret` security
  keys. Stealing a vault file from a disk or bucket is not enough to guess the
  master password offline.
- **Sealed in memory**: hidden passwords, PINs, and notes stay encrypted under
  per-record and per-field keys while the vault is unlocked on both Linux and
  Android.
- **Minimal attack surface**: no browser extension, auto-type, SSH agent,
  Secret Service interface, passkey store, or plugin system. Network traffic is
  limited to configured sync and provider authentication over one TLS client.

## Screenshots

### Linux

![Linux editor showing the Nautilus layout, Find bar, and masked entry fields](doc/img/sample_entry.png)

### Android screenshots

The four screens below use a sample vault. Select an image to view it at full size.

| Unlock | Vault list |
| --- | --- |
| [<img src="doc/img/android/unlock.png" width="280" alt="Unlock screen with the vault name, master password, and local-only switch">](doc/img/android/unlock.png) | [<img src="doc/img/android/list.png" width="280" alt="Vault list with Find, tag filters, and one entry waiting to be saved">](doc/img/android/list.png) |

| Entry editor | Password generator |
| --- | --- |
| [<img src="doc/img/android/entry.png" width="280" alt="Bank entry with masked secrets and inline copy, reveal, and generate buttons">](doc/img/android/entry.png) | [<img src="doc/img/android/generator.png" width="280" alt="Generator sheet with a masked preview, strength in bits, length slider, and character classes">](doc/img/android/generator.png) |

## Cryptography and vault format

Both heads read and write the same `.keptino` format through `libkeptino`:

- **Key derivation**: Argon2id with SHA-3 pre- and post-hashing, a per-vault
  salt, a 32-byte pepper, and an optional 32-byte roaming secret from enrolled
  security keys.
  - **New vaults** created on Linux or Android default to **Standard**
    (**256 MiB, 3 passes, 1 lane**) and let you pick **Strong** (**1 GiB,
    3 passes**) or **Desktop** (**4 GiB, 1 pass**), or enter a custom cost
    from **64 MiB to 64 GiB** and **1 to 10 passes** (at least 2 passes below
    2 GiB), with device-fit warnings and unlock-time estimates.
  - **Existing vaults** keep their recorded cost on ordinary saves and can
    change cost through a verified **rekey** on either head (preserving
    enrolled security keys and the roaming secret). When a vault records no
    cost, release builds use **4 GiB, 1 pass, 1 lane**.
  - **Pepper derivation** from the recovery seed uses **4 GiB, 4 passes,
    1 lane** (`keptino --derive-pepper` on Linux, native `libkeptino` on
    Android).
- **Encryption and framing**: XChaCha20-Poly1305 with a fresh nonce on
  every save, LZ4 framing in stored blocks with an in-tree reader that also
  opens older compressed vaults, and TLV serialization under shared
  input budgets (64 MiB file, 30 MiB decompressed vault, 100,000 records,
  16 MiB field).
- **Corruption repair**: Reed-Solomon 8+4 erasure coding with per-shard pure-Rust
  BLAKE3 checksums, implemented in-tree (`libkeptino/src/erasure.rs`, zero C or
  assembly in `libkeptino`).
- **Mirror check and rollback floor**: every vault file carries its envelope
  metadata both outside and inside the ciphertext; opening fails unless both
  copies match exactly. Each save advances a monotonic `revision` checked
  against the highest revision already opened on the device.

## Platform protections

### Linux

- **Memory isolation**: whole-process `mlockall`, master and record keys in
  `memfd_secret` (outside the kernel direct map, unmapped between uses), and
  per-record / per-field XChaCha20-Poly1305 sealing in RAM.
- **Process hardening**: `PR_SET_DUMPABLE` disabled, `CAP_IPC_LOCK` on
  `/usr/bin/keptino` (enabling loader secure-execution mode against
  `LD_PRELOAD` and `LD_AUDIT`), refusal to start without memory locking,
  Wayland-only build, and CPU rendering via `tiny-skia`.
- **Sandboxing**: Landlock filesystem sandbox restricting Keptino and its
  helpers to system files, devices, the runtime directory, the font cache, and
  `~/.config/keptino`; hand-built cBPF seccomp deny filter (`TSYNC`,
  `no_new_privs`, killing foreign-arch/x32 calls and denying `ptrace`,
  `process_vm_*`, `bpf`, `io_uring`, `userfaultfd`, mounts, keyrings, and
  namespace creation). Kernels without Landlock or seccomp warn in the journal.
- **Secrets in memory**: passwords, PINs, and notes stay encrypted while hidden;
  copying does not require revealing a field. List views and find popovers use
  a non-secret list projection (`INDEX_LIST_ROWS`) and open no sealed records.
- **Locking and clipboard**: lock button and `Ctrl+L`, 4-minute idle lock,
  automatic lock on sleep or screensaver (`logind` and screensaver D-Bus
  signals), and a conditional, state-independent clipboard wipe that clears
  only what Keptino copied. Selection `Copy` and `Cut` (`Ctrl+C`/`Ctrl+X`)
  inside revealed login passwords, PINs, and notes are routed through the same
  timed clipboard (`timed_copy.rs`, `note_box.rs`; Primary selection is never
  written).
- **Randomized keypad**: on-request pointer-driven `randomized keypad` icon
  beside password, PIN, and recovery fields (unlock, create, password/keys,
  login password/PIN, and Bitcoin `recovery phrase` / `BIP39 passphrase` / word
  picker; `Descriptor` and `Wallet notes` use normal text input), shuffling
  keys with the OS random source and collecting bytes in a wiping buffer
  off the physical keyboard until **Done** hands them to the field.
- **Vault hygiene and local recovery**: configurable password and EFF
  passphrase generator with whole-bit strength readout, offline password health
  report, two-press confirmed deletion (strictly bound to the opened stored
  entry and disabled while edits are unset), and atomic local saves keeping
  three previous generations (`<db>.keptino.1` to `.3`, mode `0600` in `0700`
  directory). If Keptino cannot repair the vault and no bucket copy opens,
  close Keptino and keep a separate copy of the damaged file. In
  `~/.config/keptino/`, copy an earlier generation such as `main.keptino.1`
  to a new temporary file in the same directory. Rename that file over
  `main.keptino`, then unlock it. Keptino still checks its revision.

### Android

See [android/README.md](android/README.md) for full Android setup, builds,
signing, and interoperability tests. Highlights:

- **Keystore-wrapped settings**: pepper and sync credentials are encrypted by
  Android Keystore (StrongBox when present) and gated by device credential or
  strong biometric per use.
- **Sealed native memory**: shared `libkeptino` per-record and per-field
  sealing backed by best-effort `LockedPage`, with masked-by-default generator
  previews wiped on `ON_STOP` and dismissal, and revealed login or note fields
  re-masked on `onStop` (dropping display strings while preserving native
  working edits).
- **Randomized keypad**: opt-in `randomized keypad` bypassing the Android
  `system keyboard` completely (mutable byte buffers into JNI, zero text
  editor / autofill / saved state, `filterTouchesWhenObscured` on dialog
  roots), with one-tap switching back to the `system keyboard` for Unicode or
  accessibility input.
- **Lifecycle and packaging**: `FLAG_SECURE`, backup and transfer excluded,
  cleartext traffic disabled, 2-minute idle lock, lock-on-screen-off enabled by
  default, conditional clipboard clearing (including selection `Copy` and `Cut`
  on revealed `Login`, `Note`, and `Checklist` fields via `EntryClipboard`),
  and release-signed, non-debuggable everyday installs targeting one explicit
  Android user profile (including `./android/setup.sh --apk FILE` to verify
  against a host `release.sha256` outside the checkout or the built-in
  publisher pin, log which pin matched, and install an already-signed release
  APK without Gradle, NDK, or a private key).

## Entry kinds (Logins, Notes, Checklists, and Unknown kinds)

Choosing **New** lets you pick one of four entry kinds (shared across both
heads via `libkeptino::vault::EntryKind`). The first **Set entry** fixes the
entry's kind; a stored entry keeps its kind and cannot be converted to another
(delete the stored entry first to reuse its name for another kind):

- **Login**: username, password, PIN, URL, tags, and masked note.
- **Bitcoin backup**: offline wallet backup (see below).
- **Note**: name, tags, and a long-form body stored in the sealed `NOTE (5)`
  field, masked behind the eye toggle on open (revealed for typing on a new
  note) with timed clipboard copy, and excluded from password **Health**
  checks.
- **Checklist**: name, tags, and unmasked checkable items (for shopping lists,
  packing lists, or to-dos) stored in the sealed `NOTE (5)` field as UTF-8
  `[ ] ` / `[x] ` lines (`libkeptino/src/checklist.rs`), excluded from password
  **Health** checks.
  - **Local ticks until Save**: on a stored checklist, ticking, adding,
    removing, and confirmed **Clear checked** apply directly to the in-memory
    entry and mark the vault unsaved without writing to disk or syncing until
    you press **Save** (*"Save before locking to keep these changes."* —
    locking discards unsaved ticks). Name/tags edits and brand-new checklists
    still use **Set entry**.
  - **5,000-item limit**: `libkeptino::checklist` caps editable checklists at
    5,000 items (`MAX_ITEMS`). A multiline paste that would exceed 5,000 items
    is declined whole so nothing is silently truncated; an existing checklist
    with more than 5,000 items opens read-only showing the first 5,000 items
    while preserving its entire raw body across unrelated saves.
  - **Mixed-version `v0.4.0` behavior**: `v0.4.0` displays a `Note` or
    `Checklist` as a login whose note holds the text (and lists it under empty
    passwords in **Health** if the login password is empty). Any plain
    non-empty line edited on `v0.4.0` reads as an open checklist item. If an
    older build saved login fields (username, URL, password, or PIN) on a
    `Note` or `Checklist`, current builds show non-empty username/URL read-only
    below the body and offer timed copy for old password/PIN without displaying
    them.
- **Read-only unknown kinds**: for entries written by a newer Keptino with an
  unrecognized `KIND`, Keptino displays the name, tags, and kind text
  read-only. In an opened entry, those fields and the two timestamps
  (`CREATED_TS`, `MODIFIED_TS`) are retained in the clear while all remaining
  fields stay sealed in RAM; edits, copies, and replacement are refused,
  confirmed **Delete** stays available, and the original raw TLV record bytes
  are preserved verbatim across unrelated saves.

## Security keys (FIDO2)

A FIDO2 security key with the `hmac-secret` extension (such as a YubiKey 5) can
protect a vault alongside the master password and pepper:

- Open the vault, choose **Password and keys** (Linux) or **Keys** (Android),
  and select **Protect with a security key**. The vault rekeys so every device
  then requires an enrolled key to unlock it.
- Up to four keys can be enrolled. Keep a backup key enrolled: a locked vault
  whose enrolled keys are all lost cannot be opened.
- Removing a key rekeys under a fresh roaming secret and asks for a touch from
  each remaining key.
- **Linux**: pure-Rust CTAP2 over USB HID (`/dev/hidrawN`); systemd udev rules
  grant access to the logged-in user.
- **Android**: USB-C host support on the Keys screen; NFC `IsoDep` is
  implemented and fixture-tested only.

## Bitcoin wallet backups

Keptino can store, validate, generate, and inspect offline single-key Bitcoin
wallet backups without becoming a hot wallet (no transaction signing and no
blockchain network queries):

- **Stored fields**: `recovery phrase` (12, 15, 18, 21, or 24 English BIP39
  words), optional `BIP39 passphrase` (with explicit co-storage confirmation),
  output `Descriptor` (sealed in memory like other secrets), `Fingerprint`
  (8 hex digits), `Derivation path`, `Tags`, and `Wallet notes`.
- **Opt-in recovery phrase generation**: creates 12- or 24-word English BIP39
  phrases from OS randomness (`getrandom`, failing closed on RNG error) and
  the wiped single-block SHA-256 checksum in `libkeptino/src/bitcoin/mod.rs`.
  Both heads display a caveat that this device made the phrase (generate on a
  hardware wallet if you want it to originate there). On an entry that already
  holds a `recovery phrase`, `Descriptor`, or `Fingerprint`, **Generate**
  starts a fresh Bitcoin entry without touching the stored backup (refusing if
  unset edits are pending).
- **Public-only Inspect (BIP84 & BIP86)**: derives the public view of an
  on-screen single-key account (`m/84'/coin'/account'` native SegWit or
  `m/86'/coin'/account'` Taproot, mainnet coin `0` or testnet coin `1`;
  assuming `m/84'/0'/0'` when no path is stored and stating so) from the
  `recovery phrase` and the `BIP39 passphrase` as stored (NFKD-normalized for
  the derivation only) using pure-Rust `k256` (`arithmetic` only, no signing)
  in `libkeptino/src/bitcoin/derive/mod.rs`. Shows source, account, path, the
  first three receive addresses (in 4-character blocks for comparing with your
  hardware wallet's own screen), master fingerprint comparison, and expandable
  **Details** (account `xpub`/`tpub` with `zpub`/`vpub` prefix hint, semantic
  BIP380 descriptor comparison, compressed master public key). **Fill** writes
  only into empty draft fields (`Fingerprint`, `Derivation path`,
  `Descriptor`) and stores nothing until **Set entry**. Derived seeds, private
  scalars, and private chain codes stay inside `libkeptino` in wiping buffers
  and **Inspect** itself returns only public values to the UI and Android JNI
  (revealing or editing a `recovery phrase` or `BIP39 passphrase`, including
  immediately after **Generate**, still passes those bytes through the editor
  or Android JNI `Core.getField`/`Core.setField`, without hardware-wallet
  isolation).
- **Offline validation**: checks BIP39 English words and SHA-256 checksum
  (wiping intermediate buffers in `libkeptino/src/bitcoin/mod.rs`), BIP380
  descriptor checksums, warnings for recognized private-key patterns (`xprv`,
  `tprv`, WIF) inside descriptors, and fingerprint/path shape. A secret's check
  appears only once that secret is revealed, issues are summarized in the
  offline **Health** report without any secret text, and a passing checksum or
  shape check cannot establish wallet ownership or recoverability.
- **Clipboard policy & word picker**: receive addresses in **Inspect** can be
  copied through Keptino's timed clipboard wipe; neither head offers clipboard
  copy for a `recovery phrase`, `BIP39 passphrase`, `Descriptor`, or account
  `xpub`/`tpub` (Linux wraps `recovery phrase`, `BIP39 passphrase`, and
  `Descriptor` to block `Ctrl+C`/`Ctrl+X`; Android renders revealed phrases in
  a non-selectable `TextView`). Both heads offer a BIP39 English word picker
  with a `randomized keypad`.
- **Fixed entry kind and cross-kind protection**: a stored entry keeps its kind
  on both heads and in the core (`libkeptino`). Storing an entry over an
  existing entry of another kind is refused for every pair of kinds (Linux
  names the existing kind; Android reports that the name belongs to another
  entry kind), and stored Bitcoin backups cannot be converted into logins (so a
  stored backup's `recovery phrase` and `BIP39 passphrase` cannot be copied
  from the backup editor). Delete the existing entry first to store another
  kind under the same name. `v0.4.0` still offers conversion; current builds
  read whatever kind `v0.4.0` wrote and keep it.
- **Mixed-version `v0.3.0` warning**: update **every** device that shares a
  vault before storing Bitcoin wallet backups. A device still running `v0.3.0`
  displays a `recovery phrase` in its ordinary Password field with a **Copy**
  button, holds the `Descriptor` unsealed in memory, and drops `kind`,
  `Descriptor`, `Fingerprint`, and `Derivation path` on the new copy if it
  saves under a new name. The original backup stays intact until deleted; the
  new copy opens on current builds as a `Login` where Password holds the
  `recovery phrase` (and can still be copied from that login), PIN holds any
  `BIP39 passphrase`, and Note holds `Wallet notes`. Because stored entries no
  longer convert between kinds, recover the full backup — including the
  dropped `Descriptor`, `Fingerprint`, and `Derivation path`, especially for
  multisig descriptors — from the original entry or an independent backup; if
  you rebuild a new Bitcoin backup from those fields, delete the login copy
  only after saving and verifying the complete replacement.

## Cloud sync

Keptino syncs one Base64-encoded object named `<database name>.keptino` in a
private bucket. S3-compatible providers (`r2`, `gcs`, `aws`, and custom `s3`)
use Keptino's pure-Rust Signature Version 4 code over HTTPS (plaintext HTTP is
refused in release builds) with `If-Match` / `If-None-Match` preconditions so
writes refuse concurrent overwrites from another device. Backblaze B2
(`backblaze`) uses B2's S3-compatible API with the same SigV4 signing on both
Linux and Android, so the application key never leaves the device; B2 answers
`501 NotImplemented` to `If-Match` and `If-None-Match` on `PUT`, so its uploads
stay unconditional after a pre-upload check (ADR 0085).

| Provider | What to provision | Free storage terms |
| --- | --- | --- |
| Cloudflare R2 (`r2`) | Standard bucket in the default jurisdiction and an Object Read & Write token scoped to that bucket. Enter bucket name, account ID, access key ID, and secret access key. [R2 setup](https://developers.cloudflare.com/r2/get-started/s3/) | 10 GB-month/month with free operation allowances. [R2 pricing](https://developers.cloudflare.com/r2/pricing/) |
| Backblaze B2 (`backblaze`) | Read/write application key restricted to the vault bucket, made after May 2020 (the master key cannot use the S3-compatible API). Enter bucket name, the bucket's S3 endpoint (e.g. `s3.us-west-004.backblazeb2.com`), key ID, and application key. Credentials saved for the native B2 API before ADR 0085 are refused on both Linux and Android until re-entered. | First 10 GB free. [B2 pricing](https://www.backblaze.com/cloud-storage/pricing) |
| Google Cloud Storage (`gcs`) | Standard bucket, service account with Storage Object User, and an HMAC key. Enter bucket name, location (e.g. `us-central1`), HMAC access ID, and secret. [HMAC keys](https://cloud.google.com/storage/docs/authentication/hmackeys) | 5 GB-month/month across `us-central1`, `us-east1`, and `us-west1`. [Google Cloud pricing](https://cloud.google.com/storage/pricing) |
| Amazon S3 (`aws`) | General-purpose bucket and an IAM key pair with `s3:GetObject`, `s3:PutObject`, and `s3:ListBucket`. Enter bucket name, AWS region, access key ID, and secret access key. [S3 permissions](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html) | New-customer free plan for up to six months. [S3 pricing](https://aws.amazon.com/s3/pricing/) |
| Custom S3 (`s3`) | Any S3-compatible store (such as RustFS or MinIO) with a trusted `https://` certificate. Enter endpoint URL, bucket, region (`us-east-1` default), and key pair. | Self-hosted |

### Create, unlock, and conflict rules

- **Unlock never creates**: a name absent both locally and in the bucket is
  reported, not created. Use **Create vault** on the locked screen to start a
  new vault. S3-compatible stores use a create-only (`If-None-Match`) upload.
  Backblaze B2 cannot refuse a concurrent create: on Linux do not create the
  same name on two devices at once, and on Android explicit Create requires
  Cloudflare R2 or local-only settings.
- **Revision and rollback checks**: Unlock compares local and remote candidates
  by `revision`, then modification time. A copy whose revision is below the
  highest already opened on the machine is refused (remove
  `~/.config/keptino/<db>.revision` to accept an older copy deliberately).
- **Offline and conflict handling**: if the provider is unreachable, an
  existing local copy opens and saves locally for that session. If another
  device uploaded in between, S3-compatible stores reject the conditional
  upload and Backblaze B2 stops at its pre-upload check; the save stays local
  and prompts you to unlock again first.

### Switching providers on Linux

Save your current vault, verify `~/.config/keptino/<db>.keptino` exists, close
Keptino, and run setup for the new provider (for example, Cloudflare R2):

```sh
./linux/setup.sh --configure-storage r2
```

Unlock the vault and save once to upload it to the new bucket. The previous
bucket's object stays untouched.

## Setup and reproducible builds

### Linux

On Debian or Ubuntu, install a Rust toolchain and run `./linux/setup.sh` as
your normal user. Setup installs missing build dependencies
(`build-essential`, `pkg-config`, `dpkg-dev`, `systemd`, `libcap2-bin`,
`libwayland-dev`, `libxkbcommon-dev`) and `cargo-deb` if needed, builds the
reproducible `.deb` via `./linux/build-deb.sh`, installs it with `CAP_IPC_LOCK`
on `/usr/bin/keptino`, and seals your pepper and provider credentials via
`systemd-creds`. Launch `/usr/bin/keptino` (builds in `target/` do not have
`CAP_IPC_LOCK`).

- **Re-enter Backblaze credentials**: `./linux/setup.sh --reset-backblaze`
  (bucket, S3 endpoint, key ID, application key)
- **Recover an invalid pepper credential**: `./linux/setup.sh --restore-pepper`
  and enter the original pepper seed (also recovers after an
  `Unexpected TPM PCR state of the system` error; if the seed is unavailable,
  keep the encrypted pepper and recover in the boot state in which it was
  sealed).
- **Reproducible release packages**: `./linux/build-deb.sh [--sign KEY] [OUTDIR]`
  pins `SOURCE_DATE_EPOCH`, remaps builder paths, and writes `BUILDINFO` and
  `SHA256SUMS` (with optional SSH signature `SHA256SUMS.sig`). Verify
  reproducibility with `./linux/repro-check.sh [COMMIT]`.

### Android

Back up your release signing key outside the checkout, connect your phone with
USB debugging authorized, and run:

```sh
./android/setup.sh
```

For the first upgrade from a debug installation, pass
`--rotate-from ~/.android/debug.keystore` with the original key once. Use
`--user ID` to target a specific Android user profile. See
[android/README.md](android/README.md) for key creation, rotation, and debug R2
provisioning (`--debug --r2`).

## Verification and security review

- **Audit guide**: [doc/audit-guide.md](doc/audit-guide.md) maps every
  pre-auth pure-Rust parser, key composition invariant, memory/process
  isolation boundary, and local verification command for independent reviewers.
- **Security review and honest assessment**:
  [doc/security-review-vs-keepassxc-2026-11-26.md](doc/security-review-vs-keepassxc-2026-11-26.md)
  compares Keptino against KeePassXC on both design and assurance, with an
  explicit self-assessment caveat and status through ADR 0085.
- **Supply-chain controls**: `Cargo.lock` pins dependencies under a seven-day
  cooldown (`.cargo/config.toml`, Cargo 1.100+). `cargo audit` checks
  advisories against accepted entries in `.cargo/audit.toml`.
- **Fuzzing**: `cargo test` runs deterministic mutation smoke tests over all
  ten `libkeptino` targets (`shards`, `envelope`, `payload`, `slot`,
  `checklist`, `s3`, `cbor`, `ctap`, `hid`, `nfc`); run coverage-guided
  `libFuzzer` on stable Rust with `libkeptino/fuzz/run.sh TARGET [SECONDS]`.
- **Recovery drills**: `cargo test -p keptino drill` rehearses losing a daily
  FIDO2 key and recovering with a backup key; `./linux/recovery-drill.sh`
  rehearses five live RustFS and pepper-seed disaster cases on throwaway
  vaults.

## Deliberate exclusions and known limits

### Deliberate exclusions

Keptino omits browser integration, auto-type, SSH agent, Secret Service,
passkeys, plugins, breach-database lookups, and quick unlock that keeps a
derived key alive across locks. Each widens the IPC or network surface into the
process holding the master key. Copying through the clipboard is the only way a
secret leaves the process.

### Known limits

- **Revealed UI and clipboard buffers**: revealing, editing, or copying a
  secret involves `iced` / Compose and clipboard buffers whose internal
  copies are not guaranteed to be wiped. Clipboard history and
  receiving apps can retain copied secrets.
- **Host-level compromise**: an attacker controlling the running process or
  holding root on the host (for example, `bpftrace` uprobes or
  `wayland-data-control` observers) can read secrets as they are used.
- **Input**: typing secrets exposes them to the OS input stack; the opt-in
  `randomized keypad` avoids the physical keyboard and Android `system
  keyboard` during entry, though host-level pointer or screen capture remains
  out of scope.
- **Assurance**: no independent third-party audit has reviewed Keptino yet.

## Upgrading from DigiSafe

Keptino was previously named DigiSafe.

- **Linux**: the Debian package replaces `digisafe` and keeps the `digisafe`
  command working (update any dock pin to `Keptino`). Run `./linux/setup.sh`
  before opening Keptino: if `~/.config/keptino` does not exist, setup moves
  `~/.config/digisafe` there, renames vaults to `.keptino`, and re-wraps the
  TPM-sealed pepper under its new credential name without writing plaintext to
  disk. If both directories exist, setup leaves `~/.config/digisafe` untouched.
- **Cloud objects**: Keptino reads and writes `<database name>.keptino`. If
  your latest vault is in the cloud as `<database name>.digisafe`, copy it to
  `<database name>.keptino` in your provider's console before unlocking, or
  unlock your migrated local copy and save once to upload under the new name.

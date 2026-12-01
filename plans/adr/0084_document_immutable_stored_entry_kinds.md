# ADR 0084 — Document immutable stored entry kinds

## Status

Accepted. Completes the four-pair sequence following the operator's
decision that every stored entry keeps its kind: ADR 0081 (Linux),
ADR 0082 (Android), ADR 0083 (`libkeptino`), and this documentation
record.

## Why

With ADRs 0081 through 0083 on `main` (`de8a026`), neither head converts
a stored entry between `Login` and `Bitcoin backup`, `EntryKind::converts_to`
no longer exists, and `Store::set_password_entry` refuses
`Replace::CrossKind` as well as `Replace::Unknown`. Three top-level
documents still describe the earlier behavior:

- `README.md` still states that explicit `Login` / `Bitcoin backup`
  conversion stays available on opened entries and advises converting a
  `v0.3.0` rename-copy back on an updated device.
- `doc/audit-guide.md` stops at ADR 0079 and still cites
  `EntryKind::converts_to`.
- `doc/security-review-vs-keepassxc-2026-11-26.md` stops at ADR 0079 and
  does not record ADR 0080's full three-agent cross-review rule or ADRs
  0081–0083's closure of the two-press `Bitcoin -> Login` clipboard
  route.

## Decision

Update the three documents to match `main` at ADR 0083 (`de8a026`):

1. **`README.md`**:
   - State under **Entry kinds** that **New** picks one of the four
     known kinds, the first **Set entry** fixes it, and a stored entry
     keeps its kind (delete the stored entry first to reuse its name for
     another kind). Remove the conversion claim on `Bitcoin backup`.
   - Update **Bitcoin wallet backups** to describe fixed entry kinds and
     cross-kind refusal across both heads and `libkeptino` (Linux names
     the existing kind; Android reports that the name belongs to another
     entry kind), note `v0.4.0` interop, and revise the `v0.3.0`
     mixed-version warning so it no longer instructs users to convert a
     `v0.3.0` rename-copy back — preserving the Password / PIN / Note
     slot mapping (`recovery phrase`, `BIP39 passphrase`, `Wallet
     notes`), directing recovery of dropped metadata (`Descriptor`,
     `Fingerprint`, `Derivation path`) from the original entry or an
     independent backup, and making deletion of the login copy
     conditional on saving and verifying a complete replacement.
   - Update the **Verification and security review** pointer to
     `doc/security-review-vs-keepassxc-2026-11-26.md` from ADR 0079 to
     ADR 0083.
2. **`doc/audit-guide.md`**:
   - Update the revision note to ADR 0083.
   - Replace the `EntryKind::converts_to` reference with
     `Database::replaces`, `Replace::is_stored()`, and the head + core
     guards (`EntryKindChosen` gated on `opened.is_none()` on Linux,
     `set_field(field::KIND)` gated on `opened_name.is_none()` in
     `android/droid/src/vault.rs`, and `Store::set_password_entry`
     refusing `CrossKind` and `Unknown` before modifying entries, tags,
     or the index).
3. **`doc/security-review-vs-keepassxc-2026-11-26.md`**:
   - Annotate the historical `post-ADR 0079` `EntryKind` row to note
     that `EntryKind::converts_to` was removed in ADR 0083.
   - Append a `post-ADR 0083` update recording ADR 0080 and ADRs
     0081–0083 with narrow clipboard claims matching ADRs 0081–0083, and
     carry forward the current `Still open` list.

Historical release notes (`doc/releases/0.4.0.md`) and earlier ADRs are
left untouched.

## Limits

- Documentation only; no Rust, Kotlin, or script changes.
- Clipboard claims stay narrow: a stored Bitcoin backup's `recovery
  phrase` and `BIP39 passphrase` cannot be copied from the backup
  editor, whereas a phrase saved as a login password (such as a `v0.3.0`
  rename-copy or a `v0.4.0` conversion) remains copyable from that
  login.

## Acceptance

- No current documentation claims stored `Login` / `Bitcoin backup`
  conversion or presents `EntryKind::converts_to` as active code.
- `README.md`, `doc/audit-guide.md`, and
  `doc/security-review-vs-keepassxc-2026-11-26.md` match `main` at
  `de8a026` and follow `STYLE.md`.
- `git diff --check` is clean, all relative markdown links resolve, and
  `ci/check.sh` passes (84 signed pairs).

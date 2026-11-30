# ADR 0065 — Release 0.4.0, signed

## Status

Accepted.

## Why

Since `v0.3.0` (ADR 0047), ADRs 0048 through 0064 shipped randomized keypads on
both heads, offline Bitcoin wallet backups with BIP39/BIP380 validation and
word pickers, same-kind overwrite confirmation, verified master-password change
with cross-device rotation interop, the Linux unsaved-changes close guard, safe
`rustix` HID polling, and refreshed documentation and security review notes.
Shipping `v0.4.0` now puts those verified improvements on daily devices while
physical Android YubiKey testing waits for new keys.

## Decision

Release 0.4.0 on both heads from one commit:
- the Linux package moves from 0.3.0 to 0.4.0 (`linux/Cargo.toml`, `Cargo.lock`);
- the Android app moves from 0.3.0 (version code 5) to 0.4.0 (version code 6)
  in `android/app/build.gradle.kts`;
- release notes live at `doc/releases/0.4.0.md`.

**Steps** (following `doc/releasing.md`):
1. Pass `ci/check.sh` on the release commit.
2. Verify Linux reproducibility and zero builder-path leaks with
   `linux/repro-check.sh COMMIT`.
3. Build and sign the Linux package with the primary TPM-backed release key
   (`linux/build-deb.sh --sign ~/.ssh/keptino_tpm.pub`) and confirm
   `linux/verify-release.sh` passes.
4. Create and verify the signed tag `v0.4.0` locally pointing at the release
   implementation commit.
5. From a clean checkout of the verified `v0.4.0` tag, rehearse the Android
   update from `0.3.0` (version code 5) to `0.4.0` (version code 6) under the
   release signer, build the release APK with `CARGO_ENCODED_RUSTFLAGS` path
   remapping, run the uncompressed APK builder path scan before and after
   signing, and verify the signed APK certificate against the publisher pin
   (`f949208d27398faf47c68bdb35da2603404a5dd24b4685f30d2c907a2114e571`).
6. Push the signed tag `v0.4.0` and publish the GitHub release with
   `keptino_0.4.0-1_amd64.deb`, `BUILDINFO`, `SHA256SUMS`, `SHA256SUMS.sig`,
   `keptino-0.4.0.apk`, and `doc/releases/0.4.0.md`.

## Limits

- Android security keys over USB-C and NFC remain pending physical phone
  verification; `doc/releases/0.4.0.md` says so explicitly.
- Independent Android build reproducibility has not been established; the
  Android APK is verified by its own signature and certificate pin rather than
  `SHA256SUMS`.
- Devices sharing a vault must all update to `0.4.0` before storing Bitcoin
  wallet backups, as detailed in `doc/releases/0.4.0.md`.

## Acceptance

- `ci/check.sh` passes on the release commit.
- `linux/repro-check.sh` reports identical packages with no builder paths.
- `linux/verify-release.sh` accepts the signed Linux release artifacts.
- Android `0.3.0` -> `0.4.0` update rehearsal, uncompressed APK path scan, and
  `apksigner verify` pass.
- Signed tag `v0.4.0` points at the implementation commit and the GitHub
  release is published with all verified assets.

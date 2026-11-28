# ADR 0047 — Release 0.3.0, signed

## Status

Accepted.

## Why

Keptino has never had a tagged release. ADR 0031 made the Linux package
reproducible and able to carry a signed `SHA256SUMS`, but no key users
can check against has been published. Without one a download can only be
trusted as far as the channel it came through. The independent review the
security assessment asks for also needs a fixed release to review.

## Decision

Release 0.3.0 on both heads from one commit:
- the Linux package moves from 0.2.2 to 0.3.0;
- the Android app moves from 0.2.1 (version code 4) to 0.3.0 (version
  code 5).

**Two signers.** `allowed_signers` at the root lists two keys under the
principal `keptino-release`, limited to the namespace `keptino-release`.
The operator holds both:
- The primary is an ECDSA P-256 key in the release host's TPM through
  `ssh-tpm-agent`, behind a PIN asked on every use. It cannot be copied
  off the host, and no process there can sign without the PIN.
- The backup is an ed25519 key made on another machine and kept offline
  under a passphrase. It is used only if the primary is lost, when a
  later decision drops the lost key from the list.

The private halves never enter the checkout.

**Verification.** `linux/verify-release.sh DIR` checks `SHA256SUMS.sig`
against `allowed_signers` with `ssh-keygen -Y verify`, then every file
with `sha256sum --strict --check`. `linux/build-deb.sh --sign KEY` runs it
right after signing, so a release signed by an unlisted key fails at the
build. `linux/verify-release-test.sh` runs in `ci/check.sh` with
throwaway keys. A release signed by either listed key verifies, and each
of these is refused:
- an unlisted key;
- another namespace;
- a changed file;
- a checksum list changed after signing;
- a malformed line.

**A path in the package.** `linux/build-deb.sh` also remaps rustup's
`rust-src` directory to the `/rustc/<commit>` path the precompiled
standard library already uses. Generic standard library code compiled
into Keptino's crates named its source there, inside the builder's home.
The first check of the release commit found it, after `rust-src` was
installed on the build host. With the remap, a build with or without
`rust-src` gives the same bytes, under any home.

**Steps.** Run `linux/repro-check.sh` on the release commit. Build with
`linux/build-deb.sh --sign` using the primary. Tag the commit `v0.3.0`
with a signed tag. Publish the package, `BUILDINFO`, `SHA256SUMS`,
`SHA256SUMS.sig` and the notes, `doc/releases/0.3.0.md`.

On Android, Codex rehearses the update from 0.2.1 to 0.3.0 under the same
release signer (ADR 0027) on a disposable install, and opens fixtures from
both heads.

## Limits

- Android security keys over USB and NFC are not yet verified on a
  physical phone, and the notes say so.
- The Android APK is verified by its own signature on install, not by
  `SHA256SUMS`.
- A host compromised while the operator types the PIN can still sign once.
  The backup key cannot help with that, only with loss.

## Acceptance

- `allowed_signers` holds the operator's two public keys.
- `ci/check.sh` passes, including `verify-release-test.sh`.
- `linux/repro-check.sh` reports identical packages for the release
  commit.
- `linux/verify-release.sh` accepts the published release.
- Codex's update rehearsal and cross-head fixture checks pass.
- The tag `v0.3.0` is signed and points at the implementation commit.

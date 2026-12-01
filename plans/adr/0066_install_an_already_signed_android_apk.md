# ADR 0066 — Install an already signed Android APK

## Status

Accepted.

## Why

An APK signed for release can be installed again without the private key.
The Android setup script currently rebuilds and asks for that key on each
install.

## Decision

Add `android/setup.sh --apk FILE` for an existing release APK. Accept the
same device and Android user selection as the source build. Verify a
private temporary copy against the host's configured certificate pin, or
the published Keptino certificate pin on a host without a configured pin.
Check the package, release manifest, version code, and signing lineage.
Refuse a downgrade or an update from an unrelated signer. Install the
verified bytes in place and compare them with the installed base APK.

## Limits

The operator supplies a local APK. Building, signing and the one-time
migration from a debug key remain separate setup modes.

## Acceptance

Install the published 0.3.0 APK on a disposable emulator and update it
with the signed 0.4.0 APK using only ADB, the Android build tools, Java,
and Python. Exercise an invalid signer and a downgrade. No signing key,
Gradle, Android platform, or NDK is needed for this mode.

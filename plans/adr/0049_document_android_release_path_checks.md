# ADR 0049 — Document Android release path checks

## Status

Accepted.

## Why

The first Android 0.3.0 build embedded the builder's home directory in
both copies of libdroid.so. Rust panic locations carried Cargo registry
paths into the packaged libraries. We remapped the paths and scanned the
APK before signing. ADR 0048 recorded the Linux procedure. Future Android
releases need the procedure that produced the checked APK.

## Decision

Add the Rust path remappings and Gradle native rebuild command to
`doc/releasing.md`. Check the unpacked APK members for builder paths before
signing and again on the exact signed file kept for distribution. Record
that file's digest separately from its signing certificate fingerprint.

## Limits

Documentation only. An APK path scan checks for the named prefixes. The
Android release has no independent two-build reproducibility result.

## Acceptance

Use the documented commands on the release build. The scan must accept the
remapped APK with both native ABIs present and refuse a compressed member
containing a builder path. Verify the retained signed 0.3.0 APK and compare
its digest with the one recorded for the Samsung. Run the repository gate.

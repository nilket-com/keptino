# ADR 0045 — Drop the lz4 test dependency

## Status

Accepted.

## Why

ADR 0038 replaced the C LZ4 library with an in-tree frame codec. It kept
`lz4` as a dev-dependency so the tests could cross-check the new reader
against the C library, and named this decision as the way to drop it.
While `lz4` stays, every `cargo test` still compiles liblz4's C through
`lz4-sys`, and the lockfile still carries it.

## Decision

`libkeptino/testdata/lz4/` holds nine frames the C library wrote: liblz4
1.10.0 through the `lz4` crate 1.28.1, generated once before the
dependency was removed. The bytes each holds are produced in the test by
two small generators: text-like bytes, and incompressible noise. Between
them the frames cover:
- linked frames of two and three blocks whose later blocks copy from
  earlier ones (a test shows they fail when read as independent);
- independent blocks;
- compressed blocks and a stored block;
- 64 KiB, 256 KiB and 4 MiB block maximums;
- block and content checksums on and off, the content size, the empty
  frame and a one-byte frame;
- compression levels 0, 1, 9 and 12.

The damage, truncation, budget and trailing-byte tests run on these
frames. A new test pins the writer's output byte for byte to the format
ADR 0038 chose: stored, independent 64 KiB blocks without checksums.
`lz4` and `lz4-sys` leave `libkeptino`'s dev-dependencies and
`Cargo.lock`. No crate in the workspace compiles C for LZ4 any more,
including in tests.

## Limits

The reader is now checked against fixed frames, not against whatever the
C library would write today. Those frames are what earlier Keptino
builds wrote, which is what the reader must open. The committed fixtures
under `android/droid/tests/fixtures`, which the old writer compressed,
still open in the existing tests. The 1 MiB block maximum is not among
the vectors, but the reader handles it through the same path as the
other three.

## Acceptance

- Every vector decodes to its bytes.
- The multi-block linked vectors fail when read as independent.
- The writer test holds.
- Every committed fixture opens.
- `cargo tree --workspace -e all` shows no `lz4`.
- `ci/check.sh` passes.

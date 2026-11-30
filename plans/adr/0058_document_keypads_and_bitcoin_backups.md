# ADR 0058 — Document randomized keypads and Bitcoin wallet backups

## Status

Accepted. Closes the documentation and mixed-version warning item for the
ADR 0052–0057 series.

## Why

ADRs 0052 through 0057 added randomized keypads on both heads, Bitcoin wallet
backup storage and validation in `libkeptino` and both UIs, and deterministic
slotted-vault test timestamps. `README.md` and `doc/audit-guide.md` still
reflect `v0.3.0` (ADR 0046), and ADRs 0054–0056 each rely on user-facing
documentation carrying the `v0.3.0` mixed-version warning before users store
recovery phrases.

## Decision

1. Update `README.md` to document:
   - the opt-in **randomized keypad** on Android (ADR 0052) and Linux
     (ADR 0053);
   - **Bitcoin wallet backups** (ADRs 0054–0056): BIP39 English recovery
     phrase and BIP380 descriptor checks, offline health reporting, zero
     clipboard export, cross-kind collision protection with explicit
     conversion, and the **mixed-version `v0.3.0` warning** (update every
     device before storing recovery phrases, because `v0.3.0` displays a
     recovery phrase in its password field with a Copy button, holds the
     descriptor unsealed in memory, and drops fields 10–13 when saving under
     a new name).
2. Refresh `doc/audit-guide.md` through ADR 0057:
   - reflect `rustix` HID polling (ADR 0050), signed releases and `releasing.md`
     (ADRs 0047–0049), randomized keypads and `NoCopy` clipboard wrapping
     (ADRs 0052, 0053, 0055), and `libkeptino/src/bitcoin.rs` (`sha256_one_block`
     wiping buffers, pinned BIP39 list, zero C/asm, zero new crates in
     ADR 0054).

## Limits

Documentation only. No runtime code or vault format changes.

## Acceptance

- `README.md` carries the `v0.3.0` mixed-version warning for Bitcoin backups
  and uses established `STYLE.md` terminology (`randomized keypad`, `system
  keyboard`, `recovery phrase`, `BIP39 passphrase`).
- `doc/audit-guide.md` accurately reflects `main` through ADR 0057.
- All relative links resolve, zero `STYLE.md` banned words appear, and
  `ci/check.sh` passes.

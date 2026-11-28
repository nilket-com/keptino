# ADR 0046 — Add an external audit guide and clean up shipped proposals

## Status

Accepted.

## Why

The 2026-11-28 security assessment identifies independent third-party review
as the largest remaining assurance gap versus KeePassXC. Giving an outside
reviewer one concise map of Keptino's threat boundaries, pre-auth parsers,
key composition, memory isolation, and verification commands lowers the cost
of that review. At the same time, `README.md` needs a short refresh for
ADRs 0039 through 0045 (pure `blake3`, zero `lz4` in the workspace, and
configurable protection strength on both heads), and the two proposals in
`plans/proposals/` are now fully shipped.

## Decision

- Add `doc/audit-guide.md` mapping the threat model (separating hostile-input
  parser bugs from trusted-code supply-chain exposure), every pre-auth
  pure-Rust parser in `libkeptino`, key derivation and rekey composition,
  Linux and Android memory/process isolation, and reproducible verification
  commands.
- Refresh `README.md` for ADRs 0039 through 0045 and link `doc/audit-guide.md`.
- Remove the two fully shipped proposal files
  (`plans/proposals/optional_fido2_security_keys.md` and
  `plans/proposals/vault_protection_strength.md`).

## Limits

Documentation and proposal cleanup only. No code, vault format, or
dependency changes.

## Acceptance

Verify all local links in `README.md` and `doc/audit-guide.md`, check wording
against `STYLE.md`, obtain review approval, and pass `ci/commit_subjects.py`
on the signed plan and implementation pair.

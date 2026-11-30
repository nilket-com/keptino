# ADR 0064 — Refresh security review through ADR 0063 and tighten doc precision

## Status

Accepted.

## Why

The security review (`doc/security-review-vs-keepassxc-2026-11-26.md`) was last
updated at ADR 0034 (`ADR 0035`). Since then, ADRs 0037 through 0063 shipped
pure-Rust `lz4frame` and `blake3`, verified password checks before rekey,
configurable protection strength, the external audit guide, the signed `v0.3.0`
release, safe `rustix` HID polling, randomized keypads and offline Bitcoin
wallet backups on both heads, same-kind overwrite confirmation, verified
master-password change, and the Linux unsaved-changes close warning.

Separately, four wording precision points from the ADR 0058 review of
`README.md` and `doc/audit-guide.md` remained to be folded in before `v0.4.0`:
clarifying which Linux Bitcoin fields have a `randomized keypad` and `NoCopy`
wrapper, describing Android's revealed `CharArray` lifecycle accurately,
stating that descriptor private-key checks warn on recognized patterns and
cannot establish wallet ownership or recoverability, and noting that converting
a `v0.3.0`-saved copy cannot restore dropped Bitcoin metadata.

## Decision

1. Append a dated `2026-11-30 (post-ADR 0063)` status section to
   `doc/security-review-vs-keepassxc-2026-11-26.md` summarizing ADRs 0037
   through 0063 and updating the remaining open items (retiring the shipped
   signed-release item).
2. Apply the four precision fixes in `README.md` and `doc/audit-guide.md`, and
   note ADRs 0061–0062 in `doc/audit-guide.md`'s rekey verification section.

## Limits

Documentation only; no code, vault format, or dependency changes. Historical
sections of `doc/security-review-vs-keepassxc-2026-11-26.md` stay untouched so
the timeline remains intact.

## Acceptance

- `doc/security-review-vs-keepassxc-2026-11-26.md` accurately reflects the tree
  through ADR 0063 (`1fb19c5`) and updates the open-items list.
- `README.md` and `doc/audit-guide.md` incorporate all four precision fixes
  while following `STYLE.md` terminology.
- Relative links in the modified documents resolve and `ci/commit_subjects.py`
  passes.

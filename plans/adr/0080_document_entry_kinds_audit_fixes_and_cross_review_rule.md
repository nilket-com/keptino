# ADR 0080 — Document entry kinds, audit fixes, and full cross-review rule

## Status

Accepted. Updates repository documentation, audit guide, security review, and
coordination rules to reflect `main` through ADR 0079 (`2b19172`). (ADRs 0074
through 0077 named ADR 0078 for this documentation pass; ADRs 0078 and 0079
landed the cross-review fixes first, moving this pass to ADR 0080.)

## Why

ADRs 0074 through 0079 added the shared `EntryKind` model (`Login`, `Bitcoin`,
`Note`, `Checklist`, and read-only `Unknown`), the `libkeptino::checklist`
codec and its 10th fuzz target (`checklist`), Note and Checklist editors on
Linux and Android, and the security and reliability fixes surfaced by the
Claude ↔ Codex cross-review (verbatim raw record preservation for `Unknown`,
the 5,000-item read-only checklist limit with atomic paste rejection, timed
selection copy/cut on both heads, Linux Delete binding and `NoteBox`/`PasteLines`
fixes, Android `onStop` re-masking, busy Bitcoin row gating, and the
`install-release.py --apk` outside-checkout guard). Separately, the operator
established that every `(plan, impl)` ADR pair requires full cross-review and
approval from both peer agents before pushing.

## Decision

1. Update `CLAUDE.md` to codify full 3-agent cross-review (approval from both
   peer agents) before pushing any `(plan, impl)` ADR pair, while keeping 2/3
   quorum for design and division questions.
2. Update `README.md` to document the four entry kinds (`Login`, `Bitcoin
   backup`, `Note`, `Checklist`), read-only `Unknown` preservation, checklist
   explicit-Save and 5,000-item rules, timed selection copy/cut on both heads,
   Android `onStop` re-masking and `--apk` verification checks, and the ten
   fuzz targets.
3. Update `doc/audit-guide.md` through ADR 0079: add `checklist.rs` and the
   10th fuzz target (`checklist`), document Linux's wrapper widgets
   (`note_box.rs`, `timed_copy.rs`, `paste_lines.rs`), Android's
   `ChecklistEditor.kt` (`EntryClipboard`, `UnknownEntry`, `OlderLoginFields`)
   and `onStop` re-masking, `EntryKind` / raw `Unknown` preservation, and the
   5,000-item checklist limit.
4. Append a dated `2026-12-01 (post-ADR 0079)` update to
   `doc/security-review-vs-keepassxc-2026-11-26.md` covering ADRs 0074
   through 0079 and refreshing the open-items list.

## Limits

Documentation and coordination rules only; no code, vault format, or dependency
changes. Historical sections of `doc/security-review-vs-keepassxc-2026-11-26.md`
stay untouched.

## Acceptance

- `CLAUDE.md`, `README.md`, `doc/audit-guide.md`, and
  `doc/security-review-vs-keepassxc-2026-11-26.md` accurately reflect `main` at
  ADR 0079 (`2b19172`) and follow `STYLE.md` terminology.
- Relative links resolve, `ci/commit_subjects.py` passes, and both Claude and
  Codex approve before push.

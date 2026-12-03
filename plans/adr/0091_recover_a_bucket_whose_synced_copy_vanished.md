# ADR 0091 — Recover a bucket whose synced copy vanished

## Status

Accepted. On 2026-12-03 the operator could not write the vault `main` to
Backblaze B2 "no matter what i try". The bucket held no object for
`main`, and no earlier object version either, although this device had
verified a copy there at 16:08 UTC. How the copy was removed is unknown.
Codex and Gemini found that none of their runs touched that bucket.
Claude unblocked the operator by hand, setting the bucket's line in
`main.verified` to `absent`. Codex found the same dead end on Android.

One pair for the core and both heads, as in ADR 0085, agreed by Claude
and Codex on 2026-12-03 under the operator's "work with codex and gemini
on next steps". Claude owns the core and Linux. Codex owns Android and its
bridge.

## Why

ADR 0087 holds a bucket as `Conflict` when it held a copy verified here
and now holds nothing: `classify` at unlock and `before_upload` at save
(`libkeptino/src/sync.rs`). Neither head can leave that state.
- Linux shows `Conflict(None)` as "Holds an object that is not a vault",
  which is false, and offers no action: Open and Replace need a copy.
- Android shows "Conflict · choose a copy" after unlock, and "Conflict ·
  remote copy changed" after a save or a switch-on. Its Open and Replace
  need a remote copy too.
- Switching the bucket off and on keeps the verified line, so no save
  writes there again.

Holding is right. An emptied bucket can mean someone removed the copy on
purpose, so nothing should upload there by itself. The operator needs to
see what happened and choose.

## Decision

**A state of its own.** `sync::State::Missing`: the bucket held a copy
verified here and now holds no object for this vault. `classify` gives it
at unlock and `before_upload` at save, for `Verified::Object(_)` with
`Found::Absent`. The local copy opens as before. `Missing` blocks no
unlock and writes nothing.

**What the heads show.**
- Linux, in the storage panel: "No copy of this vault now. One was synced
  here." In a save report: "Backblaze B2 no longer holds this vault."
- Android: the same state and words in the bucket list.
- A head names the revision last synced there ("Revision 13 was synced
  here.") only when it holds a copy with the digest last verified there.
  A record with only a digest still offers the action, without a revision
  (Codex).
- `Conflict(None)` keeps "Holds an object that is not a vault", for an
  object that does not read as a vault.

**The action.** Both heads offer "Upload this device's copy" for a
`Missing` bucket: Linux on the panel row, Android in the bucket list. It
needs the vault unlocked and the bucket switched on. It:
1. fetches the bucket again;
2. if the bucket still holds nothing, uploads this device's copy as a save
   would over a bucket verified empty, `before_upload` with
   `Verified::Absent`: `If-None-Match: *` where the store supports it. On
   Backblaze B2 the upload is unconditional (ADR 0085). If another device
   writes after the absence check, this upload can overwrite its copy: the
   later upload wins, as ADRs 0018 and 0085 accept;
3. records the digest written as what was last verified there, only once
   the upload succeeds. A failed upload records nothing and keeps the
   digest verified before, so the bucket stays `Missing` with the error
   shown. On a store with conditional writes, a failed precondition means
   another writer won: it counts as a failed upload, and the head fetches
   again and shows that object by the usual rules;
4. if the fresh fetch finds an object, writes nothing and shows the bucket
   by the usual rules: Synced, Conflict or Other vault.

The action is never automatic. Unlock, save, switching the bucket off
and on, and Android's Retry leave a `Missing` bucket as it is.

**Unchanged.** The `.verified` file and its values, credentials, the
requests a save already makes, `Conflict`, `OtherVault` and the rollback
floor. No new network, IPC or plugin surface.

## Verification

- Core: tests for `Missing` at unlock and at save, replacing
  `a_vanished_object_is_a_conflict`. `Verified::Absent` or `Never` with an
  empty bucket still gives `IfAbsent`.
- Linux: GUI tests for the panel words, the save report and the action.
  The RustFS check deletes the vault object after a sync. It then checks
  four things:
  - unlock, save and switching off and on leave the bucket `Missing`
    and upload nothing;
  - the action uploads, and the bucket reads `Synced`;
  - an object put back before the action is kept;
  - a fetch that fails once the bucket reads `Missing` leaves it
    `Missing`, with the digest verified before.
- Android (Codex): the same cases on the emulator against loopback
  RustFS. Reopening, saving and toggling never recreate the copy. The
  action checks the bucket again. A reappearing object is kept.
- Both heads: unit tests with a memory bucket cover two failures that
  RustFS cannot stage without a hook in the app:
  - an upload that fails after the bucket was found empty;
  - a conditional upload that loses to another writer.
  Neither records the digest. The other writer's bytes stay, and the
  head fetches again and shows them.

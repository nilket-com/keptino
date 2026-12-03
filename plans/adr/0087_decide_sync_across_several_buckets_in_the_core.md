# ADR 0087 — Decide sync across several buckets in the core

## Status

Accepted. The operator asked for "a panel for toggling sync on/off for
each so i can choose what syncs" and answered the joint proposal
(`plans/proposals/storage_switching.md`) with "lets do this!", taking its
recommended scope. This record is its first pair: the shared rules, with
no change yet to either head. ADR 0088 moves the Linux head onto them,
Codex's Android pair follows, then Gemini's documentation.

## Why

Each head decides today, in its own code, which copy to open and whether
an upload may go ahead, for one local copy and one bucket. With several
buckets switched on at once, those decisions grow:
- which copy to open;
- which buckets are behind;
- which changed elsewhere;
- when two changes fork.
Written twice, Linux and Android would drift apart on the cases that lose
data. `libkeptino::policy` already holds the pure rules the heads share.
This adds the multi-bucket ones beside them.

## Decision

**A pure module, `libkeptino::sync`.** It reads values and returns
decisions. It does no I/O, holds no keys and persists nothing. Each head
fetches the buckets, decrypts, records state and shows messages. Android
reaches it over JNI.

**What the heads tell it.** Everything goes in by value, so a head can
fetch each object, summarize it and drop it. It then fetches again only
the copy it opens, and checks that the digest is unchanged before
decrypting.
- `Summary` of one copy: its `Digest` (BLAKE3 of the exact stored bytes),
  salt, plaintext revision and modification time. `Summary::of(bytes,
  envelope)` builds one.
- `Verified`, per bucket, recorded by the head: what this device last
  verified the bucket held for this vault.
  - `Unrecorded`: no record. The bucket was the device's one provider
    before this decision.
  - `Never`: switched on and not yet verified.
  - `Absent`: held no object.
  - `Object(Digest)`: held exactly these bytes.
- `Found`, per bucket, from this fetch: `Absent`, `Object(Summary)` or
  `Unreachable`.
- The local file's `Summary`, if there is one.
- `History`: the predecessor named by a password change not yet uploaded,
  and the revision floor.

**What it answers.**
- `decide(local, history, buckets) -> Decision` at unlock. It returns one
  of:
  - `Open(order)`: open the first copy in the order. If it fails to open,
    try the next, and pause every upload as `Caution::OtherCopyFailed`
    does today;
  - `Fork(sides)`: open none, and the operator picks;
  - `Rollback(copies)`: every copy found is under the floor. Open none; the
    head names the floor and how to accept an older copy, as today;
  - `Nothing`: there is no copy anywhere.
  It also gives, per bucket:
  - a `State`: `Synced`, `Behind`, `Pending`, `Conflict` or `OtherVault`;
  - the record to keep once the first copy in the order has opened and
    passed the floor. After a fallback or a fork the head records nothing.
- `before_upload(verified, found, predecessor) -> Write` at save, for each
  switched-on bucket. It returns one of:
  - `IfAbsent`;
  - `IfMatches(digest)`: the head uses the ETag from that fetch where the
    store supports one; Backblaze uploads unconditionally (ADR 0085);
  - `Hold(State)`: no write.
After a write succeeds, the head records `Object(digest of what it wrote)`
for that bucket.

**The fact the rules rest on.** Before uploading, every writer fetches the
bucket and compares it with what it last verified there. So whoever
changed a bucket that held this device's latest copy had that copy, and
the change descends from it. Revisions count saves; they do not record
lineage. A change to a bucket that was behind, or two buckets changed to
different copies, may not hold this device's edits.

**The rules for `decide`.**
1. The reference salt is the local copy's. A bucket copy with another
   salt is `OtherVault` and is never a candidate. The exception is while
   a password change waits to be uploaded. Then a copy from before it is
   this vault under its old salt, and is `Behind`: the predecessor the
   change names, or the copy this device last verified in that bucket,
   which covers a bucket that missed saves before the change. Without a
   local copy, candidates with different salts are a `Fork` whose sides
   are every candidate, changed or not, so each vault stays reachable.
2. A copy under the floor, the local file included, is never a
   candidate: never first, never a fallback. When no candidate is left,
   the answer is `Rollback`.
3. A bucket is unchanged when it holds what its record says, or the local
   copy. `Unreachable` is `Pending`. An object that vanished from a
   recorded bucket is `Conflict`.
4. `Never` with an object other than the local copy is `Conflict`.
   Switching a bucket on never makes it win.
5. A changed bucket whose copy is at or below the floor is `Conflict`. A
   writer that had any copy seen here saves a higher revision.
6. A changed bucket that held the local copy before descends from it and
   may open. A changed bucket that held anything else was behind: its
   change is concurrent with the local copy, a `Fork`. That includes a
   local copy with edits not yet verified anywhere.
7. Two changed buckets holding different copies are a `Fork`. Copies with
   the same digest count once.
8. Otherwise:
   - with one changed copy, open it first;
   - with none, open the local copy, or without one the newest unchanged
     bucket copy;
   - buckets holding the opened copy are `Synced`, the others `Behind`, and
     the next save catches them up;
   - with no local copy and no bucket object, `Nothing`.
9. `Unrecorded` keeps today's single-bucket behavior:
   - an object equal to the local copy is `Synced`;
   - an older one, under the floor, is `Behind` and written over at the
     next save, as now;
   - the same revision with other bytes is `Conflict`;
   - otherwise it is ordered against the local copy by the
     `policy::prefer_local` rule, and never forks.
   After the first successful sync the head records `Object`, and the
   other rules apply.

**Resolving.** The operator resolves a `Fork` or a `Conflict` by choosing
a copy. The head opens it. To replace another bucket's copy after an
explicit confirmation, the head records that bucket's found digest as
verified, and the next save writes over it with `IfMatches`. The core
never chooses for the operator.

**Off and all off.** A switched-off bucket is not passed in at all, so it
is never read or written. With none switched on, `decide` opens the local
copy alone, and no network request is made.

## Limits

- Backblaze's check and write are not atomic (ADR 0085). `IfMatches` there
  refuses a change it saw, not one that lands between the fetch and the
  write.
- The rules compare digests and revisions, not contents. A fork shows two
  copies; it does not merge them.
- Neither head uses this until its own pair.
- How each head records `Verified` and `State`, and how it lays out the
  panel, are decided in those pairs.

## Acceptance

- `libkeptino/src/sync.rs` has unit tests for each rule above, through the
  public functions:
  - one bucket and no record: local newer, bucket newer, equal, empty,
    no local copy, and the same revision with other bytes;
  - the summary ordering agrees with `policy::prefer_local`;
  - a change to a bucket that held the local copy opens; the other
    bucket is `Behind`;
  - a change to a bucket that was behind forks with the local copy, the
    partial-save case;
  - a changed local copy and a changed bucket fork;
  - two buckets changed differently fork; changed alike, they open;
  - a changed copy at or below the floor is `Conflict` and never opens;
  - a copy under the floor is never a fallback;
  - one bucket `Unreachable`: `Pending`, and the rest decide without it;
  - `Never` with equal bytes: `Synced`; with other bytes: `Conflict`;
  - a vanished object: `Conflict`;
  - another salt: `OtherVault`; the pending predecessor, or a bucket
    that missed saves before the password change: `Behind`;
  - no bucket switched on: the local copy opens alone;
  - nothing anywhere: `Nothing`; no local copy: the newest unchanged
    bucket opens, and different salts fork with every vault as a side;
  - only copies under the floor: `Rollback`; a local file under the
    floor is passed over for a bucket copy above it;
  - `before_upload` for every pairing of record and fetch.
- `policy::prefer_local` and `vault::unlock` are unchanged. Today's tests
  pass as they are.
- `ci/check.sh` passes.

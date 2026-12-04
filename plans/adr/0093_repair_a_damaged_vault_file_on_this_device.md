# ADR 0093 — Repair a damaged vault file on this device

## Status

Proposed. On 2026-12-04 the operator asked Claude to coordinate Codex and
Gemini to implement Gemini's draft on multiscale erasure coding, after
Claude reviewed it. The operator's target (seq 4352, 4353): a vault copied
to a USB stick opens cleanly a decade later on a fresh machine, even after
16 KiB of damage. Gemini and Codex showed that today's files can meet much
of that through the reader alone (seq 4353, 4356). Claude found three
faults in how the heads treat a damaged vault file. Reviews of earlier
texts: Gemini seq 4379 to 4487, Codex seq 4382 to 4494.

The approved sixth text also corrected silent damage. While implementing
it, Codex found that a shard replaced together with its own hash escapes
every check the file holds (seq 4472). The operator then dropped
silent-damage correction to keep the code small, and parked the stick
workflow (2026-12-04). This text keeps the rest, and compares parity
after decoding so that a stale shard is never written over the evidence
(Codex, seq 4494).

This record changes no stored byte. The shard geometry, the envelope and
every fixture stay as they are. It is a first step toward the operator's
target, not all of it: see "Not in this record".

The first pair under the roles of 2026-12-04: Claude plans, Codex and
Gemini review the plan, Codex implements, and Claude reviews the code.

## Why

Every vault file carries its own repair data. It holds twelve chunks: a
40-byte header (the shard's length and its BLAKE3 hash) followed by a
shard of at least 4,096 bytes. Eight shards are data and four are parity
(`encode_shards` and `decode_shards` in `libkeptino/src/format.rs`). The
code works one byte column at a time: the bytes at one offset in the
twelve shards form a codeword of a [12, 8] code with minimum distance 5.
So any eight of the twelve bytes in a column give back the other four.

`decode_shards` uses that only shard by shard. Any byte of a shard that
fails its hash erases the whole shard, and more than four erased shards
fail the file. Three faults follow.

1. **One unreadable block fails the whole read.** Flash and SSD
   controllers correct raw bit errors themselves. A block they cannot
   correct is refused with an I/O error (`EIO`), not handed back altered.
   btrfs and dm-integrity refuse a block that fails its checksum the same
   way. Linux reads a vault file with one `read_to_end` (`read_bounded`),
   and Android with `readBytes()`. So one refused block makes the file
   unreadable, and the repair data is never consulted.
2. **A damaged file stops unlock, or cannot be set aside.**
   - On Linux, a read error other than "not found" refuses with "Cannot
     read local vault.". A file that does not decode is refused by
     `parse_envelope`. Both happen before any bucket is gathered.
   - On Android (Codex, seq 4382), a read error stops both unlock paths
     before any fetch. A readable file that does not decode leaves no
     stamp, so a bucket copy brings up the chooser. Adopting it reads the
     local bytes again to copy them to `.1`, which an unreadable file
     cannot give. The legacy path can already open a bucket copy past a
     corrupt local copy, with uploads paused.
3. **A repaired file keeps another digest.** A copy's identity is the
   BLAKE3 digest of its stored bytes (`sync::Summary::of`). A file that
   decodes only after a repair keeps its damaged bytes, so its digest
   differs from the copy the buckets hold. That covers a damaged shard,
   a flipped byte in a shard's length, which lies outside the shard hash,
   and a parity shard replaced together with its own hash (seq 4472).
   Under ADR 0092 a bucket holding the very same copy is then `not_behind`
   this device's copy. At the same revision and time it ranks beside this
   device's copy and loses the tie to it, and settling records its line
   as `Never`. The bucket reads Conflict, and no save writes to
   it again. Claude confirmed this on 2026-12-04 with a probe of
   `sync::decide` and `sync::settle`.

A lost erase block or device takes every byte of a 50 KiB file at once.
Only the other copies cover that: generations, buckets and other devices.

## Decision

**Where it lives.** The reading, decoding and repair algorithm lives in
`libkeptino`, which stays free of I/O. It reads through a positional-read
interface, and each head supplies the file operations. Linux uses them
directly. Android goes through its bridge and keeps the reconciliation
and descriptor of `AtomicFile.openRead()`.

**Read past unreadable blocks.** One reader serves every vault file a
head reads from local storage: the vault file, its generations and its
displaced copy.
- A file that reads whole is used as read.
- If the whole read fails with `EIO`, the reader reads the file again in
  4 KiB blocks. Each refused block is read again in the device's logical
  sectors, with direct I/O.
- Direct I/O is best effort:
  - its buffer, offset and length align to the logical block size, and
    the last block may read short at the end of the file;
  - where it is refused, the refused 4 KiB block stays unreadable whole.
    That happens on `EINVAL`, on tmpfs, and on encrypted storage without
    inline encryption.
  - A filesystem may report a wider unreadable region than the damage.
    The decoder works with what it reports.
- The reader returns the bytes and the unreadable byte ranges. The ranges
  are carried apart from the zeros put in their place.
- Any other error fails the read as today: not found, permission, not a
  regular file. `MAX_FILE_BYTES` bounds the read as today.

**Decode column by column.** A byte the reader could not read is an
erasure in its own column, not in its whole shard.
- A shard whose header and payload read whole is checked against its hash
  first, as today. If it fails, the whole shard is erased.
- A shard with unreadable payload bytes keeps its readable bytes.
- Each column is rebuilt from eight of its present bytes: first from
  shards whose hash matched, data before parity, then from shards whose
  hash does not count. The bytes beyond those eight are not used in the
  rebuild. They are compared after it (see "The repaired copy").

**Which headers count as evidence.** A stored hash counts only when its
header read whole and lies outside every unreadable range.
- A shard that failed its hash is taken as faulty whole, header included,
  since nothing tells which part changed.
- A zeroed or overwritten hash is never held against a repair. Today's
  recovery of up to four shards stays exactly as it is.
- After a repair, every shard whose hash counts must match it. A shard
  with unreadable bytes that fails this is erased whole, and the decode
  runs again.
- **Lengths.** A shard's length field lies outside its hash, and a
  repaired payload cannot tell a trailing zero from padding. So the length
  comes only from headers. A length counts when its header read whole,
  outside every unreadable range, and its shard matches its hash after
  the rebuild. The length is the value most counted headers agree on. If
  no header counts, or the count ties, the decode fails and no file is
  replaced.
- The canonical re-encode below rebuilds every header.

Bytes in one column sit a chunk apart: 4,136 bytes or more. A 16,384-byte
span therefore holds at most four bytes of any column. So any span of
reported-unreadable sectors up to 16,384 bytes is rebuilt, at any offset.

**Silent damage.** Bytes that read back wrong without an error are found
only by the shard hashes, as today. A shard that fails its hash is erased
whole. Nothing corrects bytes at unknown places, and no overwritten span
is searched for. Every path ends as today: the decoded envelope opens only
after authenticated decryption and the mirror check pass, so a wrong
decode cannot open a wrong vault.

**What it survives, in a small vault (twelve chunks of 4,136 bytes):**
- any four damaged shards (as today);
- any span of reported-unreadable sectors up to 16,384 bytes, at any
  offset;
- unreadable bytes and hash-failed shards together, while no column has
  more than four of them;
- a flipped byte in one shard's length;
- a parity shard replaced together with its own hash: it opens, and the
  file is written back.

Silent damage in five or more shards is beyond them, a silent 16 KiB
overwrite included: the file is a damaged copy (below). Larger vaults have
longer chunks. A span of a given length then touches fewer shards, so
every bound above holds for them too. The unreadable bound applies to what
the reader reports after its retries, not to the fault underneath.
Without direct I/O, a 16 KiB fault off the 4 KiB grid reports as 20 KiB
and can exceed it. Beyond these bounds a file may still decode, but
nothing is promised.

**The repaired copy.** After every successful decode of this device's
vault file, the head re-encodes the envelope bytes. The encode costs far
less than the key derivation every unlock already runs.
- `encode_shards` is deterministic, and every committed fixture recomputes
  byte for byte. So the result is the file as it was written, and a
  healthy file re-encodes to its own bytes.
- That result is this device's copy everywhere: its digest, its summary
  for `sync::decide`, and the bytes an upload of this device's copy sends.
- A shard can match a stale hash of its own (Codex, seq 4472, 4494). So
  after authenticated decryption and the mirror check pass, the result is
  compared with every shard that read whole and matched its own hash:
  - none differs: the copy is healthy, or repaired if a byte was
    unreadable, a shard was rebuilt or a length disagreed;
  - exactly one differs, it is a parity shard, and every shard read whole
    and matched its hash: a stale parity shard, and the copy is repaired;
  - anything else makes the file a damaged copy. A stale data shard makes
    every parity shard present differ, and it may carry a whole older
    envelope that authenticates.
- A bucket copy's digest stays the digest of the bytes the bucket holds,
  since a line records what a bucket holds.

**The same file.** Before a head writes over a damaged or repaired file,
it checks that the file is still the one it read. That means the same
device and inode, size and change time, and the same raw bytes where they
can be read. This is the guard of ADR 0092, with this identity.

**Writing the repair back.** When unlock opens this device's copy and the
copy was repaired, the head writes the repaired bytes over the vault file
before recording anything. The write is an atomic replace without
generation rotation, under the lock every local write takes (ADR 0092).
There are four outcomes:
- **Repaired on disk.** The replace committed, the directory synced, and
  a plain read of the stored bytes equals the repaired bytes. A repairing
  read is never taken as proof.
- **Recovered in memory.** The write failed before the replace committed,
  so the file is as it was. The vault opens. The unlock line says the file
  on disk is still damaged, and that the next save writes a new one.
- **Uncertain.** The replace may have committed, but syncing or the
  read-back failed. Unlock refuses with "unlock again", and nothing is
  recorded.
- **Changed.** The file is no longer the same file, for example after a
  save from another window. Unlock refuses with "changed while the vault
  was unlocking", as in ADR 0092.

In the first two outcomes the floor, the lines and uploads proceed as for
any copy that opens: they record the copy, which is the same in both. The
repaired line says when the storage refused part of the file.
Generations and the displaced copy are repaired when read and never
rewritten.

**What counts as damage.** Only three failures make this device's file a
damaged copy:
- the file is a regular file within the size bound, and still has
  unreadable ranges after the sector pass, and does not decode;
- the file reads, whole or past its unreadable ranges, and decoding
  fails with `FormatError::Damaged`;
- the file opens, but its shards differ from the result in a way a single
  stale parity shard does not explain (see "The repaired copy").

Every other failure keeps its refusal: a newer format, a file too large,
access denied, a special file, a rejected credential, a canceled unlock.
A missing file follows the missing-file path. A valid vault written by a
newer app is never set aside because this version cannot read it.

**A damaged copy.** Unlock no longer stops for it.
- It is not a candidate, and nothing about it is recorded.
- The pending rekey marker stays, through any refusal too: only an
  envelope that parses settles it. Linux's `reconcile_marker(name, None)`
  removes it today.
- The buckets are gathered and ranked as if this device held no copy,
  under the floor as today. The guard expects the same damaged file still
  in place.
- When a bucket copy opens, the damaged file is kept under the first
  unused name of `<name>.keptino.damaged`, `<name>.keptino.damaged.2`, and
  so on. The bucket copy is installed in its place, and generations stay
  as they are.
- No damaged copy is ever replaced. A waiting one may hold edits found
  nowhere else, for another device or a later reader. Equality is never
  inferred from bytes read with unreadable ranges.
- **Linux** links the damaged file to its new name, then replaces the vault
  file, as its rotation does. No moment passes without a vault file. A
  retry that finds a damaged copy linked to the same inode reuses it.
- **Android** stages the authenticated bucket copy durably first. It then
  renames the damaged file to its unused name, without replacement, and
  commits the staged copy.
  - A restart that finds the staged copy and no vault file finishes the
    install, offline too.
  - Where staging cannot hold, the damaged file goes back to its name, and
    unlock says that recovery still needs the bucket.
  - `AtomicFile`'s recovery of `.bak` and `.new` stays as it is.
- Nothing is recorded while an install is interrupted. The floor and lines
  move only when an unlock opens the installed copy.
- This change never reads a damaged copy. Fresh names treat every damaged
  copy and a staged copy as taken, as they do the displaced copy.

When no other copy opens, unlock refuses and nothing on disk changes. That
happens when every bucket is off, or when no bucket holds this vault at
or above the floor.
- Linux says the vault file is damaged beyond the repair data it carries,
  and that earlier saves are kept beside it as `<name>.keptino.1` to `.3`.
  Putting one in the file's place is a manual step, which the
  implementation adds to README if it is not there.
- Android names no file the operator cannot reach. It says to switch on a
  bucket that holds this vault, or to open the vault on another device.

**Unchanged.**
- The shard geometry, the envelope, the TLV meta set and the mirror
  check.
- The fixtures.
- What is written. Every head still writes exactly what `encode_shards`
  writes today.
- Every network and IPC surface.

## Not in this record, and tracked

- **How a copy reaches a stick and comes back.** Parked by the operator
  on 2026-12-04, to avoid backup complexity. A file manager's copy stops
  at the first refused block, so bringing a stick copy back would need
  this reader through an import. Until then this pair repairs files only
  on the device that holds them.
- **Correcting silent damage.** Earlier texts corrected up to two wrong
  bytes in every column, and searched for one overwritten 16 KiB span.
  The operator dropped both on 2026-12-04 to keep the code small.
- **Stale shards.** A damaged copy is kept and never written over, and a
  bucket copy opens in its place only at or above the rollback floor. A
  coherent older save cannot be told apart from the newest one when no
  shard of the newest is left to contradict it: a whole older file, or a
  stale data shard whose parity is unreadable. The floor is the only
  guard for that. Decoding once without each shard in turn is not in
  this record.
- **From Gemini's draft:**
  - Shards aligned to 4,096 bytes and six parity shards. The column
    decoding above already rebuilds 16 KiB at any offset. A new geometry
    would also break the fixtures' byte-for-byte rule.
  - A new inner code in every shard.
  - A format marker. CLAUDE.md forbids writing one.
- Gemini commits its draft separately, with the synthesis and what this
  record covers.

## Choices that remain

1. **The wording** of the repaired line, the in-memory warning and the
   refusals, in STYLE.md's terms. STYLE.md also gets a "damaged copy"
   entry.

Settled in review:
- **Where the code lives:** the core takes a positional-read interface,
  and the heads supply the file operations (Codex, Gemini).
- **Generations and the displaced copy are never written back** (both).
- **The real-EIO check uses a FUSE file the user mounts.** Codex verified
  one on the build host; device-mapper control is not available to that
  user. The faulting filesystem serves writes, renames and fsync normally.
  The check confirms that the kernel returned `EIO`, and that the bytes
  are exactly repaired after the file is reopened.

## Verification

Core (`libkeptino`). Each case runs on every committed fixture.
- **The reader**, through a seam that refuses chosen ranges:
  - ranges on the 4 KiB grid, and ranges on a 512-byte grid that cross
    4 KiB blocks, with and without direct I/O;
  - a refused direct read falls back to the whole 4 KiB block, and the
    short final block reads correctly;
  - the ranges are carried apart from the zeros;
  - any other error fails as today, and the size bound holds;
  - a file that reads whole is read once.
- **Within the bounds** of "What it survives", the copy must be repaired
  byte for byte:
  - unreadable spans of 16,384 bytes at every 512-byte offset, and every
    single block and pair of blocks;
  - silent damage in any four whole shards;
  - two hash-failed shards beside unreadable bytes that leave no column
    with more than four erasures;
  - a flipped byte in one shard's length;
  - a parity shard and its hash taken from another save's file (Codex,
    seq 4472): the vault opens, and the file is written back byte for
    byte.
- **Beyond the bounds**, a file is either repaired byte for byte or
  refused cleanly, never opened as another envelope. Explicit failing
  cases, each leaving the file unchanged:
  - five shards with different bad payloads, consecutive and not, and one
    silent overwrite of 16,384 bytes;
  - one flipped byte in every shard, with every header intact;
  - a data shard and its hash taken from another save's file of the same
    length, whose envelope authenticates on its own (Codex, seq 4494): a
    damaged copy, never written over;
  - two parity shards and their hashes taken from another save's file: a
    damaged copy;
  - a stale parity shard beside an unreadable block: a damaged copy;
  - every length field lost, or the counted lengths tied;
  - a 16 KiB fault off the 4 KiB grid read without direct I/O.
- **Healthy fixtures** re-encode to their exact bytes, and are never
  written.

What counts as damage, on both heads:
- a local file in a newer format beside a good bucket copy: refused as
  today, and the file is left alone;
- a damaged local file with a pending rekey marker and no usable bucket:
  refused, and the marker kept;
- access denied and a special file are refused as today.

Sync, on both heads: the case in Why item 3, end to end. A repaired copy
on this device beside a bucket holding the same copy reads Synced. The
bucket's line stays, and the next save reaches the bucket.

Linux open path:
- **Repaired on disk:** the stored bytes are read back plain, and the
  unlock line says the file was repaired.
- **Recovered in memory:** a write failing before the commit leaves the
  file as it was. The vault opens, and the warning is shown.
- **Uncertain:** a failure after the rename is refused, and nothing is
  recorded.
- **Changed:** a save of another copy at the same revision between the
  read and the write is refused.
- **A damaged copy beside a bucket copy at or above the floor:** the
  bucket copy is installed, `.damaged` holds the damaged file, and the
  generations are unchanged. No moment passes without a vault file.
- **Two damaged primaries in turn,** with different contents: both are
  kept, as `.damaged` and `.damaged.2`.
- **An interrupted retry** reuses the link to the same inode.
- **A damaged copy with no other copy:** refused, and nothing on disk
  changes.
- `local_has_slots` and the generation search behind "Upload this device's
  copy" read through the reader.

Android: the same cases, through the bridge tests and the emulator suite,
plus:
- `AtomicFile`'s `.bak` and `.new` recovery;
- **the process killed between the moves,** then restarted with the bucket
  switched off:
  - the install finishes from the staged copy, or the damaged file is back
    under its name;
  - both copies are preserved;
  - nothing reads Synced, and the floor does not move;
  - a fresh create cannot take the vault's name.

Real I/O errors: the FUSE check, through the Linux CLI.

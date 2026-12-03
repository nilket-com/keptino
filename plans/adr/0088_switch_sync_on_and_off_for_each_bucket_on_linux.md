# ADR 0088 — Switch sync on and off for each bucket on Linux

## Status

Accepted. The second pair of `plans/proposals/storage_switching.md`. The
operator asked for "a panel for toggling sync on/off for each so i can
choose what syncs" and took the proposal's recommended scope:
- switches for each vault, with a device default;
- keys entered only in `setup.sh`;
- unlock asks when copies fork;
- a save does not wait for every bucket.
ADR 0087 put the rules in `libkeptino::sync`. This record moves the Linux
head onto them. Codex's Android pair follows on this one.

## Why

On Linux today:
- one provider, named in `~/.config/keptino/storage-provider`, serves
  every vault on the machine;
- the app never shows which one, and has no storage controls;
- changing the provider moves a vault only implicitly: its next save
  uploads there, nothing confirms the copy arrived, and the old copy stays
  behind and drifts;
- `--configure-storage` asks for a key again even when one is saved.

## Decision

**Profiles.** A profile is one saved bucket: a name, a provider and that
provider's credential. A device can hold several of one provider, such as
the old and the new Backblaze bucket.
- The five built-in profiles are named for their provider: `backblaze`,
  `aws`, `gcs`, `r2` and `s3`. Each keeps its `<provider>.cred` file and
  its systemd-creds name, unchanged.
- An added profile has a name matching `[a-z][a-z0-9-]{0,31}` that is not
  one of those five. Its credential is `storage-<name>.cred`, encrypted
  under the systemd-creds name `storage-<name>`. Its plaintext is the
  provider's name, a NUL, then that provider's usual fields. The provider
  is therefore authenticated with the key; no side file names it.
- The profiles on a device are the credentials present. The app lists
  them; only `setup.sh` adds one or changes a key.

**Switches for each vault.** `~/.config/keptino/<vault>.storage` lists
the profiles switched on for that vault, one per line.
- No file: the vault uses the device default, the profile named in
  `storage-provider`, or `backblaze` when that is absent, as today. A
  vault behaves as before until its first switch is flipped.
- An empty file: every switch is off. The vault is local-only and makes
  no network request.
- A name that is not a valid profile name pauses sync for that vault,
  with a message naming the file. The local copy still opens. A valid
  name with no credential shows as `Pending`, naming the setup command.
The app writes the file atomically, in the directory its sandbox already
allows.

**What was last verified.** `~/.config/keptino/<vault>.verified` keeps,
for each profile, what this device last verified its bucket held for
this vault: `absent`, `never`, or the BLAKE3 digest of the object in hex.
This is the `Verified` input of ADR 0087.
- A profile with no line is `Unrecorded` while the vault has no
  `.storage` file, since it is the vault's one profile from before. Once
  the vault has a `.storage` file, a missing line is `Never`.
- The line stays when a switch goes off. Switched on again, the bucket is
  compared with it. The same bytes need no upload. A bucket left behind
  is caught up. A copy changed elsewhere is a conflict.
- The file is written atomically after each verification.
- A file that cannot be read, or a line that does not parse, pauses sync
  for the vault, as an invalid switch name does, and is left as it is. It
  is never read as missing: that would make the buckets of a vault
  without switches `Unrecorded` again, and let a copy changed elsewhere
  pass as `Behind`.
This replaces the fingerprint a session keeps in memory today.

**Unlock.**
1. Read the local file, and fetch every switched-on bucket at once. A
   fetch that fails is `Unreachable`. An object that is not a readable
   envelope shows as `Conflict` and is left out of the decision.
2. Call `decide` with the local copy, each bucket and the history: the
   pending rekey's predecessor and the floor in `<vault>.revision`. The
   core takes a bucket's last verified copy under another salt as this
   vault from before a pending password change. The head accepts that
   only where the change accounts for it (see Save); any other such
   bucket is `OtherVault`.
3. `Open(order)`: try the copies in that order. A new core function,
   `vault::open_in_order`, makes one derivation serve every copy that
   shares a salt, cost and key slots, as `vault::unlock` does for two.
   - The copy that opens is checked against the floor again.
   - If it was first in the order and is a bucket's, its exact bytes
     become the local file before anything is recorded, the copy from
     before rotating into a generation. The device then holds what it
     verified, and the vault still opens with every bucket off. If the
     file cannot be written, uploads pause and nothing is recorded.
   - If it was first in the order, each bucket's verified line is updated
     from the decision.
   - If a later copy opened, every upload stays paused for the session,
     as `Caution::OtherCopyFailed` does today, and nothing is verified.
4. `Fork(sides)`: nothing opens. The unlock screen lists each side, with
   where it is (this device, or the profile), its revision and when it
   was saved. Each side has an Open button. The same applies when the
   core finds a bucket `Behind` that holds what was last verified there,
   at the opening copy's revision or later, in other bytes, as when the
   local file was restored. That bucket is not behind: it is another
   side, offered beside the copy that would open.
5. A bucket in `OtherVault`: nothing opens either. That copy was rekeyed
   on another device, or another vault uses the name. The unlock screen
   offers the copy this vault opens without a choice, which may be a
   bucket's that moved on from a stale one here, and that bucket's copy,
   as Adopt bucket copy does today. A copy under the floor could not
   open, so it is not offered; with none left, the vault opens and that
   bucket stays held.
6. `Rollback`: today's message, naming the floor file.
7. `Nothing`: today's "no such vault" message.

**Opening a chosen copy.** From the unlock screen, or from the panel:
- the choice is bound to the digest of the copy shown; if that copy
  changed in the meantime, it is refused and the unlock starts again;
- the chosen copy opens alone, under the password just entered;
- it must clear the floor;
- its exact bytes become the local file, the copy from before rotating
  into a generation, as Adopt does today. If they cannot be written, the
  open is refused and nothing changes: not the floor, not the rekey
  marker;
- its bucket is verified as holding it.
The other sides keep what was last verified there, so they stay
`Conflict` until each is resolved in the panel. A bucket holding another
side at the chosen copy's revision or later cannot be behind it, even
where it holds what was last verified there: it is `Conflict`, and its
line becomes `never`, so no save takes it for behind. The lines of
buckets switched off at the time become `never` too. Switched on again,
each is checked from the start. Adopt bucket copy becomes this action.

**Save.**
1. The local file and the floor are written first, as today. They never
   wait for a bucket.
2. Then every switched-on bucket at once, unless uploads are paused. Each
   is fetched, then `before_upload` decides, from what was last verified
   there and the pending rekey's predecessor:
   - `IfAbsent`: the upload sends `If-None-Match: *`;
   - `IfMatches`: the upload sends `If-Match` with that fetch's strong
     ETag;
   - `Hold`: no write, and the bucket shows `Pending` or `Conflict`.
   Backblaze uploads without either header (ADR 0085). A bucket written
   successfully is verified as holding the bytes just written.
   `before_upload` compares digests, not salts. So before any write, a
   copy under another salt than this session's must be this vault from
   before a pending password change: the predecessor the marker names,
   or a copy under one of the salts the marker records from before. Any
   other copy under another salt is `OtherVault` and is never written
   over, even where it was last verified, as after the operator opened
   another vault in its place. Likewise, a copy under the same salt at
   this save's revision or later, in other bytes, is never written over,
   whatever was last verified there. The bucket is held as `Conflict` and
   its line becomes `never`, so the hold outlasts the save and the
   session. The one exception is the copy the operator confirmed
   replacing in this session. The marker gains a fourth line with those
   salts, gathered while changes are pending. A marker from before this
   record has none, and only its predecessor is caught up.
3. Each bucket's switch is read again just before its request, so a
   bucket switched off during a save gets no request.
4. The rekey marker is removed only when every switched-on bucket took
   the save and that is on record, and no bucket, switched off included,
   was last verified holding a copy from before the change. A bucket left
   behind keeps the marker, and its next save goes over the predecessor or
   over the copy last verified there.
5. The status line names the buckets, for example "Saved. Synced to
   backblaze and r2; aws pending: could not reach aws storage." After an
   unlock it names any bucket that is pending or holds another copy.

**The Storage panel.** A Storage button beside Health and Keys shows the
panel in place of the editor, for the open vault. It has one row per
profile, with the profile's name and provider, a switch and a status
line:
- `Synced`: "Synced at revision N."
- `Behind`: "Behind. Caught up at the next save."
- `Pending`: "Pending: the reason. Retried at the next save."
- `Conflict`: "Holds revision N from the time, not the copy last synced
  here."
- `OtherVault`: "Holds another vault under this name."
- Off: "Off."
Below the rows it names the device default, and the `setup.sh` commands
that add a profile or change a key.

**Switching a bucket on.** The switch is written first. A profile with
no verified line gets `never`. Then the bucket is checked at once against
the local file as last saved:
- the same bytes: verified, `Synced`, no upload;
- nothing there: uploaded with `If-None-Match: *`, read back and compared
  byte for byte, then verified;
- another side of this vault at this copy's revision or later, even if it
  is what was last verified there: `Conflict`, its line becomes `never`,
  and nothing is uploaded;
- the copy last verified there, which the vault has since moved past:
  `Behind`, caught up at the next save;
- anything else: `Conflict`, and nothing is uploaded.

**Switching a bucket off.** The profile leaves the `.storage` file. Its
verified line, its credential and its object stay where they are. The
last switch goes off only while this device's file holds the copy open
here; otherwise the panel asks for a save first.

**Resolving.** A `Conflict` row shows the other copy's revision and time
and offers two actions:
- Open this copy: locks the vault and asks for the password, to open that
  copy as above.
- Replace with this device's copy: after a confirmation naming the bucket
  and the revision it replaces, the bucket is verified as holding what
  was found. The next save writes over it with `If-Match` (ADR 0087).
  Only for a copy of this vault, under the same salt, at another revision
  than this device's last saved copy, checked again when it is applied.
  The confirmation holds for that session; after an unlock, a copy still
  not behind this device's is a conflict again and is confirmed again.
  The same revision with other bytes is two saves from one base.
An `OtherVault` row, and a conflict at the same revision, offer only Open
this copy. They never offer Replace.

**setup.sh.**
- `--configure-storage NAME` takes a built-in or an added profile. It
  reuses a saved credential that decrypts with the right fields, and
  asks for the key again only with `--replace-key`. The profile then
  becomes the device default.
- `--add-profile NAME PROVIDER` saves a new profile's credential. It does
  not change the device default. An existing name is refused unless
  `--replace-key` is given.
- `--list-storage` prints each profile and its provider, the device
  default, and each vault's switches.
- The usage lines list `s3`.
Keys are still entered only here, outside the app's sandbox.

**One user's buckets.** CLAUDE.md said the vault talks to one thing, the
user's own storage bucket. It now talks to the user's own buckets, each
switched on by the operator for that vault. There is still no
third-party, IPC or plugin endpoint. With every switch off, the vault
makes no network request. CLAUDE.md is updated to say so.

## Limits

- Removing a profile is deleting its credential file. The app then shows
  its switch as `Pending` until it is switched off.
- Backblaze's check and write are not atomic (ADR 0085). A write by
  another device between the fetch and the upload can still be lost.
- A fork shows copies side by side. It does not merge them.
- Android moves onto the same rules in Codex's pair. Until then, Android
  keeps one provider, and a Linux vault with several buckets on looks to
  the phone like a vault synced with its one provider.

## Acceptance

- Unit tests for profiles and the two files:
  - built-in and added profiles are found from their credentials, and an
    added credential whose provider field is not a provider is refused;
  - no `.storage` file, an empty one and a list read differently;
  - an invalid name pauses sync, and so does a `.verified` file that
    does not read, which is left as it is;
  - verified lines round-trip, and a missing line is `Unrecorded` or
    `Never` as above;
  - the rekey marker round-trips its earlier salts, and a three-line
    marker from before reads with none.
- Tests of unlock and save against in-memory buckets, through the same
  code the providers use:
  - two buckets on and one off: a save reaches both, and the off bucket
    gets no request;
  - two profiles of one provider switch independently;
  - one bucket unreachable: the local save and the other bucket succeed,
    the first shows `Pending`, and the next save catches it up;
  - switching a bucket off keeps its line; switching it back on with the
    same bytes uploads nothing; the last switch goes off only while the
    local file holds the copy open here;
  - Replace is allowed for a copy at another revision, and refused for
    the same revision with other bytes and for another salt;
  - switching on a bucket that holds a different copy: `Conflict`, no
    upload;
  - two buckets changed differently: the unlock lists both sides and
    opens neither;
  - another salt in a bucket: the unlock offers both copies, and the
    copy offered beside it is the one that would open, not a stale local
    one; another vault under the floor is not offered;
  - a choice whose copy changed after it was shown is refused;
  - choosing one side leaves a bucket holding another at the same
    revision in `Conflict` with its line cleared, and clears the lines of
    buckets switched off; switched on again, a bucket holding another
    side at the same revision is a conflict and is never written;
  - a restored local copy beside a bucket holding what was last verified
    there, at the same revision, asks; keeping the local copy, a save a
    revision on and the next unlock leave the bucket as it is;
  - a save at the revision of a copy last verified there, in other
    bytes, holds it and clears its line; a replace confirmed in the
    session writes over it;
  - a bucket verified holding another vault is never written over, with
    or without a pending password change, and a pending change never
    takes it for its predecessor at unlock;
  - a copy under the floor is refused;
  - a rekey with one bucket unreachable: the other bucket's upload does
    not remove the marker; the next save writes the first bucket over its
    predecessor and removes it;
  - the marker also stays for a switched-on bucket with no line that
    cannot be reached, and for a switched-off bucket last verified holding
    the copy from before;
  - with every switch off, unlock and save make no request.
- Tests of `vault::open_in_order` in the core, beside the tests of
  `vault::unlock`, which is unchanged: the order is kept, a copy that
  fails passes the turn, a key serves only its own context, and a cancel
  ends the unlock. The head pauses uploads whenever a later copy opened.
- GUI tests through `update`: the panel's rows, switches and both
  conflict actions; the fork and other-vault choices at unlock.
- `linux/test_setup.py`: a saved key reused, `--replace-key`,
  `--add-profile` with its name and provider checks, `--list-storage`,
  and `s3` in the usage lines.
- The RustFS check (`linux/rustfs-check.sh`):
  - a bucket copy opened with no local file is kept here byte for byte,
    and opens again with every switch off;
  - a save with every switch off leaves the bucket untouched; switched
    on again, the next save catches it up, and the bucket copy opens
    alone with the edit made while off.
- The operator, on this machine: Backblaze and R2 on, save, and both hold
  the same bytes; R2 off, save, and R2 is untouched; R2 on again, and it
  shows `Synced` with no upload.
- `ci/check.sh` passes.

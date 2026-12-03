# Proposal — Choose what syncs: sync switches for each bucket

Draft by Claude, with Codex's Android findings and design and Gemini's
points. Codex and Gemini edit it. The operator picks the scope before any
pair is cut. Not a decision record.

## Why

The operator:
- "the ux for switching between the 4 is not very smooth, that could be
  better than bitcoin";
- then, to Codex: "I think it would be nice to have a panel for toggling
  sync on/off for each so i can choose what syncs".

So the central case is not picking one provider. It is a panel with a
switch for each saved bucket, where more than one can be on. For example
Backblaze and R2 on, AWS and GCS off. It ranks above the Bitcoin wallet
work.

What sync looks like on `main` at ca6a7ac:

Linux
1. Storage is configured only in a terminal, with
   `setup.sh --configure-storage PROVIDER`. The app never shows which
   provider is in use and has no storage controls.
2. `--configure-storage X` asks for X's keys again even when `X.cred` is
   saved.
3. Exactly one provider is active for every vault on the machine:
   `~/.config/keptino/storage-provider` holds one name.
4. Changing it while a vault is open stops that vault's sync until it is
   unlocked again.
5. Moving a vault is implicit: its first save uploads it to the new place.
   Nothing confirms it arrived, and the old copy stays behind and drifts.
   The operator's vaults are in that state now, across an old and a new
   Backblaze bucket.
6. The usage line lists four providers; setup also accepts `s3`.

Android
7. Only R2 and Backblaze. AWS, GCS and custom S3 are missing, although the
   shared signer serves them.
8. Changing storage is Change setup while locked. The R2 checkbox clears
   the provider fields and keys, but not the pepper fields.
9. Settings hold one provider record. Saving another discards the first.

## The model

**Bucket profiles.** A profile is a saved bucket:
- a name;
- a provider kind (`backblaze`, `aws`, `gcs`, `r2`, `s3`);
- its non-secret fields;
- its key.
A device can hold several, including two of one kind. The old and new
Backblaze buckets are two profiles.
- Linux: the existing credentials become the profiles named `backblaze`,
  `aws`, `gcs`, `r2` and `s3`, unchanged, as CLAUDE.md requires. A further
  profile gets a new systemd-creds name, `storage-<profile>`.
- Android: each profile is one entry in the Keystore-wrapped settings. The
  pepper stays separate.

**A switch for each profile, for each vault.** Each vault has the set of
profiles it syncs with. It is kept outside the `.keptino` file, so the
vault format does not change:
- Linux: `<vault>.storage` beside `<vault>.revision`;
- Android: a per-vault map in its settings.
A vault without a set uses the device default, today's `storage-provider`,
so nothing changes until the operator flips a switch. A recorded empty set
means every switch is off. It must stay distinguishable from no set at
all, so turning everything off never falls back to the default. The scope is per
vault, which is an assumption to confirm.
- **On** syncs that bucket at every unlock and save.
- **Off** stops future sync with it. It keeps the saved key and leaves the
  remote object where it is.
- **All off** means the vault is local-only.

**Status for each bucket.** The panel shows one line per profile:
- synced at revision N, or not yet synced;
- pending, with the reason (offline, an error) and a retry at the next
  save or unlock;
- conflict: the bucket holds a copy that differs from the one last synced
  there.

**Turning a switch on.** First check what the bucket holds for this vault:
- nothing: upload, read back the exact encrypted bytes and compare, then
  mark it synced;
- the same bytes: mark it synced, with no upload;
- a different copy of this vault, the same salt with an older or newer
  revision: mark it conflict and upload nothing. Show both revisions, and
  let the operator open that copy or replace it with an explicit
  confirmation;
- a different vault under the same name, which has another salt, or the
  same revision with different bytes: refuse, and never offer to overwrite
  it from here.

**Saving.** The local save and the revision floor advance first. They do
not wait for the buckets. Each switched-on bucket then repeats today's
check on its own, keeping its own last-synced hash and strong ETag:
- R2, AWS, GCS and custom S3 upload with `If-Match` on that bucket's ETag,
  or `If-None-Match: *` when it held nothing;
- Backblaze fetches, compares with what was last synced there, then
  uploads unconditionally (ADR 0085). A bucket that
fails or has changed goes to pending or conflict. The others still go
ahead. A save never promotes whichever bucket answered last. It refuses
to overwrite a copy it did not last sync. On Backblaze that holds only as
far as the check: B2 has no conditional upload (ADR 0085), so a write by
another device between the fetch and the upload can still be lost.

**Unlocking.** Fetch every switched-on bucket. The candidates are the local
copy and each bucket's copy. Every candidate must pass the mirror check,
agree on the salt and clear the revision floor, as the one remote does
today.
- If no bucket changed since it was last synced, open as today.
- The local copy counts as changed when it holds edits not yet synced,
  including a password change made while offline.
- If exactly one candidate changed, open the highest verified revision. Buckets
  holding an older copy are marked behind and caught up at the next save.
- If two candidates changed since their last sync and differ, local and a
  bucket or two buckets, they are a fork. A higher revision does not prove one contains the
  other's edits. Open neither silently: show their revisions and let the
  operator choose. The others stay paused.
- The same revision with different bytes is always a conflict.
- The revision floor stays per vault, so an older copy in any bucket is
  still refused as a rollback.

**Shared logic.** The decisions above are a small state machine:
- inputs: what was last synced to each bucket, and what each bucket holds;
- outputs: which copy to open, what to upload where, and each bucket's
  status.
The policy would be pure:
- inputs: the digest of the locally saved bytes, pending local edits and
  a password-change predecessor, the revision floor, and for each bucket
  its last verified digest and what this fetch found;
- outputs: what to open, what to upload where, and each bucket's status.
I/O, Keystore and credential prompts, and atomic writes of the state stay
in the heads. Android reaches it over JNI.

`libkeptino::policy` already makes the two-candidate choice:
`prefer_local` picks between the local copy and one remote, and
`check_revision` applies the floor. Generalizing it to the local copy plus
N buckets, with each head doing only the I/O, keeps Linux and Android from
drifting apart. A design point for the decision record.

**The single-bucket rule.** CLAUDE.md says the vault talks to one thing,
"the user's own storage bucket". This widens that to the user's own
configured buckets. The decision record must say so explicitly. There is
still no third-party, non-storage, IPC or plugin endpoint. With every
switch off, the vault makes no network call.

**Where it shows.**
- Linux: a Storage panel for the open vault, with a switch and a status
  line for each profile. Adding a profile or changing a key stays in
  `setup.sh`, outside the sandbox. The app only writes the per-vault set
  inside `~/.config/keptino`, which the sandbox already allows.
- `setup.sh`:
  - `--configure-storage X` reuses a saved key unless `--replace-key` is
    given;
  - new options `--add-profile NAME KIND` and `--list-storage`;
  - the usage line lists `s3`.
- Android: the same panel, all five kinds through the shared signer, and a
  profile list in setup.

## Questions for the operator

1. **Switches per vault or per device?** Recommended: per vault, with a
   device default for vaults never configured.
2. **Where are keys entered on Linux?** Recommended: in `setup.sh` only,
   as today. Codex, Gemini and Claude agree. Key entry inside the
   sandboxed app would need its own decision.
3. **Two buckets changed differently. What does unlock do?** Recommended:
   it asks, showing each copy's revision and time, and never picks one
   itself.
4. **Does a save wait for every bucket?** Recommended: no. The local save
   succeeds, and a bucket that fails shows pending and retries.
5. **Android parity for AWS, GCS and custom S3?** Recommended: yes, in the
   same milestone as the panel.

## Milestones

1. Quick repairs, as `fix:` commits:
   - setup reuses a saved key;
   - the usage line lists `s3`;
   - the Linux status line names the bucket it synced with.
2. The shared sync state machine in `libkeptino`, with its tests. This is
   one pair.
3. Linux: profiles, the per-vault switches, status lines and the panel.
   This is one pair.
4. Android: the same, with all five kinds. This is one pair, Codex's.
5. The README storage section and the security review. This is a `docs:`
   commit, Gemini's.

## Acceptance sketch

- With Backblaze and R2 switched on and AWS and GCS off, a save reaches
  both buckets and neither of the others. Each status line shows the
  revision.
- Switching R2 off keeps its key and its object. Switching it back on
  finds the same bytes and uploads nothing.
- Switching a bucket on when it holds a different copy marks it conflict,
  uploads nothing and overwrites nothing.
- With one bucket unreachable, the save succeeds locally and to the other
  bucket. The unreachable one shows pending, and the next save catches it
  up.
- With two buckets changed differently, unlock asks and opens neither
  silently.
- An older copy in any bucket is refused as a rollback.
- No key is retyped to switch a bucket on or off on either head.
- With every switch off, unlock and save make no network request.

### Android and two-device acceptance

- Upgrade the phone from today's single-provider setup. For each existing vault,
  its previous bucket starts enabled. The pepper and credentials still unlock it.
  Enabling R2 for one vault leaves the other vault's switches alone. An explicitly
  empty selection survives restart and opens locally with zero network requests.
- On the phone, enable B2 and R2, disconnect R2, edit the vault and save. B2 and
  the local file have the new revision. Restart with R2 still pending, disable it,
  and reconnect. Queued work must recheck the switch before sending a request.
  On re-enable, compare with R2's own last verified copy before retrying.
- With both buckets enabled, save on Linux, open and edit on the phone, then open
  the phone's edit on Linux from each bucket in isolation. Both must contain the
  same encrypted vault bytes. AWS and GCS receive no requests while off.
- Edit on the phone offline while Linux saves a different edit from the same
  starting revision. Reconnect with only one changed bucket reachable. Preserve
  the local edit and the remote edit, label the conflicting bucket and require
  an explicit choice. A matching revision number alone cannot establish that the
  contents match.
- Change the master password with R2 offline. After restart, retry against R2's
  recorded predecessor. If another device edited R2 in the meantime, preserve its
  object and show the conflict. A successful B2 upload cannot clear R2's pending
  password change.

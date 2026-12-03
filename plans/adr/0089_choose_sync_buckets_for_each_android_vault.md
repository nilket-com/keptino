# ADR 0089 — Choose sync buckets for each Android vault

## Status

Accepted in the storage switching proposal on 2026-12-03. The operator
asked to choose which buckets sync from a panel. ADR 0087 supplies the
shared rules and ADR 0088 adds the Linux panel.

## Decision

Open **Storage** from the vault menu, or enter the vault name and open
Storage in Settings while locked. A named profile holds a provider,
bucket, location and access key. Android supports Backblaze B2, Cloudflare
R2, AWS S3, Google Cloud Storage and custom HTTPS S3. Two Backblaze
buckets can have separate profiles. An existing profile can change keys.
Changing the bucket requires a separate profile so a saved digest stays
bound to its destination.

Each vault inherits the device's previous default until its first switch
change. An explicit selection can be empty. Turning off a switch keeps
the key and the remote copy. A new installation can start locally and add
buckets later. Creation can reserve a new name in one bucket with
conditional writes. Other buckets can be added after creation.

Keep the pepper, keys and per-vault selections in the existing
Keystore-protected settings. Read old local, R2 and S3-compatible
Backblaze settings. The retired native Backblaze setup keeps its
local recovery path. Reuse compatible single-provider encodings. Older
readers refuse settings whose switches they cannot honor. A settings
change invalidates outstanding transfers that use the old selections.
The vault format and the Keystore aliases stay compatible.

A sidecar in the app's private files holds each bucket's last verified
digest or absence, its strong ETag when supplied, the result of its last
sync and any outstanding password-change predecessor. Write the sidecar
atomically. The device's protected revision floor still applies to every
candidate for a vault name.

At unlock, read the enabled buckets. Pass the local and remote summaries
to the shared rules through JNI. Keep a summary of each copy and refetch
a selected bucket, checking its digest before asking the native vault
code to open it. The ciphertext must authenticate, its metadata must
pass the mirror check, and its revision must clear the floor. A conflict
shows the candidate revisions and times. Choosing a bucket authenticates
it and keeps the former local file as a generation.

A save writes the encrypted local file and advances the floor first.
Each enabled bucket checks its own previous copy. A match needs no
upload. For a write, use a strong ETag or an absence condition on R2,
AWS, Google and custom S3. Backblaze uses the fetch and unconditional
upload from ADR 0085. A concurrent writer can still win or lose the
interval between those two requests. Read back the saved bytes before
marking the bucket synced.

A failed transfer stays pending. A later unlock, save or manual retry
can catch up the affected bucket. A different object pauses that bucket.
A same-vault copy at another revision can be explicitly replaced after
checking the operator's chosen digest again. Another salt, or different
bytes at the same revision, prevents replacement. A password change ties
each bucket's own predecessor to the successor salt. Completion at one
bucket cannot authorize another bucket's write.

## Verification

Android instrumentation exercises independently enabled and disabled
buckets, restart, first enable, failed transfers, conflicts and password
rotation. It checks SigV4 hosts, regions and conditional headers. The
emulator exercises the visible switches and device credential prompts.
Two isolated TLS RustFS instances stand in for Backblaze and R2. Linux
opens the saved Android edit from each bucket separately.

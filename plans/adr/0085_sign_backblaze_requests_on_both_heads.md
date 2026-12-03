# ADR 0085 — Sign Backblaze requests on both heads

## Status

Accepted. The operator directed it on 2026-12-03, after the quantum review
of the Bitcoin proposal found the Backblaze application key on the wire.
Keptino has no users besides the operator. So both heads leave the native
API in one breaking change, with the interoperability harness and the
documentation. No mixed period exists. This record replaces ADR 0014's
"`backblaze` keeps its own API". Claude wrote the Linux part, Codex the
Android part and the harness, and Gemini the documentation.

## Why

The B2 native API authorizes with `b2_authorize_account`, which takes the
application key ID and the application key in HTTP Basic Auth. Both heads
call it before every download and every upload: Linux in
`linux/src/storage/remote.rs`, Android in `VaultStorage.kt`. The key is
long-lived, so every sync sends it again, protected by TLS alone.

Measured on 2026-12-03 with OpenSSL 4.0.3: `api.backblazeb2.com` and
`s3.us-west-004.backblazeb2.com` negotiate X25519 and refuse a handshake
that offers only the hybrid X25519MLKEM768; `cloudflare.com`, as a
control, accepts it. The Linux head's rustls 0.23.46 already prefers the
hybrid, so the stores that offer it get it. Backblaze does not offer it. Three groups can
read the key:
- anyone who records the traffic today and breaks X25519 later;
- a TLS-intercepting proxy;
- a certificate the machine wrongly trusts.

The key cannot decrypt the vault. It can read the ciphertext, and replace
or delete the object, so it can roll a vault back or destroy it. The other
providers sign each request with SigV4, so their secret never leaves the
machine.

## Decision

**Backblaze speaks B2's S3-compatible API.** Requests are signed by
`libkeptino::s3`, as for `aws`, `gcs` and `r2`. The request:
- path-style;
- endpoint `https://s3.<region>.backblazeb2.com`;
- signing region `<region>`.
The region must be lowercase letters, digits and hyphens, the rule
the other providers' locations follow. A request carries an HMAC
signature valid for one request and a few minutes, never the key.

**The credential keeps its name.** The systemd-creds name `backblaze`, the
`backblaze.cred` file and the provider name are unchanged, as CLAUDE.md
requires. The contents take the layout of `aws`, `gcs` and `r2`: bucket,
region, key ID and application key, separated by NUL.

**The native credential is refused.** A credential in the old
three-field form (key name, key ID, application key) is refused before any
request is made, with "Backblaze now uses its S3-compatible API. Run setup
with --configure-storage backblaze." Nothing falls back to Basic Auth. As
for any provider error at unlock, an existing local copy still opens and
saves locally, and the message says why.

**The native code leaves.** `b2_authorize_account`, the upload-URL call
and the SHA-1 upload checksum leave the Linux head. So do the crates only
they used: `sha1`, `serde_json` and `reqwest`'s `json` feature.

**The object is unchanged.** One object, `<database name>.keptino`, holds
the Base64 text, under the same percent-encoded name. An object the native
API wrote should read through the S3 API as it is (see Limits). A missing object is the
S3 `NoSuchKey`, read by `s3::is_missing_key`.

**Writes stay unconditional.** B2's S3 API answers `501 NotImplemented`
to `PUT` with `If-None-Match: *` and to `PUT` with `If-Match`. This was
measured on 2026-12-03 on the operator's bucket in `us-west-004`, with a
throwaway object. Backblaze keeps today's rules:
- Its fetches stay marked unconditional.
- Every save is last-writer-wins.
- On Linux, Create fetches once more just before uploading (ADR 0018);
  Android refuses Create on Backblaze (ADR 0017).
If it were treated like the other S3 stores, every save would fail.

**No server-side encryption header.** The native upload asked for
`X-Bz-Server-Side-Encryption: AES256`. The S3 form is an `x-amz-` header,
which SigV4 requires to be signed. That would change the shared signer for
a second layer under an object that is already encrypted on the device.
The bucket's default encryption setting gives the same server-side
encryption without it.

**Setup asks for the endpoint.** `setup.sh --configure-storage backblaze`
and `--reset-backblaze` ask for:
- the bucket name;
- the bucket's S3 endpoint as the Backblaze bucket page shows it,
  `s3.us-west-004.backblazeb2.com`, or the bare region;
- the key ID and the application key.
Setup stores the region. A bucket name is 6 to 63 lowercase letters,
digits, hyphens and periods, which Backblaze allows in path-style names.
The hint names a key restricted to the vault bucket. The master application
key and keys made before May 2020 cannot use the S3 API. An ordinary setup
run checks the saved credential's shape. It takes the four fields and
stops at the native form, naming `--configure-storage backblaze`.

**Android.** Backblaze goes through the shared SigV4 signer over JNI, as
R2 does. Each request goes to the fixed HTTPS regional host
`s3.<region>.backblazeb2.com`, path-style, with the bucket in the path. The
object is the same Base64 text. Settings hold the bucket, the region, the
key ID and the application key. The native client and the debug-only
Backblaze API base URL leave.
- Create on a Backblaze install stays refused (ADR 0017): B2 has no
  atomic create.
- A save fetches again, compares with what was synced, and then uploads
  unconditionally.
- Settings saved for the native API need Change setup before the head
  syncs again. Explicit offline recovery with the stored pepper still
  works. Nothing falls back to Basic Auth.
- Provisioning over USB carries R2 settings only and has no Backblaze
  fields, so it does not change.

**Interoperability harness.** `android/interop` runs both heads against
signed S3 instead of `b2mock.py`, which is removed with its native-API
fixtures.

**Documentation.** `README.md` updates the Cloud sync section, Backblaze
provisioning row, `--reset-backblaze` fields, and the security-review status
pointer. `doc/security-review-vs-keepassxc-2026-11-26.md` records the
Backblaze Basic Auth finding, the X25519-only TLS measurement, this fix
across both heads, the key-retirement steps, and Keptino's remaining
cryptographic inventory. `doc/audit-guide.md` updates its sync summary for
Backblaze's S3-compatible SigV4 path. `android/README.md` is updated with
the Android changes.

**The old keys are retired.** Once both heads sync with a new
bucket-restricted key, the operator deletes in the Backblaze console the
keys Keptino used before. Before deleting each one, check
that nothing else uses it. Other application keys on the account are not
Keptino's to retire. Recorded traffic then holds only dead keys.

## Limits

- Two devices creating the same name at once can still race on
  Backblaze (ADR 0018).
- A recorded signed request is still readable to whoever breaks the TLS.
  It names the object and authorizes that one request for a few minutes.
  It does not reveal the key.
- This is a breaking change. After upgrading, each head is configured
  again. Until then it syncs nothing, and it says so at each unlock.
- An object the native API wrote is expected to read through the S3 API
  under the same name. That is not tested, because the operator moves to a
  new bucket that only the S3 API writes.

## Acceptance

- The Backblaze region becomes the endpoint `https://s3.<region>.backblazeb2.com`
  and signing region `<region>`. An empty region or one with other characters
  is refused.
- A signed Backblaze `GET` and `PUT` go to
  `/<bucket>/<percent-encoded name>` on that host. They carry SigV4 headers and
  no `Authorization: Basic`.
- A three-field credential is refused with the setup message, and no
  request is built.
- `NoSuchKey` from Backblaze is a missing vault; any other error is not.
- Backblaze fetches stay unconditional, so a save over one sends no
  precondition.
- No `basic_auth`, `b2api` or `sha1` remains in `linux/`, and no `b2api`
  or `b2_authorize_account` in `android/`.
- `linux/test_setup.py`, run by `ci/check.sh`, drives setup's own
  functions with stand-ins for `systemd-ask-password` and `systemd-creds`:
  - each of `s3.us-west-004.backblazeb2.com`,
    `https://s3.us-west-004.backblazeb2.com` and `us-west-004` writes the
    four fields with region `us-west-004`;
  - a dotted bucket name is accepted;
  - an uppercase, short, underscored or double-dotted bucket name, and an
    endpoint of another domain, over plain HTTP, with a path or with a
    space, each write nothing;
  - the shape check takes four fields and refuses the native three.
- On the operator's new bucket in `us-west-004`, with a new key:
  - Linux creates a vault and saves it;
  - with its local copy removed, Linux opens it from the bucket alone;
  - Android opens it, saves, and Linux opens Android's save. This is the
    operator's acceptance on real devices, separate from the automated
    runs.
- Each head refuses its own settings from the native API, with the
  message to configure again.
- Android refuses Create on Backblaze. Its save fetches, compares and
  uploads without a precondition. Settings for the native API ask for
  Change setup, and offline recovery with the stored pepper still opens.
- The interoperability run passes against signed S3.
- On a throwaway object, `PUT` with `If-None-Match: *` and with `If-Match`
  both answer `501 NotImplemented`, and a missing object is `404 NoSuchKey`.
- `ci/check.sh` passes.

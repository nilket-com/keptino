# Merge evidence: recovery, downgrades, and retirement

When a head merges a vault across a password change, it writes **merge
evidence** beside the vault in `<name>.keptino.merge` (on Linux,
`~/.config/keptino/<name>.keptino.merge`). Merge evidence records the exact
digest of the installed vault file, the digests the head may write over, and
the salts whose forks stay held (ADRs 0099, 0100, and 0102).

## Damaged merge evidence

If `<name>.keptino.merge` cannot be read, does not parse, or does not cover
the installed vault file (or, on Linux, `<name>.keptino.rekey` cannot be
read or does not parse), the head replaces it with a guard bound to the
installed file and shows once:

> This vault's merge evidence was damaged. Copies under other protection stay
> held until every bucket holds this copy.

The same line appears once after upgrading from a build before ADR 0102
while merge evidence stood: Linux merge lines in `<name>.keptino.rekey`, or
Android evidence not bound to the installed file. The upgrade alone can
trigger this message; the earlier exceptions become a guard. To release a
copy that merge allowed, merge it again with **Merge with this copy**.

While a guard stands, every bucket copy under other protection (another
password, other security keys, or another cost) stays held. An exception
comes only from the exact local copy installed before a rekey or from a copy
you open and merge, never from the lost evidence or from an older copy merely
verified in a bucket. Rekeys carry the guard forward. Opening a bucket copy
in place of this device's copy while merge evidence stands also leaves a
guard bound to the copy opened (without a message when the prior evidence
matched the installed local file; adopting over damaged evidence shows the
recovery line above).

If the guard cannot be written to disk, the head enforces the same guard in
memory for the session, refuses rekeys and merges across other protection,
and shows:

> This vault's merge evidence is damaged.

If this device has no readable copy of the vault while merge evidence exists,
unlock shows the same line and offers the bucket copies instead of opening
one by itself. Choose the copy to keep; the head binds a guard to it.

## Releasing a held copy

- **If you can open the bucket copy**: open **Storage** and choose
  **Merge with this copy**. Both heads allow merging across a password,
  security key, or cost change.
- **If you cannot open the bucket copy**: **Replace with this device's copy**
  (Linux) and **Replace bucket copy** (Android) do not apply, because they
  are limited to the same salt and held copies stay blocked. Release the
  bucket through the empty-bucket recovery path:
  1. Check that this device's copy of the vault opens. Save a separate copy
     of the remote `<name>.keptino` object elsewhere if its edits may still
     be needed.
  2. Delete the `<name>.keptino` object from the bucket in your storage
     provider's console.
  3. Reopen the vault or press **Save** so the head checks the bucket and
     sees it empty. On Android, **Retry pending buckets** skips `Conflict`
     rows, so reopen or save instead.
  4. If the bucket previously held a verified copy of this vault, it now
     reports `No copy of this vault now.` Choose **Upload this device's
     copy** in **Storage** (ADR 0091) to write this device's copy there. If
     the bucket had no verified copy before, it follows the existing
     empty-bucket rules.

## Retiring merge evidence

Both heads remove `<name>.keptino.merge` (intact or a guard) only when, in
one settlement attempt:

- at least one bucket is switched on;
- every bucket with a record for this vault is switched on; and
- every switched-on bucket is read fresh at this device's installed digest.

Switching a bucket off keeps its record on both heads, so merge evidence
waits until the bucket is switched back on. Android has no profile removal,
so switching it back on is its only path.

### Linux profiles removed outside Keptino

On Linux, each vault's bucket records live in
`~/.config/keptino/<name>.verified` (one `<profile> <value>` line per
bucket, including `never` and `absent` lines). Switching a bucket off leaves
its line in place. Deleting a profile's credential file (`<provider>.cred` or
`storage-<profile>.cred`) outside Keptino can leave that profile switched on
and unreachable until switched off, and leaves its line in
`~/.config/keptino/<name>.verified`. Either state keeps
`<name>.keptino.merge` and its holds.

To let merge evidence retire after removing a profile outside Keptino:

1. Switch the removed profile off in **Storage** if it is still switched on,
   then close Keptino.
2. Remove only the retired profile's line from
   `~/.config/keptino/<name>.verified`. Keep the rest of the file intact so
   other buckets keep their verified records.
3. Reopen the vault so the remaining switched-on buckets can be read fresh
   and retire the merge evidence.

## Downgrading while merge evidence stands

Both heads write `<name>.keptino.merge` as a version 2 JSON object
(`{"version": 2, "entries": [...]}`).

- **Linux**: downgrading Keptino while `<name>.keptino.merge` exists is not
  supported. Builds from before ADR 0102 read merge lines only from
  `<name>.keptino.rekey` and ignore `<name>.keptino.merge`, which fails open
  and drops the holds. Let every bucket settle so Keptino removes
  `<name>.keptino.merge` before downgrading.
- **Android**: builds from before ADR 0102 expect a JSON array in
  `<name>.keptino.merge`, fail to parse the version 2 object, and treat it as
  damaged, failing closed.

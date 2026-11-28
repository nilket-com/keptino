# ADR 0042 — Choose the protection strength

## Status

Accepted. Promotes `plans/proposals/vault_protection_strength.md` for
the core and Linux; Android follows under its own decision.

## Why

Every new vault gets one Argon2id cost, 256 MiB and three passes
(ADR 0024), and nothing can change a vault's cost later. A user with
memory to spare cannot buy a stronger vault. A vault set higher than a
machine can hold fails there with a generic error. The cost is already
recorded in the vault (`kdf_m`, `kdf_t`, `kdf_p`) and checked by the
mirror, so the format needs no change.

## Decision

**What is a setting.** Only memory and passes. Lanes stay at one: the
Rust Argon2id runs lanes one after another, so more only slows the user.
The cipher and the pepper derivation from the seed stay fixed.

**Presets and fields.** `libkeptino` names three presets:
- Standard: 256 MiB × 3, the default.
- Strong: 1 GiB × 3.
- Desktop: 4 GiB × 1, the cost of vaults that record none.

The Create screen and the keys screen show memory (MiB) and passes as
two editable fields. A preset fills them in, and the user may type any
value. `KdfParams::from_setting` enforces the release floor and the
ceiling:
- memory 64 MiB to 64 GiB;
- passes 1 to 10;
- one pass only from 2 GiB, RFC 9106's first recommendation.

A value outside these is named next to the fields, and nothing starts.
A debug build still derives at the 4 MiB test cost.

**Readers** accept up to 64 GiB, up from 16 GiB.

**Fit and estimate.** Before Create, a strength change or an unlock,
Linux compares the arena with nine tenths of `MemAvailable`. The arena
is locked into memory and cannot swap. A cost that does not fit is
refused with the memory it needs and the memory free; an unlock says
"This vault cannot open here." The estimate under the fields comes from
one 64 MiB, one-pass derivation, scaled by memory and passes. No arena
larger than the real derivation's ever exists.

**Changing the strength.** A section on the keys screen:
- It needs the master password, a vault with no draft and nothing
  unsaved, and a cost other than the current one.
- With key slots, any enrolled key releases the roaming secret.
- The password is checked as for any rekey (ADR 0041).
- A new master key is derived under a fresh salt at the new cost, and
  the vault records the cost (`Database::set_kdf`). The slots carry
  over, because the roaming secret they wrap is unchanged. The user
  saves as after any rekey.

This is the one exception to ADR 0024's rule that nothing changes a
recorded cost. Save, sync and key rekeys still keep it.

## Limits

- Copies saved before a change, including generations, bucket versions
  and backups, keep the old strength and still open at it.
- Raising the strength above what another synced device can hold locks
  that device out until the strength is lowered elsewhere.
- Builds from before this decision refuse a vault recorded above 16 GiB
  as damaged.
- The fit check reads free memory at that moment, so it can still pass
  and the derivation fail.
- Android adopts the presets, fields, fit check and change under
  Codex's decision.

## Acceptance

- The presets pass the floor.
- Below 64 MiB, above 64 GiB, 0 or 11 passes, and one pass below 2 GiB
  are each refused with the field named.
- A recorded 64 GiB parses, and one KiB more does not.
- A set cost survives saves.
- A strength change keeps the slots and checks the password, with the
  roaming secret when there are slots.
- The keys screen refuses a change with unsaved work or no change, and
  applies the result: new salt, new cost, unsaved.
- The fit check refuses an arena over nine tenths of free memory.
- `ci/check.sh` passes.

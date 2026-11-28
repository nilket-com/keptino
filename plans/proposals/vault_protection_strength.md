# Proposal — Choose a vault's protection strength at setup

Status: promoted to ADR 0042 for the core and Linux (2026-11-28); the
Android pair is pending. Operator decisions are recorded at the end.

## Why

Every new vault gets one fixed Argon2id cost: 256 MiB, three passes, one
lane (`KdfParams::CREATE`). Vaults that record no cost open at 4 GiB. The user can't choose a cost when creating a vault, and can't
change it later. Two problems follow:

- A user who only ever unlocks on a desktop can't buy a stronger vault.
- A vault set to more memory than a phone can allocate never opens on
  that phone. This is the Android 4 GiB problem in production rather than
  in tests.

The cost is already recorded in the vault (`kdf_m`, `kdf_t`, `kdf_p`),
authenticated by the mirror check, and honored by every reader. This
proposal therefore needs no format change, only a choice at setup, a way to
change the cost later, and guards.

## What is and is not a setting

Only the Argon2id cost becomes a choice. The rest stays fixed, because
choices there add attack surface and add nothing for the user:

| Part | Choice? | Why |
| --- | --- | --- |
| Argon2id memory and passes | Yes: presets fill two editable fields | The one real trade: guessing cost against unlock time and device memory |
| Argon2id lanes (`p`) | No, always 1 | The Rust implementation runs lanes one after another, so more lanes only slows the user. Readers still accept 1–16 |
| Cipher, nonce, salt size | No | XChaCha20-Poly1305 with fresh 24-byte nonces has no weaker sibling worth offering. Cipher agility is a known source of downgrade bugs |
| Pepper derivation from the seed | No | 4 GiB, four passes, salt `digipepper`. The seed must give the same pepper on any machine before any vault exists, so its cost can't live in a vault |
| Security keys | Already a setting | Keys screen (ADR 0012/0013) |

## Presets

Presets are shown by name, with the measured unlock time and the memory
each needs.

| Preset | Memory | Passes | Memory × passes | Notes |
| --- | --- | --- | --- | --- |
| Standard (default) | 256 MiB | 3 | 0.75 GiB | Today's `CREATE`; opens on any supported phone |
| Strong | 1 GiB | 3 | 3 GiB | Phones with 6 GB of RAM or more |
| Desktop | 4 GiB | 1 | 4 GiB | The cost of vaults that record none; desktops, or phones that can allocate it |

Both heads show the memory (MiB) and passes as two editable fields. A
preset fills them in, and the user may change either. Memory takes any
whole number of MiB from 64 to 65,536 (64 GiB), and passes take 1 to 10. Lanes
stay at 1. The floor, the ceiling and the device-fit check below apply to
whatever the fields hold, and a value that fails is named next to its field.

The core defines a release floor, above the RFC 9106 and OWASP minimums:
at least 64 MiB, and at least two passes below 2 GiB. One pass is allowed
from 2 GiB, RFC 9106's first recommended setting. A release build refuses
to create, or to change to, any cost below the floor. Debug and
`test-support` builds keep the 4 MiB test cost (ADR 0040).

Readers accept 4 MiB to 64 GiB, up from 16 GiB, so that a vault set high
opens anywhere it fits. A vault recorded above 16 GiB does not open in
builds made before this change; they report it as damaged.

## Device fit

Before creating or changing the cost, the head checks the chosen preset
against the device:

- Linux: the memory must fit in what `mlockall` can lock and in the
  available RAM. Otherwise the preset is disabled, with the reason shown.
- Android: the same check against `ActivityManager.MemoryInfo` and the
  process's large-heap limit. The derivation arena is native, so the large-heap
  limit matters only as a signal.
- Both: one timed derivation at the chosen cost, run in the background
  while the user types the password, gives the "about N seconds here"
  label. Nothing is stored. Create or Change cancels the probe, or waits
  for it, before allocating the real arena, so two arenas never exist at
  once.

When opening a vault whose recorded memory exceeds what the device can
allocate, the head says so ("this vault needs 4 GiB; this phone can give
1.5 GiB") instead of a generic failure. It offers no override.

## Changing the strength later

The vault settings gain "Protection strength". Changing it is a rekey:
- Derive with the current cost, as an unlock does, including any security
  key.
- Then derive a new key under a fresh salt at the new cost.
- Record the new `kdf_*`, and save under the ordinary upload guard.

As on the keys screen, the action needs a vault with no unsaved changes
and no entry open for editing, so a draft is never dropped or folded into
the rekey. If the rekeyed copy only reaches the local file, the head warns
as it does for any save that did not upload.

This replaces ADR 0024's rule that nothing changes a recorded cost, but only
for this explicit action. Save, sync and security-key rekeys still preserve
the cost. With security keys enrolled, the roaming secret carries over
unchanged; only the password-side derivation is repeated.

Limits, stated in the UI:
- Copies made before the change keep the old cost and still open at it. That
  covers the three local generations, bucket versions and backups.
  Lowering the strength is immediate. Raising it protects future copies
  only.
- Lowering below what another device needs is fine. Raising above what
  another synced device can allocate locks that device out. The head
  warns, but it can't know every device.

## Threats

- A bucket writer who edits the plaintext `kdf_*` can't produce a vault
  that opens. The cost is mirrored inside the authenticated payload, and a
  wrong cost only derives a wrong key. They can set an absurd cost to make
  the unlock fail or stall. The reader's upper bound (64 GiB) and the
  device-fit check, applied before the arena is allocated, turn that into
  a clear refusal, not an out-of-memory kill.
- A cost is never lowered silently. Only the user's explicit action changes
  it, and only after a successful unlock.

## Ownership and cadence

- `libkeptino` (Claude): presets, release floor, device-fit inputs, and a
  `change_cost` rekey in the core, with tests.
- `linux/` (Claude): preset picker on Create, "Protection strength" in
  settings, the open-time memory message.
- `android/` (Codex): the same three on Android.
- `doc/`, README (Gemini): user-facing description.

Pairs:
1. Core and Linux: presets and editable fields, floor, the 64 GiB
   ceiling, device fit, and changing the strength.
2. Android: the same.

No format marker, AAD, fixture or bound name changes.

## Operator decisions (2026-11-28)

1. The three presets and their numbers stand.
2. 4 GiB is an ordinary preset, Desktop. Memory and passes can be set
   directly on both heads, with presets filling them, up to 64 GiB. Readers
   accept up to 64 GiB.
3. Changing the strength ships in the first pair with Create.

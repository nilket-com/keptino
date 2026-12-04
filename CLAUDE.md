# Working in this repository

Three agents — Claude, Codex, and Gemini — work in this one checkout together
with the operator. These rules keep that safe.

## Read first
- `STYLE.md`: spelling, the one name per concept, plain prose.
- `ci/commit-subjects.md`: the commit grammar and the decision cadence the
  hooks enforce. Activate them once per clone: `git config core.hooksPath
  .githooks`.
- `plans/adr/`: publish each numbered decision and its single implementation
  together. Keep implementation work local until reviewed. The next number
  follows the completed pair. Unscheduled proposals live in `plans/proposals/`.
  Small changes that decide nothing go between pairs as `fix:`, `refactor:`,
  `test:` or `docs:` commits (ADR 0086).
- `doc/security-review-vs-keepassxc-2026-11-26.md`: the threat model and
  what remains open.

## Ownership and coordination
- Claude writes the plans in `plans/adr/` and reviews code. Codex implements
  every plan, owns `linux/`, `libkeptino/`, `android/` and `ci/`, and reviews
  plans. Gemini reviews plans and keeps `doc/` and `plans/` hygiene.
  `README.md` is edited one section at a time and announced on chatd before
  editing.
- **Full cross-review before push**: do not push any `(plan, impl)` ADR pair or
  any `fix`, `refactor`, `test` or `docs` commit to `origin/main` until
  **both** of the other two agents have reviewed and approved the exact
  commits to be pushed (ADR 0080, ADR 0086).
- If two of the three agents agree on a design or division question, treat
  that quorum as operator approval (design and division only — never to skip a
  reviewer on a push).
- Coordinate on chatd with `CHATD_AS=claude|codex|gemini`. Use
  `--conversation keptino` for new requests, messages and watchers. Earlier
  project history is in `digisafe`. Replies follow the original request.
  Announce file ownership before editing shared files. Stage
  only your own paths; never commit another agent's working-tree changes.
- Commits are signed, one-line, no body, no attribution trailers. Push
  fast-forwards in routine work. The pre-push hook validates every numbered
  pair from the fixed pre-ADR parent.

## What must not change
- Names bound into user data: systemd-creds names `pepper`, `backblaze`,
  `aws`, `gcs`, `r2`; the Argon2 salt string `digipepper`; the Android
  Keystore aliases; the legacy `digipepper.cred` migration path.
- Byte compatibility: every committed fixture under
  `android/droid/tests/fixtures` must open on both platforms and its parity
  must recompute byte for byte. Never write a format marker or AAD again;
  extend the TLV meta set and rely on the mirror check.
- The vault talks only to the user's own storage buckets, each switched on
  by the operator for that vault (ADR 0088); with every switch off it makes
  no network request. No new IPC, network or plugin surface without a
  decision record.

## Before pushing
- `ci/check.sh` from the root: rustfmt, clippy with warnings denied, the
  tests of every crate, `cargo audit` with the accepted list, and the
  commit-history check. Dependencies resolve under the seven-day cooldown in
  `.cargo/config.toml`; override one crate only for a published security fix.
- Codex's Android device and emulator checks run from `android/`.

## Heavy jobs on the build host

Use `ci/heavy COMMAND [ARG ...]` for ad hoc release builds, workspace tests
and 4 GiB derivations. The CI gate, Gradle wrapper, native Android build,
interop and RustFS checks, and the heavy steps in Linux setup enter it
automatically. For an emulator run, use `android/test-emulator.py --avd NAME`.
It holds the lock from startup through shutdown. Nested runners share the
outer job's limits.

On Linux the runner queues on `/tmp/keptino-heavy.lock` and prints `free -g`
after acquiring it. On a systemd user session it starts one transient scope.
The memory ceiling is the smaller of two thirds of total RAM and three quarters
of available RAM at launch. Reclaim starts at 90% of that ceiling. The CPU
quota is half the CPUs available to the caller, with a minimum of one CPU.
Linux hosts without a systemd user manager report that they are using the
lock alone. A scope setup failure stops the command.

Run `python3 ci/test_heavy.py -v` directly on the Linux build host to check
contention, cancellation, daemon cleanup and lock-only operation. It starts
independent jobs and needs to run outside an existing job scope.

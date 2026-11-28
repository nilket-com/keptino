# ADR 0048 — Document how a release is signed

## Status

Accepted.

## Why

ADR 0047 chose a TPM-sealed primary release key behind a PIN, used
through `ssh-tpm-agent`. Signing 0.3.0 with it took several attempts.
Ubuntu's `ssh-tpm-agent` 0.8.0 needs three things nothing in the
repository mentioned:
- `keyutils`. Without `/sbin/request-key`, its keyring lookup of a cached
  PIN returns ENOENT, which the agent reports as "no such file or
  directory" without ever asking.
- An askpass program, because the agent runs without a terminal.
- The `tss` group in the signing shell, for `/dev/tpmrm0`.

Also, `ssh-tpm-add` finds the agent through `SSH_TPM_AUTH_SOCK`, not
`SSH_AUTH_SOCK`. The next release should not have to rediscover these.

## Decision

`doc/releasing.md` records:
- the one-time host setup;
- the per-release sequence: reproducibility check, build and sign, tag,
  publish;
- the exact signing command that signed 0.3.0;
- what to do if the primary key is lost.

The agent runs only for the signing command, so the PIN it caches goes
away when the command ends.

## Limits

Documentation only. The steps are for Ubuntu with `ssh-tpm-agent`
0.8.0. Another version or distribution may differ.

## Acceptance

The guide's commands match the ones that produced the verified 0.3.0
signature, and `ci/check.sh` passes.

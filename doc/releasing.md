# Releasing Keptino

How a release is built, signed and checked (ADR 0031, ADR 0047). The
steps are the ones that signed 0.3.0.

## Once per release host

The primary release key is an ECDSA P-256 key sealed in the host's TPM
and used through `ssh-tpm-agent`. On Ubuntu, signing with it needs:

```sh
sudo apt install ssh-tpm-agent keyutils ssh-askpass-gnome
sudo usermod -aG tss "$USER"      # then log out and back in
```

- `keyutils` provides `/sbin/request-key`. Without it, ssh-tpm-agent
  0.8.0's lookup of a cached PIN fails with "no such file or directory",
  and the agent never asks for the PIN.
- `ssh-askpass-gnome` is the PIN dialog. The agent runs without a
  terminal, so it asks through `SSH_ASKPASS`.
- The `tss` group grants access to `/dev/tpmrm0`. A shell started before
  the group was added lacks it until the next login; `sg tss -c` runs
  one command with it.

The key itself was made once with
`ssh-tpm-keygen -C keptino_tpm -f ~/.ssh/keptino_tpm`, with a PIN. Its
public half and the offline backup's are in `allowed_signers`.

## Each release

1. Land the release decision: version bumps and notes under
   `doc/releases/`.
2. Check the release commit reproduces and names no builder path:
   `linux/repro-check.sh COMMIT`.
3. From a clean checkout at that commit, build and sign. The agent runs
   only for this command and forgets the PIN when it exits. `ssh-tpm-add`
   finds the agent through `SSH_TPM_AUTH_SOCK`, not `SSH_AUTH_SOCK`.

   ```sh
   sg tss -c '
   cd ~/work/keptino || exit 1
   SSH_ASKPASS=/usr/bin/ssh-askpass SSH_ASKPASS_REQUIRE=force ssh-tpm-agent --no-load & agent=$!
   trap "kill $agent 2>/dev/null" EXIT
   sleep 1
   export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/ssh-tpm-agent.sock" SSH_TPM_AUTH_SOCK="$XDG_RUNTIME_DIR/ssh-tpm-agent.sock"
   ssh-tpm-add ~/.ssh/keptino_tpm.tpm && linux/build-deb.sh --sign ~/.ssh/keptino_tpm.pub
   '
   ```

   It ends with "Release verified." and the checksums, which match the
   reproducibility check's.
4. Tag the commit with a signed tag (`git tag -s vX.Y.Z`) and push the
   tag.
5. Publish `target/deb/`: the package, `BUILDINFO`, `SHA256SUMS` and
   `SHA256SUMS.sig`, with the notes.

## If the primary key is lost

Sign with the offline backup key (`linux/build-deb.sh --sign` with its
private file). Then land a decision that removes the lost key from
`allowed_signers` and adds its replacement.

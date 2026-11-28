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

## Android release APK

Start in a clean checkout of the verified release tag. Set up the SDK and
JDK as described in the [Android build prerequisites](../android/README.md#build-prerequisites).
Use the same Bash session for the build and checks below.

Rust panic locations can include the Cargo registry, checkout and Rust
standard library source paths. Remap all three. Force Gradle's native
build task to run because its declared inputs omit the compiler flags.

```bash
root=$(git rev-parse --show-toplevel)
cd "$root"
cargo_home=$(cd "${CARGO_HOME:-$HOME/.cargo}" && pwd -P)
rust_src="$(rustc --print sysroot)/lib/rustlib/src/rust"
compiler_commit=$(rustc -vV | sed -n 's/^commit-hash: //p')
printf -v CARGO_ENCODED_RUSTFLAGS '%s\x1f%s\x1f%s' \
    "--remap-path-prefix=$cargo_home=/cargo" \
    "--remap-path-prefix=$root=/keptino" \
    "--remap-path-prefix=$rust_src=/rustc/$compiler_commit"
export CARGO_ENCODED_RUSTFLAGS
(cd android && ./gradlew :app:buildNative --rerun :app:assembleRelease)
```

Scan the uncompressed contents. Each shipped ABI has its own copy of
`libdroid.so`. A search of the raw APK can miss paths in compressed members.

```bash
check_apk_paths() {
    python3 - "$1" "$HOME" "$root" "$cargo_home" "$rust_src" <<'PY'
import os
from pathlib import Path
import sys
from zipfile import ZipFile

prefixes = {os.fsencode(p.rstrip("/") + "/") for p in sys.argv[2:]}
with ZipFile(sys.argv[1]) as apk:
    for abi in ("arm64-v8a", "x86_64"):
        apk.getinfo(f"lib/{abi}/libdroid.so")
    for member in apk.infolist():
        data = apk.read(member)
        if any(p in data or p in os.fsencode(member.filename) for p in prefixes):
            sys.exit(f"Builder path in {member.filename}")
print(f"Builder path check passed for {Path(sys.argv[1]).name}")
PY
}
check_apk_paths android/app/build/outputs/apk/release/app-release-unsigned.apk
```

If a path is found, correct the remapping, rebuild and repeat the check
before signing. After signing, run `check_apk_paths "$signed_apk"` on the
exact APK to distribute. Use the SDK's `apksigner verify --print-certs` and
compare the signer certificate SHA-256 with the trusted Android release pin.
Check the embedded lineage if the installation has one. Record
`sha256sum "$signed_apk"` as the download checksum. The 0.3.0 Samsung
installation matched the retained signed APK byte for byte. Independent
Android build reproducibility has not been established.

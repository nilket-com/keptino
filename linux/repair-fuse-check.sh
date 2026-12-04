#!/usr/bin/env bash
# Requires libfuse 2 development headers, fusermount, /dev/fuse and a C compiler.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
if [[ ${KEPTINO_HEAVY_ENTRY:-} != "$$" ]]; then
    exec ci/heavy "$root/linux/repair-fuse-check.sh" "$@"
fi
cargo build --locked -p interop --bin linux-vault
bin=$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys;print(json.load(sys.stdin)["target_directory"]+"/debug/linux-vault")')
work=$(mktemp -d)
mountpoint="$work/home/.config/keptino"
mkdir -p "$mountpoint" "$work/backing" "$work/bin"
cleanup() {
    if mountpoint -q "$mountpoint"; then fusermount -u "$mountpoint"; fi
    if [[ -n ${server:-} ]]; then kill "$server" 2>/dev/null || true; wait "$server" || true; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
cc -Wall -Wextra -Werror linux/tests/repair-fuse.c $(pkg-config --cflags --libs fuse) -o "$work/server"
fixture="$root/android/droid/tests/fixtures/linux-debug-unmarked.keptino"
cp "$fixture" "$work/backing/main.keptino"
: > "$work/backing/main.storage"
manifest="$root/android/droid/tests/fixtures/manifest.json"
python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["pepper_hex"])' "$manifest" > "$work/backing/pepper.cred"
password=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["password"])' "$manifest")
printf '#!/bin/sh\nexec cat "$4"\n' > "$work/bin/systemd-creds"
chmod 700 "$work/bin/systemd-creds"
KEPTINO_FUSE_BACKING="$work/backing" "$work/server" -f -s -o use_ino,attr_timeout=0,entry_timeout=0 "$mountpoint" 2>"$work/server.log" &
server=$!
for _ in {1..100}; do mountpoint -q "$mountpoint" && break; kill -0 "$server" || { cat "$work/server.log" >&2; exit 1; }; sleep 0.05; done
mountpoint -q "$mountpoint"
python3 - "$mountpoint/main.keptino" <<'PY'
import errno, os, sys
with open(sys.argv[1], "rb", buffering=0) as vault:
    try:
        os.pread(vault.fileno(), 4096, 4096)
    except OSError as exc:
        if exc.errno != errno.EIO:
            raise
        print("Kernel returned EIO for bytes 4096..8192.")
    else:
        raise RuntimeError("kernel returned bytes from the refused block")
PY
read_vault() {
    env HOME="$work/home" PATH="$work/bin:$PATH" "$bin" read main "$password"
}
# Failed authentication never triggers a write-back or advances the floor.
original_inode=$(stat -c %i "$work/backing/main.keptino")
if env HOME="$work/home" PATH="$work/bin:$PATH" "$bin" read main wrong-test-password > "$work/refused" 2>"$work/status"; then exit 1; fi
test "$(stat -c %i "$work/backing/main.keptino")" = "$original_inode"
test ! -e "$work/backing/main.revision"
# An irreparable local file with every switch off keeps its pending rekey.
printf 'damaged local vault' > "$work/backing/lost.keptino"
printf 'none\n%064d\n1\n\n' 0 > "$work/backing/lost.keptino.rekey"
cp "$work/backing/lost.keptino.rekey" "$work/marker-before"
: > "$work/backing/lost.storage"
if env HOME="$work/home" PATH="$work/bin:$PATH" "$bin" read lost "$password" > "$work/refused" 2>"$work/status"; then exit 1; fi
grep -F 'damaged beyond its repair data' "$work/status"
cmp "$work/marker-before" "$work/backing/lost.keptino.rekey"
test ! -e "$work/backing/lost.keptino.damaged"
# A refused write before the rename still opens in memory and reports it.
touch "$work/backing/fail-write"
read_vault > "$work/in-memory" 2>"$work/status"
grep -F 'recovered in memory' "$work/status"
rm "$work/backing/fail-write"
# Refuse the directory sync after the rename. The revision floor and
# verified bucket lines must not move. Re-arm the original faulty inode
# through its saved link for the final successful recovery.
ln "$work/backing/main.keptino" "$work/backing/original"
rm -f "$work/backing/main.revision"
touch "$work/backing/fail-sync"
if read_vault > "$work/uncertain" 2>"$work/status"; then exit 1; fi
grep -F 'Unlock again' "$work/status"
test ! -e "$work/backing/main.revision"
test ! -e "$work/backing/main.verified"
rm "$work/backing/fail-sync"
mv -f "$work/backing/original" "$work/backing/main.keptino"
read_vault > "$work/entries" 2>"$work/status"
grep -F "The vault file was repaired after storage refused part of it." "$work/status"
cmp "$mountpoint/main.keptino" "$fixture"
test ! -e "$mountpoint/main.keptino.1"
read_vault > "$work/reopened"
cmp "$work/entries" "$work/reopened"
echo "Reopened through the Linux CLI. Stored bytes match the fixture. No generation rotated."

python3 linux/tests/repair-stale.py "$bin" "$root/android/droid/tests/fixtures" "$work"

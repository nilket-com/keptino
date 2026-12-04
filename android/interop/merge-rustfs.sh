#!/usr/bin/env bash
# Both heads merge the other's independently saved fork fetched through RustFS.
set -euo pipefail
if [[ ${KEPTINO_HEAVY_ENTRY:-} != "$$" ]]; then
	exec "$(dirname -- "$0")/../../ci/heavy" bash "$0" "$@"
fi
cd "$(dirname "$0")/../.."

work=$(mktemp -d)
pid=
cleanup() {
	if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
	rm -rf -- "$work"
}
trap cleanup EXIT
conf=$work/linux/.config/keptino
mkdir -p "$conf" "$work/volume" "$work/bin" "$work/android" "$work/verify/.config/keptino"
password='interop test pass'
pepper=$(python3 -c 'print("ab"*32)')
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
access=rustfsadmin
secret=rustfsadmin
bucket=android-merge-interop
endpoint="http://127.0.0.1:$port"
RUSTFS_ACCESS_KEY=$access RUSTFS_SECRET_KEY=$secret rustfs --address "127.0.0.1:$port" \
	--region us-east-1 "$work/volume" >"$work/rustfs.log" 2>&1 &
pid=$!
aws() {
	curl --fail --silent --show-error --max-time 30 --aws-sigv4 'aws:amz:us-east-1:s3' \
		-u "$access:$secret" "$@"
}
for _ in $(seq 100); do
	if aws -X PUT "$endpoint/$bucket" > /dev/null 2>"$work/curl.err"; then break; fi
	if ! kill -0 "$pid" 2>/dev/null; then cat "$work/rustfs.log"; exit 1; fi
	sleep .1
done
aws "$endpoint/$bucket" >/dev/null

cargo build --quiet --locked -p interop
target=$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')
cat >"$work/bin/systemd-creds" <<'CREDS'
#!/bin/sh
exec cat "$4"
CREDS
chmod +x "$work/bin/systemd-creds"
printf '%s\n' "$pepper" >"$conf/pepper.cred"
printf 's3\n' >"$conf/storage-provider"
printf '%s\0%s\0us-east-1\0%s\0%s' "$endpoint" "$bucket" "$access" "$secret" >"$conf/s3.cred"
run_linux() {
	local test_home=$1 action=$2
	env HOME="$test_home" PATH="$work/bin:$PATH" "$target/debug/linux-vault" "$action" vault "$password"
}
run_android() { "$target/debug/android-vault" "$1" "$2" "$password" "$pepper" 4096; }

object=$endpoint/$bucket/vault.keptino
local=$conf/vault.keptino
phone=$work/android/vault.keptino
printf '[{"name":"base","password":"base secret"}]' | run_linux "$work/linux" create
aws "$object" | base64 -d >"$phone"
cmp "$local" "$phone"
mkdir -p "$work/rename-linux/.config"
cp -a "$conf" "$work/rename-linux/.config/keptino"
: >"$conf/vault.storage"
printf '[{"name":"linux edit","password":"linux secret"}]' | run_linux "$work/linux" write
printf '[{"name":"android edit","password":"android secret"}]' | run_android write "$phone"
cp "$local" "$work/linux.fork"
cp "$phone" "$work/android.fork"

base64 -w 0 "$work/android.fork" | aws -X PUT --data-binary @- "$object"
printf 's3\n' >"$conf/vault.storage"
run_linux "$work/linux" read >"$work/linux.json"
aws "$object" | base64 -d | cmp "$work/android.fork" -

base64 -w 0 "$work/linux.fork" | aws -X PUT --data-binary @- "$object"
aws "$object" | base64 -d >"$work/android.peer"
run_android merge "$phone" <"$work/android.peer"
run_android read "$phone" >"$work/android.json"
run_android read "$local" >"$work/linux-on-android.json"
verify=$work/verify/.config/keptino
cp "$conf/pepper.cred" "$verify/"
cp "$phone" "$verify/vault.keptino"
run_linux "$work/verify" read >"$work/android-on-linux.json"
python3 - "$work" <<'PYTHON'
import json
from pathlib import Path
import sys

directory = Path(sys.argv[1])
def entries(name):
    return sorted(json.loads((directory / f"{name}.json").read_text()), key=lambda row: row["name"])

expected = entries("linux")
assert [(row["name"], row["password"]) for row in expected] == [
    ("android edit", "android secret"), ("base", "base secret"), ("linux edit", "linux secret")
]
for name in ("android", "linux-on-android", "android-on-linux"):
    assert entries(name) == expected, name
print("Both heads merged their independent forks through RustFS and open both results.")
PYTHON

changed='interop changed password'
for keep in here there; do
	# The phone edits its old copy while Linux changes the password and uploads.
	cp "$work/android.fork" "$phone"
	cp "$work/linux.fork" "$local"
	rm -f "$conf/vault.revision" "$conf/vault.writer" "$conf/vault.keptino.rekey"
	: >"$conf/vault.storage"
	printf '%s' "$changed" | run_linux "$work/linux" rotate
	base64 -w 0 "$local" | aws -X PUT --data-binary @- "$object"
	aws "$object" | base64 -d >"$work/android.peer"
	KEPTINO_INTEROP_PEER_PASSWORD="$changed" run_android "merge-$keep" "$phone" <"$work/android.peer"
	aws "$object" | base64 -d | cmp "$work/android.peer" -
	cp "$phone" "$verify/vault.keptino"
	rm -f "$verify/vault.revision" "$verify/vault.writer"
	selected=$password
	[[ $keep != there ]] || selected=$changed
	env HOME="$work/verify" PATH="$work/bin:$PATH" "$target/debug/linux-vault" read vault "$selected" >"$work/cross-$keep.json"
done
python3 - "$work" <<'PYTHON'
import json
from pathlib import Path
import sys

directory = Path(sys.argv[1])
for keep in ("here", "there"):
    entries = json.loads((directory / f"cross-{keep}.json").read_text())
    assert sorted(row["name"] for row in entries) == ["android edit", "base", "linux edit"]
print("Linux opened both Android results after a password change and found both edits.")
PYTHON

# Save the rename and edit independently, then give each head the other's
# fork from the bucket.
rename_conf=$work/rename-linux/.config/keptino
renamed=$rename_conf/vault.keptino
cp "$renamed" "$phone"
: >"$rename_conf/vault.storage"
printf '%s' '["base", "renamed"]' | run_linux "$work/rename-linux" rename
printf '%s' '[{"name":"base","password":"edited on Android"}]' | run_android write "$phone"

cp "$renamed" "$work/rename.fork"
base64 -w 0 "$phone" | aws -X PUT --data-binary @- "$object"
printf 's3\n' >"$rename_conf/vault.storage"
run_linux "$work/rename-linux" read >"$work/rename-linux.json"
aws "$object" | base64 -d | cmp "$phone" -
base64 -w 0 "$work/rename.fork" | aws -X PUT --data-binary @- "$object"
aws "$object" | base64 -d >"$work/rename.peer"
run_android merge "$phone" <"$work/rename.peer"
run_android read "$phone" >"$work/rename-android.json"
run_android list "$renamed" >"$work/rename-linux-list.json"
run_android list "$phone" >"$work/rename-android-list.json"
python3 - "$work" <<'PYTHON'
import json
from pathlib import Path
import sys

directory = Path(sys.argv[1])
def read(name):
    return json.loads((directory / f"rename-{name}.json").read_text())

linux, android = read("linux"), read("android")
assert linux == android and len(linux) == 1
assert (linux[0]["name"], linux[0]["password"]) in [
    ("base", "edited on Android"), ("renamed", "base secret")
]
rows = read("linux-list")
assert rows == read("android-list") and len(rows) == 6
assert rows[0] == linux[0]["name"] and rows[5] == "1"
print("Both heads merged the Linux rename and Android edit into one entry with two siblings.")
PYTHON

# Damage the Linux head's evidence before enabling a bucket with a fork.
guard_home=$work/guard-linux
guard_conf=$guard_home/.config/keptino
mkdir -p "$guard_conf"
cp "$conf/pepper.cred" "$conf/s3.cred" "$guard_conf/"
cp "$work/linux.fork" "$guard_conf/vault.keptino"
: >"$guard_conf/vault.storage"
printf 'damaged\n' >"$guard_conf/vault.keptino.merge"
base64 -w 0 "$local" | aws -X PUT --data-binary @- "$object"
run_linux "$guard_home" read >"$work/guard-open.json" 2>"$work/guard-status"
grep -F "This vault's merge evidence was damaged." "$work/guard-status"
python3 - "$guard_conf/vault.keptino.merge" <<'PYTHON'
import json
from pathlib import Path
import sys

evidence = json.loads(Path(sys.argv[1]).read_text())
assert evidence["version"] == 2
entry, = evidence["entries"]
assert entry["guard"] is True and entry["inputs"] == []
assert len(entry["installedDigest"]) == 64
PYTHON
printf 's3\n' >"$guard_conf/vault.storage"
run_linux "$guard_home" read >"$work/guard-held.json"
test -f "$guard_conf/vault.keptino.merge"
cmp "$work/guard-open.json" "$work/guard-held.json"
aws "$object" | base64 -d | cmp "$local" -

# The fixture has never verified the fork. Once the object is gone, a
# Save can seed the empty bucket and retire the guard after a fresh read.
aws -X DELETE "$object"
printf '[{"name":"guarded save","password":"new secret"}]' | run_linux "$guard_home" write
aws "$object" | base64 -d | cmp "$guard_conf/vault.keptino" -
test ! -e "$guard_conf/vault.keptino.merge"
echo "Linux held a RustFS fork after damage and retired its guard after saving and reading the bucket."

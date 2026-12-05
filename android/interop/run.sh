#!/usr/bin/env bash
# Proves the Android core and the Linux application read each other's
# vaults, using the Linux storage code unmodified against a signed TLS RustFS bucket.
#
#   ./run.sh              debug KDF (4 MiB), a few seconds
#   ./run.sh history      change log and entry history through both heads
#   ./run.sh release      release KDF (4 GiB of memory per unlock)
#   ./run.sh fixtures [dir]  write unmarked fixtures and retain historical fixtures
#   ./run.sh rotation-fixture <db> <output> <replacement test password>
#                         export a vault after Linux changes its password
#   ./run.sh check <file> [debug|release] [test password]
#                         have Linux open a vault file saved elsewhere (by
#                         the app on a device, say) with the fixture password
#                         and pepper, and print its entries
set -euo pipefail
if [[ ${KEPTINO_HEAVY_ENTRY:-} != "$$" ]]; then
	exec "$(dirname -- "$0")/../../ci/heavy" bash "$0" "$@"
fi
cd "$(dirname "$0")"
# The workspace's target directory, wherever Cargo resolves it.
target_dir=$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')

PASSWORD='correct horse battery staple'
PEPPER_SEED='digisafe test pepper seed'
KEY_ID=test-key-id
APP_KEY=test-app-key
region=keptino-test
bucket=mobile-interop-bucket

work=$(mktemp -d)
mock_pid=
cleanup() {
	if [[ -n "$mock_pid" ]]; then kill "$mock_pid" 2>/dev/null || true; wait "$mock_pid" || true; fi
	rm -rf -- "$work"
}
trap cleanup EXIT

say() { printf '\n== %s\n' "$*"; }

python3 s3_fixture.py --dir "$work" >"$work/address" &
mock_pid=$!
for _ in $(seq 300); do
    [[ -s "$work/address" ]] && break
    kill -0 "$mock_pid" || exit 1
    sleep 0.1
done
[[ -s "$work/address" ]]
mock="http://$(cat "$work/address")"

# What linux/setup.sh stores, minus the TPM: `systemd-creds decrypt` is
# replaced by a script that prints the file.
case ${1:-debug} in
	debug|history|check|rotation-fixture)
		pepper=$(python3 -c 'import json; print(json.load(open("../droid/tests/fixtures/manifest.json"))["pepper_hex"])')
		;;
	release|fixtures)
		say 'Deriving the pepper as linux/setup.sh does (4 GiB)'
		cargo build --quiet --locked --release -p keptino
		pepper=$(printf '%s' "$PEPPER_SEED" | "$target_dir/release/keptino" --derive-pepper)
		;;
	*) sed -n '2,11p' "$0" >&2; exit 2 ;;
esac
mkdir -p "$work/bin" "$work/home/.config/keptino"
printf '#!/bin/sh\nexec cat "$4"\n' >"$work/bin/systemd-creds"
chmod +x "$work/bin/systemd-creds"
printf '%s\n' "$pepper" >"$work/home/.config/keptino/pepper.cred"
printf '%s\0%s\0%s\0%s' "$bucket" "$region" "$KEY_ID" "$APP_KEY" >"$work/home/.config/keptino/backblaze.cred"

linux() {
	env HOME="$work/home" PATH="$work/bin:$PATH" SSL_CERT_FILE="$work/ca.pem" \
		HTTPS_PROXY="$mock" https_proxy="$mock" NO_PROXY= no_proxy= \
		"$bin/linux-vault" "$@" 2>>"$work/linux.log"
}
android() { "$bin/android-vault" "$@"; }

s3_object() {
    curl -fsS --noproxy "" --proxy "$mock" --cacert "$work/ca.pem" \
        --aws-sigv4 "aws:amz:$region:s3" -u "$KEY_ID:$APP_KEY" \
        "https://s3.$region.backblazeb2.com/$bucket/$1.keptino" "${@:2}"
}
s3_download() {
    s3_object "$1" | base64 -d >"$2"
}
s3_upload() {
    base64 -w 0 "$2" >"$work/upload.b64"
    s3_object "$1" -X PUT --data-binary "@$work/upload.b64" -o /dev/null
}

same() { # <description> <json> <json>
	python3 - "$@" <<'PY'
import json, sys
what, left, right = sys.argv[1], json.loads(sys.argv[2]), json.loads(sys.argv[3])
key = lambda entry: entry["name"]
if sorted(left, key=key) != sorted(right, key=key):
	print(f"MISMATCH: {what}\n  {left}\n  {right}")
	sys.exit(1)
print(f"ok: {what} ({len(left)} entries)")
PY
}

expect() { # <description> <entries json> <name> <field> <value>
	python3 - "$@" <<'PY'
import json, sys
what, entries, name, field, value = sys.argv[1:]
found = [entry for entry in json.loads(entries) if entry["name"] == name]
if len(found) != 1 or found[0][field] != value:
	print(f"MISMATCH: {what}: {found}")
	sys.exit(1)
print(f"ok: {what}")
PY
}

# Exercise the actual Android code that predates revisions and AAD. The
# isolated build uses its original CLI and lockfile; only its unused Linux
# dependency is omitted so testing this binary does not build the desktop UI.
legacy_writer_roundtrip() {
	local input=$1 mem=$2 revision=$3 repo legacy="$work/legacy" copy="$work/legacy-edit.keptino"
	local ref=be0f6f370ee9b8a8a204a5def670176092f00a9b
	repo=$(git rev-parse --show-toplevel)
	mkdir -p "$legacy"
	git -C "$repo" archive "$ref" android/droid android/interop | tar -x -C "$legacy"
	sed -i '/^keptino = /d' "$legacy/android/interop/Cargo.toml"
	cargo build --quiet --manifest-path "$legacy/android/interop/Cargo.toml" \
		--bin android-vault --target-dir "$legacy/target"
	cp "$input" "$copy"
	local before after
	before=$(android metadata "$copy" "$PASSWORD" "$pepper" "$mem")
	python3 - "$before" "$mem" "$revision" <<'PYMETA'
import json, sys
assert json.loads(sys.argv[1]) == {
    "format": None, "revision": int(sys.argv[3]), "kdf_m": sys.argv[2], "kdf_t": "1", "kdf_p": "1"
}
PYMETA
	"$legacy/target/debug/android-vault" write "$copy" "$PASSWORD" "$pepper" "$mem" <<'JSON'
[{"name":"bank","note":"saved by the pre-format-2 writer"}]
JSON
	after=$(android metadata "$copy" "$PASSWORD" "$pepper" "$mem")
	[[ $before == "$after" ]]
	expect 'the historical writer preserved the mirrored metadata and edited the entry' \
		"$(android read "$copy" "$PASSWORD" "$pepper" "$mem")" bank note 'saved by the pre-format-2 writer'
}

roundtrip() { # <profile> <mem-kib> <format> [fixture directory]
	local profile=$1 mem=$2 format=$3 fixtures=${4:-} db="vault$1" flag=() suffix=
	if [[ $format == 2 ]]; then
		suffix=-v2
		db+=$suffix
		flag+=(--features write-format-2)
	elif [[ $format == unmarked ]]; then
		suffix=-unmarked
		db+=$suffix
		flag+=(--features write-unmarked)
	fi
	[[ $profile == release ]] && flag+=(--release)
	say "Building the $profile harness for format $format"
	cargo build --quiet --locked "${flag[@]}"
	bin=$target_dir/$profile
	local file="$work/home/.config/keptino/$db.keptino" phone="$work/phone-$db.keptino"

	if [[ $format == unmarked ]]; then
		say "[$profile] Linux creates an unmarked vault and uploads it"
		linux create "$db" "$PASSWORD" <entries.json
	else
		say "[$profile] Seed both copies with the historical fixture"
		cp "../droid/tests/fixtures/linux-$profile$suffix.keptino" "$file"
		s3_upload "$db" "$file"
	fi
	s3_download "$db" "$phone"
	cmp "$phone" "$file"
	echo 'ok: the bucket holds base64 of the local file'
	local written
	written=$(linux read "$db" "$PASSWORD")
	same 'Linux reads back what it wrote' "$(cat entries.json)" "$written"
	# A created vault is uploaded empty at revision one and saved with the
	# entries at two (ADR 0018); a seeded fixture opens at its own.
	local first=1
	[[ $format == unmarked ]] && first=2
	if [[ $format != 1 ]]; then
		[[ $(cat "$work/home/.config/keptino/$db.revision") == "$first" ]]
	fi
	if [[ -n $fixtures ]]; then
		cp "$file" "$fixtures/linux-$profile$suffix.keptino"
	fi

	if [[ $profile == debug && $format == unmarked ]]; then
		legacy_writer_roundtrip "$file" "$mem" "$first"
	fi

	say "[$profile] Android downloads and opens it"
	s3_download "$db" "$phone"
	same 'Android reads the Linux vault' "$written" "$(android read "$phone" "$PASSWORD" "$pepper" "$mem")"
	if android read "$phone" 'wrong password' "$pepper" "$mem" >/dev/null 2>&1; then
		echo 'MISMATCH: a wrong password opened the vault'
		exit 1
	fi
	echo 'ok: Android refuses a wrong password'

	say "[$profile] Android edits one entry, adds one, saves and uploads"
	android write "$phone" "$PASSWORD" "$pepper" "$mem" <<'JSON'
[
	{"name": "bank", "password": "changed on the phone ☎", "note": "edited\non Android"},
	{"name": "phone-only", "username": "bob", "password": "new entry", "pin": "77", "note": "", "url": "", "tags": "phone, work"}
]
JSON
	s3_upload "$db" "$phone"
	local edited
	edited=$(android read "$phone" "$PASSWORD" "$pepper" "$mem")

	say "[$profile] Linux opens the newer remote copy"
	local seen
	seen=$(linux read "$db" "$PASSWORD")
	if [[ $format != 1 ]]; then
		[[ $(cat "$work/home/.config/keptino/$db.revision") == $((first + 1)) ]]
	fi
	same 'Linux reads the Android vault' "$edited" "$seen"
	expect 'the edit made on Android' "$seen" bank password 'changed on the phone ☎'
	expect 'fields Android left alone' "$seen" bank pin 4921
	expect 'the entry added on Android' "$seen" phone-only tags 'phone, work'
	expect 'untouched entries' "$seen" wifi password 'p@ss w0rd'

	say "[$profile] Linux edits and saves on top of it; Android reads that"
	linux write "$db" "$PASSWORD" <<'JSON'
[{"name": "phone-only", "username": "bob", "password": "changed on the desktop", "pin": "77", "note": "", "url": "", "tags": "phone, work"}]
JSON
	s3_download "$db" "$phone"
	local final
	final=$(android read "$phone" "$PASSWORD" "$pepper" "$mem")
	same 'Android reads the vault Linux saved over its own' "$(linux read "$db" "$PASSWORD")" "$final"
	expect 'the edit made on Linux' "$final" phone-only password 'changed on the desktop'
	expect 'the earlier Android edit' "$final" bank note $'edited\non Android'
}

check() { # <file> <profile>
	local profile=$2 db flag=()
	db=$(basename "$1" .keptino)
	[[ $profile == release ]] && flag+=(--release)
	cargo build --quiet --locked "${flag[@]}"
	bin=$target_dir/$profile
	# Only in the bucket, so Linux must fetch and decrypt it.
	s3_upload "$db" "$1"
	linux read "$db" "${3:-$PASSWORD}" || { cat "$work/linux.log" >&2; exit 1; }
}

history_roundtrip() {
	bin=$target_dir/debug
	cargo build --quiet --locked --bin linux-vault --bin android-vault
	local db=history-roundtrip file="$work/history-roundtrip.keptino"
	local earlier='fixture earlier password'
	local current='fixture newer password'
	linux create "$db" "$PASSWORD" <<<"$(printf '[{"name":"bank","password":"%s"}]' "$earlier")"
	linux history-enable "$db" "$PASSWORD"
	linux write "$db" "$PASSWORD" <<<"$(printf '[{"name":"bank","password":"%s"}]' "$current")"
	s3_download "$db" "$file"
	linux history "$db" "$PASSWORD" >"$work/linux-original.json"
	android history "$file" "$PASSWORD" "$pepper" 4096 >"$work/android-original.json"

	android history-restore "$file" "$PASSWORD" "$pepper" 4096
	android history "$file" "$PASSWORD" "$pepper" 4096 >"$work/android-restored.json"
	s3_upload "$db" "$file"
	expect 'the Linux vault reads the Android restoration' "$(linux read "$db" "$PASSWORD")" bank password "$earlier"
	linux history "$db" "$PASSWORD" >"$work/linux-restored.json"

	TZ=UTC python3 - "$work" "$earlier" "$current" <<'PYHISTORY'
import datetime
import json
import pathlib
import sys

work, first, second = sys.argv[1:]

def read(name):
    return json.loads((pathlib.Path(work) / (name + ".json")).read_text())

def date(milliseconds):
    return datetime.datetime.fromtimestamp(milliseconds / 1000, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M")

def other(stamp):
    return "another device " + stamp[16:24]

def compare(linux, android, earlier, restored):
    assert linux["state"] == android["state"] == 1
    assert linux["earlier"] == android["earlier"] == earlier
    assert date(linux["earlier_time"]) == date(android["earlier_time"])
    assert linux["earlier_who"] == "this device"
    assert android["earlier_who"] == other(linux["log"][-1]["stamp"])
    left = {event["stamp"]: event for event in linux["log"]}
    right = {event["stamp"]: event for event in android["log"]}
    assert len(left) == len(right) == 3 + restored
    assert left.keys() == right.keys()
    restore_stamp = linux["log"][0]["stamp"] if restored else None
    for stamp, event in left.items():
        peer = right[stamp]
        assert (event["what"], date(event["time"])) == (peer["what"], date(peer["time"]))
        if stamp == restore_stamp:
            assert event["who"] == other(stamp)
            assert peer["who"] == "this device"
            assert event["what"] == "Changed 'bank'"
        else:
            assert event["who"] == "this device"
            assert peer["who"] == other(stamp)
    return left

original = compare(read("linux-original"), read("android-original"), first, False)
restored = compare(read("linux-restored"), read("android-restored"), second, True)
assert all(restored[stamp] == event for stamp, event in original.items())
assert {event["what"] for event in original.values()} == {"Added 'bank'", "Turned entry history on", "Changed 'bank'"}
print("ok: both heads agree on history, full event stamps, UTC dates and writer attribution")
PYHISTORY
}

case "${1:-debug}" in
	history) history_roundtrip ;;
	rotation-fixture)
		db=${2:?vault name}
		bin=$target_dir/debug
		cargo build --quiet --locked --bin linux-vault
		linux create "$db" "$PASSWORD" <entries.json
		printf '%s' "${4:?test replacement password}" | linux rotate "$db" "$PASSWORD"
		s3_download "$db" "${3:?output file}"
		;;
	check)
		check "${2:?vault file}" "${3:-debug}" "${4:-$PASSWORD}"
		exit 0
		;;
	debug)
		for form in 1 2 unmarked; do roundtrip debug 4096 "$form"; done
		cp ../droid/tests/fixtures/android-v040-kinds.keptino "$work/kinds.keptino"
		s3_upload kinds "$work/kinds.keptino"
		same 'both heads read the v0.4.0 mixed-kind fixture' \
		    "$(linux read kinds "$PASSWORD")" "$(android read "$work/kinds.keptino" "$PASSWORD" "$pepper" 4096)"
		cp ../droid/tests/fixtures/linux-debug-change-log.keptino "$work/change-log-fixture.keptino"
		s3_upload change-log-fixture "$work/change-log-fixture.keptino"
		same 'both heads read the change log fixture' \
		    "$(linux read change-log-fixture "$PASSWORD")" "$(android read "$work/change-log-fixture.keptino" "$PASSWORD" "$pepper" 4096)"
		cp ../droid/tests/fixtures/linux-debug-history.keptino "$work/history-fixture.keptino"
		s3_upload history-fixture "$work/history-fixture.keptino"
		same 'both heads read the entry history fixture' \
		    "$(linux read history-fixture "$PASSWORD")" "$(android read "$work/history-fixture.keptino" "$PASSWORD" "$pepper" 4096)"
		history_roundtrip
		;;
	release) for form in 1 2 unmarked; do roundtrip release 4194304 "$form"; done ;;
	fixtures)
		fixtures=${2:-../droid/tests/fixtures}
		mkdir -p "$fixtures"
		# Keep the historical writes and the enrolled two-slot fixture byte for byte.
		if [[ ! "$fixtures" -ef ../droid/tests/fixtures ]]; then
			cp ../droid/tests/fixtures/linux-{debug,release}{,-v2}.keptino "$fixtures/"
			cp ../droid/tests/fixtures/{linux-debug-fido,linux-debug-merge,linux-debug-change-log,linux-debug-history,android-v040-kinds}.keptino "$fixtures/"
		fi
		roundtrip debug 4096 unmarked "$fixtures"
		roundtrip release 4194304 unmarked "$fixtures"
		python3 - "$fixtures/manifest.json" "$PASSWORD" "$PEPPER_SEED" "$pepper" <<'PY'
import json, sys
path, password, seed, pepper = sys.argv[1:]
manifest = {
	"password": password,
	"pepper_seed": seed,
	"pepper_hex": pepper,
	"vaults": {
		"linux-debug.keptino": {"mem_kib": 4096},
		"linux-release.keptino": {"mem_kib": 4194304},
		"linux-debug-v2.keptino": {"mem_kib": 4096, "format": 2},
		"linux-release-v2.keptino": {"mem_kib": 4194304, "format": 2},
		"linux-debug-unmarked.keptino": {"mem_kib": 4096, "revision": 2},
		"linux-release-unmarked.keptino": {"mem_kib": 4194304, "revision": 2},
		"linux-debug-merge.keptino": json.load(open("../droid/tests/fixtures/manifest.json"))["vaults"]["linux-debug-merge.keptino"],
		"linux-debug-change-log.keptino": json.load(open("../droid/tests/fixtures/manifest.json"))["vaults"]["linux-debug-change-log.keptino"],
		"linux-debug-history.keptino": json.load(open("../droid/tests/fixtures/manifest.json"))["vaults"]["linux-debug-history.keptino"],
		"android-v040-kinds.keptino": json.load(open("../droid/tests/fixtures/manifest.json"))["vaults"]["android-v040-kinds.keptino"],
		"linux-debug-fido.keptino": {
			"mem_kib": 4096, "revision": 1, "db_name": "vaultfido",
			"fido_slot_1": {"uv_mode": "verified", "seed": "keptino-fixture-security-key-001", "pin": "1234"},
			"fido_slot_2": {"uv_mode": "touch-only", "seed": "keptino-fixture-security-key-002", "pin": None},
			"entries": [
				{"name": "bank", "username": "alice", "password": "hunter2 ünïcödé 🔑", "url": "https://bank.example"},
				{"name": "mail", "username": "alice@example.com", "password": "a long passphrase here", "url": "https://mail.example"},
			],
		},
	},
	"entries": json.load(open("entries.json")),
}
with open(path, "w") as file:
	json.dump(manifest, file, ensure_ascii=False, indent="\t")
	file.write("\n")
PY
		echo "Fixtures written to $fixtures"
		;;
esac
say 'All interoperability checks passed'

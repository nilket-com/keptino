#!/usr/bin/env bash
# Checks linux/verify-release.sh (ADR 0047) with throwaway keys: a release
# signed by either listed key verifies, and an unlisted key, the wrong
# namespace, a changed file or a changed checksum list do not.
set -euo pipefail
script=$(cd "$(dirname "$0")" && pwd)/verify-release.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/repo/linux" "$work/keys" "$work/release"
cp "$script" "$work/repo/linux/"
cd "$work/keys"
# The primary will be a TPM key, which is ECDSA P-256; the backup ed25519.
ssh-keygen -q -t ecdsa -b 256 -N '' -C primary -f primary
ssh-keygen -q -t ed25519 -N '' -C backup -f backup
ssh-keygen -q -t ed25519 -N '' -C stranger -f stranger
for key in primary backup; do
	printf 'keptino-release namespaces="keptino-release" %s\n' "$(cut -d' ' -f1,2 "$key.pub")"
done >"$work/repo/allowed_signers"
cd "$work/release"
printf 'package\n' >keptino_0.3.0_amd64.deb
printf 'buildinfo\n' >BUILDINFO
sha256sum keptino_0.3.0_amd64.deb BUILDINFO >SHA256SUMS
cp SHA256SUMS sums.orig

sign() { # <key> [namespace]
	rm -f SHA256SUMS.sig
	ssh-keygen -q -Y sign -f "$work/keys/$1" -n "${2:-keptino-release}" SHA256SUMS
}
expect() { # <accepted|refused> <case>
	local got=refused
	"$work/repo/linux/verify-release.sh" "$work/release" >/dev/null 2>&1 && got=accepted
	[[ $got == "$1" ]] || { echo "FAILED: $2 was $got"; exit 1; }
	echo "ok: $2 $got"
}

sign primary
expect accepted "a release signed by the primary key"
sign backup
expect accepted "a release signed by the backup key"
sign stranger
expect refused "a release signed by an unlisted key"
sign primary file
expect refused "a signature in another namespace"
sign primary
printf 'changed\n' >keptino_0.3.0_amd64.deb
expect refused "a changed package"
printf 'package\n' >keptino_0.3.0_amd64.deb
printf 'deadbeef  BUILDINFO\n' >>SHA256SUMS
expect refused "a checksum list changed after signing"
cp sums.orig SHA256SUMS
printf 'not a checksum line\n' >>SHA256SUMS
sign primary
expect refused "a signed list with a line that is not a checksum"
echo "verify-release checks passed"

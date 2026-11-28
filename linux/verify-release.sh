#!/usr/bin/env bash
# Verifies a downloaded Keptino release (ADR 0047): first that SHA256SUMS
# was signed by a key in this checkout's allowed_signers, then that every
# file it lists matches. Either listed release key may have signed it.
#   linux/verify-release.sh [DIR]      DIR holds SHA256SUMS, SHA256SUMS.sig
#                                      and the files; default target/deb
set -euo pipefail
linux=$(cd "$(dirname "$0")" && pwd)
signers=$linux/../allowed_signers
dir=${1:-$linux/../target/deb}
[[ -f $signers ]] || { echo "No allowed_signers beside this checkout's linux/."; exit 2; }
cd "$dir"
for file in SHA256SUMS SHA256SUMS.sig; do
	[[ -f $file ]] || { echo "Missing $file in $dir."; exit 2; }
done
# The signature first: a list of checksums is only worth what signed it.
ssh-keygen -Y verify -f "$signers" -I keptino-release -n keptino-release \
	-s SHA256SUMS.sig <SHA256SUMS
# Then every file, refusing any line that is not a checksum and a name.
sha256sum --strict --check SHA256SUMS
echo "Release verified."

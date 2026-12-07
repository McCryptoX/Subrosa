#!/usr/bin/env bash
# Signs every release file in a directory with the offline minisign release key
# (SLH-DSA, post-quantum, needs minisign 2.0 or newer) and verifies each
# signature against the public key pinned in the repository.
#
# Usage: scripts/sign_release.sh <release-dir> <version>
#   e.g. scripts/sign_release.sh dist/v0.1.0-alpha.7 0.1.0-alpha.7
#
# The secret key never leaves this machine and is never used in CI.
# Override its location with SUBROSA_MINISIGN_KEY.
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
pubkey="$repo_root/docs/release-minisign.pub"
seckey="${SUBROSA_MINISIGN_KEY:-$HOME/.minisign/subrosa-release.key}"

if [ $# -ne 2 ]; then
  echo "Aufruf: $0 <release-ordner> <version>" >&2
  exit 2
fi
release_dir="$1"
version="$2"

if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$ ]]; then
  echo "Ungültige Version: $version" >&2
  exit 2
fi
command -v minisign >/dev/null || { echo "minisign fehlt (brew install minisign)" >&2; exit 1; }
minisign -v | grep -qE '^minisign ([2-9]|[1-9][0-9])\.' || { echo "minisign 2.0 oder neuer nötig" >&2; exit 1; }
[ -f "$pubkey" ] || { echo "Öffentlicher Schlüssel fehlt: $pubkey" >&2; exit 1; }
[ -f "$seckey" ] || { echo "Geheimer Schlüssel fehlt: $seckey" >&2; exit 1; }
[ -f "$release_dir/SHA256SUMS.txt" ] || { echo "SHA256SUMS.txt fehlt in $release_dir" >&2; exit 1; }

files=()
while IFS= read -r -d '' f; do
  files+=("$f")
done < <(find "$release_dir" -maxdepth 1 -type f ! -name '*.minisig' ! -name '*.minisig2' ! -name '.*' -print0 | sort -z)

# Every file listed in SHA256SUMS.txt must exist, and the checksums must match.
(cd "$release_dir" && shasum -a 256 -c SHA256SUMS.txt)

echo "==> Signiere ${#files[@]} Dateien für Subrosa $version"
minisign -S -s "$seckey" -t "Subrosa $version" -m "${files[@]}"

echo "==> Prüfe Signaturen gegen docs/release-minisign.pub"
for f in "${files[@]}"; do
  minisign -V -q -p "$pubkey" -m "$f"
  echo "OK  $(basename "$f")"
done

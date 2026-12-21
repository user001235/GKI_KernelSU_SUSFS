#!/usr/bin/env bash
# Pack only an independently built KO with matching kernel release.
set -euo pipefail
if [ "$#" -ne 3 ]; then
  echo "usage: $0 <uid_network_guard.ko> <exact kernel release> <output directory>" >&2
  exit 2
fi
root="$(cd -- "$(dirname -- "$0")/.." && pwd)"
ko="$(realpath -- "$1")"
release="$2"
out="$(realpath -m -- "$3")"
[ -s "$ko" ]
actual="$(modinfo -F vermagic "$ko")"
if [[ "${actual%% *}" != "$release" ]]; then
  echo "KO release mismatch: $actual, expected $release" >&2
  exit 1
fi
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
cp -a "$root/ksu_module/." "$stage/"
install -m 0644 "$ko" "$stage/uid_network_guard.ko"
chmod 0755 "$stage"/*.sh
mkdir -p "$out"
install -m 0644 "$ko" "$out/uid_network_guard.ko"
archive="$out/uid_network_guard_ksu_v0.3.1.zip"
rm -f "$archive"
(cd "$stage" && zip -q -r "$archive" .)
unzip -tq "$archive"
echo "Packaged $archive"

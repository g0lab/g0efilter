#!/usr/bin/env bash
# release-scan.sh DIR: downloads the latest release's linux/amd64 archive into DIR, which
# must not exist yet, checks it against the release's checksums.txt, and runs govulncheck
# over every executable it holds. The release stays affected after a fix lands on main
# until the next release ships it. A download that never succeeds warns: it is no finding.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

fail() {
  echo "::error::release-scan: $*" >&2
  exit 1
}

[ "$#" -eq 1 ] || fail "usage: release-scan.sh DIR"
dir="$1"
[ ! -e "$dir" ] || fail "$dir already exists, so files left in it could be scanned"
[ -n "${GITHUB_REPOSITORY:-}" ] || fail "GITHUB_REPOSITORY is not set"

download="$dir/download"
# gh exits non-zero on a transport error and on an HTTP error alike, so both are retried.
for attempt in 1 2 3; do
  mkdir -p "$download"
  if gh release download --repo "$GITHUB_REPOSITORY" --dir "$download" \
    --pattern checksums.txt --pattern '*_linux_amd64.tar.gz'; then
    break
  fi
  rm -rf "$download"
  if [ "$attempt" -eq 3 ]; then
    echo "::warning::release-scan: could not download the latest release of $GITHUB_REPOSITORY, so it was not scanned"
    exit 0
  fi
  sleep 5
done

archives=("$download"/*_linux_amd64.tar.gz)
if [ "${#archives[@]}" -ne 1 ] || [ ! -f "${archives[0]}" ]; then
  fail "the latest release has no single linux/amd64 archive"
fi
name="${archives[0]##*/}"
[ -f "$download/checksums.txt" ] || fail "the latest release has no checksums.txt"

listed="$(awk -v name="$name" '$2 == name' "$download/checksums.txt")"
[ -n "$listed" ] || fail "checksums.txt does not list $name"
(cd "$download" && sha256sum --quiet -c <<< "$listed") || fail "$name does not match checksums.txt"

extracted="$dir/archive"
mkdir "$extracted"
tar -xzf "${archives[0]}" -C "$extracted" || fail "could not extract $name"
mapfile -t binaries < <(find "$extracted" -type f -perm -u+x | LC_ALL=C sort)
[ "${#binaries[@]}" -gt 0 ] || fail "$name holds no executable to scan"

# Every binary is scanned before failing, so one run names each that is affected.
affected=()
for binary in "${binaries[@]}"; do
  echo "govulncheck: ${binary#"$extracted"/}"
  "$ROOT/scripts/govulncheck.sh" -mode=binary "$binary" || affected+=("${binary#"$extracted"/}")
done
[ "${#affected[@]}" -eq 0 ] || fail "govulncheck failed on ${affected[*]} in $name; its output is above"

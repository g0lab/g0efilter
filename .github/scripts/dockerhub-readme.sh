#!/usr/bin/env bash
# dockerhub-readme.sh README BLOB_URL: prints README with its relative links made absolute
# under BLOB_URL (https://github.com/OWNER/REPO/blob/REF), and its relative images under the
# matching raw URL, so they still resolve on Docker Hub.
set -euo pipefail

fail() {
  echo "::error::dockerhub-readme: $*" >&2
  exit 1
}

[ "$#" -eq 2 ] || fail "usage: dockerhub-readme.sh README BLOB_URL"
readme="$1"
blob="$2"

[ -f "$readme" ] || fail "$readme is not a file"
# The URL goes into a sed replacement, so only characters inert there may pass.
[[ "$blob" =~ ^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/blob/[A-Za-z0-9_./-]+$ ]] ||
  fail "BLOB_URL must look like https://github.com/OWNER/REPO/blob/REF, got $blob"
raw="${blob/\/blob\//\/raw\/}"
name="$(basename "$readme")"

# A link target is relative when it holds no scheme and is not an anchor or //host;
# GitHub reads a leading / from the repository root.
sed -E \
  -e "s#(!\[[^]]*\])\(/?([^)\#/:][^):]*)\)#\1(${raw}/\2)#g" \
  -e "s#(\[[^]]*\])\(/?([^)\#/:][^):]*)\)#\1(${blob}/\2)#g" \
  -e "s#(\[[^]]*\])\((\#[^)]*)\)#\1(${blob}/${name}\2)#g" \
  "$readme"

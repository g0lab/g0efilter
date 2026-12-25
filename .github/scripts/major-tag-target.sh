#!/usr/bin/env bash
# major-tag-target.sh MAJOR TARGET: refuses unless TARGET is a release the major tag may
# point at: a plain vX.Y.Z of that major, published on GitHub as a full release, from a
# commit on main. Writes its commit to GITHUB_OUTPUT (and stdout) as commit=SHA. Needs a
# full clone, and reads only, so it runs before the workflow holds a token that can push.
set -euo pipefail

fail() {
  echo "::error::major-tag-target: $*" >&2
  exit 1
}

[ "$#" -eq 2 ] || fail "usage: major-tag-target.sh MAJOR TARGET"
major="$1"
target="$2"
[[ "$major" =~ ^v(0|[1-9][0-9]*)$ ]] || fail "$major is not a major tag such as v0"
[[ "$target" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || fail "$target is not a plain vX.Y.Z"
[ "${target%%.*}" = "$major" ] || fail "$target is not a $major release"
[ -n "${GITHUB_REPOSITORY:-}" ] || fail "GITHUB_REPOSITORY is not set"
for tool in gh jq; do
  command -v "$tool" > /dev/null || fail "$tool is not installed"
done

commit="$(git rev-parse --verify --quiet "refs/tags/$target^{commit}")" || fail "there is no tag $target"
git merge-base --is-ancestor "$commit" refs/remotes/origin/main || fail "$target is not on main"

# gh exits non-zero on a transport error and on an HTTP error alike, so both are retried.
release=""
for attempt in 1 2 3; do
  if release="$(gh api "repos/$GITHUB_REPOSITORY/releases/tags/$target")"; then
    break
  fi
  [ "$attempt" -lt 3 ] || fail "could not read a published release for $target"
  sleep "${RETRY_DELAY:-5}"
done
jq -e --arg tag "$target" '.tag_name == $tag and .draft == false and .prerelease == false' \
  <<< "$release" > /dev/null || fail "$target is not a published, full release"

echo "commit=$commit"
[ -z "${GITHUB_OUTPUT:-}" ] || echo "commit=$commit" >> "$GITHUB_OUTPUT"

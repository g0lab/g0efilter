#!/usr/bin/env bash
# tested-release.sh SHA VERSION: refuses unless SHA, the main commit about to be tagged
# vVERSION, is a tree every required check passed on. That is the merged release pull
# request's head when SHA has the same tree (the release PR changes VERSION, so it runs
# every suite), or SHA itself when the required workflows were run on main by hand.
set -euo pipefail

# The ruleset's required checks: each gated workflow's result job. A tests/repo test
# fails if this list and the workflows drift apart.
REQUIRED=("Validate, test, lint" "E2E" "Action tests")
# Only GitHub Actions' check runs count: another app could post a check with any name.
GITHUB_ACTIONS_APP=15368

fail() {
  echo "::error::tested-release: $*" >&2
  exit 1
}

[ "$#" -eq 2 ] || fail "usage: tested-release.sh SHA VERSION"
sha="$1"
version="$2"
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || fail "$sha is not a full commit hash"
[[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || fail "$version is not a plain X.Y.Z"
[ -n "${GITHUB_REPOSITORY:-}" ] || fail "GITHUB_REPOSITORY is not set"
for tool in gh jq; do
  command -v "$tool" > /dev/null || fail "$tool is not installed"
done

# gh exits non-zero on a transport error and on an HTTP error alike, so both are
# retried a few times before giving up with gh's own message.
api() {
  local attempt out
  for attempt in 1 2 3; do
    if out="$(gh api -X GET "repos/$GITHUB_REPOSITORY/$1" "${@:2}")"; then
      printf '%s' "$out"
      return 0
    fi
    [ "$attempt" -eq 3 ] || sleep 5
  done
  return 1
}

# failing_check COMMIT prints the first required check not passed on COMMIT, and why.
failing_check() {
  local name json state
  for name in "${REQUIRED[@]}"; do
    json="$(api "commits/$1/check-runs" -f check_name="$name" -f filter=latest -f per_page=100)" ||
      fail "could not read the \"$name\" check on $1"
    state="$(jq -r --argjson app "$GITHUB_ACTIONS_APP" --arg name "$name" '
      [.check_runs[]? | select(.app.id == $app and .name == $name)] | sort_by(.started_at) | last
      | if . == null then "missing" else (.conclusion // .status) end' <<< "$json")" ||
      fail "the \"$name\" check on $1 is not a check-runs answer"
    if [ "$state" != success ]; then
      echo "\"$name\" is $state"
      return 0
    fi
  done
}

tree() {
  local json
  json="$(api "git/commits/$1")" || fail "could not read commit $1"
  jq -er '.tree.sha | select(test("^[0-9a-f]{40}$"))' <<< "$json" || fail "commit $1 has no tree"
}

on_main="$(failing_check "$sha")"
if [ -z "$on_main" ]; then
  echo "every required check passed on $sha itself"
  exit 0
fi

pulls="$(api "commits/$sha/pulls")" || fail "could not list the pull requests merged as $sha"
head="$(jq -r --arg sha "$sha" --arg branch "chore/release-v$version" '
  [.[]? | select(.merged_at != null and .merge_commit_sha == $sha and .head.ref == $branch)]
  | first | .head.sha // empty' <<< "$pulls")" || fail "the pull requests merged as $sha are not a pulls answer"

rerun="run CI (Go), Tests and Action Tests on main by hand (Actions, Run workflow), then rerun this once they pass"
[ -n "$head" ] || fail "$sha is not the merge of chore/release-v$version, and on it $on_main: $rerun"
[[ "$head" =~ ^[0-9a-f]{40}$ ]] || fail "the release pull request's head $head is not a commit hash"
# Assigned first: under set -e a failed lookup stops here, where two empty strings
# inside the test would compare equal.
main_tree="$(tree "$sha")"
release_tree="$(tree "$head")"
[ "$main_tree" = "$release_tree" ] ||
  fail "main changed after the release pull request was checked, so $sha is a tree no check ran on: $rerun"

on_release="$(failing_check "$head")"
[ -z "$on_release" ] || fail "on the release pull request's head $head, $on_release: fix it and prepare the release again"
echo "$sha is the tree every required check passed on at the release pull request's head $head"

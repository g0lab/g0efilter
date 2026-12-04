#!/usr/bin/env bash
# suite-result.sh NEEDS: a gated workflow's single required check, given the result job's
# needs context as JSON. The changes job must succeed; when it found the change relevant,
# every other job must succeed too, and only when it did not may they all be skipped.
set -euo pipefail

fail() {
  echo "::error::suite-result: $*" >&2
  exit 1
}

[ "$#" -eq 1 ] || fail "usage: suite-result.sh NEEDS"
command -v jq > /dev/null || fail "jq is not installed"
needs="$1"
jq -e 'type == "object" and has("changes")' <<< "$needs" > /dev/null 2>&1 ||
  fail "NEEDS is not a needs context with a changes job"

jq -r 'to_entries[] | "\(.key): \(.value.result)"' <<< "$needs"
[ "$(jq -r '.changes.result' <<< "$needs")" = success ] || fail "the relevance check did not succeed"

relevant="$(jq -r '.changes.outputs.relevant // empty' <<< "$needs")"
case "$relevant" in
  true) want=success ;;
  false) want=skipped ;;
  *) fail "the relevance check reported \"$relevant\", not true or false" ;;
esac

wrong="$(jq -r --arg want "$want" \
  'to_entries[] | select(.key != "changes" and .value.result != $want) | .key' <<< "$needs")"
[ -z "$wrong" ] || fail "relevant=$relevant needs every suite $want; these were not: $(echo "$wrong" | tr '\n' ' ')"
echo "relevant=$relevant: every suite $want"

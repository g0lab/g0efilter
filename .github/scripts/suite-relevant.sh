#!/usr/bin/env bash
# suite-relevant.sh SUITE EVENT BASE HEAD: writes relevant=true|false to GITHUB_OUTPUT (and
# stdout). Only a pull request is judged, on SUITE's paths between BASE and HEAD; any other
# event (a schedule, a manual run) always runs the suite, and its
# BASE and HEAD, empty outside a pull request, are ignored.
set -euo pipefail

# What each suite exercises; a pull request touching none of it skips the suite.
# VERSION changes only in a release pull request, which runs every suite.
E2E_PATHS=(
  agent/ controller/ deploy/ grants/ scripts/ tests/e2e/
  examples/helm/ examples/kubernetes/
  go.work VERSION .github/workflows/test.yaml .github/scripts/suite-relevant.sh
  .github/scripts/e2e-shard.sh .github/scripts/e2e-tools.sh
)
ACTION_PATHS=(
  agent/ action/ action.yml .github/actions/ .github/test-actions/ .github/scripts/
  tests/e2e/Containerfile.agent tests/e2e/compose.build.yaml
  go.work VERSION scripts/test-action.sh .github/workflows/action-test.yaml
)

fail() {
  echo "::error::suite-relevant: $*" >&2
  exit 1
}

emit() {
  echo "relevant=$1"
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    echo "relevant=$1" >> "$GITHUB_OUTPUT"
  fi
  exit 0
}

[ "$#" -eq 4 ] || fail "usage: suite-relevant.sh e2e|action EVENT BASE HEAD"
case "$1" in
  e2e) paths=("${E2E_PATHS[@]}") ;;
  action) paths=("${ACTION_PATHS[@]}") ;;
  *) fail "unknown suite $1; choose from e2e, action" ;;
esac
shift
[ "$1" = pull_request ] || emit true
for rev in "$2" "$3"; do
  [[ "$rev" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] || fail "$rev is not a commit hash"
  git cat-file -e "$rev^{commit}" 2> /dev/null || fail "commit $rev is not in this checkout"
done

# git diff --quiet exits 1 for a difference and anything else for an error, which must
# fail the job rather than read as no difference.
status=0
git diff --quiet "$2" "$3" -- "${paths[@]}" || status=$?
case "$status" in
  0) emit false ;;
  1) emit true ;;
  *) fail "git diff exited $status" ;;
esac

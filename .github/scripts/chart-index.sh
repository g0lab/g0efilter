#!/usr/bin/env bash
# chart-index.sh TAG: adds the charts of TAG's published GitHub release to the Helm
# repository index on gh-pages, committed through signed-commit.sh. Run from a checkout
# with origin; needs GH_TOKEN with contents: write.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

fail() {
  echo "::error::chart-index: $*" >&2
  exit 1
}

[ "$#" -eq 1 ] || fail "usage: chart-index.sh TAG"
tag="$1"
[[ "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || fail "$tag is not a plain vX.Y.Z tag"
[ -n "${GITHUB_REPOSITORY:-}" ] || fail "GITHUB_REPOSITORY is not set"
for tool in gh git helm; do
  command -v "$tool" > /dev/null || fail "$tool is not installed"
done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The published assets, so the index's digests are those users download.
gh release download "$tag" --pattern '*.tgz' --dir "$work/charts" || fail "could not download the charts of $tag"

cd "$ROOT"
pages="$work/pages"
status=0
git ls-remote --exit-code --heads origin gh-pages > /dev/null || status=$?
case "$status" in
  0)
    git fetch origin gh-pages:refs/remotes/origin/gh-pages
    git worktree add "$pages" origin/gh-pages
    ;;
  # Only a branch that is not there starts afresh; a failed lookup must not.
  2) git worktree add --orphan -b gh-pages "$pages" ;;
  *) fail "could not look up gh-pages (git ls-remote exited $status)" ;;
esac

args=("$work/charts" --url "https://github.com/$GITHUB_REPOSITORY/releases/download/$tag")
if [ -f "$pages/index.yaml" ]; then
  args+=(--merge "$pages/index.yaml")
fi
helm repo index "${args[@]}"
cp "$work/charts/index.yaml" "$pages/index.yaml"

cd "$pages"
git add index.yaml
if git diff --cached --quiet; then
  echo "the index already lists $tag"
  exit 0
fi
"$ROOT/.github/scripts/signed-commit.sh" gh-pages "Release $tag Helm charts"

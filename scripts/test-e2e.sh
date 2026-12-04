#!/usr/bin/env bash
# Runs the end-to-end suite from a container holding its toolchain
# (tests/e2e/Containerfile.runner), so the host needs only bash and Docker, its
# daemon on /var/run/docker.sock. MODE is https, dns, dns-strict, or all for each in
# turn as CI runs them. Extra arguments go to `go test`; the E2E_, G0EFILTER_ and
# LOAD_ variables pass through.
#
#   scripts/test-e2e.sh all
#   scripts/test-e2e.sh dns-strict -run '^TestPhase24'
#   E2E_BUILD=force scripts/test-e2e.sh https
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE=g0efilter-e2e-runner
SOCKET=/var/run/docker.sock
USAGE="usage: scripts/test-e2e.sh https|dns|dns-strict|all [go test args]"

if (( $# < 1 )); then
  echo "$USAGE" >&2
  exit 2
fi

case "$1" in
  https | dns | dns-strict) modes=("$1") ;;
  all) modes=(https dns dns-strict) ;;
  *)
    echo "$USAGE" >&2
    exit 2
    ;;
esac
shift

socket_group="$(stat -c %g "$SOCKET")"

echo ">>> build $IMAGE"
docker build --quiet --tag "$IMAGE" - < "$ROOT/tests/e2e/Containerfile.runner" > /dev/null

cache="${XDG_CACHE_HOME:-$HOME/.cache}/g0efilter-e2e"
mkdir -p "$cache/mod" "$cache/build"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

passthrough=()
while IFS= read -r name; do
  passthrough+=(-e "$name")
done < <(compgen -e | grep -E '^(E2E_|G0EFILTER_|LOAD_)' | grep -vx E2E_FILTER_MODE)

failed=()

for mode in "${modes[@]}"; do
  echo ">>> e2e ($mode)"

  # The harness hands Docker host paths to mount, so the tree and temporary directory keep
  # theirs. Host networking reaches published ports; the caller's uid leaves nothing root's.
  if ! docker run --rm --init --pull never --network host \
    --user "$(id -u):$(id -g)" --group-add "$socket_group" \
    -v "$SOCKET":/var/run/docker.sock \
    -v "$ROOT:$ROOT" -v "$tmp:$tmp" -v "$cache":/cache -w "$ROOT/tests/e2e" \
    -e HOME="$tmp" -e TMPDIR="$tmp" -e GOMODCACHE=/cache/mod -e GOCACHE=/cache/build -e GOWORK=off \
    "${passthrough[@]}" -e E2E_FILTER_MODE="$mode" \
    "$IMAGE" go test -count=1 -v -p 1 -parallel=1 -timeout=35m "$@" ./...; then
    failed+=("$mode")
  fi
done

if (( ${#failed[@]} > 0 )); then
  echo "e2e failed in: ${failed[*]}"
  exit 1
fi

echo "e2e passed in: ${modes[*]}"

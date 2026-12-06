#!/usr/bin/env bash
# Prints the OpenVEX document for one released image:
#   scripts/vex.sh MODULES DIGEST REPOSITORY...
#   scripts/vex.sh agent,grants sha256:... docker.io/g0lab/g0efilter ghcr.io/g0lab/g0efilter
# MODULES lists, comma-separated, every Go module with a binary in the image.
# govulncheck marks each known vulnerability in a module's dependencies affected
# or not_affected by whether the code can reach it, once per platform the release
# builds, as it builds them; scripts/vex.jq merges every module on every platform and
# names the image's package URL in each repository as the product, which is what
# scanners match.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# The platforms each release builds, as scripts/release.sh's PLATFORMS lists them.
PLATFORMS=(linux/amd64 linux/arm64)

if (( $# < 3 )); then
  echo "usage: scripts/vex.sh MODULES DIGEST REPOSITORY..." >&2
  exit 2
fi

IFS=, read -ra modules <<< "$1"
digest="$2"
shift 2

if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "scripts/vex.sh: $digest is not a sha256 digest" >&2
  exit 2
fi

if (( ${#modules[@]} == 0 )); then
  echo "scripts/vex.sh: no modules given" >&2
  exit 2
fi

# Reachability can differ by platform, so a vulnerability is not_affected only where
# every platform's build of every module says so.
for platform in "${PLATFORMS[@]}"; do
  for module in "${modules[@]}"; do
    CGO_ENABLED=0 GOOS="${platform%/*}" GOARCH="${platform#*/}" \
      "$ROOT/scripts/govulncheck.sh" -C "$ROOT/$module" -format openvex ./...
  done
done | jq -s --arg digest "$digest" -f "$ROOT/scripts/vex.jq" --args "$@"

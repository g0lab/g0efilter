#!/usr/bin/env bash
# Prints the OpenVEX document for one released image:
#   scripts/vex.sh MODULES DIGEST REPOSITORY...
#   scripts/vex.sh agent,grants sha256:... docker.io/g0lab/g0efilter ghcr.io/g0lab/g0efilter
# MODULES lists, comma-separated, every Go module with a binary in the image.
# govulncheck marks each known vulnerability in a module's dependencies affected
# or not_affected by whether the code can reach it; scripts/vex.jq merges the
# modules and names the image's package URL in each repository as the product,
# which is what scanners match.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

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

for module in "${modules[@]}"; do
  "$ROOT/scripts/govulncheck.sh" -C "$ROOT/$module" -format openvex ./...
done | jq -s --arg digest "$digest" -f "$ROOT/scripts/vex.jq" --args "$@"

#!/usr/bin/env bash
# Prints the OpenVEX document for one released image:
#   scripts/vex.sh MODULE DIGEST REPOSITORY...
#   scripts/vex.sh agent sha256:... docker.io/g0lab/g0efilter ghcr.io/g0lab/g0efilter
# govulncheck marks each known vulnerability in the module's dependencies affected
# or not_affected by whether the code can reach it. Its placeholder product becomes
# the image's package URL in each repository, which is what scanners match.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if (( $# < 3 )); then
  echo "usage: scripts/vex.sh MODULE DIGEST REPOSITORY..." >&2
  exit 2
fi

module="$1"
digest="$2"
shift 2

if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "scripts/vex.sh: $digest is not a sha256 digest" >&2
  exit 2
fi

"$ROOT/scripts/govulncheck.sh" -C "$ROOT/$module" -format openvex ./... |
  jq --arg digest "$digest" '
    ($digest | sub(":"; "%3A")) as $version
    | .author = "g0lab"
    | .statements = ((.statements // []) | map(
        .products[0].subcomponents as $subcomponents
        | .products = [$ARGS.positional[] | {
            "@id": "pkg:oci/\(split("/") | last)@\($version)?repository_url=\(.)",
            subcomponents: $subcomponents
          }]
      ))' --args "$@"

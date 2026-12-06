#!/usr/bin/env bash
# Runs the pinned govulncheck with the given arguments:
#   scripts/govulncheck.sh -C agent ./...
#   scripts/govulncheck.sh -mode=binary path/to/g0efilter
# GOOS and GOARCH, when set, choose the platform it analyses: govulncheck itself is
# built for the host and handed them only to run, or go run would build it for them.
set -euo pipefail

target=()
if [ -n "${GOOS:-}${GOARCH:-}" ]; then
  target=(-exec "env GOOS=${GOOS:-$(env -u GOOS -u GOARCH go env GOOS)} GOARCH=${GOARCH:-$(env -u GOOS -u GOARCH go env GOARCH)}")
fi

exec env -u GOOS -u GOARCH GOWORK=off go run "${target[@]}" golang.org/x/vuln/cmd/govulncheck@v1.10.0 "$@"

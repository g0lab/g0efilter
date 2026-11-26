#!/usr/bin/env bash
# Runs the pinned govulncheck with the given arguments:
#   scripts/govulncheck.sh -C agent ./...
#   scripts/govulncheck.sh -mode=binary path/to/g0efilter
set -euo pipefail

exec env GOWORK=off go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 "$@"

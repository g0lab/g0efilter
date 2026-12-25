#!/usr/bin/env bash
# e2e-tools.sh ARCHIVE: builds what every E2E job runs, once, into ARCHIVE (tar.gz): the
# compiled suite as e2e.test, which takes over a minute cold, and the DNS fixture it mounts.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if [ "$#" -ne 1 ]; then
  echo "::error::e2e-tools: usage: e2e-tools.sh ARCHIVE" >&2
  exit 1
fi

out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

GOWORK=off go -C "$ROOT/tests/e2e" test -c -o "$out/e2e.test" .
# Static, as the harness builds it, for containers with no C library.
CGO_ENABLED=0 GOWORK=off go -C "$ROOT/tests/e2e" build -trimpath -o "$out/dnsfixture" ./internal/dnsfixture
tar -czf "$1" -C "$out" e2e.test dnsfixture

#!/usr/bin/env bash
# e2e-tools.sh ARCHIVE: builds what every E2E job runs, once, into ARCHIVE (tar.gz): the
# compiled suite as e2e.test and the pinned Helm. Compiling either cold takes over a minute.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if [ "$#" -ne 1 ]; then
  echo "::error::e2e-tools: usage: e2e-tools.sh ARCHIVE" >&2
  exit 1
fi

out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

GOWORK=off go -C "$ROOT/tests/e2e" test -c -o "$out/e2e.test" .
GOBIN="$out" "$ROOT/scripts/install-tools.sh" helm
tar -czf "$1" -C "$out" e2e.test helm

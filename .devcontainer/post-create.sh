#!/usr/bin/env bash
# Provisions the dev container with the primary g0efilter toolchain:
# Go, its linters and Helm, and Node for the GitHub Action's scripts.
# Docker-in-docker (from the devcontainer feature) covers the e2e suite.
set -euo pipefail

echo ">>> Go tooling"
GOBIN="$(go env GOPATH)/bin"
export PATH="$GOBIN:$PATH"

# The same pinned, verified tools CI installs (tests/repo checks the golangci-lint
# versions agree); Helm also lets the chart lint and manifest tests run here.
tools=(golangci-lint helm actionlint)
# Pinned for x86_64 only; elsewhere scripts/test-go.sh skips it.
[ "$(uname -m)" != x86_64 ] || tools+=(shellcheck)
"$(dirname "$0")/../scripts/install-tools.sh" "${tools[@]}"

echo ">>> Go modules"
for module in agent controller grants tests tests/e2e; do
  GOWORK=off go -C "$module" mod download
done

cat <<'MSG'

g0efilter dev container ready.

  Go tests           : scripts/test-go.sh
  Action tests       : scripts/test-action.sh
  e2e (docker)       : cd tests/e2e && go test -count=1 -parallel=1 ./...
  Go lint            : cd <module> && golangci-lint run ./...
MSG

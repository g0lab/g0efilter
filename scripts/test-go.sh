#!/usr/bin/env bash
# Go test runner, used by CI and runnable locally:
#   scripts/test-go.sh [--skip-lint]
# Confirms every module is tidy, vets, runs the race-enabled suites with coverage,
# checks the generated controller output and for reachable known vulnerabilities,
# and lints as CI does. Keep this a superset of the per-module steps in
# .github/workflows/ci-go.yaml.
# Requires the Go toolchain and golangci-lint. Workflow, script and chart linting also
# need actionlint, shellcheck and helm (scripts/install-tools.sh), each skipped when
# missing except in CI.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

RUN_LINT=true
if (( $# > 1 )); then
  echo "usage: scripts/test-go.sh [--skip-lint]" >&2
  exit 2
fi

if (( $# == 1 )); then
  if [[ "$1" != "--skip-lint" ]]; then
    echo "usage: scripts/test-go.sh [--skip-lint]" >&2
    exit 2
  fi

  RUN_LINT=false
fi

if [[ "$RUN_LINT" == true ]]; then
  echo ">>> golangci-lint config verify"
  golangci-lint config verify
fi

for module in agent grants tests; do
  echo ">>> $module module"
  GOWORK=off go -C "$module" mod tidy
  git diff --exit-code -- "$module/go.mod" "$module/go.sum"
  GOWORK=off go -C "$module" vet ./...
  GOWORK=off go -C "$module" test -race -covermode=atomic -coverpkg=./... -coverprofile=coverage.txt ./...
  if [[ "$RUN_LINT" == true ]]; then
    (cd "$module" && GOWORK=off golangci-lint run --timeout=10m ./...)
  fi
done

echo ">>> controller module"
GOWORK=off go -C controller mod tidy
git diff --exit-code -- controller/go.mod controller/go.sum
GOWORK=off go -C controller vet ./...
# envtest runs a real kube-apiserver and etcd so the generated CRDs are exercised by
# the API server's own validation, not just by the Go types. Unpinned, setup-envtest
# takes the newest release; Renovate moves this with the k8s.io modules instead.
# renovate: datasource=github-releases depName=kubernetes-sigs/controller-tools
ENVTEST_K8S_VERSION=1.38.0
KUBEBUILDER_ASSETS="$(GOWORK=off go -C controller tool setup-envtest use -p path "$ENVTEST_K8S_VERSION")" \
  GOWORK=off go -C controller test -race -covermode=atomic -coverpkg=./... -coverprofile=coverage.txt ./...
if [[ "$RUN_LINT" == true ]]; then
  (cd controller && GOWORK=off golangci-lint run --timeout=10m ./...)
fi

# The suite itself needs Docker and ~35m, so it runs separately (tests/e2e/README.md).
echo ">>> e2e module (vet and lint only)"
GOWORK=off go -C tests/e2e mod tidy
git diff --exit-code -- tests/e2e/go.mod tests/e2e/go.sum
GOWORK=off go -C tests/e2e vet ./...
if [[ "$RUN_LINT" == true ]]; then
  (cd tests/e2e && GOWORK=off golangci-lint run --timeout=10m ./...)
fi

echo ">>> generated controller output is up to date"
scripts/gen-controller.sh > /dev/null
git diff --exit-code -- deploy/crds controller/api deploy/controller \
  deploy/helm/g0efilter-controller/templates

# Shipped modules only. The weekly scheduled CI run catches vulnerabilities published
# between changes.
echo ">>> known vulnerabilities"
for module in agent controller grants; do
  scripts/govulncheck.sh -C "$module" ./...
done

# linter NAME reports whether NAME can run: CI must have it, elsewhere it is skipped.
linter() {
  command -v "$1" > /dev/null 2>&1 && return 0
  if [[ -n "${CI:-}" ]]; then
    echo "$1 is required in CI: run scripts/install-tools.sh $1" >&2
    exit 1
  fi
  echo "SKIPPED: $1 is not installed (scripts/install-tools.sh $1)"
  return 1
}

# A bad ${{ }} expression stops GitHub loading the workflow at all, so its checks never
# report and a required one blocks every pull request.
echo ">>> workflow lint"
if linter actionlint; then
  actionlint
fi

echo ">>> shell script lint"
if linter shellcheck; then
  git ls-files -z '*.sh' | xargs -0 shellcheck
fi

echo ">>> chart lint"
if linter helm; then
  for chart in deploy/helm/*/; do
    helm lint --strict "$chart"
  done
fi

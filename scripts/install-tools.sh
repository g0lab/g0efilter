#!/usr/bin/env bash
# install-tools.sh TOOL...: installs pinned, verified tools into Go's bin directory
# (GOBIN, else GOPATH/bin), which setup-go and the dev container put on PATH.
set -euo pipefail

# A release download pins the SHA-256 of the release's checksums file, which pins each
# binary; Renovate's github-release-attachments recomputes it with each new version.
# renovate: datasource=github-release-attachments depName=golangci/golangci-lint
GOLANGCI_LINT_VERSION=v2.16.0
GOLANGCI_LINT_CHECKSUMS_SHA256=0a5ac511a2cc975ef51a0f7f488fad2a4b8a4b9ad0171456ea9d020f1c7f00b8
# renovate: datasource=github-release-attachments depName=sigstore/cosign
COSIGN_VERSION=v3.1.6
COSIGN_CHECKSUMS_SHA256=b49a1a585b46c225a951e4138da2a233cdd2396867b5aeaa13f6405e7968281d
# Built from source: Helm's binaries live off GitHub, where Renovate cannot repin a
# digest, and Go's checksum database verifies every module go install fetches.
# renovate: datasource=go depName=helm.sh/helm/v4
HELM_VERSION=v4.3.3

die() {
  echo "::error::install-tools: $*" >&2
  exit 1
}

arch() {
  case "$(uname -m)" in
    x86_64) echo amd64 ;;
    aarch64 | arm64) echo arm64 ;;
    *) die "no linux/$(uname -m) build" ;;
  esac
}

# fetch REPO VERSION CHECKSUMS CHECKSUMS_SHA256 ASSET downloads ASSET into $tmp,
# refusing it unless it matches its line in the pinned checksums file.
fetch() {
  local url="https://github.com/$1/releases/download/$2"
  local get=(curl --proto '=https' --tlsv1.2 --retry 5 -fsSL)

  "${get[@]}" -o "$tmp/$3" "$url/$3"
  echo "$4  $tmp/$3" | sha256sum --check --strict --quiet ||
    die "$1 $2: $3 does not match its pinned SHA-256"
  "${get[@]}" -o "$tmp/$5" "$url/$5"
  # An asset missing from the checksums file leaves sha256sum no line, which fails.
  (cd "$tmp" && awk -v f="$5" '$2 == f' "$3" | sha256sum --check --strict --quiet) ||
    die "$1 $2: $5 does not match $3"
}

install_golangci_lint() {
  local release
  release="golangci-lint-${GOLANGCI_LINT_VERSION#v}-linux-$(arch)"

  fetch golangci/golangci-lint "$GOLANGCI_LINT_VERSION" \
    "golangci-lint-${GOLANGCI_LINT_VERSION#v}-checksums.txt" "$GOLANGCI_LINT_CHECKSUMS_SHA256" "$release.tar.gz"
  tar -xzf "$tmp/$release.tar.gz" -C "$tmp" "$release/golangci-lint"
  install -m 0755 "$tmp/$release/golangci-lint" "$bin/golangci-lint"
}

install_cosign() {
  local binary
  binary="cosign-linux-$(arch)"

  fetch sigstore/cosign "$COSIGN_VERSION" cosign_checksums.txt "$COSIGN_CHECKSUMS_SHA256" "$binary"
  install -m 0755 "$tmp/$binary" "$bin/cosign"
}

install_helm() {
  GOBIN="$bin" GOWORK=off GOFLAGS='' go install "helm.sh/helm/v4/cmd/helm@$HELM_VERSION"
}

tools=(golangci-lint cosign helm)
[ "$#" -gt 0 ] || die "usage: scripts/install-tools.sh TOOL..., each one of: ${tools[*]}"

for tool in "$@"; do
  grep -qxF -- "$tool" <<< "$(printf '%s\n' "${tools[@]}")" || die "unknown tool $tool; choose from: ${tools[*]}"
done

bin="$(go env GOBIN)"
[ -n "$bin" ] || bin="$(go env GOPATH)/bin"
mkdir -p "$bin"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

for tool in "$@"; do
  "install_${tool//-/_}"
  "$bin/$tool" version
done

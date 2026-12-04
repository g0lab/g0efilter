#!/usr/bin/env bash
# image-alias.sh REPO DIGEST TAG...: points each REPO:TAG at REPO@DIGEST, an image index
# already pushed, without rebuilding it, then checks the registry resolves each to DIGEST.
set -euo pipefail

fail() {
  echo "::error::image-alias: $*" >&2
  exit 1
}

[ "$#" -ge 3 ] || fail "usage: image-alias.sh REPO DIGEST TAG..."
repo="$1"
digest="$2"
shift 2
[[ "$repo" =~ ^[a-z0-9]+([.-][a-z0-9]+)*(:[0-9]+)?(/[a-z0-9]+([._-][a-z0-9]+)*)+$ ]] ||
  fail "$repo is not an image repository"
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "$digest is not a sha256 digest"
tags=()
for t in "$@"; do
  [[ "$t" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]] || fail "$t is not an image tag"
  tags+=(--tag "$repo:$t")
done
for tool in docker jq; do
  command -v "$tool" > /dev/null || fail "$tool is not installed"
done

# SECURITY: buildx copies a single index source as it is, so each alias names the signed
# index, attestations included; any other source it would wrap in a new, unsigned one.
kind="$(docker buildx imagetools inspect --raw "$repo@$digest" | jq -r '.mediaType // empty')" ||
  fail "could not read $repo@$digest"
case "$kind" in
  application/vnd.oci.image.index.v1+json | application/vnd.docker.distribution.manifest.list.v2+json) ;;
  *) fail "$repo@$digest is ${kind:-of no media type}, not an image index" ;;
esac
docker buildx imagetools create "${tags[@]}" "$repo@$digest" || fail "could not tag $repo@$digest"
for t in "$@"; do
  got="$(docker buildx imagetools inspect "$repo:$t" --format '{{json .Manifest}}' | jq -r .digest)" ||
    fail "could not read back $repo:$t"
  [ "$got" = "$digest" ] || fail "$repo:$t resolves to $got, not $digest"
done

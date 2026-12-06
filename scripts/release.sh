#!/usr/bin/env bash
# release.sh STEP TAG [IMAGES]: one step of the release of TAG, a plain vX.Y.Z on HEAD.
#   artifacts  builds the binaries, then dist/ archives, checksums.txt and its Cosign bundle
#   images     builds, pushes and signs the images under TAG alone, their SBOMs from the
#              pinned SBOM_GENERATOR, and writes their digests to GITHUB_OUTPUT as images=IMAGES
#   draft      creates or refreshes TAG's draft GitHub release with grouped notes and dist/
#   sboms      adds to the draft the SPDX document each image in IMAGES carries, per platform
#   provenance adds to the draft KIND's attestation BUNDLE, as KIND.intoto.jsonl
#   verify     checks the release holds exactly its assets, signed, IMAGES are signed and
#              each attached VEX document, SBOM and provenance is the one the release made
#   publish    publishes the draft
#   promote    moves vMAJOR and latest to the digests in IMAGES
# Nothing a user follows (a published release, vMAJOR, latest) moves before verify passes,
# and artifacts and images refuse a release that is already published.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"

# module:binary, in archive order.
BINARIES=(agent:g0efilter controller:g0efilter-controller grants:g0efilter-grants)
PLATFORMS=(linux/amd64 linux/arm64)
# Files beside the binaries in each archive, matched in the repository root.
ARCHIVE_EXTRAS=('license*' 'LICENSE*' 'readme*' 'README*' 'changelog*' 'CHANGELOG*')
REGISTRIES=(docker.io/g0lab ghcr.io/g0lab)
SIGNATURES=docker.io/g0lab/signatures
# image|Containerfile|binaries its prebuilt stage copies|description
IMAGES=(
  'g0efilter|agent/Containerfile|g0efilter g0efilter-grants|Controls network traffic leaving containers, without decrypting TLS'
  'g0efilter-controller|controller/Containerfile|g0efilter-controller|Injects the g0efilter sidecar into Kubernetes pods'
)
# kind|assets: each attestation attached as KIND.intoto.jsonl and the assets it covers, so
# a release verifies without GitHub's API.
PROVENANCE=('archives|*.tar.gz' 'charts|*.tgz')

fail() {
  echo "::error::release: $*" >&2
  exit 1
}

need() {
  local tool
  for tool in "$@"; do
    command -v "$tool" > /dev/null || fail "$tool is not installed"
  done
}

[ "$#" -ge 2 ] || fail "usage: release.sh artifacts|images|draft|sboms|provenance|verify|publish|promote TAG [...]"
step="$1"
tag="$2"
images_json=''
case "$step" in
  artifacts | images | draft | publish)
    [ "$#" -eq 2 ] || fail "usage: release.sh $step TAG"
    ;;
  sboms | verify | promote)
    [ "$#" -eq 3 ] || fail "usage: release.sh $step TAG IMAGES, the images step's output"
    images_json="$3"
    ;;
  provenance)
    [ "$#" -eq 4 ] || fail "usage: release.sh provenance TAG KIND BUNDLE"
    kind="$3"
    bundle="$4"
    known=" ${PROVENANCE[*]%%|*} "
    [[ "$known" == *" $kind "* ]] || fail "unknown provenance $kind; choose from${known% }"
    ;;
  *) fail "unknown step $step; choose from artifacts, images, draft, sboms, provenance, verify, publish, promote" ;;
esac
[[ "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
  fail "$tag is not a plain vX.Y.Z tag"
version="${tag#v}"
major="v${version%%.*}"

# digest_of NAME prints the digest IMAGES holds for image NAME, or fails.
digest_of() {
  jq -er --arg name "$1" '.[$name].digest | strings | select(test("^sha256:[0-9a-f]{64}$"))' <<< "$images_json"
}

if [ -n "$images_json" ]; then
  need jq
  for spec in "${IMAGES[@]}"; do
    digest_of "${spec%%|*}" > /dev/null 2>&1 || fail "IMAGES holds no sha256 digest for ${spec%%|*}"
  done
fi

cd "$ROOT"
need git
commit="$(git rev-parse HEAD)" || fail "$ROOT is not a git checkout"
tagged="$(git rev-parse -q --verify "refs/tags/$tag^{commit}")" || fail "there is no tag $tag"
[ "$commit" = "$tagged" ] || fail "$tag does not point at HEAD"
epoch="$(git log -1 --format=%ct)"
date="$(TZ=UTC git log -1 --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%cd)"
# BuildKit stamps image and attestation times from this.
export SOURCE_DATE_EPOCH="$epoch"

# SECURITY: a published release's attached SBOMs, VEX and provenance describe the
# digests it shipped, so a rerun must refuse before it builds, signs or pushes anything.
refuse_published() {
  need gh
  [ -n "${GITHUB_REPOSITORY:-}" ] || fail "GITHUB_REPOSITORY is not set"
  local state
  state="$(release_state)" || exit 1
  [ "$state" != published ] ||
    fail "$tag is already published; re-run only the jobs after publish, or cut the next release"
}

# SBOM_GENERATOR is BuildKit's SBOM scanner image, pinned so the attached SBOMs come
# from a known build of it rather than whatever its floating tag points at.
sbom_generator() {
  [[ "${SBOM_GENERATOR:-}" =~ ^[a-z0-9.-]+(/[a-z0-9._-]+)+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$ ]] ||
    fail "SBOM_GENERATOR '${SBOM_GENERATOR:-}' is not pinned as image:tag@sha256:digest"
}

artifacts() {
  refuse_published
  need go tar gzip sha256sum cosign
  # A dirty tree would mark the binaries' embedded VCS stamp as modified.
  [ -z "$(git status --porcelain)" ] || fail "the working tree has uncommitted changes"
  local entry module binary platform arch
  for entry in "${BINARIES[@]}"; do
    module="${entry%%:*}"
    GOWORK=off go -C "$module" mod tidy -diff > /dev/null || fail "$module/go.mod or go.sum is not tidy"
  done

  rm -rf "$DIST"
  for platform in "${PLATFORMS[@]}"; do
    arch="${platform#linux/}"
    for entry in "${BINARIES[@]}"; do
      module="${entry%%:*}"
      binary="${entry#*:}"
      CGO_ENABLED=0 GOWORK=off GOOS=linux GOARCH="$arch" go -C "$module" build -trimpath \
        -ldflags="-s -w -X main.version=$version -X main.commit=$commit -X main.date=$date" \
        -o "$DIST/$platform/$binary" .
      touch -d "@$epoch" "$DIST/$platform/$binary"
    done
  done

  local stage="$DIST/extras" extras=() names=() file
  mkdir -p "$stage"
  while IFS= read -r file; do
    [ -n "$file" ] || continue
    # Mode and time from the commit, never the checkout, so a rebuild matches byte for byte.
    install -m 0644 "$file" "$stage/$file"
    touch -d "@$epoch" "$stage/$file"
    extras+=("$file")
  done <<< "$(
    shopt -s nullglob
    # shellcheck disable=SC2068 # the patterns must glob
    printf '%s\n' ${ARCHIVE_EXTRAS[@]} | LC_ALL=C sort -u
  )"
  for entry in "${BINARIES[@]}"; do
    names+=("${entry#*:}")
  done
  for platform in "${PLATFORMS[@]}"; do
    tar --format=ustar --owner=0 --group=0 --numeric-owner -cf - \
      -C "$stage" "${extras[@]}" -C "$DIST/$platform" "${names[@]}" |
      gzip -9n > "$DIST/g0efilter_${version}_linux_${platform#linux/}.tar.gz"
  done
  rm -rf "$stage"
  (cd "$DIST" && sha256sum -- g0efilter_*.tar.gz | LC_ALL=C sort -k2) > "$DIST/checksums.txt"
  cosign sign-blob --bundle="$DIST/checksums.txt.sigstore" "$DIST/checksums.txt" --yes
}

images() {
  sbom_generator
  refuse_published
  need docker jq cosign
  local spec name containerfile binaries description context platform binary repo
  local result='{}'
  for spec in "${IMAGES[@]}"; do
    IFS='|' read -r name containerfile binaries description <<< "$spec"
    context="$(mktemp -d)"
    cp "$containerfile" "$context/Dockerfile"
    for platform in "${PLATFORMS[@]}"; do
      mkdir -p "$context/$platform"
      for binary in $binaries; do
        cp "$DIST/$platform/$binary" "$context/$platform/$binary"
      done
    done

    # The version tag alone: promote moves vMAJOR and latest once verify passes.
    local args=(buildx build --platform "$(IFS=, && echo "${PLATFORMS[*]}")")
    for repo in "${REGISTRIES[@]}"; do
      args+=(-t "$repo/$name:$tag")
    done
    args+=(--push "--attest=type=sbom,generator=$SBOM_GENERATOR" --iidfile=id.txt --metadata-file=metadata.json)
    # Labels go on each image config, annotations on the index; keys sorted.
    local metadata=(
      "org.opencontainers.image.created=$date"
      "org.opencontainers.image.description=$description"
      'org.opencontainers.image.licenses=MIT'
      "org.opencontainers.image.revision=$commit"
      'org.opencontainers.image.source=https://github.com/g0lab/g0efilter'
      "org.opencontainers.image.title=$name"
      "org.opencontainers.image.version=$version"
    )
    local m
    for m in "${metadata[@]}"; do
      args+=(--label "$m")
    done
    for m in "${metadata[@]}"; do
      args+=(--annotation "index:$m")
    done
    args+=(--provenance=mode=max .)

    local attempt
    for attempt in 1 2 3; do
      (cd "$context" && docker "${args[@]}") && break
      [ "$attempt" -lt 3 ] || fail "building $name failed three times"
      echo "::warning::building $name failed; retrying"
    done

    # SECURITY: the digest buildx pushed, never one read back from a registry by tag,
    # which anyone holding a registry token could have moved since.
    local digest
    digest="$(jq -r '."containerimage.digest" // empty' "$context/metadata.json")"
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "buildx reported no digest for $name"
    rm -rf "$context"

    local repos=()
    for repo in "${REGISTRIES[@]}"; do
      COSIGN_REPOSITORY="$SIGNATURES" cosign sign "$repo/$name@$digest" --yes
      repos+=("$repo/$name")
    done
    result="$(jq -c --arg name "$name" --arg digest "$digest" '.[$name] = {digest: $digest, repositories: $ARGS.positional}' \
      --args "${repos[@]}" <<< "$result")"
  done
  echo "images=$result"
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    echo "images=$result" >> "$GITHUB_OUTPUT"
  fi
}

# release_state prints none, draft or published for TAG's GitHub release.
release_state() {
  local drafts
  drafts="$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases?per_page=100" \
    --jq ".[] | select(.tag_name == \"$tag\") | .draft")" || fail "could not list the releases"
  case "$drafts" in
    '') echo none ;;
    true) echo draft ;;
    false) echo published ;;
    *) fail "$tag has several releases; delete all but one draft" ;;
  esac
}

# A rerun refreshes the draft rather than adding a second one for the same tag.
draft() {
  need gh jq
  [ -n "${GITHUB_REPOSITORY:-}" ] || fail "GITHUB_REPOSITORY is not set"
  [ -s "$DIST/checksums.txt" ] || fail "dist/checksums.txt is missing; run the artifacts step first"
  local assets=("$DIST/checksums.txt" "$DIST/checksums.txt.sigstore") name
  while read -r _ name; do
    assets+=("$DIST/$name")
  done < "$DIST/checksums.txt"
  for name in "${assets[@]}"; do
    [ -s "$name" ] || fail "$name is missing"
  done

  # The nearest tagged ancestor, by its highest version tag: it may also carry vN.
  local previous
  previous="$(git describe --tags --abbrev=0 "tags/$tag^")" || fail "no release before $tag"
  previous="$(git tag --points-at "$(git rev-list -n1 "$previous")" --sort=-version:refname | head -n1)"
  local commits
  commits="$(gh api --paginate "repos/$GITHUB_REPOSITORY/compare/$previous...$tag?per_page=100" \
    --jq '.commits[] | {sha, message: .commit.message, login: .author.login}')" ||
    fail "could not list the commits from $previous to $tag"
  jq -s -j -f "$ROOT/scripts/release-notes.jq" <<< "$commits" > "$DIST/release-notes.md"
  # GitHub refuses a longer release body.
  [ "$(wc -c < "$DIST/release-notes.md")" -le 125000 ] || fail "the release notes exceed 125000 bytes"

  local state
  state="$(release_state)" || exit 1
  case "$state" in
    none)
      gh release create "$tag" --draft --title "$tag" --notes-file "$DIST/release-notes.md" --verify-tag \
        "${assets[@]}"
      ;;
    draft)
      gh release edit "$tag" --title "$tag" --notes-file "$DIST/release-notes.md"
      gh release upload "$tag" "${assets[@]}" --clobber
      ;;
    *) fail "$tag is already published; cut a new release instead" ;;
  esac
}

ghcr_registry() {
  printf '%s\n' "${REGISTRIES[@]}" | grep '^ghcr\.io/'
}

# sbom_name IMAGE PLATFORM names the release asset holding IMAGE's SBOM for PLATFORM.
sbom_name() {
  echo "${1}_linux_${2#linux/}.spdx.json"
}

# image_sbom REF PLATFORM prints the SPDX document BuildKit attached to REF for PLATFORM.
image_sbom() {
  docker buildx imagetools inspect "$1" --format "{{ json (index .SBOM \"$2\").SPDX }}" |
    jq -e 'select(type == "object" and (.spdxVersion | type == "string"))'
}

# The SBOMs come from the digests buildx pushed, so they are the ones the signed images carry.
sboms() {
  need docker gh jq
  local spec name digest platform file ghcr files=()
  ghcr="$(ghcr_registry)"
  mkdir -p "$DIST"
  for spec in "${IMAGES[@]}"; do
    name="${spec%%|*}"
    digest="$(digest_of "$name")"
    for platform in "${PLATFORMS[@]}"; do
      file="$DIST/$(sbom_name "$name" "$platform")"
      image_sbom "$ghcr/$name@$digest" "$platform" > "$file" || fail "$name@$digest carries no SBOM for $platform"
      files+=("$file")
    done
  done
  gh release upload "$tag" "${files[@]}" --clobber
}

# One Sigstore bundle per line, as gh attestation download writes them.
provenance() {
  need gh jq
  [ -s "$bundle" ] || fail "$bundle is missing"
  mkdir -p "$DIST"
  jq -ec 'select(.mediaType | strings | startswith("application/vnd.dev.sigstore.bundle"))' "$bundle" \
    > "$DIST/$kind.intoto.jsonl" || fail "$bundle is not a Sigstore bundle"
  gh release upload "$tag" "$DIST/$kind.intoto.jsonl" --clobber
}

# expected_assets prints, sorted, every file the release of TAG must hold.
expected_assets() {
  local platform spec chart kind
  {
    printf '%s\n' checksums.txt checksums.txt.sigstore
    for kind in "${PROVENANCE[@]%%|*}"; do
      echo "$kind.intoto.jsonl"
    done
    for platform in "${PLATFORMS[@]}"; do
      echo "g0efilter_${version}_linux_${platform#linux/}.tar.gz"
    done
    for spec in "${IMAGES[@]}"; do
      echo "${spec%%|*}.openvex.json"
      for platform in "${PLATFORMS[@]}"; do
        sbom_name "${spec%%|*}" "$platform"
      done
    done
    for chart in "$ROOT"/deploy/helm/*/Chart.yaml; do
      echo "$(awk '/^name:/ { print $2; exit }' "$chart")-$(awk '/^version:/ { print $2; exit }' "$chart").tgz"
    done
  } | LC_ALL=C sort
}

# SECURITY: verify checks what was uploaded, against this run's signing identity
# exactly, not the looser pattern users match every release with.
verify() {
  need gh jq cosign sha256sum docker
  [ -n "${GITHUB_REPOSITORY:-}" ] || fail "GITHUB_REPOSITORY is not set"
  local state
  state="$(release_state)" || exit 1
  [ "$state" != none ] || fail "$tag has no release to verify"

  local work identity issuer=https://token.actions.githubusercontent.com
  identity="https://github.com/$GITHUB_REPOSITORY/.github/workflows/release-build.yaml@refs/tags/$tag"
  work="$(mktemp -d)"
  gh release download "$tag" --dir "$work/assets" || fail "could not download the assets of $tag"

  expected_assets > "$work/want"
  (cd "$work/assets" && find . -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort) > "$work/got"
  if ! cmp -s "$work/want" "$work/got"; then
    echo "missing: $(LC_ALL=C comm -23 "$work/want" "$work/got" | tr '\n' ' ')" >&2
    echo "unexpected: $(LC_ALL=C comm -13 "$work/want" "$work/got" | tr '\n' ' ')" >&2
    fail "the release of $tag does not hold exactly its assets"
  fi

  cosign verify-blob "$work/assets/checksums.txt" --bundle "$work/assets/checksums.txt.sigstore" \
    --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" ||
    fail "checksums.txt is not signed by $identity"
  awk '{ print $2 }' "$work/assets/checksums.txt" | LC_ALL=C sort > "$work/listed"
  grep '\.tar\.gz$' "$work/want" | cmp -s - "$work/listed" || fail "checksums.txt does not list exactly the archives"
  (cd "$work/assets" && sha256sum --strict --quiet --check checksums.txt) ||
    fail "an archive does not match checksums.txt"

  local file
  for file in "$work"/assets/*.tgz; do
    gh attestation verify "$file" --repo "$GITHUB_REPOSITORY" --source-ref "refs/tags/$tag" \
      --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/release-build.yaml" > /dev/null ||
      fail "$(basename "$file") has no provenance from this release"
  done

  # SECURITY: an attached bundle must be this release's provenance for what it names,
  # or someone verifying offline would trust a document the release never signed.
  local entry kind pattern
  for entry in "${PROVENANCE[@]}"; do
    kind="${entry%%|*}"
    pattern="${entry#*|}"
    # shellcheck disable=SC2231 # the pattern must glob among the assets
    for file in "$work"/assets/$pattern; do
      gh attestation verify "$file" --bundle "$work/assets/$kind.intoto.jsonl" --repo "$GITHUB_REPOSITORY" \
        --source-ref "refs/tags/$tag" --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/release-build.yaml" \
        > /dev/null || fail "$kind.intoto.jsonl holds no provenance from this release for $(basename "$file")"
    done
  done

  local spec name digest repo ghcr platform sbom
  ghcr="$(ghcr_registry)"
  for spec in "${IMAGES[@]}"; do
    name="${spec%%|*}"
    digest="$(digest_of "$name")"
    for repo in "${REGISTRIES[@]}"; do
      COSIGN_REPOSITORY="$SIGNATURES" cosign verify "$repo/$name@$digest" \
        --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" > /dev/null ||
        fail "$repo/$name@$digest is not signed by $identity"
    done
    # SECURITY: scans apply the attached VEX document, so it must be one this
    # release's workflow signed for this digest; a rerun may have signed several.
    gh attestation verify "oci://$ghcr/$name@$digest" --repo "$GITHUB_REPOSITORY" \
      --source-ref "refs/tags/$tag" --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/release-build.yaml" \
      --predicate-type https://openvex.dev/ns/v0.2.0 --format json > "$work/$name.attestations.json" ||
      fail "$name@$digest has no OpenVEX attestation from this release"
    jq -e --slurpfile asset "$work/assets/$name.openvex.json" \
      '[.[].verificationResult.statement.predicate] | any(. == $asset[0])' \
      "$work/$name.attestations.json" > /dev/null ||
      fail "$name.openvex.json is not the OpenVEX document this release signed for $name@$digest"
    for platform in "${PLATFORMS[@]}"; do
      sbom="$(sbom_name "$name" "$platform")"
      image_sbom "$ghcr/$name@$digest" "$platform" > "$work/image.spdx.json" ||
        fail "$name@$digest carries no SBOM for $platform"
      jq -e --slurpfile asset "$work/assets/$sbom" '. == $asset[0]' "$work/image.spdx.json" > /dev/null ||
        fail "$sbom is not the SBOM $name@$digest carries for $platform"
    done
  done
  rm -rf "$work"
}

publish() {
  need gh jq
  [ -n "${GITHUB_REPOSITORY:-}" ] || fail "GITHUB_REPOSITORY is not set"
  local state
  state="$(release_state)" || exit 1
  case "$state" in
    draft) gh release edit "$tag" --draft=false ;;
    published) echo "$tag is already published" ;;
    *) fail "$tag has no draft release to publish" ;;
  esac
}

promote() {
  local spec name digest repo
  for spec in "${IMAGES[@]}"; do
    name="${spec%%|*}"
    digest="$(digest_of "$name")"
    for repo in "${REGISTRIES[@]}"; do
      "$ROOT/scripts/image-alias.sh" "$repo/$name" "$digest" "$major" latest
    done
  done
}

"$step"

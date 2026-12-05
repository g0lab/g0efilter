#!/usr/bin/env bash
# Scans the latest release's images for .github/workflows/image-scan.yaml, one
# subcommand per job:
#
#   image-scan.sh release DIR           verify each image's OpenVEX attestation into DIR
#   image-scan.sh scan SCANNER DIR OUT  scan each image in DIR with grype or trivy
#   image-scan.sh publish DIR           commit the badges and report to the image-scans branch
#   image-scan.sh alert DIR             fail, listing each critical vulnerability
#
# DIR holds release.json and each image's VEX document; publish and alert also read
# each scanner's results, SCANNER-IMAGE.json, from it. A scanner runs from its pinned
# image (GRYPE_IMAGE, TRIVY_IMAGE) with no capabilities, token or Docker socket, and
# image-scan.jq treats what it writes as untrusted.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# The images each release publishes, as release-build.yaml's matrix lists them.
IMAGES=(g0efilter g0efilter-controller)
SCANNERS=(grype trivy)
BRANCH='image-scans'
PLATFORM=linux/amd64

fail() {
  echo "::error::image-scan: $*" >&2
  exit 1
}

warn() {
  echo "::warning::image-scan: $*" >&2
}

# workdir: a fresh WORK directory, removed on exit. It holds the scanner databases, so
# it lives under the runner's temp, on disk, rather than a small /tmp.
WORK=""
workdir() {
  WORK="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/image-scan.XXXXXX")"
  trap 'rm -rf "$WORK"' EXIT
}

usage() {
  fail "usage: image-scan.sh release DIR | scan SCANNER DIR OUT | publish DIR | alert DIR"
}

# retry CMD...: CMD up to three times, 10 and 20 seconds apart.
retry() {
  local attempt
  for attempt in 1 2 3; do
    "$@" && return 0
    if [ "$attempt" -lt 3 ]; then
      sleep $((attempt * 10))
    fi
  done
  return 1
}

repository() {
  local repo="${GITHUB_REPOSITORY:-}"
  [[ "$repo" =~ ^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$ ]] || fail "GITHUB_REPOSITORY '$repo' is not owner/name"
  printf '%s\n' "$repo"
}

scanner_image() {
  local image
  case "$1" in
    grype) image="${GRYPE_IMAGE:-}" ;;
    trivy) image="${TRIVY_IMAGE:-}" ;;
    *) fail "unknown scanner '$1'; want one of ${SCANNERS[*]}" ;;
  esac
  [[ "$image" =~ ^[a-z0-9.-]+(/[a-z0-9._-]+)+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$ ]] ||
    fail "$1's image '$image' is not pinned as image:tag@sha256:digest"
  printf '%s\n' "$image"
}

cmd_release() {
  [ "$#" -eq 1 ] || usage
  local dir="$1" repo owner tag image digest
  repo="$(repository)"
  owner="${repo%%/*}"
  owner="${owner,,}"
  workdir
  mkdir -p "$dir"

  tag="$(retry gh release view --repo "$repo" --json tagName --jq .tagName)" ||
    fail "could not look up the latest release of $repo"
  [[ "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
    fail "the latest release, '$tag', is not a plain vX.Y.Z tag"

  : > "$WORK/images"
  for image in "${IMAGES[@]}"; do
    # SECURITY: only a VEX document the release workflow signed for this image may
    # suppress a finding, so a document that does not verify stops the run.
    retry gh attestation verify "oci://ghcr.io/$owner/$image:$tag" --repo "$repo" \
      --signer-workflow "$repo/.github/workflows/release-build.yaml" \
      --predicate-type https://openvex.dev/ns/v0.2.0 --format json > "$WORK/$image.json" ||
      fail "could not verify the OpenVEX attestation of ghcr.io/$owner/$image:$tag"
    digest="$(jq -r '[.[].verificationResult.statement.subject[].digest.sha256] | unique
      | if length == 1 then .[0] else "" end' "$WORK/$image.json")"
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || fail "the attestations of $image:$tag name no single digest"
    jq -e '.[0].verificationResult.statement.predicate | select(.statements | type == "array")' \
      "$WORK/$image.json" > "$dir/$image.openvex.json" || fail "$image:$tag's attestation holds no OpenVEX document"
    jq -cn --arg name "$image" --arg ref "ghcr.io/$owner/$image@sha256:$digest" \
      '{name: $name, ref: $ref}' >> "$WORK/images"
  done
  jq -s --arg tag "$tag" '{tag: $tag, images: .}' "$WORK/images" > "$dir/release.json"
  echo "release $tag: $(jq -r '[.images[].ref] | join(", ")' "$dir/release.json")"
}

# scan_once SCANNER IMAGE REF VEX WORK: one scan of REF, its JSON to WORK/result.json.
scan_once() {
  local scanner="$1" image="$2" ref="$3" vex="$4" work="$5" tmp status=0
  tmp="$(mktemp -d "$work/tmp.XXXXXX")"
  local run=(docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges
    --pids-limit 512 --user "$(id -u):$(id -g)" -e HOME=/tmp
    -v "$tmp:/tmp" -v "$work/cache:/cache" -v "$vex:/vex.json:ro")
  case "$scanner" in
    grype)
      "${run[@]}" -e GRYPE_CHECK_FOR_APP_UPDATE=false -e GRYPE_DB_CACHE_DIR=/cache/grype "$image" \
        "registry:$ref" --platform "$PLATFORM" --vex /vex.json -o json
      ;;
    trivy)
      "${run[@]}" "$image" image --image-src remote --platform "$PLATFORM" --scanners vuln \
        --vex /vex.json --show-suppressed --format json --cache-dir /cache/trivy \
        --skip-version-check --disable-telemetry --offline-scan --skip-java-db-update --quiet "$ref"
      ;;
  esac > "$work/result.json" || status=$?
  rm -rf "$tmp"
  if [ "$status" -eq 0 ] && ! jq -e 'type == "object"' "$work/result.json" > /dev/null 2>&1; then
    echo "$scanner wrote no JSON object" >&2
    status=1
  fi
  return "$status"
}

cmd_scan() {
  [ "$#" -eq 3 ] || usage
  local scanner="$1" dir="$2" out="$3" image name ref
  image="$(scanner_image "$scanner")"
  [ -f "$dir/release.json" ] || fail "$dir/release.json is missing"
  workdir
  mkdir -p "$out" "$WORK/cache"

  while IFS=$'\t' read -r name ref; do
    [[ " ${IMAGES[*]} " == *" $name "* ]] || fail "release.json names an unknown image '$name'"
    [[ "$ref" =~ ^ghcr\.io/[a-z0-9-]+/$name@sha256:[0-9a-f]{64}$ ]] ||
      fail "release.json gives $name as '$ref', not a ghcr.io digest"
    [ -f "$dir/$name.openvex.json" ] || fail "$dir/$name.openvex.json is missing"
    if retry scan_once "$scanner" "$image" "$ref" "$dir/$name.openvex.json" "$WORK" 2> "$WORK/error"; then
      mv "$WORK/result.json" "$out/$scanner-$name.json"
      echo "$scanner scanned $ref"
    else
      # A scan that cannot finish is no finding: warn, and publish nothing this run.
      warn "$scanner could not scan $ref: $(tail -n 3 "$WORK/error" | tr -s '\r\n' '  ')"
    fi
  done < <(jq -r '.images[] | [.name, .ref] | @tsv' "$dir/release.json")
}

# summary DIR: the release and every scanner's results in DIR, normalised.
summary() {
  local dir="$1" image scanner files=()
  [ -f "$dir/release.json" ] || fail "$dir/release.json is missing"
  for image in "${IMAGES[@]}"; do
    for scanner in "${SCANNERS[@]}"; do
      if [ -f "$dir/$scanner-$image.json" ]; then
        files+=("$dir/$scanner-$image.json")
      fi
    done
  done
  jq -n -L "$HERE" --arg date "$(date -u +%F)" --arg grype "${GRYPE_IMAGE:-}" --arg trivy "${TRIVY_IMAGE:-}" \
    'include "image-scan";
    reduce inputs as $doc ({}; .[input_filename | split("/") | last] = $doc)
    | summary(.; $date; $grype; $trivy)' "$dir/release.json" "${files[@]}"
}

# missing DIR: each scanner result DIR lacks, one per line.
missing() {
  local image scanner
  for image in "${IMAGES[@]}"; do
    for scanner in "${SCANNERS[@]}"; do
      [ -f "$1/$scanner-$image.json" ] || echo "$scanner-$image"
    done
  done
}

cmd_publish() {
  [ "$#" -eq 1 ] || usage
  local dir="$1" repo absent pages status=0 image tag
  repo="$(repository)"
  scanner_image grype > /dev/null
  scanner_image trivy > /dev/null
  absent="$(missing "$dir" | paste -sd ' ' -)"
  if [ -n "$absent" ]; then
    warn "no results for $absent, so the published results stay as they were"
    return 0
  fi

  workdir
  summary "$dir" > "$WORK/summary.json"
  tag="$(jq -r .tag "$WORK/summary.json")"

  pages="$WORK/pages"
  git ls-remote --exit-code --heads origin "$BRANCH" > /dev/null || status=$?
  case "$status" in
    0)
      git fetch origin "$BRANCH:refs/remotes/origin/$BRANCH"
      git worktree add "$pages" "origin/$BRANCH"
      ;;
    # Only a branch that is not there starts afresh; a failed lookup must not.
    2) git worktree add --orphan -b "$BRANCH" "$pages" ;;
    *) fail "could not look up $BRANCH (git ls-remote exited $status)" ;;
  esac

  mkdir -p "$pages/badges"
  jq -r -L "$HERE" --arg repo "$repo" 'include "image-scan"; report($repo)' \
    "$WORK/summary.json" > "$pages/README.md"
  for image in "${IMAGES[@]}"; do
    jq -L "$HERE" --arg name "$image" 'include "image-scan"; badge($name)' \
      "$WORK/summary.json" > "$pages/badges/$image.json"
  done

  cd "$pages"
  git add README.md badges
  if git diff --cached --quiet; then
    echo "the published results are unchanged"
    return 0
  fi
  "$HERE/signed-commit.sh" "$BRANCH" "Scan $tag images"
}

cmd_alert() {
  [ "$#" -eq 1 ] || usage
  local dir="$1" absent criticals line
  absent="$(missing "$dir" | paste -sd ' ' -)"
  if [ -n "$absent" ]; then
    warn "no results for $absent, so this alert covers only the rest"
  fi
  criticals="$(summary "$dir" | jq -r -L "$HERE" 'include "image-scan"; criticals')"
  if [ -z "$criticals" ]; then
    echo "no critical vulnerabilities"
    return 0
  fi
  while IFS= read -r line; do
    echo "::error::image-scan: critical: $line"
  done <<< "$criticals"
  exit 1
}

[ "$#" -ge 1 ] || usage
command="$1"
shift
case "$command" in
  release) cmd_release "$@" ;;
  scan) cmd_scan "$@" ;;
  publish) cmd_publish "$@" ;;
  alert) cmd_alert "$@" ;;
  *) usage ;;
esac

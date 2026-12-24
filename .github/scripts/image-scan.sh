#!/usr/bin/env bash
# Scans the latest release's images for .github/workflows/image-scan.yaml, one
# subcommand per job:
#
#   image-scan.sh release DIR           verify each image's OpenVEX document into DIR
#   image-scan.sh scan SCANNER DIR OUT  scan each image in DIR on each platform with grype or trivy
#   image-scan.sh publish DIR           commit the badges and report to the image-scans branch
#   image-scan.sh unverified TAG        commit unverified badges: the release did not verify
#   image-scan.sh report DIR            write the report to the run's summary page
#   image-scan.sh alert DIR             fail, listing each critical vulnerability
#
# DIR holds release.json and each image's VEX document; publish, report and alert also
# read each scanner's results, SCANNER-IMAGE-ARCH.json, from it. A scanner runs from its
# pinned image (GRYPE_IMAGE, TRIVY_IMAGE) with no capabilities, token or Docker socket,
# and image-scan.jq treats what it writes as untrusted: a result that is not that
# scanner's output for that image and platform counts as no result, never a clean one.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# The images each release publishes, as release-build.yaml's matrix lists them.
IMAGES=(g0efilter g0efilter-controller)
SCANNERS=(grype trivy)
BRANCH='image-scans'
# The platforms each release publishes, as scripts/release.sh's PLATFORMS lists them.
PLATFORMS=(linux/amd64 linux/arm64)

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
  fail "usage: image-scan.sh release DIR | scan SCANNER DIR OUT | publish DIR | unverified TAG | report DIR | alert DIR"
}

platforms_json() {
  printf '%s\n' "${PLATFORMS[@]}" | jq -Rsc 'split("\n") | map(select(. != ""))'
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
  # Before verifying, so marking it unverified can tell whether a newer one replaced it.
  [ -z "${GITHUB_OUTPUT:-}" ] || echo "tag=$tag" >> "$GITHUB_OUTPUT"

  retry gh release download "$tag" --repo "$repo" --pattern '*.openvex.json' --dir "$WORK/assets" --clobber ||
    fail "could not download the VEX documents attached to $tag"

  : > "$WORK/images"
  for image in "${IMAGES[@]}"; do
    # SECURITY: only a VEX document the release workflow signed for this image, from
    # the release's own tag, may suppress a finding. A rerun may have signed several,
    # so the one the release attaches, which its verify step checked, chooses.
    retry gh attestation verify "oci://ghcr.io/$owner/$image:$tag" --repo "$repo" \
      --source-ref "refs/tags/$tag" --signer-workflow "$repo/.github/workflows/release-build.yaml" \
      --predicate-type https://openvex.dev/ns/v0.2.0 --format json > "$WORK/$image.json" ||
      fail "could not verify the OpenVEX attestation of ghcr.io/$owner/$image:$tag"
    digest="$(jq -r '[.[].verificationResult.statement.subject[].digest.sha256] | unique
      | if length == 1 then .[0] else "" end' "$WORK/$image.json")"
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || fail "the attestations of $image:$tag name no single digest"
    [ -f "$WORK/assets/$image.openvex.json" ] || fail "$tag attaches no $image.openvex.json"
    jq -e 'select(type == "object" and (.statements | type == "array"))' "$WORK/assets/$image.openvex.json" \
      > "$dir/$image.openvex.json" 2> /dev/null || fail "$tag's $image.openvex.json is no OpenVEX document"
    jq -e --slurpfile vex "$dir/$image.openvex.json" \
      'any(.[].verificationResult.statement.predicate; . == $vex[0])' "$WORK/$image.json" > /dev/null ||
      fail "$tag's $image.openvex.json is not an OpenVEX document signed for $image:$tag"
    jq -cn --arg name "$image" --arg ref "ghcr.io/$owner/$image@sha256:$digest" \
      '{name: $name, ref: $ref}' >> "$WORK/images"
  done
  jq -s --arg tag "$tag" '{tag: $tag, images: .}' "$WORK/images" > "$dir/release.json"
  echo "release $tag: $(jq -r '[.images[].ref] | join(", ")' "$dir/release.json")"
}

# scan_once SCANNER IMAGE REF PLATFORM VEX WORK: one scan of REF on PLATFORM, its JSON
# to WORK/result.json.
scan_once() {
  local scanner="$1" image="$2" ref="$3" platform="$4" vex="$5" work="$6" tmp status=0
  tmp="$(mktemp -d "$work/tmp.XXXXXX")"
  local run=(docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges
    --pids-limit 512 --user "$(id -u):$(id -g)" -e HOME=/tmp
    -v "$tmp:/tmp" -v "$work/cache:/cache" -v "$vex:/vex.json:ro")
  case "$scanner" in
    grype)
      "${run[@]}" -e GRYPE_CHECK_FOR_APP_UPDATE=false -e GRYPE_DB_CACHE_DIR=/cache/grype "$image" \
        "registry:$ref" --platform "$platform" --vex /vex.json -o json
      ;;
    trivy)
      "${run[@]}" "$image" image --image-src remote --platform "$platform" --scanners vuln \
        --vex /vex.json --show-suppressed --format json --cache-dir /cache/trivy \
        --skip-version-check --disable-telemetry --offline-scan --skip-java-db-update --quiet "$ref"
      ;;
  esac > "$work/result.json" || status=$?
  rm -rf "$tmp"
  if [ "$status" -eq 0 ] && ! jq -e -L "$HERE" --arg scanner "$scanner" --arg ref "$ref" --arg platform "$platform" \
    'include "image-scan"; valid($scanner; $ref; $platform)' "$work/result.json" > /dev/null 2>&1; then
    echo "$scanner wrote no result for $ref on $platform" >&2
    status=1
  fi
  return "$status"
}

cmd_scan() {
  [ "$#" -eq 3 ] || usage
  local scanner="$1" dir="$2" out="$3" image name ref platform
  image="$(scanner_image "$scanner")"
  [ -f "$dir/release.json" ] || fail "$dir/release.json is missing"
  workdir
  mkdir -p "$out" "$WORK/cache"

  while IFS=$'\t' read -r name ref; do
    [[ " ${IMAGES[*]} " == *" $name "* ]] || fail "release.json names an unknown image '$name'"
    [[ "$ref" =~ ^ghcr\.io/[a-z0-9-]+/$name@sha256:[0-9a-f]{64}$ ]] ||
      fail "release.json gives $name as '$ref', not a ghcr.io digest"
    [ -f "$dir/$name.openvex.json" ] || fail "$dir/$name.openvex.json is missing"
    for platform in "${PLATFORMS[@]}"; do
      if retry scan_once "$scanner" "$image" "$ref" "$platform" "$dir/$name.openvex.json" "$WORK" 2> "$WORK/error"; then
        mv "$WORK/result.json" "$out/$scanner-$name-${platform#linux/}.json"
        echo "$scanner scanned $ref on $platform"
      else
        # A scan that cannot finish is no finding: warn, and the badge reads incomplete.
        warn "$scanner could not scan $ref on $platform: $(tail -n 3 "$WORK/error" | tr -s '\r\n' '  ')"
      fi
    done
  done < <(jq -r '.images[] | [.name, .ref] | @tsv' "$dir/release.json")
}

# summary DIR: the release and every scan's results in DIR, each ok, missing or invalid,
# with each suppressed finding's verdict from the image's VEX document. A result that
# does not parse as JSON reads as invalid rather than stopping the run.
summary() {
  local dir="$1" image scanner platform file
  [ -f "$dir/release.json" ] || fail "$dir/release.json is missing"
  {
    jq -c '{key: "release.json", value: .}' "$dir/release.json"
    for image in "${IMAGES[@]}"; do
      if [ -f "$dir/$image.openvex.json" ]; then
        jq -c --arg key "$image.openvex.json" '{key: $key, value: .}' "$dir/$image.openvex.json"
      fi
      for scanner in "${SCANNERS[@]}"; do
        for platform in "${PLATFORMS[@]}"; do
          file="$scanner-$image-${platform#linux/}.json"
          [ -f "$dir/$file" ] || continue
          jq -c --arg key "$file" '{key: $key, value: .}' "$dir/$file" 2> /dev/null ||
            jq -cn --arg key "$file" '{key: $key, value: null}'
        done
      done
    done
  } | jq -s -L "$HERE" --arg date "$(date -u +%F)" --arg grype "${GRYPE_IMAGE:-}" --arg trivy "${TRIVY_IMAGE:-}" \
    --argjson platforms "$(platforms_json)" 'include "image-scan"; summary(from_entries; $date; $grype; $trivy; $platforms)'
}

# pages_checkout: the image-scans branch, or a fresh one, worked on at $pages.
pages=""
pages_checkout() {
  local status=0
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
  # Written afresh each run, so a badge no longer published leaves the branch.
  rm -rf "$pages/badges"
  mkdir -p "$pages/badges"
}

# pages_commit MESSAGE: commit the page and badges, unless nothing changed.
pages_commit() {
  cd "$pages"
  git add README.md badges
  if git diff --cached --quiet; then
    echo "the published results are unchanged"
    return 0
  fi
  "$HERE/signed-commit.sh" "$BRANCH" "$1"
}

# warn_incomplete SUMMARY: warn of each scan the summary lacks; true when there were any.
warn_incomplete() {
  local absent
  absent="$(jq -r -L "$HERE" 'include "image-scan"; incomplete' "$1" | paste -sd ';' -)"
  [ -n "$absent" ] || return 1
  warn "incomplete coverage: ${absent//;/; }"
}

# superseded TAG: true, warning why, once TAG is no longer the latest release. A run
# scheduled before a release can finish after the release's own run: its badges stay.
superseded() {
  local repo latest
  repo="$(repository)"
  latest="$(retry gh release view --repo "$repo" --json tagName --jq .tagName)" ||
    fail "could not look up the latest release of $repo"
  [ "$latest" != "$1" ] || return 1
  warn "$1 is no longer the latest release, $latest is: its badges stay, and this run's summary keeps $1's"
}

cmd_publish() {
  [ "$#" -eq 1 ] || usage
  local dir="$1" repo image tag
  repo="$(repository)"
  scanner_image grype > /dev/null
  scanner_image trivy > /dev/null

  workdir
  summary "$dir" > "$WORK/summary.json"
  tag="$(jq -r .tag "$WORK/summary.json")"
  # Published either way: a badge that kept yesterday's count would look current.
  warn_incomplete "$WORK/summary.json" || true
  if superseded "$tag"; then
    return 0
  fi

  pages_checkout
  jq -r -L "$HERE" --arg repo "$repo" 'include "image-scan"; report($repo)' \
    "$WORK/summary.json" > "$pages/README.md"
  for image in "${IMAGES[@]}"; do
    jq -r -L "$HERE" --arg name "$image" 'include "image-scan"; badge($name)' \
      "$WORK/summary.json" > "$pages/badges/$image.svg"
  done
  pages_commit "Scan $tag images"
}

# TAG is the release that did not verify. A failed lookup names none and marks nothing:
# it says nothing of the release, and the badges carry the day they were scanned.
cmd_unverified() {
  [ "$#" -eq 1 ] && [ -n "$1" ] || usage
  local repo image platforms
  repo="$(repository)"
  if superseded "$1"; then
    return 0
  fi
  platforms="$(platforms_json)"
  workdir
  pages_checkout
  jq -nr -L "$HERE" --arg repo "$repo" --arg date "$(date -u +%F)" \
    'include "image-scan"; unverified_report($repo; $date)' > "$pages/README.md"
  for image in "${IMAGES[@]}"; do
    jq -nr -L "$HERE" --arg name "$image" --argjson platforms "$platforms" --arg date "$(date -u +%F)" \
      'include "image-scan"; unverified_badge($name; $platforms; $date)' > "$pages/badges/$image.svg"
  done
  pages_commit "Mark the images unverified"
}

# The run's summary page, also on a pull request, which never publishes.
cmd_report() {
  [ "$#" -eq 1 ] || usage
  local dir="$1" repo
  repo="$(repository)"
  [ -n "${GITHUB_STEP_SUMMARY:-}" ] || fail "GITHUB_STEP_SUMMARY is not set"
  workdir
  summary "$dir" > "$WORK/summary.json"
  warn_incomplete "$WORK/summary.json" || true
  jq -r -L "$HERE" --arg repo "$repo" 'include "image-scan"; report($repo)' "$WORK/summary.json" \
    >> "$GITHUB_STEP_SUMMARY"
}

# A scan that could not finish is no finding, so it warns rather than fails; a critical
# from any scan that did finish still fails.
cmd_alert() {
  [ "$#" -eq 1 ] || usage
  local dir="$1" criticals line incomplete=false
  workdir
  summary "$dir" > "$WORK/summary.json"
  warn_incomplete "$WORK/summary.json" && incomplete=true
  criticals="$(jq -r -L "$HERE" 'include "image-scan"; criticals' "$WORK/summary.json")"
  if [ -z "$criticals" ]; then
    if [ "$incomplete" = true ]; then
      echo "no critical vulnerabilities in the scans that finished; coverage is incomplete"
    else
      echo "no critical vulnerabilities"
    fi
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
  unverified) cmd_unverified "$@" ;;
  report) cmd_report "$@" ;;
  alert) cmd_alert "$@" ;;
  *) usage ;;
esac

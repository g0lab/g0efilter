#!/usr/bin/env bash
# Starts g0efilter on the runner host (host network + NET_ADMIN) and waits until
# the policy is applied. Inputs arrive as env vars via action/main.js.
set -euo pipefail

MODE="${FILTER_MODE:-https}"
POLICY="${EGRESS_POLICY:-block}"
LOG_LEVEL_VALUE="${LOG_LEVEL:-INFO}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# The default image is this checkout's own release (VERSION), so pinning the action by
# tag or by commit pins the filter image too; it never follows a tag that moves.
IMAGE="${G0EFILTER_IMAGE:-}"
DEFAULT_IMAGE=false
if [ -z "$IMAGE" ]; then
  RELEASE=""
  if [ -r "$HERE/../VERSION" ]; then
    RELEASE="$(tr -d '[:space:]' < "$HERE/../VERSION")"
  fi
  if [[ ! "$RELEASE" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
    echo "::error::cannot tell which g0efilter image to run: VERSION beside the action holds '$RELEASE', not X.Y.Z; set the image input"
    exit 1
  fi
  IMAGE="docker.io/g0lab/g0efilter:v$RELEASE"
  DEFAULT_IMAGE=true
fi

case "$MODE" in
  https|dns|dns-strict) ;;
  *) echo "::error::mode must be 'https', 'dns', or 'dns-strict' (got '$MODE')"; exit 1 ;;
esac
case "$POLICY" in
  block|audit) ;;
  *) echo "::error::egress-policy must be 'block' or 'audit' (got '$POLICY')"; exit 1 ;;
esac
case "${LOG_LEVEL_VALUE^^}" in
  TRACE|DEBUG|INFO|WARN|WARNING|ERROR) LOG_LEVEL_VALUE="${LOG_LEVEL_VALUE^^}" ;;
  *) echo "::error::log-level must be one of TRACE, DEBUG, INFO, WARN, or ERROR (got '$LOG_LEVEL_VALUE')"; exit 1 ;;
esac
[ "$LOG_LEVEL_VALUE" = "WARNING" ] && LOG_LEVEL_VALUE="WARN"

LOCKDOWN="${LOCKDOWN_RUNNER:-false}"
case "$LOCKDOWN" in
  true|false) ;;
  *) echo "::error::lockdown-runner must be 'true' or 'false' (got '$LOCKDOWN')"; exit 1 ;;
esac

case "${RESTORE_DIRECT_DNS:-true}" in
  true|false) ;;
  *) echo "::error::restore-direct-dns must be 'true' or 'false' (got '$RESTORE_DIRECT_DNS')"; exit 1 ;;
esac

case "${NOTIFICATION_IGNORE_DEFAULT:-true}" in
  true|false) ;;
  *) echo "::error::notification-ignore-default must be 'true' or 'false' (got '$NOTIFICATION_IGNORE_DEFAULT')"; exit 1 ;;
esac

# GitHub-hosted only: disable later sudo/Docker so a later step cannot undo the hardening.
apply_lockdown() {
  [ "$LOCKDOWN" = "true" ] || return 0
  if [ "${RUNNER_ENVIRONMENT:-}" != "github-hosted" ]; then
    echo "::error::lockdown-runner requires a GitHub-hosted runner"
    exit 1
  fi
  echo "Applying runner lockdown (GitHub-hosted runners only)"
  # Socket first, while sudo still works; the daemon (and g0efilter) keeps running.
  # Fail closed: a failed hardening step must abort, not silently report success.
  sudo chown root:root /var/run/docker.sock
  sudo chmod 0600 /var/run/docker.sock
  # The filter rereads its policy and resolver config from here: root's, no step can widen them.
  sudo chown -R root:root "$WORKDIR"
  sudo chmod -R go-w "$WORKDIR"
  sudo chmod 000 /usr/bin/sudo
  echo "Lockdown applied: later sudo and Docker access disabled; teardown will be skipped"
}

# Before the resolvers are read below: it restarts systemd-resolved, which writes them.
if [ "${RUNNER_ENVIRONMENT:-}" = "github-hosted" ]; then
  "$HERE/direct-dns.sh"
fi

WORKDIR="${RUNNER_TEMP:-/tmp}/g0efilter"
mkdir -p "$WORKDIR/policy"
POLICY_FILE="$WORKDIR/policy/policy.yaml"
MANIFEST_FILE="$WORKDIR/policy-manifest.json"

# GitHub's documented runner communication domains. No ghcr.io or *.pkg.github.com:
# pulling packages is a workflow concern, not runner baseline - use allowed-domains.
BASE_DOMAINS=(
  # Essential runner operation
  "github.com"
  "api.github.com"
  "*.actions.githubusercontent.com"

  # GitHub-hosted runner control plane (hosted-compute watchdog/orchestrator);
  # blocking these can get the runner VM reaped mid-job
  "*.githubapp.com"

  # Downloading actions
  "codeload.github.com"

  # Job summaries, logs, workflow artifacts and caches
  "results-receiver.actions.githubusercontent.com"
  "*.blob.core.windows.net"

  # Release/object downloads
  "objects.githubusercontent.com"
  "objects-origin.githubusercontent.com"
  "github-releases.githubusercontent.com"
  "github-registry-files.githubusercontent.com"
  "release-assets.githubusercontent.com"
)

# DNS must keep working under default-deny: allow the host's upstream resolvers
# and the Azure DNS/metadata endpoints GitHub-hosted runners depend on.
# systemd-resolved's upstream file first: /etc/resolv.conf names only its stub there.
RESOLV_SRC="/run/systemd/resolve/resolv.conf"
[ -f "$RESOLV_SRC" ] || RESOLV_SRC="/etc/resolv.conf"
RESOLV_CONF="$WORKDIR/resolv.conf"
awk -f "$HERE/resolvers.awk" "$RESOLV_SRC" > "$RESOLV_CONF" 2> /dev/null || : > "$RESOLV_CONF"
mapfile -t RESOLVERS < <(awk '$1 == "nameserver" {print $2}' "$RESOLV_CONF")

BASE_IPS=()
add_base_ip() {
  local ip
  for ip in "$@"; do
    [[ " ${BASE_IPS[*]} " == *" $ip "* ]] || BASE_IPS+=("$ip")
  done
}

# Plain dns mode refuses a port it cannot enforce, so it keeps whole addresses. Elsewhere
# each gets only the ports Microsoft lists for it
# (learn.microsoft.com/azure/virtual-desktop/azurecommunicationips): WireServer's agent,
# DNS and DHCP, and the metadata service over HTTP.
if [ "$MODE" = "dns" ]; then
  add_base_ip 168.63.129.16 169.254.169.254 "${RESOLVERS[@]}"
else
  add_base_ip tcp/168.63.129.16:80 tcp/168.63.129.16:32526 udp/168.63.129.16:53 \
    tcp/168.63.129.16:53 udp/168.63.129.16:67 tcp/169.254.169.254:80
  for ip in "${RESOLVERS[@]}"; do
    [[ "$ip" == *:* ]] && ip="[$ip]"
    add_base_ip "udp/$ip:53" "tcp/$ip:53"
  done
fi

INPUT_DOMAINS=()
while read -r d; do
  [ -n "$d" ] && INPUT_DOMAINS+=("$d")
done <<< "${ALLOWED_DOMAINS:-}"

INPUT_IPS=()
while read -r ip; do
  [ -n "$ip" ] && INPUT_IPS+=("$ip")
done <<< "${ALLOWED_IPS:-}"

# YAML single-quoted so regex/wildcard entries survive verbatim.
yaml_entry() {
  local v="${1//\'/\'\'}"
  printf "    - '%s'\n" "$v"
}

{
  echo "---"
  echo "allowlist:"
  echo "  domains:"
  for d in "${BASE_DOMAINS[@]}" "${INPUT_DOMAINS[@]}"; do yaml_entry "$d"; done
  echo "  ips:"
  for ip in "${BASE_IPS[@]}" "${INPUT_IPS[@]}"; do yaml_entry "$ip"; done
} > "$POLICY_FILE"

json_escape() {
  local v="${1//\\/\\\\}"
  printf '%s' "${v//\"/\\\"}"
}

json_array() {
  local sep="" v
  printf '['
  for v in "$@"; do
    printf '%s"%s"' "$sep" "$(json_escape "$v")"
    sep=","
  done
  printf ']'
}

# The post step reports the exact allowlist that was loaded; it reads this rather
# than re-parsing the YAML, so baseline and workflow entries stay distinguishable.
# write_manifest DIGEST: rewritten once the container starts, to name what ran.
write_manifest() {
  {
    printf '{"mode":"%s",' "$(json_escape "$MODE")"
    printf '"policy":"%s",' "$(json_escape "$POLICY")"
    printf '"image":"%s",' "$(json_escape "$IMAGE")"
    printf '"digest":"%s",' "$(json_escape "$1")"
    printf '"baseDomains":%s,' "$(json_array "${BASE_DOMAINS[@]}")"
    printf '"inputDomains":%s,' "$(json_array "${INPUT_DOMAINS[@]}")"
    printf '"baseIPs":%s,' "$(json_array "${BASE_IPS[@]}")"
    printf '"inputIPs":%s}\n' "$(json_array "${INPUT_IPS[@]}")"
  } > "$MANIFEST_FILE"
}
write_manifest ""

echo "::group::g0efilter allowlist (${#BASE_DOMAINS[@]}+${#INPUT_DOMAINS[@]} domains, ${#BASE_IPS[@]}+${#INPUT_IPS[@]} IPs)"
echo "Domains from this workflow (${#INPUT_DOMAINS[@]}):"
for d in "${INPUT_DOMAINS[@]}"; do echo "  + $d"; done
echo "Baseline domains (${#BASE_DOMAINS[@]}):"
for d in "${BASE_DOMAINS[@]}"; do echo "    $d"; done
echo "IPs from this workflow (${#INPUT_IPS[@]}):"
for ip in "${INPUT_IPS[@]}"; do echo "  + $ip"; done
echo "Baseline IPs (${#BASE_IPS[@]}):"
for ip in "${BASE_IPS[@]}"; do echo "    $ip"; done
echo "::endgroup::"

ENFORCE="block"
[ "$POLICY" = "audit" ] && ENFORCE="audit"

echo "Starting g0efilter (image: $IMAGE, mode: $MODE, egress-policy: $POLICY)"

DOCKER_ARGS=(
  -d --name g0efilter
  --network host
  --cap-drop ALL --cap-add NET_ADMIN
  --security-opt no-new-privileges
  -v "$WORKDIR/policy/:/app/policy/:ro"
  -e POLICY_PATH=/app/policy/policy.yaml
  -e FILTER_MODE="$MODE"
  -e ENFORCE="$ENFORCE"
  -e LOG_LEVEL="$LOG_LEVEL_VALUE"
  -e 'BRIDGE_INTERFACES=docker0,br-*'
)

# The runner hostname is ephemeral and meaningless in an alert.
IDENTITY="${IDENTITY:-}"
if [ -z "$IDENTITY" ]; then
  IDENTITY="${GITHUB_REPOSITORY:-g0efilter}/${GITHUB_WORKFLOW:-workflow}"
fi
DOCKER_ARGS+=(-e HOSTNAME="$IDENTITY")

# Name-only -e: the value comes from this process's environment, so the token
# never lands in argv, where any user could read it via ps.
if [ -n "${NOTIFICATION_URLS:-}" ]; then
  export NOTIFICATION_URLS
  DOCKER_ARGS+=(-e NOTIFICATION_URLS)
  echo "Blocked-egress notifications enabled"
fi

if [ -n "${NOTIFICATION_IGNORE:-}" ]; then
  DOCKER_ARGS+=(-e NOTIFICATION_IGNORE_DOMAINS="$(printf '%s' "$NOTIFICATION_IGNORE" | tr '\n' ',')")
fi

# Host :53 is systemd-resolved, so forward to the host's real resolvers: with every
# :53 redirected, Docker's 127.0.0.11 is absent and a dead upstream kills runner DNS.
if [ "$MODE" = "dns" ] || [ "$MODE" = "dns-strict" ]; then
  if [ "${#RESOLVERS[@]}" -eq 0 ]; then
    echo "::error::$MODE mode needs a resolver to forward to, but $RESOLV_SRC names none outside loopback"
    exit 1
  fi
  UPSTREAMS=""
  for ip in "${RESOLVERS[@]}"; do
    [[ "$ip" == *:* ]] && ip="[$ip]"
    UPSTREAMS+="${UPSTREAMS:+,}$ip:53"
  done
  # The agent's own lookups (alerts, OTLP) skip the filter, but a stub's forwards of them
  # do not: it asks the same resolvers directly, or an unlisted alert host is sinkholed.
  DOCKER_ARGS+=(-e DNS_UPSTREAMS="$UPSTREAMS" -v "$RESOLV_CONF:/etc/resolv.conf:ro")
  DOCKER_ARGS+=(-e DNS_PORT=65053)
fi

# pull IMAGE: 0 once pulled, 2 when the registry has no such tag (an answer, so never
# retried), else 1 after three tries; PULL_ERROR holds docker's last error.
PULL_ERROR=""
pull() {
  local attempt
  for attempt in 1 2 3; do
    PULL_ERROR="$(docker pull --quiet "$1" 2>&1 > /dev/null)" && return 0
    [[ "$PULL_ERROR" == *"not found"* ]] && return 2
    [ "$attempt" -lt 3 ] && sleep $((attempt * 5))
  done
  return 1
}

# SECURITY: a release image that cannot be pulled stops here and is never replaced, so a
# pinned action never silently runs a different release.
if [ "$DEFAULT_IMAGE" = true ] && ! docker image inspect "$IMAGE" > /dev/null 2>&1; then
  pulled=0
  pull "$IMAGE" || pulled=$?
  if [ "$pulled" -eq 2 ]; then
    echo "::error::$IMAGE is not published, so egress filtering is NOT active: a branch can name a release shortly before it is out; pin the action to a release, or set the image input"
    exit 1
  fi
  if [ "$pulled" -ne 0 ]; then
    echo "::error::could not pull $IMAGE, so egress filtering is NOT active: $PULL_ERROR"
    exit 1
  fi
fi

# follows_latest REF: true when REF names :latest, said or implied, and no digest.
follows_latest() {
  local name="${1##*/}"
  [[ "$1" != *@sha256:* ]] && [[ "$name" != *:* || "${name##*:}" == latest ]]
}

if follows_latest "$IMAGE"; then
  echo "::warning::$IMAGE follows :latest, which moves to each new release, so this job may run a different filter from one run to the next; pin a digest (docker.io/g0lab/g0efilter:vX.Y.Z@sha256:...) for reproducible runs"
fi

docker run "${DOCKER_ARGS[@]}" "$IMAGE"

# repository REF: REF without its tag, digest or the registry and namespace Docker implies.
repository() {
  local ref="${1%@*}" name
  name="${ref##*/}"
  [[ "$name" == *:* ]] && ref="${ref%:*}"
  ref="${ref#docker.io/}"
  ref="${ref#index.docker.io/}"
  printf '%s' "${ref#library/}"
}

# started_digest: what the container runs, by content, since a tag can move. A repo digest of IMAGE's repository, else any,
# else the image ID of a local build.
started_digest() {
  local id digests digest
  id="$(docker inspect --format '{{.Image}}' g0efilter 2> /dev/null)" || id=""
  digests="$(docker image inspect --format '{{join .RepoDigests " "}}' "${id:-$IMAGE}" 2> /dev/null)" || digests=""
  for digest in $digests; do
    if [ "$(repository "$digest")" = "$(repository "$IMAGE")" ]; then
      printf '%s' "$digest"
      return
    fi
  done
  digest="${digests%% *}"
  printf '%s' "${digest:-$id}"
}

DIGEST="$(started_digest)"
write_manifest "$DIGEST"

# The agent's healthcheck passes only once the policy is applied and every proxy
# listens, at any log level. An image declaring none (before v0.7.0) logs a marker.
HEALTHCHECK=false
if docker inspect --format '{{json .Config.Healthcheck}}' g0efilter 2> /dev/null | grep '"healthcheck"' > /dev/null; then
  HEALTHCHECK=true
fi

ready() {
  if [ "$HEALTHCHECK" = true ]; then
    docker exec g0efilter /app/g0efilter healthcheck > /dev/null 2>&1
  else
    # grep reads every line, never -q: under pipefail an early exit fails the pipeline.
    docker logs g0efilter 2>&1 | grep -E "startup\.ready|policy\.applied" > /dev/null
  fi
}

# Best effort: the startup line is logged at INFO, so a quieter agent is asked instead.
running_version() {
  local reported=""
  reported="$(docker logs g0efilter 2>&1 | awk '/ startup\.info / && !seen {
    seen = 1
    for (i = 1; i <= NF; i++) {
      if ($i ~ /^version=/) version = substr($i, 9)
      if ($i ~ /^commit=/) commit = substr($i, 8)
    }
  }
  END {
    gsub(/"/, "", version)
    gsub(/"/, "", commit)
    if (version == "") exit
    if (version ~ /^[0-9]/) version = "v" version
    printf "%s", version
    if (commit != "") printf " (commit %s)", commit
  }')" || reported=""
  if [ -z "$reported" ] && [ "$HEALTHCHECK" = true ]; then
    reported="$(docker exec g0efilter /app/g0efilter --version 2> /dev/null |
      awk 'NR == 1 && $2 != "" { printf "%s", $2; if ($3 != "") printf " (commit %s)", $3 }')" || reported=""
  fi
  printf '%s' "$reported"
}

echo "Waiting for the filter to become ready..."
for _ in $(seq 1 60); do
  if ready; then
    version="$(running_version)" || version=""
    echo "Running g0efilter ${version:-(version not reported)} from $IMAGE${DIGEST:+ ($DIGEST)}"
    echo "g0efilter is active - egress is now filtered ($POLICY mode)"
    apply_lockdown
    exit 0
  fi
  if [ -z "$(docker ps -q --filter name=g0efilter)" ]; then
    break
  fi
  sleep 1
done

echo "::error::g0efilter failed to start - egress filtering is NOT active"
docker logs g0efilter 2>&1 | tail -50 || true
docker rm -f g0efilter > /dev/null 2>&1 || true
exit 1

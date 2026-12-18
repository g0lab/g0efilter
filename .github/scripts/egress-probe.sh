#!/usr/bin/env bash
# Egress probes for .github/workflows/action-test.yaml, one subcommand per step.
#
#   egress-probe.sh reach https://probe.g0lab.com       # must connect
#   egress-probe.sh denied https://denied.g0lab.com     # must not, by the filter's block
#   egress-probe.sh denied-ipv6 https://denied.g0lab.com --max-time 10
#   egress-probe.sh closed https://denied.g0lab.com     # refused with the filter gone
#   egress-probe.sh reach-http http://probe.g0lab.com   # as above, status ignored
#   egress-probe.sh denied-http http://denied.g0lab.com
#   egress-probe.sh docker-reach host https://probe.g0lab.com
#   egress-probe.sh docker-denied default https://denied.g0lab.com --max-time 10
#   egress-probe.sh bridge-check <network|default> <allowed-url> <blocked-url>
#   egress-probe.sh peer-reach <network> <port>
#   egress-probe.sh tcp-denied 8.8.8.8 53
#   egress-probe.sh platform-reach                      # Azure's addresses, on their ports
#   egress-probe.sh nft-bridge-tables
#   egress-probe.sh nft-ipv6-tables
#   egress-probe.sh own-lookup unlisted.g0lab.com      # the alert host never hit the filter
#   egress-probe.sh pull-image [image]
#
# The -http pair drops --fail: the filter answers blocked HTTP with an error page,
# so those steps assert the connection itself never completes. Every denied probe
# also needs the filter's own block decision; closed alone runs after it is gone.
set -euo pipefail

CURL_IMAGE=curlimages/curl:latest
BASE=(--silent --show-error --connect-timeout 10 --max-time 20)
RETRY=(--retry 2 --retry-delay 2 --retry-all-errors)

die() {
  echo "$*" >&2
  exit 1
}

# `default` means Docker's own bridge, so no --network flag at all.
network_args() {
  case "$1" in
    default) ;;
    *) printf '%s\n' --network "$1" ;;
  esac
}

cmd_reach() {
  local url="$1"
  shift
  curl --fail "${BASE[@]}" "${RETRY[@]}" "$@" "$url" -o /dev/null ||
    die "$url should have been reachable"
  echo "OK: $url reachable"
}

# url_host URL: the host or IP a URL names, brackets dropped.
url_host() {
  local host="${1#*://}"
  host="${host%%/*}"
  if [[ "$host" == \[* ]]; then
    host="${host#[}"
    printf '%s' "${host%%]*}"
  else
    printf '%s' "${host%%:*}"
  fi
}

# blocks TARGET: how many block decisions the filter has logged for TARGET, a host (the
# proxies and DNS name it) or an IP (the packet filter does).
blocks() {
  docker logs g0efilter 2>&1 | awk -v target="$1" '{
    blocked = 0; ours = 0
    for (i = 4; i <= NF; i++) {
      if ($i == "action=BLOCKED") blocked = 1
      if ($i == "host=" target || $i == "destination_ip=" target) ours = 1
    }
    if (blocked && ours) n++
  } END { print n + 0 }'
}

# expect_block TARGET BEFORE WHAT CMD...: CMD must fail, and the filter must log a new
# block for TARGET: a failure it never decided (DNS, TLS, no route) proves nothing.
expect_block() {
  local target="$1" before="$2" what="$3"
  shift 3
  if "$@"; then
    die "$what should have been blocked"
  fi
  for _ in $(seq 15); do
    if [ "$(blocks "$target")" -gt "$before" ]; then
      echo "OK: $what blocked by the filter"
      return 0
    fi
    sleep 1
  done
  die "$what failed, but the filter logged no block for $target"
}

cmd_denied() {
  local url="$1" target
  shift
  target="$(url_host "$url")"
  expect_block "$target" "$(blocks "$target")" "$url" \
    curl --fail "${BASE[@]}" "$@" "$url" -o /dev/null
}

# A runner with no IPv6 route refuses before the filter sees a packet: nothing to test.
cmd_denied_ipv6() {
  if ! ip -6 route get 2001:db8::1 > /dev/null 2>&1; then
    echo "::warning::this runner has no IPv6 route, so IPv6 egress cannot be tested here"
    return 0
  fi
  cmd_denied "$1" -6 "${@:2}"
}

# Once the filter is gone there is no decision to read: the rules it left must refuse
# or drop the connection itself (curl 7 or 28), not fail it some other way.
cmd_closed() {
  local url="$1" code=0
  shift
  curl --fail "${BASE[@]}" "$@" "$url" -o /dev/null || code=$?
  case "$code" in
    0) die "$url should have been blocked" ;;
    7 | 28) echo "OK: $url refused with the filter gone" ;;
    *) die "$url failed with curl exit $code, not a refused or dropped connection" ;;
  esac
}

cmd_reach_http() {
  local url="$1"
  shift
  curl "${BASE[@]}" "${RETRY[@]}" "$@" "$url" -o /dev/null ||
    die "$url should have been reachable"
  echo "OK: $url reachable"
}

cmd_denied_http() {
  local url="$1" target
  shift
  target="$(url_host "$url")"
  expect_block "$target" "$(blocks "$target")" "$url" \
    curl "${BASE[@]}" "$@" "$url" -o /dev/null
}

cmd_docker_reach() {
  local network="$1" url="$2"
  shift 2
  mapfile -t net < <(network_args "$network")
  docker run --rm "${net[@]}" "$CURL_IMAGE" \
    --fail "${BASE[@]}" "${RETRY[@]}" "$@" "$url" -o /dev/null ||
    die "$url should have been reachable from the $network network"
  echo "OK: $url reachable from the $network network"
}

cmd_docker_denied() {
  local network="$1" url="$2" target
  shift 2
  mapfile -t net < <(network_args "$network")
  target="$(url_host "$url")"
  expect_block "$target" "$(blocks "$target")" "$url from the $network network" \
    docker run --rm "${net[@]}" "$CURL_IMAGE" --fail "${BASE[@]}" "$@" "$url" -o /dev/null
}

# A named network is created here and torn down on exit, which is what proves a
# bridge built after the filter started is still filtered.
cmd_bridge_check() {
  local network="$1" allowed="$2" blocked="$3"

  if [ "$network" != default ]; then
    docker network create "$network" > /dev/null
    # shellcheck disable=SC2064 # the name must expand now, not at trap time
    trap "docker network rm '$network' >/dev/null 2>&1 || true" EXIT
  fi

  cmd_docker_reach "$network" "$allowed"
  cmd_docker_denied "$network" "$blocked"
}

# Containers sharing a bridge must still reach each other: the filter redirects
# egress, not traffic that never leaves the bridge.
cmd_peer_reach() {
  local network="$1" port="$2"
  local peer_name="g0efilter-peer-$port"
  local user=()

  # Binding port 80 in the container needs root, unlike the unprivileged ports.
  if [ "$port" -lt 1024 ]; then
    user=(--user 0)
  fi

  docker network create "$network" > /dev/null
  # shellcheck disable=SC2064 # both names must expand now, not at trap time
  trap "docker rm -f '$peer_name' >/dev/null 2>&1 || true
        docker network rm '$network' >/dev/null 2>&1 || true" EXIT

  docker run -d --name "$peer_name" "${user[@]}" \
    --network "$network" "$CURL_IMAGE" nc -l -p "$port" > /dev/null

  local peer=""
  for _ in 1 2 3 4 5; do
    peer=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$peer_name")
    [ -n "$peer" ] && break
    sleep 1
  done

  if [ -z "$peer" ]; then
    docker logs "$peer_name" || true
    die "the peer container never reported an address"
  fi

  docker run --rm --network "$network" "$CURL_IMAGE" \
    sh -c "echo ping | nc -w 5 $peer $port" ||
    die "container to container traffic on port $port must not be filtered"

  echo "OK: same-bridge traffic on port $port was not filtered"
}

tcp_connect() {
  timeout 10 bash -c "cat < /dev/null > /dev/tcp/$1/$2" 2> /dev/null
}

cmd_tcp_denied() {
  local host="$1" port="$2"
  expect_block "$host" "$(blocks "$host")" "TCP/$port to $host" tcp_connect "$host" "$port"
}

# reach_platform WHAT ADDR CMD...: CMD must reach one of Azure's platform addresses,
# which the baseline opens on the ports they serve. Only a failure the filter logged a
# block for is a finding; any other is the platform's.
reach_platform() {
  local what="$1" addr="$2" before
  shift 2
  before="$(blocks "$addr")"
  if "$@"; then
    echo "OK: $what reachable"
    return 0
  fi
  for _ in $(seq 15); do
    [ "$(blocks "$addr")" -gt "$before" ] && die "the filter blocked $what"
    sleep 1
  done
  echo "::warning::$what did not answer, and the filter blocked nothing: the platform's, not a finding"
}

cmd_platform_reach() {
  reach_platform "the metadata service (tcp/80)" 169.254.169.254 curl --fail "${BASE[@]}" \
    -H Metadata:true "http://169.254.169.254/metadata/versions" -o /dev/null
  reach_platform "WireServer (tcp/80)" 168.63.129.16 curl --fail "${BASE[@]}" \
    "http://168.63.129.16/?comp=versions" -o /dev/null
  reach_platform "the VM agent's port (tcp/32526)" 168.63.129.16 tcp_connect 168.63.129.16 32526
}

cmd_nft_bridge_tables() {
  sudo nft list table ip g0efilter_bridge_v4 | grep -F 'iifname "docker0" jump bridge_egress'
  sudo nft list table ip g0efilter_bridge_v4 | grep -F 'iifname "br-*" jump bridge_egress'
  sudo nft list table ip g0efilter_bridge_nat_v4 > /dev/null
  echo "OK: bridge tables and the future-network wildcard are installed"
}

cmd_nft_ipv6_tables() {
  sudo nft list table ip6 g0efilter_v6 > /dev/null
  sudo nft list table ip6 g0efilter_nat_v6 > /dev/null
  echo "OK: IPv6 filter tables present"
}

# alert_outcome HOST: what the filter's log on stdin says of its alerts to HOST, worst
# first: sinkholed (its lookup met the rules), unresolved (its resolver failed it),
# answered (the service replied, so the lookup found it), unreachable, or pending.
alert_outcome() {
  awk -v host="$1" '
    function ours(i, label) {
      for (i = 4; i <= NF; i++) {
        label = $i
        if (sub(/^host=[a-z0-9+]+:\/\//, "", label) && label == host) return 1
      }
      return 0
    }
    $3 == "dns.blocked" { for (i = 4; i <= NF; i++) if ($i == "qname=" host) sinkholed = 1 }
    $3 == "notification.sent" && ours() { answered = 1 }
    $3 == "notification.post_failed" && ours() {
      if ($0 ~ /dial tcp (0\.0\.0\.0|\[::\]):/) sinkholed = 1
      else if (index($0, "lookup " host)) unresolved = 1
      else if (index($0, "unexpected HTTP status")) answered = 1
      else unreachable = 1
    }
    END {
      if (sinkholed) print "sinkholed"
      else if (unresolved) print "unresolved"
      else if (answered) print "answered"
      else if (unreachable) print "unreachable"
      else print "pending"
    }'
}

# The filter's own lookups skip its rules, so HOST, on no allowlist, must resolve to
# its service: through the rules it is sinkholed and the alert dials 0.0.0.0.
cmd_own_lookup() {
  local host="$1" logs="" outcome=pending

  for _ in $(seq 30); do
    logs="$(docker logs g0efilter 2>&1)"
    outcome="$(alert_outcome "$host" <<< "$logs")"
    [ "$outcome" = pending ] || break
    sleep 1
  done
  awk '$3 ~ /^notification\./' <<< "$logs" | tail -n 5 >&2
  case "$outcome" in
    answered) echo "OK: $host resolved outside the filter, and its service answered" ;;
    unreachable) echo "::warning::the alert never reached $host: a transport error, so its lookup is unproven" ;;
    sinkholed) die "the filter's own lookup of $host met its rules and was sinkholed" ;;
    unresolved) die "the filter's own resolver could not resolve $host" ;;
    *) die "the filter sent no alert to $host" ;;
  esac
}

# Pulled before the filter starts: the registry is not allowlisted.
cmd_pull_image() {
  local image="${1:-$CURL_IMAGE}"

  for attempt in 1 2 3; do
    if docker pull "$image"; then
      return 0
    fi
    if [ "$attempt" -eq 3 ]; then
      die "could not pull $image"
    fi
    sleep $((attempt * 2))
  done
}

main() {
  [ $# -gt 0 ] || die "usage: egress-probe.sh <subcommand> [args...]"

  local subcommand="$1"
  shift

  case "$subcommand" in
    reach) cmd_reach "$@" ;;
    denied) cmd_denied "$@" ;;
    denied-ipv6) cmd_denied_ipv6 "$@" ;;
    closed) cmd_closed "$@" ;;
    platform-reach) cmd_platform_reach "$@" ;;
    reach-http) cmd_reach_http "$@" ;;
    denied-http) cmd_denied_http "$@" ;;
    docker-reach) cmd_docker_reach "$@" ;;
    docker-denied) cmd_docker_denied "$@" ;;
    bridge-check) cmd_bridge_check "$@" ;;
    peer-reach) cmd_peer_reach "$@" ;;
    tcp-denied) cmd_tcp_denied "$@" ;;
    nft-bridge-tables) cmd_nft_bridge_tables "$@" ;;
    nft-ipv6-tables) cmd_nft_ipv6_tables "$@" ;;
    own-lookup) cmd_own_lookup "$@" ;;
    pull-image) cmd_pull_image "$@" ;;
    *) die "unknown subcommand: $subcommand" ;;
  esac
}

main "$@"

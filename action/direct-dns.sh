#!/usr/bin/env bash
# direct-dns.sh [ROOT]: undoes GitHub's hosted-runner egress proxy trial, where it is
# present, so names resolve to their real addresses. ROOT, for tests, prefixes each path.
# With RESTORE_DIRECT_DNS=false it changes nothing and only warns.
#
# The trial's resolver answers api.github.com with 127.0.0.2, where a proxy of GitHub's
# dials onward. Behind g0efilter that hop ends each connection before TLS starts, and the
# filter would judge GitHub's proxy rather than what the workflow asked to reach.
# Remove this script, and the action's input, once that trial ends or g0efilter works
# behind it: https://github.com/actions/runner-images/issues/15583
set -euo pipefail

ROOT="${1:-}"
RESOLV_CONF="$ROOT/etc/resolv.conf"
STUB_RESOLV_CONF="$ROOT/run/systemd/resolve/stub-resolv.conf"
TRIAL_RESOLVER="127.0.0.100"
TRIAL_SERVICES=(egress-dns-resolver.service egress-outbound-proxy.service)
TRIAL_DROP_INS=(
  "$ROOT/etc/systemd/resolved.conf.d/90-egress-proxy.conf"
  "$ROOT/run/systemd/resolved.conf.d/90-egress-proxy.conf"
)
PROBE="api.github.com"

active() {
  [ "$(systemctl is-active "$1" 2> /dev/null)" = active ]
}

names_trial_resolver() {
  awk -v ip="$TRIAL_RESOLVER" '$1 == "nameserver" && $2 == ip { found = 1 } END { exit !found }' \
    "$RESOLV_CONF" 2> /dev/null
}

present() {
  local item
  for item in "${TRIAL_DROP_INS[@]}"; do [ ! -e "$item" ] || return 0; done
  for item in "${TRIAL_SERVICES[@]}"; do ! active "$item" || return 0; done
  names_trial_resolver
}

# resolves_directly: PROBE has an address, and none is loopback.
resolves_directly() {
  local addresses
  addresses="$(getent ahostsv4 "$PROBE" 2> /dev/null)" || return 1
  [ -n "$addresses" ] && ! grep -E '^127\.' <<< "$addresses" > /dev/null
}

# In this order a failure at any step leaves the runner a resolver that still answers.
restore() {
  local service
  sudo rm -f "${TRIAL_DROP_INS[@]}" || return 1
  sudo systemctl restart systemd-resolved || return 1
  [ -e "$STUB_RESOLV_CONF" ] || return 1
  # The trial rewrites resolv.conf while its resolver is healthy, so that stops first.
  for service in "${TRIAL_SERVICES[@]}"; do
    ! active "$service" || sudo systemctl stop "$service" || return 1
  done
  sudo ln -sfn "$STUB_RESOLV_CONF" "$RESOLV_CONF.g0efilter" || return 1
  sudo mv -fT "$RESOLV_CONF.g0efilter" "$RESOLV_CONF" || return 1
  sudo resolvectl flush-caches || true
}

present || exit 0
if [ "${RESTORE_DIRECT_DNS:-true}" = false ]; then
  echo "::warning::this runner is in GitHub's egress proxy trial and restore-direct-dns is false, so connections to $PROBE may fail; egress is still filtered (https://github.com/actions/runner-images/issues/15583)"
  exit 0
fi
echo "This runner is in GitHub's egress proxy trial, which g0efilter cannot run behind: restoring direct DNS"

if restore; then
  for _ in 1 2 3 4 5; do
    if resolves_directly; then
      echo "Direct DNS restored: $PROBE resolves to its own address again"
      exit 0
    fi
    sleep 1
  done
fi

echo "::warning::this runner is in GitHub's egress proxy trial and direct DNS could not be restored, so connections to $PROBE may fail; egress is still filtered. Re-running the job usually lands on another runner (https://github.com/actions/runner-images/issues/15583)"

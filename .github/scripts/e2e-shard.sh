#!/usr/bin/env bash
# e2e-shard.sh SHARD SUITE: runs one shard of SUITE, the compiled E2E tests, from
# tests/e2e, with the dnsfixture e2e-tools.sh builds beside it. The rest shard skips
# exactly what the others name, so a new test always runs and every test runs in one
# shard. E2E_FILTER_MODE and the like pass through.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# The longest suites, so the two shards of each mode take about as long.
LOAD=(
  TestPhase11Resources TestPhase12Load TestPhase21Resilience TestPhase25DNSStrictAnswers
  TestPhase31Throughput
)
# Each skips itself unless E2E_K8S is true and the mode is https.
KUBERNETES=(TestPhase18Kubernetes TestPhase19KubernetesWorkload)

fail() {
  echo "::error::e2e-shard: $*" >&2
  exit 1
}

# matching TEST...: a pattern for exactly these tests.
matching() {
  local IFS='|'
  printf '^(%s)$' "$*"
}

[ "$#" -eq 2 ] || fail "usage: e2e-shard.sh load|rest|kubernetes SUITE"
case "$1" in
  load) select=(-test.run "$(matching "${LOAD[@]}")") ;;
  kubernetes)
    # Skipped tests pass, so a shard that would skip them all must not start.
    [ "${E2E_K8S:-}" = true ] || fail "the kubernetes shard needs E2E_K8S=true"
    [ "${E2E_FILTER_MODE:-}" = https ] || fail "the kubernetes shard needs E2E_FILTER_MODE=https"
    select=(-test.run "$(matching "${KUBERNETES[@]}")")
    ;;
  rest) select=(-test.skip "$(matching "${LOAD[@]}" "${KUBERNETES[@]}")") ;;
  *) fail "unknown shard '$1'; choose from load, rest, kubernetes" ;;
esac
suite="$(realpath -e "$2")" || fail "there is no suite at $2"
E2E_DNSFIXTURE="$(dirname "$suite")/dnsfixture"
[ -x "$E2E_DNSFIXTURE" ] || fail "there is no dnsfixture beside $2"
export E2E_DNSFIXTURE

cd "$ROOT/tests/e2e"
# A pattern naming a test since renamed would run nothing and pass.
listed="$("$suite" -test.list .)" || fail "could not list the tests in $2"
for name in "${LOAD[@]}" "${KUBERNETES[@]}"; do
  grep -Fx -- "$name" <<< "$listed" > /dev/null || fail "no test is named $name"
done

exec "$suite" -test.v -test.count=1 -test.parallel=1 -test.timeout=35m "${select[@]}"

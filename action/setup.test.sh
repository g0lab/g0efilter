#!/usr/bin/env bash
# Unit tests for setup.sh: input validation, the image it runs, lockdown and notifications.
# Runs setup.sh with a stubbed docker so accept paths exit without a real
# container. Dependency-free: run with `bash action/setup.test.sh`.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# setup.sh reads the host's resolver file, so the suite runs a copy of the action reading
# RESOLV_FILE instead: a host naming only a loopback resolver would fail each dns mode test.
ACTION="$WORK/checkout-resolv/action"
RESOLV_FILE="$WORK/resolv.src"
mkdir -p "$ACTION"
cp -R "$HERE"/. "$ACTION"/
cp "$HERE/../VERSION" "$WORK/checkout-resolv/VERSION"
sed "s|^RESOLV_SRC=\"/run/systemd/resolve/resolv.conf\"\$|RESOLV_SRC=\"$RESOLV_FILE\"|" \
  "$HERE/setup.sh" > "$ACTION/setup.sh"
if ! grep -Fqx "RESOLV_SRC=\"$RESOLV_FILE\"" "$ACTION/setup.sh"; then
  echo "FAIL: setup.sh no longer reads systemd-resolved's file first, so the suite cannot give it one"
  exit 1
fi
SETUP="$ACTION/setup.sh"

# direct-dns.sh changes the host's resolver, and has its own tests.
printf '#!/bin/sh\necho called >> "%s"\n' "$WORK/direct-dns.log" > "$ACTION/direct-dns.sh"

HOST_RESOLVERS=('nameserver 127.0.0.53' 'nameserver 192.0.2.53' 'nameserver 2001:db8::53')
# resolvers LINE...: the resolver file setup.sh reads, one line each.
resolvers() { printf '%s\n' "$@" > "$RESOLV_FILE"; }
resolvers "${HOST_RESOLVERS[@]}"

# Stub docker: run/ps/rm succeed, and the container declares the agent's healthcheck,
# which passes, so the accept path exits 0 without a real container.
mkdir -p "$WORK/bin"
cat > "$WORK/bin/docker" <<'EOF'
#!/usr/bin/env bash
[ -n "${DOCKER_CALLS:-}" ] && printf '%s\n' "$*" >> "$DOCKER_CALLS"
# Nothing is cached under DOCKER_NO_IMAGE, DOCKER_NO_RELEASE or DOCKER_PULL_FAILS.
# The registry has no image, or no release image, or the first N pulls time out.
case "$1" in
  image)
    if [[ "$*" == *RepoDigests* ]]; then
      # DOCKER_REPO_DIGESTS overrides the image's repo digests; empty is a local build.
      echo "${DOCKER_REPO_DIGESTS-g0lab/g0efilter@sha256:$(printf 'a%.0s' {1..64})}"
      exit 0
    fi
    [ -z "${DOCKER_NO_IMAGE:-}${DOCKER_NO_RELEASE:-}${DOCKER_PULL_FAILS:-}" ] || exit 1 ;;
  inspect)
    # DOCKER_NO_HEALTHCHECK is an image from before the agent's healthcheck.
    case "$*" in
      *Healthcheck*)
        if [ -n "${DOCKER_NO_HEALTHCHECK:-}" ]; then echo null; else
          echo '{"Test":["CMD","/app/g0efilter","healthcheck"],"Interval":30000000000}'
        fi ;;
      *.Image*) echo "sha256:$(printf 'b%.0s' {1..64})" ;;
    esac ;;
  exec)
    # The healthcheck fails DOCKER_UNHEALTHY_FOR times first, or forever under
    # DOCKER_NEVER_HEALTHY.
    case "$*" in
      *healthcheck*)
        [ -z "${DOCKER_NEVER_HEALTHY:-}" ] || exit 1
        [ -z "${DOCKER_UNHEALTHY_FOR:-}" ] ||
          [ "$(grep -c '^exec .*healthcheck' "$DOCKER_CALLS")" -gt "$DOCKER_UNHEALTHY_FOR" ] || exit 1 ;;
      *--version*)
        echo 'g0efilter v1.2.3 abcdef1 (2026-01-02)'
        echo 'Copyright (C) 2026 g0lab' ;;
    esac ;;
  pull)
    if [ -n "${DOCKER_PULL_FAILS:-}" ] && [ "$(grep -c '^pull ' "$DOCKER_CALLS")" -le "$DOCKER_PULL_FAILS" ]; then
      echo 'Error response from daemon: Get "https://registry-1.docker.io/v2/": net/http: TLS handshake timeout' >&2
      exit 1
    fi
    if [ -n "${DOCKER_NO_IMAGE:-}" ] || { [ -n "${DOCKER_NO_RELEASE:-}" ] && [[ "${!#}" != *:latest ]]; }; then
      echo "Error response from daemon: manifest for ${!#} not found: manifest unknown: manifest unknown" >&2
      exit 1
    fi ;;
  logs)
    # DOCKER_NO_VERSION is an agent that logs no startup.info line, DOCKER_QUIET_LOGS
    # one at log level WARN or ERROR, which logs neither; under DOCKER_LOGS_FAIL_AFTER,
    # every read after the first fails.
    if [ -n "${DOCKER_LOGS_FAIL_AFTER:-}" ] && [ "$(grep -c '^logs ' "$DOCKER_CALLS")" -gt 1 ]; then
      exit 1
    fi
    [ -z "${DOCKER_QUIET_LOGS:-}" ] || exit 0
    [ -n "${DOCKER_NO_VERSION:-}" ] ||
      echo '2026-01-02T03:04:05Z INF startup.info name=g0efilter version=1.2.3 commit=abcdef1 mode=https'
    echo "startup.ready" ;;
  ps)   echo "container123" ;;
esac
exit 0
EOF
chmod +x "$WORK/bin/docker"

# Stub sudo so the lockdown accept path does not run real chown/chmod (which
# would brick sudo on the test machine). Logs each invocation so tests can
# assert the exact lockdown command sequence.
cat > "$WORK/bin/sudo" <<EOF
#!/usr/bin/env bash
echo "\$*" >> "$WORK/sudo.log"
exit 0
EOF
chmod +x "$WORK/bin/sudo"

# Retries and readiness polls need no real delay against the stubs.
printf '#!/bin/sh\nexit 0\n' > "$WORK/bin/sleep"
chmod +x "$WORK/bin/sleep"

pass=0
fail=0

# run_setup <expected_exit> <needle> <name> [ENV=val ...]
run_setup() {
  local want="$1" needle="$2" name="$3"; shift 3
  local out rc
  out="$(env -i \
    PATH="$WORK/bin:/usr/bin:/bin" \
    RUNNER_TEMP="$WORK/tmp" \
    DOCKER_CALLS="$WORK/docker.log" \
    "$@" \
    bash "$SETUP" 2>&1)"
  rc=$?

  if [ "$rc" -ne "$want" ]; then
    echo "FAIL: $name (exit $rc, want $want)"
    echo "  output: $out"
    fail=$((fail + 1))
    return
  fi
  if [ -n "$needle" ] && [[ "$out" != *"$needle"* ]]; then
    echo "FAIL: $name (missing '$needle')"
    echo "  output: $out"
    fail=$((fail + 1))
    return
  fi
  echo "ok: $name"
  pass=$((pass + 1))
}

# Reject paths exit 1 before touching docker.
run_setup 1 "mode must be" "invalid mode rejected" FILTER_MODE=bogus
run_setup 1 "egress-policy must be" "invalid egress-policy rejected" EGRESS_POLICY=bogus
run_setup 1 "log-level must be" "invalid log-level rejected" LOG_LEVEL=verbose
run_setup 1 "lockdown-runner must be" "invalid lockdown-runner rejected" LOCKDOWN_RUNNER=maybe
run_setup 1 "notification-ignore-default must be" "invalid notification-ignore-default rejected" NOTIFICATION_IGNORE_DEFAULT=no

# Accept paths run through to the stubbed container and exit 0.
run_setup 0 "" "defaults accepted"
run_setup 0 "" "mode dns accepted" FILTER_MODE=dns
run_setup 0 "" "mode dns-strict accepted" FILTER_MODE=dns-strict
run_setup 0 "" "egress-policy audit accepted" EGRESS_POLICY=audit
run_setup 0 "" "log-level lowercase accepted" LOG_LEVEL=debug
run_setup 0 "" "log-level WARNING alias accepted" LOG_LEVEL=WARNING
run_setup 0 "" "log-level TRACE accepted" LOG_LEVEL=TRACE

rm -rf "$WORK/tmp"
: > "$WORK/docker.log"
env -i PATH="$WORK/bin:/usr/bin:/bin" RUNNER_TEMP="$WORK/tmp" \
  DOCKER_CALLS="$WORK/docker.log" bash "$SETUP" > /dev/null 2>&1
if grep -Fq -- 'BRIDGE_INTERFACES=docker0,br-*' "$WORK/docker.log"; then
  echo "ok: Docker bridge interfaces are filtered"
  pass=$((pass + 1))
else
  echo "FAIL: Docker bridge interfaces are not filtered"
  fail=$((fail + 1))
fi

run_setup 0 "Lockdown applied" "lockdown-runner true applies lockdown" \
  LOCKDOWN_RUNNER=true RUNNER_ENVIRONMENT=github-hosted
run_setup 1 "requires a GitHub-hosted runner" "lockdown-runner rejects non-hosted runner" \
  LOCKDOWN_RUNNER=true RUNNER_ENVIRONMENT=self-hosted

# direct_dns_calls ENVIRONMENT: how often setup restores direct DNS there.
direct_dns_calls() {
  : > "$WORK/direct-dns.log"
  env -i PATH="$WORK/bin:/usr/bin:/bin" RUNNER_TEMP="$WORK/tmp" RUNNER_ENVIRONMENT="$1" \
    bash "$SETUP" > /dev/null 2>&1
  grep -c called "$WORK/direct-dns.log"
}

if [ "$(direct_dns_calls github-hosted)" = 1 ] && [ "$(direct_dns_calls self-hosted)" = 0 ]; then
  echo "ok: direct DNS is restored on GitHub-hosted runners only"
  pass=$((pass + 1))
else
  echo "FAIL: direct DNS is restored on GitHub-hosted runners only"
  fail=$((fail + 1))
fi

# Lockdown must lock the Docker socket, and hand the policy the filter rereads to root,
# before disabling sudo: either left after would stay the runner's once sudo is gone.
: > "$WORK/sudo.log"
env -i PATH="$WORK/bin:/usr/bin:/bin" RUNNER_TEMP="$WORK/tmp" \
  LOCKDOWN_RUNNER=true RUNNER_ENVIRONMENT=github-hosted \
  bash "$SETUP" > /dev/null 2>&1
got_seq="$(cat "$WORK/sudo.log" 2>/dev/null)"
want_seq="chown root:root /var/run/docker.sock
chmod 0600 /var/run/docker.sock
chown -R root:root $WORK/tmp/g0efilter
chmod -R go-w $WORK/tmp/g0efilter
chmod 000 /usr/bin/sudo"
if [ "$got_seq" = "$want_seq" ]; then
  echo "ok: lockdown locks the socket and the policy before disabling sudo"
  pass=$((pass + 1))
else
  echo "FAIL: lockdown command sequence"
  printf '  got:\n%s\n' "$got_seq"
  fail=$((fail + 1))
fi

# No lockdown when disabled: sudo must not be touched at all.
: > "$WORK/sudo.log"
env -i PATH="$WORK/bin:/usr/bin:/bin" RUNNER_TEMP="$WORK/tmp" LOCKDOWN_RUNNER=false \
  bash "$SETUP" > /dev/null 2>&1
if [ ! -s "$WORK/sudo.log" ]; then
  echo "ok: no lockdown when lockdown-runner is false"
  pass=$((pass + 1))
else
  echo "FAIL: lockdown ran with lockdown-runner=false"
  printf '  got:\n%s\n' "$(cat "$WORK/sudo.log")"
  fail=$((fail + 1))
fi

# check <condition-description> <name>: records a pass or a failure.
check() {
  if [ "$1" = "0" ]; then
    echo "ok: $2"
    pass=$((pass + 1))
  else
    echo "FAIL: $2"
    fail=$((fail + 1))
  fi
}

# expect NAME CMD...: records CMD's success or failure as the check NAME.
expect() {
  local name="$1"
  shift
  if "$@"; then check 0 "$name"; else check 1 "$name"; fi
}

# refuses NEEDLE SCRIPT ENV...: SCRIPT exits 1 and says NEEDLE.
refuses() {
  local needle="$1" script="$2" out code
  shift 2
  : > "$WORK/docker.log"
  out="$(env -i PATH="$WORK/bin:/usr/bin:/bin" RUNNER_TEMP="$WORK/tmp" \
    DOCKER_CALLS="$WORK/docker.log" "$@" bash "$script" 2>&1)"
  code=$?
  [ "$code" -eq 1 ] && [[ "$out" == *"$needle"* ]]
}

# image_run ENV...: runs setup.sh and prints the image its docker run started.
image_run() {
  : > "$WORK/docker.log"
  env -i PATH="$WORK/bin:/usr/bin:/bin" RUNNER_TEMP="$WORK/tmp" \
    DOCKER_CALLS="$WORK/docker.log" "$@" bash "$SETUP" > /dev/null 2>&1
  awk '$1 == "run" { print $NF }' "$WORK/docker.log"
}

# The default image is the checkout's own release, whatever ref the action is used by,
# so a commit pin is as exact as a tag; it never falls back to a tag that moves.
release_image="docker.io/g0lab/g0efilter:v$(tr -d '[:space:]' < "$HERE/../VERSION")"
for ref in main v0.0.1 0123456789abcdef0123456789abcdef01234567; do
  expect "used by ref $ref, the action runs its own release image" \
    test "$(image_run GITHUB_ACTION_REF="$ref")" = "$release_image"
done

digest="registry.example/g0efilter@sha256:$(printf 'a%.0s' {1..64})"
expect "an image input, a digest included, is run as given and never pulled first" \
  test "$(image_run G0EFILTER_IMAGE="$digest" DOCKER_NO_IMAGE=1)" = "$digest"

expect "a release image the registry has not published runs the newest release meanwhile" \
  test "$(image_run DOCKER_NO_RELEASE=1)" = "docker.io/g0lab/g0efilter:latest"

expect "a release image that fails to pull twice, then pulls, runs the release itself" \
  test "$(image_run DOCKER_PULL_FAILS=2)" = "$release_image"

expect "a release image that keeps failing to pull fails the step with docker's error" \
  refuses "could not pull $release_image, so egress filtering is NOT active: Error response from daemon: Get" \
  "$SETUP" DOCKER_PULL_FAILS=3
expect "a release image that keeps failing to pull is tried three times and never replaced" \
  test "$(awk '$1 == "pull" || $1 == "run" { print $NF }' "$WORK/docker.log")" = \
  "$(printf '%s\n' "$release_image" "$release_image" "$release_image")"

expect "with neither image published, the action fails saying so" \
  refuses "could not pull docker.io/g0lab/g0efilter:latest" "$SETUP" DOCKER_NO_IMAGE=1

# A commit pin or a floating tag hides the release, so the log names what actually runs.
repo_digest="g0lab/g0efilter@sha256:$(printf 'a%.0s' {1..64})"
image_id="sha256:$(printf 'b%.0s' {1..64})"
run_setup 0 "Running g0efilter v1.2.3 (commit abcdef1) from $release_image ($repo_digest)" \
  "the step log names the version the agent reports and the digest of its image"
run_setup 0 "Running g0efilter v1.2.3 (commit abcdef1) from $release_image" \
  "an agent that logs no startup line is asked its version" DOCKER_NO_VERSION=1
run_setup 0 "Running g0efilter (version not reported) from $release_image" \
  "an image without the healthcheck that reports no version is logged as such" \
  DOCKER_NO_VERSION=1 DOCKER_NO_HEALTHCHECK=1
: > "$WORK/logs-fail.log"
run_setup 0 "g0efilter is active" \
  "a log read that fails once the filter is ready still finishes setup" \
  DOCKER_LOGS_FAIL_AFTER=1 DOCKER_CALLS="$WORK/logs-fail.log"

# Readiness is the agent's healthcheck, which passes once every proxy listens, so it
# needs no log line and holds at any log level.
for level in WARN ERROR; do
  run_setup 0 "Running g0efilter v1.2.3 (commit abcdef1) from $release_image" \
    "at log level $level, which logs no startup line, the filter becomes ready" \
    LOG_LEVEL="$level" DOCKER_QUIET_LOGS=1
done
: > "$WORK/unhealthy.log"
run_setup 0 "g0efilter is active" "setup waits until the healthcheck passes" \
  DOCKER_UNHEALTHY_FOR=3 DOCKER_CALLS="$WORK/unhealthy.log"
expect "setup reports the filter active only after the healthcheck passes" \
  test "$(grep -c '^exec .*healthcheck' "$WORK/unhealthy.log")" -eq 4
expect "a filter that never passes its healthcheck fails the step and is removed" \
  refuses "g0efilter failed to start - egress filtering is NOT active" "$SETUP" DOCKER_NEVER_HEALTHY=1
expect "the removed filter is the one that never became healthy" grep -q '^rm -f g0efilter' "$WORK/docker.log"
run_setup 0 "g0efilter is active" "an image without the healthcheck is ready on its log line" DOCKER_NO_HEALTHCHECK=1
expect "an image without the healthcheck is never asked to run it" \
  refuses "g0efilter failed to start" "$SETUP" DOCKER_NO_HEALTHCHECK=1 DOCKER_QUIET_LOGS=1
expect "nothing but docker's own inspect names the healthcheck to an image without one" \
  test "$(grep -c '^exec ' "$WORK/docker.log")" -eq 0

# manifest_field FIELD ENV...: runs setup.sh and prints FIELD of the manifest it leaves.
manifest_field() {
  local field="$1"
  shift
  rm -rf "$WORK/tmp"
  : > "$WORK/docker.log"
  env -i PATH="$WORK/bin:/usr/bin:/bin" RUNNER_TEMP="$WORK/tmp" \
    DOCKER_CALLS="$WORK/docker.log" "$@" bash "$SETUP" > /dev/null 2>&1
  sed -E "s/.*\"$field\":\"([^\"]*)\".*/\\1/" "$WORK/tmp/g0efilter/policy-manifest.json"
}

# The report names what ran, not what was asked for: a fallback changes the image,
# and a tag can move, so the digest is the started container's.
expect "the report names the image the fallback ran, not the release it asked for" \
  test "$(manifest_field image DOCKER_NO_RELEASE=1)" = "docker.io/g0lab/g0efilter:latest"
expect "the report names the digest of the image that started" \
  test "$(manifest_field digest)" = "$repo_digest"
expect "of several repo digests, the report names the one in the image's own repository" \
  test "$(manifest_field digest DOCKER_REPO_DIGESTS="ghcr.io/g0lab/g0efilter@sha256:cc $repo_digest")" = "$repo_digest"
expect "a local build without a repo digest is named by its image ID" \
  test "$(manifest_field digest G0EFILTER_IMAGE=g0efilter:dev DOCKER_REPO_DIGESTS=)" = "$image_id"

# :latest moves to each new release, so running it is allowed but always warned about.
latest_warning="follows :latest, which moves to each new release"
for image in docker.io/g0lab/g0efilter:latest docker.io/g0lab/g0efilter registry.example:5000/g0efilter; do
  run_setup 0 "$image $latest_warning" "running $image warns that it follows :latest" G0EFILTER_IMAGE="$image"
done
run_setup 0 "docker.io/g0lab/g0efilter:latest $latest_warning" \
  "the fallback to :latest for an unpublished release warns that it follows :latest" DOCKER_NO_RELEASE=1
for image in "docker.io/g0lab/g0efilter:latest@sha256:$(printf 'a%.0s' {1..64})" docker.io/g0lab/g0efilter:v1.2.3 \
  registry.example:5000/g0efilter:dev; do
  out="$(env -i PATH="$WORK/bin:/usr/bin:/bin" RUNNER_TEMP="$WORK/tmp" G0EFILTER_IMAGE="$image" bash "$SETUP" 2>&1)"
  expect "running $image does not warn about :latest" test "${out#*"$latest_warning"}" = "$out"
done
out="$(env -i PATH="$WORK/bin:/usr/bin:/bin" RUNNER_TEMP="$WORK/tmp" bash "$SETUP" 2>&1)"
expect "the action's own release image does not warn about :latest" test "${out#*"$latest_warning"}" = "$out"

# A checkout whose VERSION is missing or not X.Y.Z names no image: refuse it.
mkdir -p "$WORK/checkout/action"
cp "$SETUP" "$WORK/checkout/action/setup.sh"
for version in "" latest "v1.2.3"; do
  if [ -n "$version" ]; then
    printf '%s\n' "$version" > "$WORK/checkout/VERSION"
  fi
  expect "a checkout whose VERSION is '${version:-missing}' is refused" \
    refuses "cannot tell which g0efilter image to run" "$WORK/checkout/action/setup.sh"
done

# The manifest feeds the job summary; a regex entry must survive JSON encoding
# intact or the report misreports the policy that was actually loaded.
rm -rf "$WORK/tmp"
env -i PATH="$WORK/bin:/usr/bin:/bin" RUNNER_TEMP="$WORK/tmp" \
  ALLOWED_DOMAINS=$'example.org\n/^cache-[0-9]+\\.example\\.com$/\n\n*.wild.test' \
  ALLOWED_IPS=$'10.0.0.0/8\n' \
  bash "$SETUP" > "$WORK/setup.out" 2>&1

MANIFEST="$WORK/tmp/g0efilter/policy-manifest.json"
expect "setup.sh writes a policy manifest" test -f "$MANIFEST"

NODE="$(command -v node || true)"
if [ -n "$NODE" ]; then
  "$NODE" -e '
    const m = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
    const eq = (got, want, what) => {
      if (JSON.stringify(got) !== JSON.stringify(want)) {
        console.error(what + ": got " + JSON.stringify(got) + ", want " + JSON.stringify(want));
        process.exit(1);
      }
    };
    eq(m.inputDomains, ["example.org", "/^cache-[0-9]+\\.example\\.com$/", "*.wild.test"], "inputDomains");
    eq(m.inputIPs, ["10.0.0.0/8"], "inputIPs");
    eq(m.mode, "https", "mode");
    eq(m.policy, "block", "policy");
    if (!m.baseDomains.includes("github.com")) { console.error("baseDomains missing github.com"); process.exit(1); }
    if (m.baseDomains.some((d) => m.inputDomains.includes(d))) { console.error("baseline and input overlap"); process.exit(1); }
  ' "$MANIFEST"
  check $? "manifest records the workflow and baseline entries separately"
else
  echo "skip: node not installed, manifest contents not checked"
fi

grep -q "::group::g0efilter allowlist" "$WORK/setup.out"
check $? "setup.sh logs the loaded allowlist as a workflow group"

grep -q "  + example.org" "$WORK/setup.out"
check $? "workflow domains are marked in the logged allowlist"

# Every manifest entry must also be in the policy the filter actually loads.
POLICY_YAML="$WORK/tmp/g0efilter/policy/policy.yaml"
grep -q "'/\^cache-\[0-9\]+\\\\.example\\\\.com\$/'" "$POLICY_YAML" \
  && grep -q "'10.0.0.0/8'" "$POLICY_YAML" \
  && grep -q "'github.com'" "$POLICY_YAML"
check $? "policy.yaml carries the same entries verbatim"

# An empty allowlist input must not produce a blank YAML entry, which would
# widen the policy to an empty-string domain.
rm -rf "$WORK/tmp"
env -i PATH="$WORK/bin:/usr/bin:/bin" RUNNER_TEMP="$WORK/tmp" bash "$SETUP" > /dev/null 2>&1
! grep -q "^    - ''$" "$WORK/tmp/g0efilter/policy/policy.yaml"
check $? "no empty allowlist entries with no inputs"

# Alerts name the workflow, not the throwaway runner hostname.
rm -rf "$WORK/tmp"
: > "$WORK/docker.log"
env -i PATH="$WORK/bin:/usr/bin:/bin" RUNNER_TEMP="$WORK/tmp" \
  DOCKER_CALLS="$WORK/docker.log" \
  GITHUB_REPOSITORY=g0lab/g0efilter GITHUB_WORKFLOW=build \
  bash "$SETUP" > /dev/null 2>&1
grep -Fq -- 'HOSTNAME=g0lab/g0efilter/build' "$WORK/docker.log"
check $? "identity defaults to repository and workflow"

rm -rf "$WORK/tmp"
: > "$WORK/docker.log"
env -i PATH="$WORK/bin:/usr/bin:/bin" RUNNER_TEMP="$WORK/tmp" \
  DOCKER_CALLS="$WORK/docker.log" IDENTITY=prod-runner \
  bash "$SETUP" > /dev/null 2>&1
grep -Fq -- 'HOSTNAME=prod-runner' "$WORK/docker.log"
check $? "identity input overrides the default"

# A URL in argv is readable by any user running ps, so it goes via the environment.
rm -rf "$WORK/tmp"
: > "$WORK/docker.log"
env -i PATH="$WORK/bin:/usr/bin:/bin" RUNNER_TEMP="$WORK/tmp" \
  DOCKER_CALLS="$WORK/docker.log" \
  NOTIFICATION_URLS="ntfy://ntfy.example.com/secret-topic" \
  bash "$SETUP" > /dev/null 2>&1
grep -Fq -- '-e NOTIFICATION_URLS' "$WORK/docker.log"
check $? "notification urls are passed by name, not by value"

! grep -Fq -- 'secret-topic' "$WORK/docker.log"
check $? "the notification token never reaches the docker command line"

# The action takes newline-separated rules; the filter parses commas.
rm -rf "$WORK/tmp"
: > "$WORK/docker.log"
env -i PATH="$WORK/bin:/usr/bin:/bin" RUNNER_TEMP="$WORK/tmp" \
  DOCKER_CALLS="$WORK/docker.log" \
  NOTIFICATION_IGNORE="$(printf 'local\n*.telemetry.example.com')" \
  bash "$SETUP" > /dev/null 2>&1
grep -Fq -- 'NOTIFICATION_IGNORE_DOMAINS=local,*.telemetry.example.com' "$WORK/docker.log"
check $? "notification ignore rules are converted to the filter's format"

rm -rf "$WORK/tmp"
: > "$WORK/docker.log"
env -i PATH="$WORK/bin:/usr/bin:/bin" RUNNER_TEMP="$WORK/tmp" \
  DOCKER_CALLS="$WORK/docker.log" bash "$SETUP" > /dev/null 2>&1
! grep -Fq -- 'NOTIFICATION_URLS' "$WORK/docker.log"
check $? "no notification config when the input is unset"

# resolvers.awk keeps the nameservers the filter can forward to, in order, and every other
# line: a loopback stub's own forwards would come back through the filter.
resolv_in="$WORK/resolv.in"
printf '%s\n' 'nameserver 127.0.0.53' 'nameserver 192.0.2.53' 'search example.internal' \
  'nameserver 2001:DB8::53' 'nameserver ::1' 'nameserver 0.0.0.0' 'nameserver fe80::1%eth0' \
  'nameserver ::01' 'nameserver 0:0:0:0:0:0:0:0' 'nameserver 0:0:0:0:0:ffff:127.0.0.1' \
  'nameserver ::ffff:7f00:1' 'nameserver ::ffff:192.0.2.54' 'options edns0 trust-ad' > "$resolv_in"
want="nameserver 192.0.2.53
search example.internal
nameserver 2001:DB8::53
nameserver ::ffff:192.0.2.54
options edns0 trust-ad"
expect "the resolver file keeps each upstream in order and drops loopback and unusable ones" \
  test "$(awk -f "$HERE/resolvers.awk" "$resolv_in")" = "$want"

printf 'nameserver 127.0.0.53\noptions edns0 trust-ad\n' > "$resolv_in"
got="$(awk -f "$HERE/resolvers.awk" "$resolv_in")" && [[ "$got" != *nameserver* ]]
check $? "a host stub alone leaves no resolver to forward to"

# The filter resolves its own lookups (alerts, OTLP) through the resolvers it forwards to,
# read-only: a host stub's forwards of them would meet its rules and be sinkholed.
for mode in dns dns-strict; do
  rm -rf "$WORK/tmp"
  : > "$WORK/docker.log"
  env -i PATH="$WORK/bin:/usr/bin:/bin" RUNNER_TEMP="$WORK/tmp" \
    DOCKER_CALLS="$WORK/docker.log" FILTER_MODE="$mode" \
    bash "$SETUP" > /dev/null 2>&1
  status=$?
  conf="$WORK/tmp/g0efilter/resolv.conf"
  [ "$status" -eq 0 ] &&
    grep -Fq -- "-e DNS_UPSTREAMS=192.0.2.53:53,[2001:db8::53]:53 " "$WORK/docker.log" &&
    grep -Fq -- "-v $conf:/etc/resolv.conf:ro " "$WORK/docker.log"
  check $? "in $mode the filter resolves its own lookups through its DNS upstreams, read-only"
done

# With no resolver outside loopback the dns modes have nothing to forward to, so they refuse
# to start; https forwards nothing, so it still starts.
resolvers 'nameserver 127.0.0.53' 'options edns0 trust-ad'
for mode in dns dns-strict; do
  expect "in $mode a host naming only a loopback resolver is refused" \
    refuses "$mode mode needs a resolver to forward to" "$SETUP" FILTER_MODE="$mode"
done
run_setup 0 "g0efilter is active" "in https a host naming only a loopback resolver still starts"
resolvers "${HOST_RESOLVERS[@]}"

# baseline_ips MODE: the IPs setup.sh allows without being asked, one a line.
baseline_ips() {
  rm -rf "$WORK/tmp"
  env -i PATH="$WORK/bin:/usr/bin:/bin" RUNNER_TEMP="$WORK/tmp" DOCKER_CALLS="$WORK/docker.log" \
    FILTER_MODE="$1" bash "$SETUP" > /dev/null 2>&1 || return 1
  awk '/^  ips:/ {ips = 1; next} ips && /^    - / {gsub(/^    - '\''|'\''$/, ""); print}' \
    "$WORK/tmp/g0efilter/policy/policy.yaml"
}

# Azure's platform addresses and the resolvers open only on the ports they serve, where
# the filter can enforce a port; plain dns mode cannot, so it keeps whole addresses.
platform="tcp/168.63.129.16:80 tcp/168.63.129.16:32526 udp/168.63.129.16:53
tcp/168.63.129.16:53 udp/168.63.129.16:67 tcp/169.254.169.254:80"
for mode in https dns-strict; do
  ok=1
  if ips="$(baseline_ips "$mode")" && [ -z "$(sort <<< "$ips" | uniq -d)" ] &&
    ! grep -Ev '^(tcp|udp)/.+:[0-9]+$' <<< "$ips" > /dev/null; then
    ok=0
    for want in $platform $(awk '$1 == "nameserver" {ip = $2; if (ip ~ /:/) ip = "[" ip "]"
      print "udp/" ip ":53", "tcp/" ip ":53"}' "$WORK/tmp/g0efilter/resolv.conf"); do
      grep -Fxq -- "$want" <<< "$ips" || ok=1
    done
  fi
  check "$ok" "in $mode the baseline opens Azure and the resolvers only on their own ports, once each"
done

ips="$(baseline_ips dns)" && grep -Fxq 168.63.129.16 <<< "$ips" &&
  grep -Fxq 169.254.169.254 <<< "$ips" && ! grep -E '^(tcp|udp)/' <<< "$ips" > /dev/null
check $? "in dns mode, which cannot enforce a port, the baseline keeps whole addresses"

rm -rf "$WORK/tmp"
: > "$WORK/docker.log"
env -i PATH="$WORK/bin:/usr/bin:/bin" RUNNER_TEMP="$WORK/tmp" \
  DOCKER_CALLS="$WORK/docker.log" bash "$SETUP" > /dev/null 2>&1
! grep -Fq -- ':/etc/resolv.conf' "$WORK/docker.log"
check $? "https mode keeps the host's resolver, whose lookups it never redirects"

grep -Fq -- "-v $WORK/tmp/g0efilter/policy/:/app/policy/:ro " "$WORK/docker.log"
check $? "the filter mounts its policy read-only"

# run_main <input-env...>: runs the real entrypoint, so the test covers what the
# workflow inputs become in the container, not just setup.sh.
NODE="$(command -v node)"
run_main() {
  rm -rf "$WORK/tmp"
  : > "$WORK/docker.log"
  env -i PATH="$WORK/bin:/usr/bin:/bin" RUNNER_TEMP="$WORK/tmp" \
    DOCKER_CALLS="$WORK/docker.log" "$@" \
    "$NODE" "$ACTION/main.js" > /dev/null 2>&1
}

run_main "INPUT_NOTIFICATION-IGNORE=*.telemetry.example.com" &&
  grep -Fq -- 'NOTIFICATION_IGNORE_DOMAINS=default,*.telemetry.example.com' "$WORK/docker.log"
check $? "a workflow ignore rule is added to the default group"

run_main &&
  grep -Fq -- 'NOTIFICATION_IGNORE_DOMAINS=default ' "$WORK/docker.log"
check $? "the default group (local and ntp) is on when no rules are set"

run_main "INPUT_NOTIFICATION-IGNORE-DEFAULT=false" "INPUT_NOTIFICATION-IGNORE=*.telemetry.example.com" &&
  grep -Fq -- 'NOTIFICATION_IGNORE_DOMAINS=*.telemetry.example.com ' "$WORK/docker.log"
check $? "turning the default group off drops local"

run_main "INPUT_NOTIFICATION-IGNORE-DEFAULT=false" &&
  ! grep -Fq -- 'NOTIFICATION_IGNORE_DOMAINS' "$WORK/docker.log"
check $? "no ignore rules reach the filter with the default off and none set"

echo "---"
echo "pass=$pass fail=$fail"
[ "$fail" -eq 0 ]

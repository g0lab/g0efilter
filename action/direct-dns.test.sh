#!/usr/bin/env bash
# Unit tests for direct-dns.sh, on a made-up root with systemctl, sudo and getent
# stubbed. Dependency-free: run with `bash action/direct-dns.test.sh`.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/bin"
# A service is active while its file is in $STATE; the trial's DNS answers until
# resolv.conf stops naming its resolver.
cat > "$WORK/bin/systemctl" <<'EOS'
#!/usr/bin/env bash
case "$1" in
  is-active) if [ -e "$STATE/$2" ]; then echo active; else echo inactive; exit 3; fi ;;
  stop) rm "$STATE/$2" ;;
  restart) [ -z "${RESTART_FAILS:-}" ] ;;
esac
EOS
cat > "$WORK/bin/sudo" <<'EOS'
#!/usr/bin/env bash
echo "$*" >> "$STATE/sudo.log"
exec "$@"
EOS
cat > "$WORK/bin/getent" <<'EOS'
#!/usr/bin/env bash
if [ -n "${STUCK:-}" ] || grep -F 127.0.0.100 "$FAKE_ROOT/etc/resolv.conf" > /dev/null; then
  echo "127.0.0.2 STREAM $2"
else
  echo "192.0.2.10 STREAM $2"
fi
EOS
printf '#!/bin/sh\nexit 0\n' | tee "$WORK/bin/resolvectl" > "$WORK/bin/sleep"
chmod +x "$WORK"/bin/*

pass=0
fail=0
root=""
state=""
out=""

# runner trial|plain: a fresh runner, in the trial or not.
runner() {
  root="$(mktemp -d "$WORK/root.XXXXXX")"
  state="$(mktemp -d "$WORK/state.XXXXXX")"
  mkdir -p "$root/etc/systemd/resolved.conf.d" "$root/run/systemd/resolve"
  echo 'nameserver 127.0.0.53' > "$root/run/systemd/resolve/stub-resolv.conf"
  if [ "$1" = trial ]; then
    printf 'nameserver %s\n' 127.0.0.100 127.0.0.53 > "$root/etc/resolv.conf"
    echo 'DNS=' > "$root/etc/systemd/resolved.conf.d/90-egress-proxy.conf"
    touch "$state/egress-dns-resolver.service" "$state/egress-outbound-proxy.service"
  else
    ln -s "$root/run/systemd/resolve/stub-resolv.conf" "$root/etc/resolv.conf"
  fi
}

run() {
  out="$(env -i PATH="$WORK/bin:/usr/bin:/bin" STATE="$state" FAKE_ROOT="$root" "$@" \
    bash "$HERE/direct-dns.sh" "$root" 2>&1)"
}

# check NAME CONDITION...: records whether CONDITION holds.
check() {
  local name="$1"
  shift
  if "$@"; then
    echo "ok: $name"
    pass=$((pass + 1))
  else
    echo "FAIL: $name"
    printf '  output: %s\n' "$out"
    fail=$((fail + 1))
  fi
}

says() { [[ "$out" == *"$1"* ]]; }
quiet() { ! says "$1"; }
untouched() { [ -z "$out" ] && [ ! -e "$state/sudo.log" ]; }
direct() { [ "$(readlink "$root/etc/resolv.conf")" = "$root/run/systemd/resolve/stub-resolv.conf" ]; }
undone() {
  direct && [ ! -e "$root/etc/systemd/resolved.conf.d/90-egress-proxy.conf" ] &&
    [ ! -e "$state/egress-dns-resolver.service" ] && [ ! -e "$state/egress-outbound-proxy.service" ]
}

runner plain
run
check "a runner outside the trial is left alone, without sudo" untouched

runner trial
run
check "the trial's resolver, drop-in and services are all undone" undone
check "a restored runner says so" says "Direct DNS restored"
check "a restored runner is not warned about" quiet "::warning::"

run
check "a second run finds nothing to undo" test -z "$out"

runner trial
run RESTORE_DIRECT_DNS=false
check "told not to restore direct DNS, it changes nothing" test ! -e "$state/sudo.log"
check "told not to restore direct DNS, it warns" says "::warning::this runner is in GitHub's egress proxy trial"

runner plain
run RESTORE_DIRECT_DNS=false
check "told not to restore direct DNS outside the trial, it is silent" untouched

# Each sign alone is enough: the trial has already changed how it is set up once.
runner plain
touch "$state/egress-outbound-proxy.service"
run
check "a running trial service alone is enough" undone

runner trial
rm "$state"/*.service "$root/etc/systemd/resolved.conf.d/90-egress-proxy.conf"
run
check "the trial's resolver in resolv.conf alone is enough" undone

runner trial
run RESTART_FAILS=1
check "a failed step warns that egress is still filtered" says "::warning::this runner is in GitHub's egress proxy trial"
check "a failed step leaves resolv.conf as it was" grep -qx 'nameserver 127.0.0.100' "$root/etc/resolv.conf"

runner trial
rm "$root/run/systemd/resolve/stub-resolv.conf"
run
check "without systemd-resolved's stub, the trial's services keep running" \
  test -e "$state/egress-dns-resolver.service"

runner trial
run STUCK=1
check "a name still answered with loopback is warned about" says "::warning::"

echo "passed: $pass, failed: $fail"
[ "$fail" -eq 0 ]

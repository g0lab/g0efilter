package repo_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const probeLogTime = "2026-01-02T03:04:05Z "

// probeEnv stubs egress-probe.sh's tools: docker logs replays before, then after; curl, ip,
// timeout and docker run exit as env's CURL_EXIT, IP_EXIT, TIMEOUT_EXIT, DOCKER_RUN_EXIT.
func probeEnv(t *testing.T, before, after string, env ...string) []string {
	t.Helper()

	bin := t.TempDir()
	stubs := map[string]string{
		"docker": `#!/bin/sh
case "$1" in
  logs)
    n=$(cat "$PROBE_READS" 2>/dev/null || echo 0)
    echo $((n + 1)) > "$PROBE_READS"
    if [ "$n" -eq 0 ]; then cat "$PROBE_BEFORE"; else cat "$PROBE_AFTER"; fi ;;
  run) exit "${DOCKER_RUN_EXIT:-1}" ;;
esac
`,
		"curl":    "#!/bin/sh\nexit \"${CURL_EXIT:-7}\"\n",
		"ip":      "#!/bin/sh\nexit \"${IP_EXIT:-0}\"\n",
		"timeout": "#!/bin/sh\nexit \"${TIMEOUT_EXIT:-124}\"\n",
		"sleep":   "#!/bin/sh\nexit 0\n",
	}

	for name, stub := range stubs {
		err := os.WriteFile(filepath.Join(bin, name), []byte(stub), 0o700) //nolint:gosec // an executable test stub
		if err != nil {
			t.Fatal(err)
		}
	}

	return append([]string{
		"PATH=" + bin + ":/usr/bin:/bin",
		"PROBE_READS=" + filepath.Join(t.TempDir(), "reads"),
		"PROBE_BEFORE=" + writeTemp(t, "before.log", before),
		"PROBE_AFTER=" + writeTemp(t, "after.log", after),
	}, env...)
}

// proxyBlock and packetBlock are the decisions the proxies and the packet filter log.
func proxyBlock(host string) string {
	return probeLogTime + "WRN https.blocked action=BLOCKED component=https host=" + host + " https=" + host + "\n"
}

func packetBlock(ip string) string {
	return probeLogTime + "WRN nflog.event action=BLOCKED destination_ip=" + ip + " destination_port=443\n"
}

type probeCase struct {
	args          []string
	before, after string
	env           []string
	code          int
	want          string
}

func runProbeCases(t *testing.T, cases map[string]probeCase) {
	t.Helper()

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			env := probeEnv(t, tc.before, tc.after, tc.env...)

			out, code := runScript(t, env, ".github/scripts/egress-probe.sh", tc.args...)
			if code != tc.code || !strings.Contains(out, tc.want) {
				t.Errorf("exit %d, output %q; want exit %d saying %q", code, out, tc.code, tc.want)
			}
		})
	}
}

func TestADeniedProbePassesOnlyOnANewBlockTheFilterLoggedForItsTarget(t *testing.T) {
	t.Parallel()

	url := []string{"denied", "https://denied.example"}

	runProbeCases(t, map[string]probeCase{
		"a new proxy block": {
			args: url, after: proxyBlock("denied.example"), want: "blocked by the filter",
		},
		"a failure the filter never decided": {args: url, code: 1, want: "logged no block"},
		"only an earlier block": {
			args: url, before: proxyBlock("denied.example"), after: proxyBlock("denied.example"),
			code: 1, want: "logged no block",
		},
		"a block for another host": {args: url, after: proxyBlock("other.example"), code: 1, want: "logged no block"},
		"a connection that succeeded": {
			args: url, after: proxyBlock("denied.example"), env: []string{"CURL_EXIT=0"},
			code: 1, want: "should have been blocked",
		},
		"an IP the packet filter dropped": {
			args: []string{"denied", "https://192.0.2.1"}, after: packetBlock("192.0.2.1"), want: "blocked by the filter",
		},
		"a TCP port the packet filter dropped": {
			args: []string{"tcp-denied", "192.0.2.1", "8080"}, after: packetBlock("192.0.2.1"),
			want: "blocked by the filter",
		},
		"a container's request the filter blocked": {
			args: []string{"docker-denied", "default", "https://denied.example"}, after: proxyBlock("denied.example"),
			want: "blocked by the filter",
		},
		"a runner with no IPv6 route": {
			args: []string{"denied-ipv6", "https://denied.example"}, env: []string{"IP_EXIT=2"}, want: "::warning::",
		},
		"IPv6 the filter blocked": {
			args: []string{"denied-ipv6", "https://denied.example"}, after: proxyBlock("denied.example"),
			want: "blocked by the filter",
		},
	})
}

func TestTheClosedProbeAcceptsOnlyARefusedOrDroppedConnection(t *testing.T) {
	t.Parallel()

	url := []string{"closed", "https://denied.example"}

	runProbeCases(t, map[string]probeCase{
		"refused":           {args: url, env: []string{"CURL_EXIT=7"}, want: "refused with the filter gone"},
		"dropped":           {args: url, env: []string{"CURL_EXIT=28"}, want: "refused with the filter gone"},
		"a failed lookup":   {args: url, env: []string{"CURL_EXIT=6"}, code: 1, want: "curl exit 6"},
		"a certificate":     {args: url, env: []string{"CURL_EXIT=60"}, code: 1, want: "curl exit 60"},
		"a connection made": {args: url, env: []string{"CURL_EXIT=0"}, code: 1, want: "should have been blocked"},
	})
}

func TestThePlatformProbeFailsOnlyWhenTheFilterBlockedAnAzureAddress(t *testing.T) {
	t.Parallel()

	args := []string{"platform-reach"}

	runProbeCases(t, map[string]probeCase{
		"every address answered": {
			args: args, env: []string{"CURL_EXIT=0", "TIMEOUT_EXIT=0"}, want: "VM agent's port (tcp/32526) reachable",
		},
		"the filter blocked the metadata service": {
			args: args, after: packetBlock("169.254.169.254"), code: 1, want: "the filter blocked the metadata service",
		},
		"the platform did not answer": {args: args, want: "the platform's, not a finding"},
	})
}

func TestTheAlertLookupProbePassesOnlyWhenTheAlertHostsServiceAnswered(t *testing.T) {
	t.Parallel()

	const target = " host=generic://unlisted.example\n"

	failed := func(err string) string {
		return probeLogTime + `WRN notification.post_failed err="send notification: generic: ` + err + `"` + target
	}
	blocked := func(qname string) string {
		return probeLogTime + "WRN dns.blocked action=BLOCKED component=dns qname=" + qname + " qtype=A\n"
	}
	lookup := func(log string, code int, want string) probeCase {
		return probeCase{
			args: []string{"own-lookup", "unlisted.example"}, before: log, after: log, code: code, want: want,
		}
	}

	runProbeCases(t, map[string]probeCase{
		"an HTTP status from the service": lookup(
			failed("unexpected HTTP status 405 Method Not Allowed"), 0, "its service answered"),
		"a delivered alert": lookup(probeLogTime+"DBG notification.sent"+target, 0, "its service answered"),
		"a transport error past the lookup": lookup(
			failed("Post request: dial tcp 192.0.2.10:443: i/o timeout"), 0, "::warning::"),
		"a lookup the filter sinkholed": lookup(
			blocked("unlisted.example")+failed("unexpected HTTP status 405"), 1, "sinkholed"),
		"a dial to the sinkhole": lookup(
			failed("Post request: dial tcp [::]:443: connect: connection refused"), 1, "sinkholed"),
		"a resolver that cannot find the host": lookup(
			failed("Post request: dial tcp: lookup unlisted.example on 192.0.2.53:53: no such host"),
			1, "could not resolve"),
		"a delivery to another host": lookup(
			probeLogTime+"DBG notification.sent host=generic://other.example\n", 1, "sent no alert"),
		"no alert": lookup(blocked("denied.example"), 1, "sent no alert"),
	})
}
